using System.Buffers;
using System.Collections.Concurrent;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using EvTrace.Core;

namespace EvTrace.Data;

/// <summary>
/// The local event index. One import is one transaction, so a cancelled or failed import leaves nothing behind.
/// Distinct (field, value) pairs are stored once in <c>vals</c>; <c>fields</c> says which events contain them. A keyword
/// search therefore reads distinct values instead of every event.
/// </summary>
public sealed class EventStore : IEventStore
{
    const int SchemaVersion = 1;
    readonly string _path;
    readonly Db _write, _read, _load; // _load serves single events, so opening one never waits for a long query
    readonly Lock _writeLock = new(), _readLock = new(), _loadLock = new();
    readonly Dictionary<string, long> _refs = new(StringComparer.Ordinal), _names = new(StringComparer.Ordinal), _shapes = new(StringComparer.Ordinal);
    readonly Dictionary<(long, string), long> _vals = [];
    const int ValueCacheEntries = 300_000, ValueCacheMaxChars = 200, FieldBuffer = 2_000_000;

    public string IndexPath => _path;
    public static string SqliteVersion => Db.Version;

    const string Schema = """
        CREATE TABLE evidence(id INTEGER PRIMARY KEY AUTOINCREMENT, path TEXT NOT NULL, name TEXT NOT NULL, size INTEGER NOT NULL, sha256 TEXT NOT NULL UNIQUE,
          imported INTEGER NOT NULL, status INTEGER NOT NULL, events INTEGER NOT NULL, parse_errors INTEGER NOT NULL, read_errors INTEGER NOT NULL,
          first_ticks INTEGER, last_ticks INTEGER, notes TEXT NOT NULL, first_key INTEGER, last_key INTEGER);
        CREATE TABLE refs(id INTEGER PRIMARY KEY, value TEXT NOT NULL UNIQUE);
        CREATE TABLE names(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, fold TEXT NOT NULL);
        CREATE INDEX names_fold ON names(fold);
        CREATE TABLE shapes(id INTEGER PRIMARY KEY, key TEXT NOT NULL UNIQUE);
        CREATE TABLE shape_fields(name_id INTEGER NOT NULL, shape_id INTEGER NOT NULL, PRIMARY KEY(name_id, shape_id)) WITHOUT ROWID;
        CREATE TABLE events(id INTEGER PRIMARY KEY AUTOINCREMENT, evidence_id INTEGER NOT NULL, event_id INTEGER NOT NULL, record_id TEXT NOT NULL, ticks INTEGER,
          provider INTEGER NOT NULL, channel INTEGER NOT NULL, computer INTEGER NOT NULL, shape INTEGER NOT NULL, preview TEXT NOT NULL, parse_error TEXT);
        CREATE INDEX events_ticks ON events(ticks);
        CREATE TABLE raw(id INTEGER PRIMARY KEY, data BLOB NOT NULL);
        CREATE TABLE vals(id INTEGER PRIMARY KEY, name_id INTEGER NOT NULL, h INTEGER NOT NULL, value TEXT NOT NULL);
        CREATE INDEX vals_lookup ON vals(name_id, h);
        CREATE TABLE fields(val_id INTEGER NOT NULL, event_key INTEGER NOT NULL, PRIMARY KEY(val_id, event_key)) WITHOUT ROWID;
        CREATE TABLE bookmarks(id INTEGER PRIMARY KEY AUTOINCREMENT, sha256 TEXT NOT NULL, ordinal INTEGER NOT NULL, record_id TEXT NOT NULL, ticks INTEGER, event_id INTEGER NOT NULL,
          provider TEXT NOT NULL, computer TEXT NOT NULL, channel TEXT NOT NULL, source_path TEXT NOT NULL, note TEXT NOT NULL, UNIQUE(sha256, ordinal));
        CREATE TABLE history(id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, keyword TEXT NOT NULL, ids TEXT NOT NULL, field TEXT NOT NULL, mode INTEGER NOT NULL, start TEXT NOT NULL, end TEXT NOT NULL);
        """;

    public EventStore(string path)
    {
        _path = Path.GetFullPath(path);
        Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
        _write = new Db(_path);
        try
        {
            _write.Exec("PRAGMA journal_mode=WAL");
            _write.Exec("PRAGMA synchronous=NORMAL");
            _write.Exec("PRAGMA cache_size=-131072");
            _write.Exec("PRAGMA temp_store=MEMORY");
            long version = _write.Scalar("PRAGMA user_version") ?? 0;
            if (version == 0)
            {
                _write.Exec("BEGIN IMMEDIATE");
                foreach (var sql in Schema.Split(";\n", StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)) _write.Exec(sql);
                _write.Exec($"PRAGMA user_version={SchemaVersion}");
                _write.Exec("COMMIT");
            }
            else if (version != SchemaVersion)
                throw new InvalidDataException($"This index was made by a different EvTrace version (format {version}, expected {SchemaVersion}). Move or delete it and import the evidence again: {_path}");
            // Added in 0.6. Indexes made by 0.5 gain it the first time they are opened.
            _write.Exec("CREATE INDEX IF NOT EXISTS events_type ON events(event_id,provider,ticks)");
            Upgrade();
            _read = OpenReader(); _load = OpenReader();
        }
        catch { _write.Dispose(); throw; }
    }

    /// <summary>Adds what newer versions need. Older indexes keep their data, and bookmarks become suspected findings.</summary>
    void Upgrade()
    {
        _write.Exec("BEGIN IMMEDIATE");
        bool first = _write.Scalar("SELECT COUNT(*) FROM sqlite_master WHERE name='findings'") == 0;
        _write.Exec("CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL)");
        _write.Exec("CREATE TABLE IF NOT EXISTS findings(id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, status INTEGER NOT NULL, note TEXT NOT NULL)");
        _write.Exec("CREATE TABLE IF NOT EXISTS finding_events(finding_id INTEGER NOT NULL, sha256 TEXT NOT NULL, ordinal INTEGER NOT NULL, record_id TEXT NOT NULL, ticks INTEGER, event_id INTEGER NOT NULL, provider TEXT NOT NULL, computer TEXT NOT NULL, channel TEXT NOT NULL, source_path TEXT NOT NULL, what TEXT NOT NULL, PRIMARY KEY(finding_id, sha256, ordinal))");
        _write.Exec("CREATE TABLE IF NOT EXISTS finding_items(finding_id INTEGER NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY(finding_id, kind, value))");
        _write.Exec("CREATE TABLE IF NOT EXISTS dismissed_leads(id TEXT PRIMARY KEY, title TEXT NOT NULL)");
        _write.Exec("CREATE TABLE IF NOT EXISTS scans(sha256 TEXT PRIMARY KEY, version TEXT NOT NULL, rules TEXT NOT NULL, at INTEGER NOT NULL, alerts INTEGER NOT NULL, unmatched INTEGER NOT NULL)");
        _write.Exec("CREATE TABLE IF NOT EXISTS alert_rules(id INTEGER PRIMARY KEY, rule TEXT NOT NULL, title TEXT NOT NULL, level INTEGER NOT NULL, author TEXT NOT NULL, UNIQUE(rule,title,level))");
        _write.Exec("CREATE TABLE IF NOT EXISTS alerts(sha256 TEXT NOT NULL, ordinal INTEGER NOT NULL, rule_id INTEGER NOT NULL, PRIMARY KEY(sha256,ordinal,rule_id)) WITHOUT ROWID");
        if (first)
        {
            _write.Exec("INSERT INTO findings(id,title,status,note) SELECT id,'Bookmarked event '||event_id,1,note FROM bookmarks");
            _write.Exec("INSERT INTO finding_events SELECT id,sha256,ordinal,record_id,ticks,event_id,provider,computer,channel,source_path,'' FROM bookmarks");
        }
        _write.Exec("COMMIT");
    }

    Db OpenReader()
    {
        var db = new Db(_path);
        db.Exec("PRAGMA cache_size=-65536");
        db.Exec("PRAGMA temp_store=MEMORY");
        return db;
    }

    public void Dispose() { lock (_loadLock) _load.Dispose(); lock (_readLock) _read.Dispose(); lock (_writeLock) _write.Dispose(); }

    // ---- hashing and encoding ----

    /// <summary>FNV-1a over the upper-cased value. It only narrows candidates; every hit is compared in full.</summary>
    internal static long Fold(ReadOnlySpan<char> s)
    {
        ulong h = 14695981039346656037;
        char[]? rented = s.Length > 512 ? ArrayPool<char>.Shared.Rent(s.Length) : null;
        Span<char> up = rented ?? stackalloc char[512];
        int n = s.ToUpperInvariant(up);
        foreach (char c in up[..n]) { h ^= c; h *= 1099511628211; }
        if (rented is not null) ArrayPool<char>.Shared.Return(rented);
        return (long)h;
    }

    static readonly UTF8Encoding Strict = new(false, true);

    internal static byte[] Pack(string xml)
    {
        byte[] utf8; byte kind = 1;
        try { utf8 = Strict.GetBytes(xml); }
        catch (EncoderFallbackException) { utf8 = System.Runtime.InteropServices.MemoryMarshal.AsBytes(xml.AsSpan()).ToArray(); kind = 2; } // unpaired surrogates survive only as UTF-16
        var buf = ArrayPool<byte>.Shared.Rent(BrotliEncoder.GetMaxCompressedLength(utf8.Length) + 5);
        try
        {
            if (!BrotliEncoder.TryCompress(utf8, buf.AsSpan(5), out int n, 1, 18)) throw new InvalidOperationException("Could not compress event XML.");
            buf[0] = kind; BitConverter.TryWriteBytes(buf.AsSpan(1), utf8.Length);
            return buf[..(n + 5)];
        }
        finally { ArrayPool<byte>.Shared.Return(buf); }
    }

    internal static string Unpack(ReadOnlySpan<byte> data)
    {
        var bytes = new byte[BitConverter.ToInt32(data[1..])];
        if (!BrotliDecoder.TryDecompress(data[5..], bytes, out int n) || n != bytes.Length) throw new InvalidDataException("Stored event XML is damaged.");
        return data[0] == 2 ? new string(System.Runtime.InteropServices.MemoryMarshal.Cast<byte, char>(bytes)) : Encoding.UTF8.GetString(bytes);
    }

    public static string HashFile(string path, IProgress<ImportProgress>? progress, CancellationToken cancel)
    {
        using var f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 1, FileOptions.SequentialScan);
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buf = new byte[1 << 20]; long done = 0; int n;
        while ((n = f.Read(buf)) > 0)
        {
            cancel.ThrowIfCancellationRequested();
            sha.AppendData(buf, 0, n); done += n;
            progress?.Report(new(Path.GetFileName(path), "Hashing", 0, done, f.Length));
        }
        return Convert.ToHexStringLower(sha.GetHashAndReset());
    }

    // ---- import ----

    public ImportResult Import(string path, IEventSource source, IProgress<ImportProgress>? progress, CancellationToken cancel)
    {
        path = Path.GetFullPath(path);
        var info = new FileInfo(path);
        if (!info.Exists) throw new FileNotFoundException("Evidence file not found.", path);
        if (!source.CanRead(path)) throw new NotSupportedException("Unsupported evidence type.");
        long size = info.Length; var stamp = info.LastWriteTimeUtc;
        string sha = HashFile(path, progress, cancel);
        lock (_writeLock)
        {
            if (Evidence().FirstOrDefault(e => e.Sha256 == sha) is { } existing)
                return new(existing, true, $"Already indexed as {existing.Name} (same SHA-256).");
            _write.Exec("BEGIN IMMEDIATE");
            try
            {
                using var stop = _write.InterruptOn(cancel);
                long id = Ingest(path, info.Name, size, sha, source, progress, cancel);
                info.Refresh();
                if (!info.Exists || info.Length != size || info.LastWriteTimeUtc != stamp) throw new IOException("The evidence file changed while it was being read. Nothing was indexed.");
                cancel.ThrowIfCancellationRequested();
                _write.Exec("COMMIT");
                var item = Evidence().Single(e => e.Id == id);
                return new(item, false, $"{item.Events:N0} events indexed.");
            }
            catch
            {
                try { _write.Exec("ROLLBACK"); } catch (SqliteException) { /* SQLite already rolled back */ }
                ClearCaches(); // cached row ids may belong to the discarded transaction
                throw;
            }
        }
    }

    void ClearCaches() { _refs.Clear(); _names.Clear(); _shapes.Clear(); _vals.Clear(); }

    long Ingest(string path, string name, long size, string sha, IEventSource source, IProgress<ImportProgress>? progress, CancellationToken cancel)
    {
        _write.Exec("INSERT INTO evidence(path,name,size,sha256,imported,status,events,parse_errors,read_errors,notes) VALUES(?,?,?,?,?,1,0,0,0,'')", path, name, size, sha, DateTime.UtcNow.Ticks);
        long evidenceId = _write.LastId, events = 0, parseErrors = 0, readErrors = 0;
        long? firstTicks = null, lastTicks = null, firstKey = null, lastKey = null;
        var notes = new List<string>();
        void Note(string text) { if (notes.Count < 20) notes.Add(text); }

        using var queue = new BlockingCollection<List<(ParsedEvent? Ev, string? Error)>>(8);
        using var halt = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        Exception? sourceError = null;
        // Reading and parsing run beside the writer. The bounded queue keeps memory flat on large files.
        var producer = Task.Factory.StartNew(() =>
        {
            var batch = new List<(ParsedEvent?, string?)>(256);
            try
            {
                foreach (var raw in source.Read(path, halt.Token))
                {
                    halt.Token.ThrowIfCancellationRequested();
                    batch.Add((raw.Xml is null ? null : EventXmlParser.Parse(raw.Xml), raw.Error));
                    if (batch.Count == 256) { queue.Add(batch, halt.Token); batch = new(256); }
                }
            }
            catch (OperationCanceledException) { return; }
            catch (Exception ex) { sourceError = ex; }
            finally
            {
                if (!halt.IsCancellationRequested && batch.Count > 0) try { queue.Add(batch, halt.Token); } catch (OperationCanceledException) { }
                queue.CompleteAdding();
            }
        }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);

        using var insEvent = _write.Prepare("INSERT INTO events(evidence_id,event_id,record_id,ticks,provider,channel,computer,shape,preview,parse_error) VALUES(?,?,?,?,?,?,?,?,?,?)");
        using var insRaw = _write.Prepare("INSERT INTO raw(id,data) VALUES(?,?)");
        using var findVal = _write.Prepare("SELECT id,value FROM vals WHERE name_id=? AND h=?");
        using var insVal = _write.Prepare("INSERT INTO vals(name_id,h,value) VALUES(?,?,?)");
        var pairs = new List<(long Val, long Ev)>();
        try
        {
            foreach (var batch in queue.GetConsumingEnumerable(cancel))
            {
                foreach (var (ev, error) in batch)
                {
                    if (error is not null) { readErrors++; Note(error); }
                    if (ev is null) continue;
                    if (ev.ParseError is not null) { parseErrors++; Note($"Unparsed record kept as raw text: {ev.ParseError}"); }
                    insEvent.Bind(1, evidenceId).Bind(2, (long)ev.EventId).Bind(3, ev.RecordId).Bind(4, ev.UtcTicks)
                        .Bind(5, Ref(ev.Provider)).Bind(6, Ref(ev.Channel)).Bind(7, Ref(ev.Computer)).Bind(8, Shape(ev.Fields)).Bind(9, ev.Preview).Bind(10, ev.ParseError).Run();
                    long key = _write.LastId;
                    firstKey ??= key; lastKey = key;
                    insRaw.Bind(1, key).Bind(2, Pack(ev.Xml)).Run();
                    foreach (var f in ev.Fields) pairs.Add((Value(findVal, insVal, Name(f.Name), f.Value), key));
                    if (pairs.Count >= FieldBuffer) Flush(pairs, cancel);
                    if (ev.UtcTicks is long t) { if (firstTicks is null || t < firstTicks) firstTicks = t; if (lastTicks is null || t > lastTicks) lastTicks = t; }
                    events++;
                }
                cancel.ThrowIfCancellationRequested();
                progress?.Report(new(name, "Indexing", events, 0, 0));
            }
            producer.GetAwaiter().GetResult();
        }
        finally { halt.Cancel(); try { producer.Wait(CancellationToken.None); } catch (AggregateException) { } }
        cancel.ThrowIfCancellationRequested();
        if (sourceError is not null)
        {
            if (events == 0) throw new IOException($"Could not read {name}: {sourceError.Message}", sourceError);
            readErrors++; Note($"Reading stopped early; later records are missing: {sourceError.Message}");
        }
        if (events == 0 && readErrors > 0) throw new IOException($"Could not read {name}: {string.Join(' ', notes)}");
        progress?.Report(new(name, "Finishing", events, 0, 0));
        Flush(pairs, cancel);
        _write.Exec("UPDATE evidence SET status=?,events=?,parse_errors=?,read_errors=?,first_ticks=?,last_ticks=?,notes=?,first_key=?,last_key=? WHERE id=?",
            parseErrors + readErrors == 0 ? 1 : 2, events, parseErrors, readErrors, firstTicks, lastTicks, string.Join('\n', notes), firstKey, lastKey, evidenceId);
        return evidenceId;
    }

    /// <summary>Writes field links in key order, which keeps the table compact and avoids random disk writes.</summary>
    void Flush(List<(long Val, long Ev)> pairs, CancellationToken cancel)
    {
        pairs.Sort();
        using var ins = _write.Prepare("INSERT OR IGNORE INTO fields(val_id,event_key) VALUES(?,?)");
        (long, long) last = (-1, -1); int n = 0;
        foreach (var p in pairs)
        {
            if (p == last) continue;
            last = p;
            if ((++n & 0xFFFF) == 0) cancel.ThrowIfCancellationRequested();
            ins.Bind(1, p.Val).Bind(2, p.Ev).Run();
        }
        pairs.Clear();
    }

    long Ref(string value) => Intern(_refs, "refs", "value", value, null);
    long Name(string name) => Intern(_names, "names", "name", name, "fold");

    long Intern(Dictionary<string, long> cache, string table, string column, string value, string? foldColumn)
    {
        if (cache.TryGetValue(value, out long id)) return id;
        if (_write.Scalar($"SELECT id FROM {table} WHERE {column}=?", value) is long found) id = found;
        else
        {
            if (foldColumn is null) _write.Exec($"INSERT INTO {table}({column}) VALUES(?)", value);
            else _write.Exec($"INSERT INTO {table}({column},{foldColumn}) VALUES(?,?)", value, value.ToUpperInvariant());
            id = _write.LastId;
        }
        if (cache.Count > 100_000) cache.Clear();
        return cache[value] = id;
    }

    /// <summary>A shape is the set of field names in an event. Few exist, so per-field counts stay cheap at any size.</summary>
    long Shape(IReadOnlyList<EventField> fields)
    {
        var ids = new SortedSet<long>();
        foreach (var f in fields) ids.Add(Name(f.Name));
        string key = string.Join(',', ids);
        if (_shapes.TryGetValue(key, out long id)) return id;
        if (_write.Scalar("SELECT id FROM shapes WHERE key=?", key) is long found) id = found;
        else
        {
            _write.Exec("INSERT INTO shapes(key) VALUES(?)", key);
            id = _write.LastId;
            foreach (long n in ids) _write.Exec("INSERT INTO shape_fields(name_id,shape_id) VALUES(?,?)", n, id);
        }
        if (_shapes.Count > 100_000) _shapes.Clear();
        return _shapes[key] = id;
    }

    long Value(Stmt find, Stmt insert, long name, string value)
    {
        bool cacheable = value.Length <= ValueCacheMaxChars;
        if (cacheable && _vals.TryGetValue((name, value), out long id)) return id;
        long h = Fold(value); id = -1;
        find.Bind(1, name).Bind(2, h);
        try { while (find.Step()) if (find.Text(1) == value) { id = find.Long(0); break; } }
        finally { find.Reset(); }
        if (id < 0) { insert.Bind(1, name).Bind(2, h).Bind(3, value).Run(); id = _write.LastId; }
        if (cacheable) { if (_vals.Count >= ValueCacheEntries) _vals.Clear(); _vals[(name, value)] = id; }
        return id;
    }

    // ---- evidence ----

    public IReadOnlyList<EvidenceItem> Evidence()
    {
        lock (_readLock)
        {
            using var s = _read.Prepare("SELECT id,path,name,size,sha256,imported,status,events,parse_errors,read_errors,first_ticks,last_ticks,notes FROM evidence ORDER BY id");
            var list = new List<EvidenceItem>();
            while (s.Step())
                list.Add(new(s.Long(0), s.Text(1), s.Text(2), s.Long(3), s.Text(4), new DateTime(s.Long(5), DateTimeKind.Utc), (EvidenceStatus)s.Long(6), s.Long(7), s.Long(8), s.Long(9), s.LongOrNull(10), s.LongOrNull(11), s.Text(12)));
            return list;
        }
    }

    public void RemoveEvidence(long id, CancellationToken cancel = default)
    {
        lock (_writeLock)
        {
            bool last = _write.Scalar("SELECT COUNT(*) FROM evidence WHERE id<>?", id) == 0;
            _write.Exec("BEGIN IMMEDIATE");
            try
            {
                using var stop = _write.InterruptOn(cancel);
                if (last) foreach (var t in new[] { "fields", "vals", "raw", "events", "shape_fields", "shapes", "names", "refs" }) _write.Exec($"DELETE FROM {t}");
                else
                {
                    long a = _write.Scalar("SELECT first_key FROM evidence WHERE id=?", id) ?? 0, b = _write.Scalar("SELECT last_key FROM evidence WHERE id=?", id) ?? -1;
                    _write.Exec("DELETE FROM fields WHERE event_key BETWEEN ? AND ?", a, b);
                    _write.Exec("DELETE FROM vals WHERE NOT EXISTS(SELECT 1 FROM fields f WHERE f.val_id=vals.id)");
                    _write.Exec("DELETE FROM raw WHERE id BETWEEN ? AND ?", a, b);
                    _write.Exec("DELETE FROM events WHERE id BETWEEN ? AND ?", a, b);
                }
                foreach (var t in new[] { "alerts", "scans" }) _write.Exec($"DELETE FROM {t} WHERE sha256=(SELECT sha256 FROM evidence WHERE id=?)", id);
                _write.Exec("DELETE FROM evidence WHERE id=?", id);
                _write.Exec("COMMIT");
            }
            catch { try { _write.Exec("ROLLBACK"); } catch (SqliteException) { } throw; }
            finally { ClearCaches(); }
            if (last) try { _write.Exec("VACUUM"); _write.Exec("PRAGMA wal_checkpoint(TRUNCATE)"); } catch (SqliteException) { /* space is reclaimed next time */ }
        }
    }

    // ---- reading ----

    internal const string RowColumns = "e.id,e.evidence_id,e.event_id,e.record_id,e.ticks,p.value,c.value,h.value,e.preview,v.name,v.path";
    internal const string RowJoins = " JOIN refs p ON p.id=e.provider JOIN refs c ON c.id=e.channel JOIN refs h ON h.id=e.computer JOIN evidence v ON v.id=e.evidence_id";

    internal static EventRow ReadRow(Stmt s, Dictionary<string, string> pool)
    {
        string P(int i) { var t = s.Text(i); if (pool.TryGetValue(t, out var x)) return x; return pool[t] = t; }
        return new EventRow
        {
            Key = s.Long(0), EvidenceId = s.Long(1), Id = (int)s.Long(2), RecordId = s.Text(3), Ticks = s.LongOrNull(4),
            Provider = P(5), Channel = P(6), Computer = P(7), Preview = s.Text(8), Source = P(9), SourcePath = P(10)
        };
    }

    public EventDetail Load(long key)
    {
        lock (_loadLock)
        {
            using var s = _load.Prepare($"SELECT {RowColumns},r.data FROM events e{RowJoins} JOIN raw r ON r.id=e.id WHERE e.id=?");
            s.Bind(1, key);
            if (!s.Step()) throw new KeyNotFoundException("This event is no longer in the index. Its evidence may have been removed.");
            var row = ReadRow(s, []);
            string xml = Unpack(s.Blob(11));
            var parsed = EventXmlParser.Parse(xml);
            return new EventDetail { Row = row, Xml = xml, Fields = parsed.Fields, ParseError = parsed.ParseError };
        }
    }

    internal static List<long> NameIds(Db db, string field)
    {
        using var s = db.Prepare("SELECT id FROM names WHERE fold=?");
        s.Bind(1, field.ToUpperInvariant());
        var ids = new List<long>();
        while (s.Step()) ids.Add(s.Long(0));
        return ids;
    }

    public IReadOnlyDictionary<long, string> FieldValues(string field, IReadOnlyCollection<long> keys, CancellationToken cancel = default)
    {
        var result = new Dictionary<long, string>();
        if (keys.Count == 0) return result;
        lock (_readLock)
        {
            using var stop = _read.InterruptOn(cancel);
            var want = keys as HashSet<long> ?? [.. keys];
            foreach (long name in NameIds(_read, field))
            {
                using var s = _read.Prepare("SELECT f.event_key,v.value FROM vals v JOIN fields f ON f.val_id=v.id WHERE v.name_id=?");
                s.Bind(1, name);
                while (s.Step())
                {
                    long k = s.Long(0);
                    if (want.Contains(k)) result[k] = result.TryGetValue(k, out var old) ? old + " | " + s.Text(1) : s.Text(1);
                }
            }
        }
        cancel.ThrowIfCancellationRequested();
        return result;
    }

    /// <summary>Stored values that equal one of the given values, ignoring case, in any of the named fields.</summary>
    internal static HashSet<long> ValueIds(Db db, IReadOnlyList<string> fields, IReadOnlyList<string> values)
    {
        var vals = new HashSet<long>();
        using var find = db.Prepare("SELECT id,value FROM vals WHERE name_id=? AND h=?");
        foreach (var field in fields)
            foreach (long name in NameIds(db, field))
                foreach (var value in values)
                {
                    find.Bind(1, name).Bind(2, Fold(value));
                    while (find.Step()) if (string.Equals(find.Text(1), value, StringComparison.OrdinalIgnoreCase)) vals.Add(find.Long(0));
                    find.Reset();
                }
        return vals;
    }

    public IReadOnlyList<EventRow> FindByIdentifier(IdentifierQuery q, CancellationToken cancel = default)
    {
        lock (_readLock)
        {
            using var stop = _read.InterruptOn(cancel);
            var vals = ValueIds(_read, q.Names, q.Values);
            if (vals.Count == 0 && q.Names.Count > 0) return [];
            // Without field names this is a lookup by event type, which has its own index.
            if (q.Names.Count == 0 && q.Ids.Count == 0) throw new ArgumentException("Give field names or event IDs.");
            var where = new StringBuilder(q.Names.Count == 0 ? "1" : $"e.id IN (SELECT event_key FROM fields WHERE val_id IN ({string.Join(',', vals)}))");
            var args = new List<object?>();
            if (q.Computer.Length > 0) where.Append(" AND ").Append(RefFilter(_read, "e.computer", [q.Computer]));
            if (q.Providers.Count > 0) where.Append(" AND ").Append(RefFilter(_read, "e.provider", q.Providers));
            if (q.Ids.Count > 0) where.Append($" AND e.event_id IN ({string.Join(',', q.Ids)})");
            if (q.StartTicks is long a) { where.Append(" AND e.ticks>=?"); args.Add(a); }
            if (q.EndTicks is long b) { where.Append(" AND e.ticks<?"); args.Add(b); }
            using var s = _read.Prepare($"SELECT {RowColumns} FROM events e{RowJoins} WHERE {where} ORDER BY e.ticks,e.id LIMIT {q.Limit}");
            s.BindAll(args);
            var rows = new List<EventRow>(); var pool = new Dictionary<string, string>();
            while (s.Step()) rows.Add(ReadRow(s, pool));
            return rows;
        }
    }

    public IReadOnlyList<HostType> HostTypes(string computer, CancellationToken cancel = default)
    {
        lock (_readLock)
        {
            using var stop = _read.InterruptOn(cancel);
            using var s = _read.Prepare($"SELECT p.value,e.event_id,COUNT(*),MIN(e.ticks),MAX(e.ticks) FROM events e JOIN refs p ON p.id=e.provider WHERE {RefFilter(_read, "e.computer", [computer])} GROUP BY e.provider,e.event_id");
            var list = new List<HostType>();
            while (s.Step()) list.Add(new(s.Text(0), (int)s.Long(1), s.Long(2), s.LongOrNull(3), s.LongOrNull(4)));
            return list;
        }
    }

    /// <summary>Case-insensitive match against the few interned names. An id that this column never uses matches nothing. Only integer ids reach the SQL.</summary>
    internal static string RefFilter(Db db, string column, IReadOnlyList<string> values)
    {
        using var s = db.Prepare("SELECT id,value FROM refs");
        var ids = new List<long>();
        while (s.Step()) if (values.Contains(s.Text(1), StringComparer.OrdinalIgnoreCase)) ids.Add(s.Long(0));
        return $"{column} IN ({string.Join(',', ids)})";
    }

    public ISearchSession Search(EventQuery query, CancellationToken cancel = default)
    {
        query.Validate();
        var db = OpenReader();
        try { return new SearchSession(db, query, cancel); }
        catch { db.Dispose(); throw; }
    }

    // ---- leads ----

    public IReadOnlyList<ComputerType> ComputerTypes(CancellationToken cancel = default)
    {
        using var db = OpenReader(); using var stop = db.InterruptOn(cancel);
        using var s = db.Prepare("SELECT h.value,p.value,t.event_id,t.n,t.a,t.b FROM (SELECT computer,provider,event_id,COUNT(*) n,MIN(ticks) a,MAX(ticks) b FROM events GROUP BY computer,provider,event_id) t JOIN refs p ON p.id=t.provider JOIN refs h ON h.id=t.computer");
        var list = new List<ComputerType>(); while (s.Step()) list.Add(new(s.Text(0), s.Text(1), (int)s.Long(2), s.Long(3), s.LongOrNull(4), s.LongOrNull(5)));
        cancel.ThrowIfCancellationRequested(); return list;
    }

    public IReadOnlyList<Fact> Facts(IReadOnlyList<string> providers, IReadOnlyList<int> ids, IReadOnlyList<string> fields, CancellationToken cancel = default)
    {
        // Its own connection, so that a long check never holds up a search.
        using var db = OpenReader(); using var stop = db.InterruptOn(cancel);
        var facts = new List<Fact>(); var index = new Dictionary<long, int>(); var seen = new HashSet<(string, string, int, long?)>(); var pool = new Dictionary<string, string>();
        string P(string t) { if (pool.TryGetValue(t, out var x)) return x; return pool[t] = t; }
        using (var s = db.Prepare($"SELECT e.id,e.ticks,h.value,p.value,e.event_id,e.record_id FROM events e JOIN refs p ON p.id=e.provider JOIN refs h ON h.id=e.computer WHERE e.event_id IN ({string.Join(',', ids)}) AND {RefFilter(db, "e.provider", providers)} ORDER BY e.id"))
            while (s.Step())
            {
                string host = P(s.Text(2)), rec = s.Text(5);
                if (rec.Length > 0 && !seen.Add((host, rec, (int)s.Long(4), s.LongOrNull(1)))) continue;
                index[s.Long(0)] = facts.Count; facts.Add(new(s.Long(0), s.LongOrNull(1), host, P(s.Text(3)), (int)s.Long(4), [.. Enumerable.Repeat("", fields.Count)]));
            }
        cancel.ThrowIfCancellationRequested();
        if (facts.Count == 0) return facts;
        for (int i = 0; i < fields.Count; i++)
            foreach (long name in NameIds(db, fields[i]))
            {
                using var s = db.Prepare("SELECT v.value,f.event_key FROM vals v CROSS JOIN fields f ON f.val_id=v.id WHERE v.name_id=? AND f.event_key BETWEEN ? AND ?"); s.Bind(1, name).Bind(2, facts[0].Key).Bind(3, facts[^1].Key);
                while (s.Step()) if (index.TryGetValue(s.Long(1), out int at) && facts[at].Values[i].Length == 0) facts[at].Values[i] = P(s.Text(0));
                cancel.ThrowIfCancellationRequested();
            }
        return facts;
    }

    // ---- Hayabusa ----

    public long SaveScan(long evidenceId, string version, string rulesDate, IReadOnlyList<Alert> alerts, CancellationToken cancel = default, bool onlyMatched = false)
    {
        lock (_writeLock)
        {
            string sha; long first; using (var s = _write.Prepare("SELECT sha256,first_key FROM evidence WHERE id=?")) { s.Bind(1, evidenceId); if (!s.Step()) return 0; sha = s.Text(0); first = s.LongOrNull(1) ?? 0; }
            var wanted = alerts.Select(a => a.RecordId).ToHashSet(); var events = new Dictionary<(string, int), List<(long Key, long? Ticks)>>();
            if (wanted.Count > 0)
            {
                using var stop = _write.InterruptOn(cancel); using var s = _write.Prepare("SELECT e.id,e.record_id,e.event_id,e.ticks FROM events e JOIN evidence v ON v.id=? WHERE e.id BETWEEN v.first_key AND v.last_key"); s.Bind(1, evidenceId);
                while (s.Step()) if (wanted.Contains(s.Text(1))) { var k = (s.Text(1), (int)s.Long(2)); if (!events.TryGetValue(k, out var l)) events[k] = l = []; l.Add((s.Long(0), s.LongOrNull(3))); }
            }
            long unmatched = 0; var rules = new Dictionary<(string, string, AlertLevel), long>();
            _write.Exec("BEGIN IMMEDIATE");
            try
            {
                _write.Exec("DELETE FROM alerts WHERE sha256=?", sha);
                using (var add = _write.Prepare("INSERT OR IGNORE INTO alerts VALUES(?,?,?)"))
                    foreach (var a in alerts)
                    {
                        cancel.ThrowIfCancellationRequested();
                        // A damaged or merged log can repeat a record number, so the time decides. Hayabusa cuts it to a millionth of a second.
                        long key = 0; if (events.TryGetValue((a.RecordId, a.EventId), out var l)) foreach (var e in l) if (e.Ticks == a.Ticks || e.Ticks is long x && a.Ticks is long y && Math.Abs(x - y) < TimeSpan.TicksPerMillisecond) { key = e.Key; break; }
                        if (key == 0) { unmatched++; continue; }
                        if (!rules.TryGetValue((a.RuleId, a.Title, a.Level), out long rule))
                        {
                            _write.Exec("INSERT INTO alert_rules(rule,title,level,author) VALUES(?,?,?,?) ON CONFLICT(rule,title,level) DO UPDATE SET author=excluded.author", a.RuleId, a.Title, (int)a.Level, a.Author);
                            rules[(a.RuleId, a.Title, a.Level)] = rule = _write.Scalar("SELECT id FROM alert_rules WHERE rule=? AND title=? AND level=?", a.RuleId, a.Title, (int)a.Level)!.Value;
                        }
                        add.Bind(1, sha).Bind(2, key - first).Bind(3, rule).Run();
                    }
                if (onlyMatched && unmatched == alerts.Count) { _write.Exec("ROLLBACK"); return unmatched; } // nothing here belongs to this file, so what it already has stays
                _write.Exec("INSERT OR REPLACE INTO scans VALUES(?,?,?,?,?,?)", sha, version, rulesDate, DateTime.UtcNow.Ticks, onlyMatched ? alerts.Count - unmatched : (long)alerts.Count, onlyMatched ? 0 : unmatched);
                _write.Exec("COMMIT");
            }
            catch { try { _write.Exec("ROLLBACK"); } catch (SqliteException) { } throw; }
            return unmatched;
        }
    }

    public IReadOnlyList<ScanInfo> Scans()
    {
        lock (_readLock) { using var s = _read.Prepare("SELECT sha256,version,rules,at,alerts,unmatched FROM scans"); var l = new List<ScanInfo>(); while (s.Step()) l.Add(new(s.Text(0), s.Text(1), s.Text(2), new DateTime(s.Long(3), DateTimeKind.Utc), s.Long(4), s.Long(5))); return l; }
    }

    public IReadOnlyList<AlertHit> Alerts(CancellationToken cancel = default)
    {
        using var db = OpenReader(); using var stop = db.InterruptOn(cancel); var pool = new Dictionary<string, string>(); string P(string t) { if (pool.TryGetValue(t, out var x)) return x; return pool[t] = t; }
        using var s = db.Prepare("SELECT e.id,e.ticks,h.value,r.rule,r.title,r.level,r.author FROM alerts a JOIN evidence v ON v.sha256=a.sha256 JOIN events e ON e.id=v.first_key+a.ordinal JOIN alert_rules r ON r.id=a.rule_id JOIN refs h ON h.id=e.computer ORDER BY e.ticks,e.id");
        var l = new List<AlertHit>(); while (s.Step()) l.Add(new(s.Long(0), s.LongOrNull(1), P(s.Text(2)), P(s.Text(3)), P(s.Text(4)), (AlertLevel)s.Long(5), P(s.Text(6)))); cancel.ThrowIfCancellationRequested(); return l;
    }

    public void RemoveScans() { lock (_writeLock) { _write.Exec("BEGIN IMMEDIATE"); foreach (var t in new[] { "alerts", "alert_rules", "scans" }) _write.Exec($"DELETE FROM {t}"); _write.Exec("COMMIT"); } }

    public IReadOnlyList<DismissedLead> DismissedLeads()
    {
        lock (_readLock) { using var s = _read.Prepare("SELECT id,title FROM dismissed_leads ORDER BY rowid"); var l = new List<DismissedLead>(); while (s.Step()) l.Add(new(s.Text(0), s.Text(1))); return l; }
    }
    public void DismissLead(string id, string title) { lock (_writeLock) _write.Exec("INSERT OR REPLACE INTO dismissed_leads(id,title) VALUES(?,?)", id, title); }
    public void RestoreLead(string id) { lock (_writeLock) _write.Exec("DELETE FROM dismissed_leads WHERE id=?", id); }

    public IReadOnlyList<EventRow> Rows(IReadOnlyCollection<long> keys, CancellationToken cancel = default)
    {
        if (keys.Count == 0) return [];
        lock (_readLock)
        {
            using var stop = _read.InterruptOn(cancel); using var s = _read.Prepare($"SELECT {RowColumns} FROM events e{RowJoins} WHERE e.id IN ({string.Join(',', keys)}) ORDER BY e.ticks,e.id");
            var rows = new List<EventRow>(); var pool = new Dictionary<string, string>(); while (s.Step()) rows.Add(ReadRow(s, pool)); return rows;
        }
    }

    // ---- bookmarks and history ----

    public IReadOnlyList<Bookmark> Bookmarks()
    {
        lock (_readLock)
        {
            using var s = _read.Prepare("SELECT id,sha256,record_id,ticks,event_id,provider,computer,channel,source_path,note FROM bookmarks ORDER BY id");
            var list = new List<Bookmark>();
            while (s.Step()) list.Add(new()
            {
                Id = s.Long(0), Sha256 = s.Text(1), RecordId = s.Text(2), Ticks = s.LongOrNull(3), EventId = (int)s.Long(4),
                Provider = s.Text(5), Computer = s.Text(6), Channel = s.Text(7), SourcePath = s.Text(8), Note = s.Text(9)
            });
            return list;
        }
    }

    public Bookmark AddBookmark(EventRow row)
    {
        lock (_writeLock)
        {
            // File hash plus position identifies the record even after the evidence is removed and imported again.
            _write.Exec("""
                INSERT OR IGNORE INTO bookmarks(sha256,ordinal,record_id,ticks,event_id,provider,computer,channel,source_path,note)
                SELECT v.sha256, ? - v.first_key, ?,?,?,?,?,?,?,'' FROM evidence v WHERE v.id=?
                """, row.Key, row.RecordId, row.Ticks, row.Id, row.Provider, row.Computer, row.Channel, row.SourcePath, row.EvidenceId);
            long id = _write.Scalar("SELECT b.id FROM bookmarks b JOIN evidence v ON v.sha256=b.sha256 WHERE v.id=? AND b.ordinal=? - v.first_key", row.EvidenceId, row.Key)
                ?? throw new KeyNotFoundException("The evidence for this event is no longer indexed.");
            return Bookmarks().Single(b => b.Id == id);
        }
    }

    public void SaveNote(long id, string note) { lock (_writeLock) _write.Exec("UPDATE bookmarks SET note=? WHERE id=?", note, id); }
    public void RemoveBookmark(long id) { lock (_writeLock) _write.Exec("DELETE FROM bookmarks WHERE id=?", id); }
    public long? ResolveBookmark(Bookmark b)
    {
        lock (_readLock) return _read.Scalar("SELECT v.first_key+b.ordinal FROM bookmarks b JOIN evidence v ON v.sha256=b.sha256 WHERE b.id=? AND v.first_key+b.ordinal<=v.last_key", b.Id);
    }

    // ---- findings ----

    public string CaseName
    {
        get { lock (_readLock) { using var s = _read.Prepare("SELECT value FROM meta WHERE key='case'"); return s.Step() ? s.Text(0) : ""; } }
        set { lock (_writeLock) _write.Exec("INSERT OR REPLACE INTO meta(key,value) VALUES('case',?)", value); }
    }

    public string CaseText(string key) { lock (_readLock) { using var s = _read.Prepare("SELECT value FROM meta WHERE key=?"); s.Bind(1, "text:" + key); return s.Step() ? s.Text(0) : ""; } }
    public void SetCaseText(string key, string value) { lock (_writeLock) _write.Exec("INSERT OR REPLACE INTO meta(key,value) VALUES(?,?)", "text:" + key, value); }
    public void AddFindings(IReadOnlyList<Finding> findings)
    {
        lock (_writeLock)
        {
            _write.Exec("BEGIN IMMEDIATE");
            try
            {
                foreach (var f in findings)
                {
                    _write.Exec("INSERT INTO findings(title,status,note) VALUES(?,?,?)", f.Title.Trim(), (int)f.Status, f.Note); long id = _write.LastId;
                    foreach (var e in f.Events) _write.Exec("INSERT OR IGNORE INTO finding_events VALUES(?,?,?,?,?,?,?,?,?,?,?)", id, e.Sha256, e.Ordinal, e.RecordId, e.Ticks, e.EventId, e.Provider, e.Computer, e.Channel, e.SourcePath, e.What);
                    foreach (var a in f.Affected) _write.Exec("INSERT OR IGNORE INTO finding_items VALUES(?,?,?)", id, a.Kind, a.Value);
                }
                _write.Exec("COMMIT");
            }
            catch { try { _write.Exec("ROLLBACK"); } catch (SqliteException) { } throw; }
        }
    }

    public IReadOnlyList<Finding> Findings()
    {
        lock (_readLock)
        {
            var events = new Dictionary<long, List<FindingEvent>>(); var items = new Dictionary<long, List<Affected>>(); var list = new List<Finding>();
            using (var s = _read.Prepare("SELECT finding_id,sha256,ordinal,record_id,ticks,event_id,provider,computer,channel,source_path,what FROM finding_events ORDER BY ticks,ordinal"))
                while (s.Step()) { if (!events.TryGetValue(s.Long(0), out var l)) events[s.Long(0)] = l = []; l.Add(new(s.Text(1), s.Long(2), s.Text(3), s.LongOrNull(4), (int)s.Long(5), s.Text(6), s.Text(7), s.Text(8), s.Text(9), s.Text(10))); }
            using (var s = _read.Prepare("SELECT finding_id,kind,value FROM finding_items ORDER BY kind,value"))
                while (s.Step()) { if (!items.TryGetValue(s.Long(0), out var l)) items[s.Long(0)] = l = []; l.Add(new(s.Text(1), s.Text(2))); }
            using (var s = _read.Prepare("SELECT id,title,status,note FROM findings"))
                while (s.Step()) list.Add(new() { Id = s.Long(0), Title = s.Text(1), Status = (FindingStatus)s.Long(2), Note = s.Text(3), Events = events.GetValueOrDefault(s.Long(0), []), Affected = items.GetValueOrDefault(s.Long(0), []) });
            return [.. list.OrderBy(f => f.Ticks ?? long.MaxValue).ThenBy(f => f.Id)];
        }
    }

    public long SaveFinding(long id, string title, FindingStatus status, string note)
    {
        if (string.IsNullOrWhiteSpace(title)) throw new ArgumentException("Give the finding a title.");
        lock (_writeLock)
        {
            if (id == 0) { _write.Exec("INSERT INTO findings(title,status,note) VALUES(?,?,?)", title.Trim(), (int)status, note.Trim()); return _write.LastId; }
            _write.Exec("UPDATE findings SET title=?,status=?,note=? WHERE id=?", title.Trim(), (int)status, note.Trim(), id);
            return id;
        }
    }

    public void AddEvidence(long findingId, IReadOnlyCollection<long> keys, CancellationToken cancel = default)
    {
        var details = keys.Select(k => { cancel.ThrowIfCancellationRequested(); return Load(k); }).ToList();
        lock (_writeLock)
        {
            _write.Exec("BEGIN IMMEDIATE");
            try
            {
                foreach (var d in details)
                {
                    var r = d.Row;
                    _write.Exec("INSERT OR IGNORE INTO finding_events SELECT ?,v.sha256,?-v.first_key,?,?,?,?,?,?,?,? FROM evidence v WHERE v.id=?", findingId, r.Key, r.RecordId, r.Ticks, r.Id, r.Provider, r.Computer, r.Channel, r.SourcePath, Describe.Event(d), r.EvidenceId);
                    foreach (var a in AffectedItems.From(d)) _write.Exec("INSERT OR IGNORE INTO finding_items VALUES(?,?,?)", findingId, a.Kind, a.Value);
                }
                _write.Exec("COMMIT");
            }
            catch { try { _write.Exec("ROLLBACK"); } catch (SqliteException) { } throw; }
        }
    }

    public void RemoveFinding(long id) { lock (_writeLock) { foreach (var t in new[] { "finding_events", "finding_items" }) _write.Exec($"DELETE FROM {t} WHERE finding_id=?", id); _write.Exec("DELETE FROM findings WHERE id=?", id); } }

    public long? Resolve(FindingEvent e) { lock (_loadLock) return _load.Scalar("SELECT first_key+? FROM evidence WHERE sha256=? AND first_key+?<=last_key", e.Ordinal, e.Sha256, e.Ordinal); }

    public IReadOnlyDictionary<long, FindingStatus> Flags()
    {
        lock (_readLock)
        {
            using var s = _read.Prepare("SELECT v.first_key+e.ordinal,MAX(f.status) FROM finding_events e JOIN findings f ON f.id=e.finding_id JOIN evidence v ON v.sha256=e.sha256 GROUP BY 1");
            var map = new Dictionary<long, FindingStatus>(); while (s.Step()) map[s.Long(0)] = (FindingStatus)s.Long(1); return map;
        }
    }

    public IReadOnlyList<HistoryEntry> History(int limit = 50)
    {
        lock (_readLock)
        {
            using var s = _read.Prepare("SELECT at,keyword,ids,field,mode,start,end FROM history ORDER BY id DESC LIMIT ?");
            s.Bind(1, (long)limit);
            var list = new List<HistoryEntry>();
            while (s.Step()) list.Add(new(new DateTime(s.Long(0), DateTimeKind.Utc), s.Text(1), s.Text(2), s.Text(3), (MatchMode)s.Long(4), s.Text(5), s.Text(6)));
            return list;
        }
    }

    public void AddHistory(HistoryEntry h)
    {
        lock (_writeLock)
        {
            _write.Exec("INSERT INTO history(at,keyword,ids,field,mode,start,end) VALUES(?,?,?,?,?,?,?)", h.WhenUtc.Ticks, h.Keyword, h.Ids, h.Field, (int)h.Mode, h.Start, h.End);
            _write.Exec("DELETE FROM history WHERE id NOT IN (SELECT id FROM history ORDER BY id DESC LIMIT 200)");
        }
    }
}
