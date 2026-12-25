using System.Buffers;
using System.Text;
using EvTrace.Core;

namespace EvTrace.Data;

/// <summary>Runs one search on its own connection and keeps the match set there for later statistics.</summary>
internal sealed class SearchSession : ISearchSession
{
    readonly Db _db;
    readonly Lock _lock = new();
    readonly string _where;
    readonly List<object?> _args = [];
    bool _closed;

    public EventQuery Query { get; }
    public long Total { get; }
    public IReadOnlyList<EventRow> Rows { get; }

    public SearchSession(Db db, EventQuery q, CancellationToken cancel)
    {
        _db = db; Query = q;
        using var stop = db.InterruptOn(cancel);
        cancel.ThrowIfCancellationRequested();
        var w = new List<string>();
        if (q.Ids.Count > 0) w.Add($"e.event_id IN ({string.Join(',', q.Ids)})");
        if (q.Keys is { } keys) w.Add($"e.id IN ({string.Join(',', keys)})");
        if (q.EvidenceId != 0) w.Add($"e.evidence_id={q.EvidenceId}");
        if (q.StartTicks is long a) { w.Add("e.ticks>=?"); _args.Add(a); }
        if (q.EndTicks is long b) { w.Add("e.ticks<?"); _args.Add(b); }
        if (q.Provider.Length > 0) w.Add(EventStore.RefFilter(db, "e.provider", [q.Provider]));
        if (q.Computer.Length > 0) w.Add(EventStore.RefFilter(db, "e.computer", [q.Computer]));
        if (q.Clue is { } clue)
        {
            // A file name is searched as text in every field; other clues are exact values in known fields.
            IEnumerable<long> vals = clue.Names.Count == 0 ? Scan("SELECT id,value FROM vals", v => { foreach (var x in clue.Values) if (v.Contains(x, StringComparison.OrdinalIgnoreCase)) return true; return false; }, cancel) : EventStore.ValueIds(db, clue.Names, clue.Values);
            db.Exec("CREATE TEMP TABLE clue(id INTEGER PRIMARY KEY)"); db.Exec("BEGIN");
            using (var ins = db.Prepare("INSERT OR IGNORE INTO clue SELECT event_key FROM fields WHERE val_id=?")) foreach (long id in vals.Order()) ins.Bind(1, id).Run();
            db.Exec("COMMIT"); w.Add("e.id IN (SELECT id FROM clue)");
        }
        if (q.HasTextFilter)
        {
            var names = q.Field.Length > 0 ? EventStore.NameIds(db, q.Field) : null;
            string hasField = names is null ? "1" : $"e.shape IN (SELECT shape_id FROM shape_fields WHERE name_id IN ({string.Join(',', names)}))";
            if (q.Mode == MatchMode.Contains && q.Keyword.Length == 0) w.Add(hasField);
            else
            {
                CollectHits(names, q, cancel);
                // Exclusion never treats a missing field as a match.
                w.Add(q.Mode == MatchMode.NotEquals ? $"{hasField} AND e.id NOT IN (SELECT id FROM hit)" : "e.id IN (SELECT id FROM hit)");
            }
        }
        _where = w.Count == 0 ? "1" : string.Join(" AND ", w);
        Total = _db.Scalar2($"SELECT COUNT(*) FROM events e WHERE {_where}", _args);
        using var s = db.Prepare($"SELECT {EventStore.RowColumns} FROM (SELECT * FROM events e WHERE {_where} ORDER BY e.ticks DESC,e.id DESC LIMIT {q.Limit}) e{EventStore.RowJoins} ORDER BY e.ticks DESC,e.id DESC");
        s.BindAll(_args);
        var rows = new List<EventRow>(); var pool = new Dictionary<string, string>();
        while (s.Step()) rows.Add(EventStore.ReadRow(s, pool));
        cancel.ThrowIfCancellationRequested();
        Rows = rows;
    }

    delegate bool Matcher(ReadOnlySpan<char> value);
    List<long> Scan(string sql, Matcher match, CancellationToken cancel)
    {
        var ids = new List<long>(); using var s = _db.Prepare(sql); char[] buf = ArrayPool<char>.Shared.Rent(4096);
        try
        {
            while (s.Step())
            {
                var utf8 = s.Utf8(1);
                if (buf.Length < utf8.Length) { ArrayPool<char>.Shared.Return(buf); buf = ArrayPool<char>.Shared.Rent(utf8.Length); }
                if (match(buf.AsSpan(0, Encoding.UTF8.GetChars(utf8, buf)))) ids.Add(s.Long(0));
            }
        }
        finally { ArrayPool<char>.Shared.Return(buf); }
        cancel.ThrowIfCancellationRequested(); return ids;
    }

    /// <summary>Finds matching distinct values first, then the events that contain them.</summary>
    void CollectHits(List<long>? names, EventQuery q, CancellationToken cancel)
    {
        _db.Exec("CREATE TEMP TABLE hit(id INTEGER PRIMARY KEY)");
        var match = new List<long>();
        if (names is not null && q.Mode != MatchMode.Contains)
        {
            using var s = _db.Prepare("SELECT id,value FROM vals WHERE name_id=? AND h=?");
            foreach (long n in names)
            {
                s.Bind(1, n).Bind(2, EventStore.Fold(q.Keyword));
                while (s.Step()) if (string.Equals(s.Text(1), q.Keyword, StringComparison.OrdinalIgnoreCase)) match.Add(s.Long(0));
                s.Reset();
            }
        }
        else
        {
            match = Scan(names is null ? "SELECT id,value FROM vals" : $"SELECT id,value FROM vals WHERE name_id IN ({string.Join(',', names)})",
                v => q.Mode == MatchMode.Contains ? v.Contains(q.Keyword, StringComparison.OrdinalIgnoreCase) : v.Equals(q.Keyword, StringComparison.OrdinalIgnoreCase), cancel);
        }
        cancel.ThrowIfCancellationRequested();
        match.Sort();
        _db.Exec("BEGIN");
        using (var ins = _db.Prepare("INSERT OR IGNORE INTO hit SELECT event_key FROM fields WHERE val_id=?"))
            foreach (long id in match) ins.Bind(1, id).Run();
        _db.Exec("COMMIT");
    }

    T Run<T>(CancellationToken cancel, Func<T> work)
    {
        lock (_lock)
        {
            ObjectDisposedException.ThrowIf(_closed, this);
            using var stop = _db.InterruptOn(cancel);
            cancel.ThrowIfCancellationRequested();
            return work();
        }
    }

    public IReadOnlyList<FieldStat> FieldStats(CancellationToken cancel = default) => Run(cancel, () =>
    {
        var shapes = new Dictionary<long, long>();
        using (var s = _db.Prepare($"SELECT e.shape,COUNT(*) FROM events e WHERE {_where} GROUP BY e.shape")) { s.BindAll(_args); while (s.Step()) shapes[s.Long(0)] = s.Long(1); }
        // Names that differ only by case are one field to the analyst, so count each shape once per folded name.
        var seen = new HashSet<(string, long)>(); var counts = new Dictionary<string, (string Name, long N)>();
        using (var s = _db.Prepare("SELECT n.name,n.fold,f.shape_id FROM shape_fields f JOIN names n ON n.id=f.name_id"))
            while (s.Step())
            {
                if (!shapes.TryGetValue(s.Long(2), out long n)) continue;
                string fold = s.Text(1);
                if (!seen.Add((fold, s.Long(2)))) continue;
                counts[fold] = counts.TryGetValue(fold, out var c) ? (c.Name, c.N + n) : (s.Text(0), n);
            }
        return (IReadOnlyList<FieldStat>)[.. counts.Values.Select(c => new FieldStat(c.Name, c.N)).OrderBy(f => f.Name, StringComparer.OrdinalIgnoreCase)];
    });

    public IReadOnlyList<TypeStat> TypeStats(CancellationToken cancel = default) => Run(cancel, () =>
    {
        using var s = _db.Prepare($"SELECT e.event_id,p.value,COUNT(*) FROM events e JOIN refs p ON p.id=e.provider WHERE {_where} GROUP BY e.event_id,e.provider ORDER BY 3 DESC,1");
        s.BindAll(_args);
        var list = new List<TypeStat>();
        while (s.Step()) list.Add(new((int)s.Long(0), s.Text(1), s.Long(2)));
        return (IReadOnlyList<TypeStat>)list;
    });

    public IReadOnlyList<string> Computers(CancellationToken cancel = default) => Run(cancel, () =>
    {
        using var s = _db.Prepare($"SELECT value FROM refs WHERE id IN (SELECT e.computer FROM events e WHERE {_where}) AND value<>'' ORDER BY value");
        s.BindAll(_args);
        var list = new List<string>();
        while (s.Step()) list.Add(s.Text(0));
        return (IReadOnlyList<string>)[.. list.Distinct(StringComparer.OrdinalIgnoreCase)];
    });

    public ValueStats ValueStats(string field, int limit = 100, CancellationToken cancel = default) => Run(cancel, () =>
    {
        var names = EventStore.NameIds(_db, field);
        if (names.Count == 0 || Total == 0) return new ValueStats(0, []);
        string from = _where == "1" ? "vals v JOIN fields f ON f.val_id=v.id" : "vals v JOIN fields f ON f.val_id=v.id JOIN events e ON e.id=f.event_key";
        var groups = new Dictionary<string, (string Value, long N, List<long>? Ids, long First)>(StringComparer.OrdinalIgnoreCase);
        using (var s = _db.Prepare($"SELECT v.id,v.value,COUNT(*) FROM {from} WHERE v.name_id IN ({string.Join(',', names)}) AND {_where} GROUP BY v.id"))
        {
            s.BindAll(_args);
            while (s.Step())
            {
                string v = s.Text(1); long id = s.Long(0), n = s.Long(2);
                if (groups.TryGetValue(v, out var g)) { var ids = g.Ids ?? [g.First]; ids.Add(id); groups[v] = (g.Value, g.N + n, ids, g.First); }
                else groups[v] = (v, n, null, id);
            }
        }
        var top = groups.Values.OrderByDescending(g => g.N).ThenBy(g => g.Value, StringComparer.OrdinalIgnoreCase).Take(limit).ToList();
        for (int i = 0; i < top.Count; i++)
        {
            // One event can hold two spellings of a value. Recount so that it is counted once.
            if (top[i].Ids is not { } ids) continue;
            long exact = _db.Scalar2($"SELECT COUNT(DISTINCT f.event_key) FROM {from} WHERE v.id IN ({string.Join(',', ids)}) AND {_where}", _args);
            top[i] = (top[i].Value, exact, null, 0);
        }
        return new ValueStats(groups.Count, [.. top.OrderByDescending(g => g.N).Select(g => new ValueStat(g.Value, g.N, Math.Round(100.0 * g.N / Total, 1)))]);
    });

    static readonly long[] Steps = [.. new long[] { 1, 5, 15, 60, 300, 900, 3600, 21600, 86400, 604800, 2592000 }.Select(s => s * TimeSpan.TicksPerSecond)];

    public IReadOnlyList<TimeBucket> Timeline(CancellationToken cancel = default) => Run(cancel, () =>
    {
        const int MaxBuckets = 48;
        long lo, hi;
        using (var s = _db.Prepare($"SELECT MIN(e.ticks),MAX(e.ticks) FROM events e WHERE {_where}"))
        {
            s.BindAll(_args);
            if (!s.Step() || s.IsNull(0)) return (IReadOnlyList<TimeBucket>)[];
            lo = s.Long(0); hi = s.Long(1);
        }
        long step = Steps.FirstOrDefault(x => hi / x - lo / x < MaxBuckets);
        if (step == 0) step = ((hi - lo) / MaxBuckets / TimeSpan.TicksPerDay + 1) * TimeSpan.TicksPerDay;
        var counts = new SortedDictionary<long, long>();
        using (var s = _db.Prepare($"SELECT e.ticks/{step},COUNT(*) FROM events e WHERE e.ticks IS NOT NULL AND {_where} GROUP BY 1")) { s.BindAll(_args); while (s.Step()) counts[s.Long(0)] = s.Long(1); }
        long peak = counts.Values.Max();
        var list = new List<TimeBucket>();
        for (long i = lo / step; i <= hi / step; i++)
        {
            long n = counts.GetValueOrDefault(i);
            list.Add(new(i * step, Math.Min((i + 1) * step, DateTime.MaxValue.Ticks), n, 100.0 * n / peak));
        }
        return list;
    });

    public void Dispose() { lock (_lock) { if (_closed) return; _closed = true; _db.Dispose(); } }
}

static class DbExtensions
{
    internal static long Scalar2(this Db db, string sql, IReadOnlyList<object?> args)
    {
        using var s = db.Prepare(sql); s.BindAll(args); return s.Step() ? s.Long(0) : 0;
    }
}
