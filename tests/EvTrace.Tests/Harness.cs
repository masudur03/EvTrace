using System.Diagnostics;
using System.Reflection;
using EvTrace.Core;
using EvTrace.Data;

namespace EvTrace.Tests;

[AttributeUsage(AttributeTargets.Method)] public sealed class TestAttribute(string name) : Attribute { public string Name => name; }
public sealed class TestFailure(string m) : Exception(m);

public static class Check
{
    public static void True(bool ok, string what) { if (!ok) throw new TestFailure(what); }
    public static void Equal<T>(T expected, T actual, string what) { if (!EqualityComparer<T>.Default.Equals(expected, actual)) throw new TestFailure($"{what}: expected <{expected}>, got <{actual}>"); }
    public static T Throws<T>(Action a, string what) where T : Exception { try { a(); } catch (T e) { return e; } throw new TestFailure($"{what}: expected {typeof(T).Name}"); }
}

public static class Program
{
    public static int Main(string[] args)
    {
        if (args is ["bench", ..]) return Bench.Run(args[1..]);
        if (args is ["trace", ..]) return StoryDump.Run(args[1..]);
        if (args is ["parents", var pf]) return ParentCheck.Run(pf);
        if (args is ["stories", var sd, var md]) return StoryStats.Run(sd, int.Parse(md));
        if (args is ["times", var id, var ib]) return SearchTimes.Run(id, ib);
        if (args is ["trees", var td, var tm]) return TreeStats.Run(td, int.Parse(tm));
        if (args is ["leads", var ld, var how]) return LeadDump.Run(ld, how);
        if (args is ["haya", var hz, var he, var hx, .. var ho]) return HayaRun.Run(hz, he, hx, ho.Contains("each"));
        if (args is ["index", var db, var xd, .. var ev]) { using var st = new EventStore(db); foreach (var f in ev) st.Import(f, new ConvertedSource(xd), null, default); return 0; }
        if (args is ["corpus", var dir]) return Corpus.Run(dir);
        int pass = 0, fail = 0;
        foreach (var m in Assembly.GetExecutingAssembly().GetTypes().OrderBy(t => t.Name).SelectMany(t => t.GetMethods(BindingFlags.Static | BindingFlags.Public)))
        {
            if (m.GetCustomAttribute<TestAttribute>() is not { } t) continue;
            try { m.CreateDelegate<Action>()(); pass++; Console.WriteLine($"PASS  {t.Name}"); }
            catch (Exception e) { fail++; Console.WriteLine($"FAIL  {t.Name}\n      {e}"); }
        }
        Console.WriteLine($"\n{pass} passed, {fail} failed.");
        return fail == 0 ? 0 : 1;
    }
}

/// <summary>In-memory evidence for tests. The file only supplies a distinct hash.</summary>
public sealed class FakeSource(IEnumerable<RawEvent> events) : IEventSource
{
    public bool CanRead(string path) => true;
    public IEnumerable<RawEvent> Read(string path, CancellationToken cancel) => events;
}

public sealed class TempStore : IDisposable
{
    readonly string _dir = Directory.CreateTempSubdirectory("evtrace-test-").FullName;
    int _n;
    public EventStore Store { get; private set; }
    public string Dir => _dir;
    public TempStore() => Store = new EventStore(Path.Combine(_dir, "index.db"));
    public void Reopen() { Store.Dispose(); Store = new EventStore(Path.Combine(_dir, "index.db")); }
    public string File(string content, string? name = null) { var p = Path.Combine(_dir, name ?? $"e{++_n}.evtx"); System.IO.File.WriteAllText(p, content); return p; }
    public EvidenceItem Add(params string[] xml) => Store.Import(File($"evidence {_n}"), new FakeSource(xml.Select(x => new RawEvent(x, null))), null, default).Item!;
    public IReadOnlyList<EventRow> Find(EventQuery q) { using var s = Store.Search(q); return s.Rows; }
    public EventDetail One(string record) => Store.Load(Find(new() { Field = "System/EventRecordID", Keyword = record, Mode = MatchMode.Equals }).Single().Key);
    public void Dispose() { Store.Dispose(); Directory.Delete(_dir, true); }
}

public static class Make
{
    public static readonly DateTime T0 = new(2026, 12, 23, 10, 0, 0, DateTimeKind.Utc);
    static int _record;
    public static string Event(string provider, int id, string host, double seconds, params (string, string)[] data) => EventAt(provider, id, host, T0.AddSeconds(seconds).ToString("yyyy-MM-ddTHH:mm:ss.fffffffZ"), (++_record).ToString(), data);
    public static string EventAt(string provider, int id, string host, string time, string record, params (string N, string V)[] data)
    {
        string E(string s) => System.Security.SecurityElement.Escape(s)!;
        return $"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='{E(provider)}'/><EventID>{id}</EventID><TimeCreated SystemTime='{time}'/><EventRecordID>{record}</EventRecordID><Channel>Ch</Channel><Computer>{E(host)}</Computer></System><EventData>{string.Concat(data.Select(d => $"<Data Name='{E(d.N)}'>{E(d.V)}</Data>"))}</EventData></Event>";
    }
    public static string Sysmon(int id, string host, double s, params (string, string)[] d) => Event(EventCatalog.Sysmon, id, host, s, d);
    public static string Sec(int id, string host, double s, params (string, string)[] d) => Event(EventCatalog.Security, id, host, s, d);
    public static string G(int n) => $"{{{n:D8}-0000-0000-0000-000000000001}}";
}

public static class Bench
{
    /// <summary>bench COUNT [WORKDIR]: synthetic Sysmon-like events, about 24 fields each.</summary>
    public static int Run(string[] a)
    {
        int n = int.Parse(a[0]); string dir = Directory.CreateTempSubdirectory("evtrace-bench-").FullName;
        try
        {
            string f = Path.Combine(dir, "x.evtx"), db = Path.Combine(dir, "index.db"); File.WriteAllText(f, "bench");
            using var store = new EventStore(db);
            var t = Stopwatch.StartNew();
            store.Import(f, new FakeSource(Events(n)), null, default);
            double import = t.Elapsed.TotalSeconds;
            Console.WriteLine($"events {n:N0} | import {import:0.0} s ({n / import:N0}/s) | index {new FileInfo(db).Length / 1048576.0:N0} MB");
            void Time(string name, Func<object> f2) { t.Restart(); var r = f2(); Console.WriteLine($"  {name,-34} {t.ElapsedMilliseconds,7:N0} ms   {r}"); }
            ISearchSession? s = null;
            Time("no filter, newest 10,000", () => { s = store.Search(new()); return s.Total; });
            Time("field statistics (all events)", () => s!.FieldStats().Count);
            Time("timeline (all events)", () => s!.Timeline().Count);
            Time("value statistics: Image", () => s!.ValueStats("Image").Distinct);
            Time("event ID + time filter", () => { using var x = store.Search(new() { Ids = [3], StartTicks = Make.T0.Ticks, EndTicks = Make.T0.AddMinutes(30).Ticks }); return x.Total; });
            Time("rare keyword, all fields", () => { using var x = store.Search(new() { Keyword = "needle-" }); return x.Total; });
            Time("common keyword, all fields", () => { using var x = store.Search(new() { Keyword = "windows" }); return x.Total; });
            Time("exact field value", () => { using var x = store.Search(new() { Field = "Image", Keyword = @"c:\windows\system32\app7.exe", Mode = MatchMode.Equals }); return x.Total; });
            Time("process GUID lookup", () => store.FindByIdentifier(new(["ProcessGuid", "ParentProcessGuid"], [Make.G(n / 40)])).Count);
            s!.Dispose();
            using var p = Process.GetCurrentProcess();
            Console.WriteLine($"  peak working set {p.PeakWorkingSet64 / 1048576:N0} MB");
        }
        finally { Directory.Delete(dir, true); }
        return 0;
    }

    static IEnumerable<RawEvent> Events(int n)
    {
        for (int i = 0; i < n; i++)
        {
            int proc = i / 20;
            yield return new(Make.EventAt(EventCatalog.Sysmon, i % 20 == 0 ? 1 : i % 3 == 0 ? 3 : 7, "HOST" + i % 5, Make.T0.AddMilliseconds(i * 50.0).ToString("yyyy-MM-ddTHH:mm:ss.fffffffZ"), i.ToString(),
                ("RuleName", "-"), ("UtcTime", Make.T0.AddMilliseconds(i * 50.0).ToString("yyyy-MM-dd HH:mm:ss.fff")), ("ProcessGuid", Make.G(proc)), ("ProcessId", (proc % 20000 * 4).ToString()),
                ("Image", $@"C:\Windows\System32\app{proc % 300}.exe"), ("CommandLine", $@"app{proc % 300}.exe --job {proc} --name {(i % 50021 == 7 ? "needle-" : "task-")}{proc % 977}"), ("CurrentDirectory", @"C:\Windows\"), ("User", $@"LAB\user{proc % 40}"),
                ("LogonGuid", Make.G(proc % 100)), ("LogonId", $"0x{proc % 100 + 5000:x}"), ("IntegrityLevel", "Medium"), ("ParentProcessGuid", Make.G(proc / 2)), ("ParentImage", @"C:\Windows\explorer.exe"), ("DestinationIp", $"10.0.{i % 250}.{i % 199}"), ("DestinationPort", (i % 1000).ToString())), null);
        }
    }
}

public static class Corpus
{
    /// <summary>corpus DIR: imports every XML export in DIR and cross-checks totals by independent counting.</summary>
    public static int Run(string dir)
    {
        using var t = new TempStore(); var src = new XmlExportSource(); long expected = 0, parse = 0, read = 0; int files = 0, dup = 0, empty = 0;
        foreach (var f in Directory.GetFiles(dir, "*.xml"))
        {
            long n = System.Text.RegularExpressions.Regex.Count(File.ReadAllText(f), "</Event>");
            try
            {
                var r = t.Store.Import(f, src, null, default); files++;
                if (r.AlreadyIndexed) { dup++; continue; }
                expected += n; parse += r.Item!.ParseErrors; read += r.Item.ReadErrors;
                if (r.Item.Events != n) { Console.WriteLine($"MISMATCH {f}: {n} vs {r.Item.Events}"); return 1; }
            }
            catch (IOException e) { empty++; Console.WriteLine($"{Path.GetFileName(f)} ({n} events): {e.Message}"); }
        }
        using var s = t.Store.Search(new() { Limit = 1_000_000 });
        Console.WriteLine($"files {files}, identical files skipped {dup}, unreadable {empty}, events expected {expected}, indexed {s.Total}, unparsed {parse}, unreadable records {read}");
        Console.WriteLine($"fields {s.FieldStats().Count}, event types {s.TypeStats().Count}, hosts {s.Computers().Count}, timeline sum {s.Timeline().Sum(b => b.Count)}, without timestamp {s.Rows.Count(r => r.Ticks is null)}");
        // Oracle: compare index search with a direct scan of the stored records.
        int bad = 0; var all = s.Rows.Select(r => t.Store.Load(r.Key)).ToList();
        foreach (var (field, word, mode) in new[] { ("", "mimikatz", MatchMode.Contains), ("", "lsass", MatchMode.Contains), ("", "powershell", MatchMode.Contains), ("", "http", MatchMode.Contains), ("TargetUserName", "SYSTEM", MatchMode.Equals), ("TargetUserName", "SYSTEM", MatchMode.NotEquals), ("Image", "cmd.exe", MatchMode.Contains), ("LogonType", "3", MatchMode.Equals), ("CommandLine", "", MatchMode.Contains), ("", "0x3e7", MatchMode.Equals) })
        {
            using var q = t.Store.Search(new() { Field = field, Keyword = word, Mode = mode, Limit = 1_000_000 });
            var want = all.Where(d =>
            {
                var fs = d.Fields.Where(x => field == "" || x.Name.Equals(field, StringComparison.OrdinalIgnoreCase)).ToList();
                return mode switch { MatchMode.Contains => fs.Any(x => x.Value.Contains(word, StringComparison.OrdinalIgnoreCase)), MatchMode.Equals => fs.Any(x => x.Value.Equals(word, StringComparison.OrdinalIgnoreCase)), _ => fs.Count > 0 && !fs.Any(x => x.Value.Equals(word, StringComparison.OrdinalIgnoreCase)) };
            }).Select(d => d.Row.Key).ToHashSet();
            bool ok = want.SetEquals(q.Rows.Select(r => r.Key)); if (!ok) bad++;
            Console.WriteLine($"  {(ok ? "OK  " : "DIFF")} {field,-15} {mode,-9} '{word}': {q.Total} (scan {want.Count})");
        }
        // Correlation must run on every real event without failing.
        long pivots = 0, links = 0; var engine = new CorrelationEngine(t.Store); var tracer = new ProcessTracer(t.Store); int traces = 0;
        foreach (var d in all.Where((_, i) => i % 40 == 0))
        {
            foreach (var p in CorrelationEngine.Pivots(d)) { pivots++; var r = engine.Correlate(d, p); links += r.Events.Count; if (p.Kind == PivotKind.ProcessGuid && r.Events.Any(e => !e.Row.Computer.Equals(d.Row.Computer, StringComparison.OrdinalIgnoreCase))) { Console.WriteLine("cross-host GUID link"); bad++; } if (p.Kind != PivotKind.HostActivity && r.Events.Any(e => e.MatchedFields == "")) { Console.WriteLine($"link without matching field: {p.Label}"); bad++; } }
            if (ProcessTracer.DefaultRole(d) is { } role && tracer.Trace(d, role) is not null) traces++;
        }
        Console.WriteLine($"correlation: {pivots} pivots followed, {links} links, {traces} process traces");
        return bad == 0 ? 0 : 1;
    }
}

public static class StoryDump
{
    /// <summary>trace FILE[,FILE] EVENTID [n]: prints a story as text.</summary>
    public static int Run(string[] a)
    {
        using var t = new TempStore(); foreach (var f in a[0].Split(',')) t.Store.Import(f, new XmlExportSource(), null, default);
        var rows = t.Find(new() { Ids = EventQuery.ParseIds(a[1]), Keyword = a.Length > 3 ? a[3] : "" }).Reverse().ToList(); var d = t.Store.Load(rows[int.Parse(a.ElementAtOrDefault(2) ?? "0")].Key);
        var w = Stopwatch.StartNew(); Print(new TraceEngine(t.Store).Trace(d)); Console.WriteLine($"({w.ElapsedMilliseconds} ms, {rows.Count} candidates)"); return 0;
    }
    public static void Print(TraceStory s)
    {
        foreach (var f in s.Facts) Console.WriteLine($"{f.Label}: {f.Value}");
        void L(TraceStep x) => Console.WriteLine($"  {x.Time[12..]} [{x.LinkText}] {x.Row.Id} {x.Text}\n        {x.Why}{(x.Folded.Count > 0 ? $" ({x.Folded.Count} folded)" : "")}");
        Console.WriteLine("BEFORE"); foreach (var x in s.Before) L(x); Console.Write(">>>"); L(s.Selected); Console.WriteLine("AFTER"); foreach (var x in s.After) L(x);
        Console.WriteLine($"NEARBY {s.Nearby.Count}"); foreach (var x in s.Nearby.Take(5)) L(x); Console.WriteLine("NOT RECORDED"); foreach (var x in s.NotRecorded) Console.WriteLine("  - " + x);
    }
}

public static class ParentCheck
{
    /// <summary>parents SECURITY,SYSMON: checks 4688 parent links against Sysmon's process GUIDs from the same computer.</summary>
    public static int Run(string files)
    {
        using var t = new TempStore(); foreach (var f in files.Split(',')) t.Store.Import(f, new XmlExportSource(), null, default);
        var sys = t.Find(new() { Ids = [1], Provider = EventCatalog.Sysmon, Limit = 1_000_000 }).Select(r => t.Store.Load(r.Key)).ToList();
        var byPid = sys.ToLookup(d => (d.Row.Computer.ToUpperInvariant(), CorrelationEngine.ParseNumber(d.Get("ProcessId")))); var byGuid = sys.GroupBy(d => d.Get("ProcessGuid")).ToDictionary(g => g.Key, g => g.First());
        EventDetail? Match(EventDetail sec) => byPid[(sec.Row.Computer.ToUpperInvariant(), CorrelationEngine.ParseNumber(sec.Get("NewProcessId")))].Where(d => Math.Abs(d.Row.Ticks!.Value - sec.Row.Ticks!.Value) < 3 * TimeSpan.TicksPerSecond).MinBy(d => Math.Abs(d.Row.Ticks!.Value - sec.Row.Ticks!.Value));
        int total = 0, linked = 0, right = 0, wrong = 0, noKey = 0, unlinked = 0; long ms = 0; var all = t.Find(new() { Ids = [4688], Limit = 1_000_000 }); var reasons = new Dictionary<string, int>();
        foreach (var r in all)
        {
            var d = t.Store.Load(r.Key); total++; var w = Stopwatch.StartNew(); var p = new SecurityProcesses(t.Store, r.Computer).Parent(d, out var why); ms += w.ElapsedMilliseconds;
            if (p is null) { unlinked++; reasons[why] = reasons.GetValueOrDefault(why) + 1; continue; }
            linked++; var key = Match(d); var pk = Match(p);
            if (key is null || pk is null || !byGuid.ContainsKey(key.Get("ParentProcessGuid"))) { noKey++; continue; }
            if (key.Get("ParentProcessGuid") == pk.Get("ProcessGuid")) right++; else { wrong++; Console.WriteLine($"  WRONG {d.Row.Utc} {d.Get("NewProcessName")} <- {p.Get("NewProcessName")}"); }
        }
        Console.WriteLine($"4688 records {total}, parent linked {linked}, checked against Sysmon {right + wrong}: right {right}, wrong {wrong}; no Sysmon answer {noKey}; not linked {unlinked}; {ms} ms"); foreach (var x in reasons) Console.WriteLine($"  {x.Value} {x.Key}");
        return wrong == 0 ? 0 : 1;
    }
}

public static class StoryStats
{
    /// <summary>stories DIR MODULO: builds a story for every nth event and reports size and speed.</summary>
    public static int Run(string dir, int mod)
    {
        using var t = new TempStore(); foreach (var f in Directory.GetFiles(dir, "*.xml")) try { t.Store.Import(f, new XmlExportSource(), null, default); } catch (IOException) { }
        var e = new TraceEngine(t.Store); var size = new List<int>(); var near = new List<int>(); var time = new List<long>(); int alone = 0; long worst = 0; string slow = "";
        var rows = t.Find(new() { Limit = 2_000_000 });
        foreach (var r in rows.Where((_, i) => i % mod == 0))
        {
            var w = Stopwatch.StartNew(); var s = e.Trace(t.Store.Load(r.Key)); time.Add(w.ElapsedMilliseconds); if (w.ElapsedMilliseconds > worst) { worst = w.ElapsedMilliseconds; slow = $"{r.Provider} {r.Id}"; }
            int n = s.Before.Count + s.After.Count; size.Add(n); near.Add(s.Nearby.Count); if (n == 0) alone++;
            foreach (var x in s.Before.Concat(s.After)) if (x.Why.Length == 0) throw new TestFailure("step without a reason");
            if (s.Before.Any(x => x.Row.Ticks > r.Ticks) || s.After.Any(x => x.Row.Ticks < r.Ticks)) throw new TestFailure("wrong side of the selected event");
        }
        int P(List<int> l, double p) => l.Order().ElementAt((int)((l.Count - 1) * p)); time.Sort();
        Console.WriteLine($"{Path.GetFileName(dir)}: {rows.Count:N0} events, {size.Count} stories, {alone} with nothing connected | lines median {P(size, .5)}, 95% {P(size, .95)}, most {size.Max()} | nearby median {P(near, .5)}, 95% {P(near, .95)} | ms median {time[time.Count / 2]}, 95% {time[(int)(time.Count * .95)]}, worst {worst} ({slow})");
        return 0;
    }
}

public static class TreeStats
{
    /// <summary>trees DIR MODULO: asks for the process tree of every nth event, and checks that it agrees with the story.</summary>
    public static int Run(string dir, int mod)
    {
        using var t = new TempStore(); foreach (var f in Directory.GetFiles(dir, "*.xml")) try { t.Store.Import(f, new XmlExportSource(), null, default); } catch (IOException) { }
        var tracer = new ProcessTracer(t.Store); var stories = new TraceEngine(t.Store); var kinds = new SortedDictionary<string, int>(); var without = new Dictionary<string, int>(); var time = new List<long>(); int bad = 0, n = 0; string slow = ""; long worst = -1;
        static string File(string p) => p[(p.LastIndexOfAny(['\\', '/']) + 1)..];
        static int Marked(ProcessNode x) => (x.IsSelected ? 1 : 0) + x.Children.Sum(Marked); static ProcessNode? Me(ProcessNode x) => x.IsSelected ? x : x.Children.Select(Me).FirstOrDefault(y => y is not null);
        foreach (var row in t.Find(new() { Limit = 2_000_000 }).Where((_, i) => i % mod == 0))
        {
            var d = t.Store.Load(row.Key); var w = Stopwatch.StartNew(); var r = tracer.For(d); long ms = w.ElapsedMilliseconds; time.Add(ms); n++; if (ms > worst) { worst = ms; slow = $"{row.Provider} {row.Id}"; }
            string kind = r.Trace is null ? "none: " + r.Title : r.Title.Length > 0 ? "tree with a warning: " + (r.Title.StartsWith("The start") ? "start " + (r.Title.EndsWith("unclear") ? "unclear" : "not recorded") : r.Title) : r.Remark.Length > 0 ? "tree through a process ID" : "tree"; kinds[kind] = kinds.GetValueOrDefault(kind) + 1; if (r.Trace is null) { string k = $"{row.Provider} {row.Id}: {(r.Reason.StartsWith("It names") ? "named, not followed" : r.Reason.StartsWith("The logs") ? "no starts" : "names none")}"; without[k] = without.GetValueOrDefault(k) + 1; }
            void Bad(string why) { if (bad++ < 10) Console.WriteLine($"BAD {why}: {row.Provider} {row.Id} {row.Utc} | {r.Title} | {r.Reason}"); }
            if (r.Trace is null && r.Reason.Length < 20) Bad("no reason"); if (r.Trace is { } x && Marked(x.Root) != 1) Bad("not one selected");
            var program = stories.Trace(d).Facts.FirstOrDefault(f => f.Label == "Program")?.Value.Split("  >  ")[^1];
            if ((program is null) != (r.Trace is null)) { if (!r.Title.StartsWith("A process tree")) Bad($"story says {program ?? "nothing"}"); }
            else if (program is not null && program != "this process" && !File(Me(r.Trace!.Root)!.Image).Equals(program, StringComparison.OrdinalIgnoreCase) && !r.Title.EndsWith("unclear")) Bad($"story says {program}, tree says {Me(r.Trace!.Root)!.Image}");
        }
        time.Sort(); Console.WriteLine($"{Path.GetFileName(dir)}: {n} trees asked for, {bad} problems | ms median {time[n / 2]}, 95% {time[(int)(n * .95)]}, worst {worst} ({slow})"); foreach (var k in kinds) Console.WriteLine($"  {k.Value,6}  {k.Key}");
        Console.WriteLine("Most common without a tree"); foreach (var k in without.OrderByDescending(k => k.Value).Take(12)) Console.WriteLine($"  {k.Value,6}  {k.Key}");
        return bad == 0 ? 0 : 1;
    }
}

public static class SearchTimes
{
    /// <summary>times DIR DB: imports once into DB, then times an event ID search and the same number as a word, step by step.</summary>
    public static int Run(string dir, string db)
    {
        bool fresh = !File.Exists(db); using var store = new EventStore(db); if (fresh) foreach (var f in Directory.GetFiles(dir, "*.xml")) try { store.Import(f, new XmlExportSource(), null, default); } catch (IOException) { }
        foreach (var q in new EventQuery[] { new(), new() { Ids = [4624] }, new() { Keyword = "4624" }, new() { Ids = [1] }, new() { Ids = [4688] }, new() { Ids = [7045] }, new() { Ids = [99999] } })
        {
            var w = Stopwatch.StartNew(); long T() { long x = w.ElapsedMilliseconds; w.Restart(); return x; }
            using var s = store.Search(q with { Limit = 10000 }); long a = T(); s.FieldStats(); long b = T(); s.TypeStats(); long c = T(); s.Computers(); long d = T(); s.Timeline(); long e = T();
            Console.WriteLine($"ids [{string.Join(',', q.Ids)}] word '{q.Keyword}': {s.Total:N0} | search {a} fields {b} types {c} computers {d} timeline {e} ms");
        }
        return 0;
    }
}

/// <summary>leads DIR each: every file on its own. leads DIR all: every file together, as one case.</summary>
public static class LeadDump
{
    public static int Run(string dir, string how)
    {
        var files = Directory.GetFiles(dir, "*.xml").Where(f => new FileInfo(f).Length > 100).Order().ToList(); int strong = 0, weak = 0, none = 0;
        foreach (var set in how == "each" ? files.Select(f => new List<string> { f }) : [files])
        {
            using var t = new TempStore(); foreach (var f in set) try { t.Store.Import(f, new XmlExportSource(), null, default); } catch (InvalidDataException) { }
            var w = System.Diagnostics.Stopwatch.StartNew(); long cpu = GC.GetTotalAllocatedBytes(); var r = new LeadEngine(t.Store).Run(); w.Stop();
            if (r.Leads.Any(l => !l.Weaker)) strong++; else if (r.Leads.Count > 0) weak++; else none++;
            Console.WriteLine($"## {(how == "each" ? Path.GetFileName(set[0]) : dir)} | {t.Store.Evidence().Sum(e => e.Events):N0} events | {r.Leads.Count(l => !l.Weaker)} strong {r.Leads.Count(l => l.Weaker)} weaker | {w.ElapsedMilliseconds} ms");
            foreach (var l in r.Leads.Take(how == "each" ? 8 : 80)) { Console.WriteLine($"   {(l.Weaker ? "weak  " : "STRONG")} {l.Order} [{l.KindName}] {l.Title} | {l.Summary}"); if (how != "each" ) foreach (var y in l.Why) Console.WriteLine("            - " + y); }
            // The Leads page traces the selected lead, so this has to stay quick on a large case.
            if (how != "each" && r.Leads.Count > 0) { var ms = r.Leads.Select(l => { var c = System.Diagnostics.Stopwatch.StartNew(); new TraceEngine(t.Store).Trace(t.Store.Load(l.TraceFrom)); return c.ElapsedMilliseconds; }).Order().ToList(); Console.WriteLine($"   tracing a lead: median {ms[ms.Count / 2]} ms, slowest {ms[^1]} ms"); }
            if (how != "each") foreach (var n in r.NotChecked) Console.WriteLine("   ? " + n);
        }
        Console.WriteLine($"files with a strong lead {strong}, only weaker {weak}, none {none}"); return 0;
    }
}

/// <summary>Reads an EVTX file through the XML that an independent parser made from it, because Linux has no Windows event log API.</summary>
public sealed class ConvertedSource(string xmlDir) : IEventSource
{
    public string Xml(string path)
    {
        string name = System.Text.RegularExpressions.Regex.Replace(Path.GetFileNameWithoutExtension(path), @"[^\w.-]", "_") + ".xml"; var all = Directory.GetFiles(xmlDir, "*.xml").Where(f => Path.GetFileName(f)[7..] == name).ToList();
        return all.Count == 1 ? all[0] : all.Single(f => Path.GetFileName(f)[..6] == Convert.ToHexStringLower(System.Security.Cryptography.MD5.HashData(System.Text.Encoding.UTF8.GetBytes(path[path.IndexOf("evtx-samples", StringComparison.Ordinal)..])))[..6]);
    }
    public bool CanRead(string path) => true;
    public IEnumerable<RawEvent> Read(string path, CancellationToken cancel) => new XmlExportSource().Read(Xml(path), cancel).Where(e => e.Xml is not null);
}

/// <summary>haya RESULTS EVTX-DIR XML-DIR [each]: reads the results of a real scan of the EVTX files and matches every alert.</summary>
public static class HayaRun
{
    public static int Run(string results, string evtx, string xml, bool each)
    {
        using var t = new TempStore(); var w = System.Diagnostics.Stopwatch.StartNew();
        var src = new ConvertedSource(xml); foreach (var f in Directory.GetFiles(evtx, "*.evtx", SearchOption.AllDirectories).Order()) if (new FileInfo(src.Xml(f)).Length > 100) t.Store.Import(f, src, null, default);
        var ev = t.Store.Evidence(); var files = ev.Select(e => new ScanFile(e.Id, e.Path, e.Name, e.Sha256, e.Size)).ToList(); w.Restart(); var r = Hayabusa.ReadResults(results, files); var byLog = files.Select(f => (f.EvidenceId, Alerts: (IReadOnlyList<Alert>)[.. r.ByFile.GetValueOrDefault(f.EvidenceId, []), .. r.AnyFile])).Where(x => x.Alerts.Count > 0).ToList(); Console.WriteLine($"read {r.All} results for {files.Count} files in {w.ElapsedMilliseconds} ms, {r.AnyFile.Count} without a log name, other logs: {string.Join(", ", r.Missing.Take(5))}");
        w.Restart(); long kept = 0; foreach (var (id, a) in byLog) kept += a.Count - t.Store.SaveScan(id, "x", "", a, default, true); Console.WriteLine($"RESULTS {r.All}, matched {kept}, saved in {w.ElapsedMilliseconds} ms");
        // An independent look: the event behind each stored alert must have the reported record number, event ID and time.
        var given = byLog.SelectMany(a => a.Alerts.Select(x => (a.EvidenceId, x.RecordId, x.EventId, x.Title))).ToHashSet(); int wrong = 0; var rows = t.Store.Rows([.. t.Store.Alerts().Select(a => a.Key).Distinct()]).ToDictionary(x => x.Key); foreach (var a in t.Store.Alerts()) { var e = rows[a.Key]; if (!given.Contains((e.EvidenceId, e.RecordId, e.Id, a.Title))) wrong++; } Console.WriteLine($"wrong event behind an alert: {wrong}");
        w.Restart(); var rep = new LeadEngine(t.Store).Run(); Console.WriteLine($"leads in {w.ElapsedMilliseconds} ms: {rep.Leads.Count(l => !l.Weaker)} strong, {rep.Leads.Count(l => l.Weaker)} weaker");
        foreach (var l in rep.Leads.Take(60)) Console.WriteLine($"  {(l.Weaker ? "weak  " : "STRONG")} {l.Order,2} ev{l.EventCount} [{l.KindName}] {l.Title} | {l.Summary}");
        if (each)
        {
            // Every sample file on its own: does anything point the handler at it?
            int own = 0, both = 0, weak = 0, none = 0; var alerts = t.Store.Alerts().Where(a => a.Level >= AlertLevel.High).Select(a => a.Key).ToHashSet(); var byFile = t.Store.Rows([.. alerts]).Select(x => x.EvidenceId).ToHashSet(); var low = t.Store.Rows([.. t.Store.Alerts().Select(a => a.Key).Distinct()]).Select(x => x.EvidenceId).ToHashSet();
            foreach (var e in ev) { using var o = new TempStore(); o.Store.Import(e.Path, src, null, default); bool mine = new LeadEngine(o.Store).Run().Leads.Any(l => !l.Weaker); if (mine) own++; if (mine || byFile.Contains(e.Id)) both++; else if (low.Contains(e.Id)) weak++; else none++; }
            Console.WriteLine($"files {ev.Count}: strong from EvTrace alone {own}, strong with Hayabusa {both}, only weaker {weak}, none {none}");
        }
        return 0;
    }
}
