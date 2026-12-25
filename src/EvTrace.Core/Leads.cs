using System.Text.RegularExpressions;

namespace EvTrace.Core;

/// <summary>A few chosen fields of one event. Reading these in bulk is much faster than opening each event.</summary>
public sealed record Fact(long Key, long? Ticks, string Computer, string Provider, int Id, string[] Values);
public sealed record ComputerType(string Computer, string Provider, int Id, long Events, long? FirstTicks, long? LastTicks);

public enum LeadKind { Guessing, Program, Persistence, Account, Tracks, Spreading, Unusual, Known, Secrets, Tunnel }

/// <summary>A Hayabusa rule that matched events of a lead. The level is the rule author's, not EvTrace's. The Detection Rule License asks for the author to be named with every match.</summary>
public sealed record RuleMatch(string Title, AlertLevel Level, long Events, string Author)
{
    public string Text => $"{Title} (level: {Level.ToString().ToLowerInvariant()}{(Events > 1 ? $", {Events:N0} events" : "")})" + (Author.Length > 0 ? $". Rule by {Author}" : "");
}

/// <summary>A place to start looking. It says why it is listed and never says that something is malicious.</summary>
public sealed class Lead
{
    /// <summary>What the lead is about plus the signs it rests on. A dismissed lead returns when it gains a new kind of sign.</summary>
    public required string Id { get; init; }
    public required LeadKind Kind { get; init; }
    public required string Title { get; init; }
    public required string Summary { get; init; }
    public required IReadOnlyList<string> Computers { get; init; }
    public required bool Weaker { get; init; }
    public required IReadOnlyList<string> Why { get; init; }
    /// <summary>Rules from an optional Hayabusa scan, highest level first.</summary>
    public IReadOnlyList<RuleMatch> Rules { get; init; } = [];
    /// <summary>False when only Hayabusa pointed at this.</summary>
    public bool FromEvTrace { get; init; } = true;
    public bool FromHayabusa => Rules.Count > 0;
    public string RulesText => $"Hayabusa: {Rules.Count:N0} {(Rules.Count == 1 ? "rule" : "rules")}";
    /// <summary>Goes with a saved finding, so that a summary says which rules matched and who wrote them.</summary>
    public string RulesNote => !FromHayabusa ? "" : "Matched by Hayabusa:\n" + string.Join("\n", Rules.Take(8).Select(r => "- " + r.Text)) + (Rules.Count > 8 ? $"\n- and {Rules.Count - 8:N0} more" : "") + "\nRules are under the Detection Rule License 1.1.";
    public required string Innocent { get; init; }
    public required IReadOnlyList<string> Next { get; init; }
    /// <summary>The events behind the lead, oldest first, at most <see cref="LeadEngine.MaxEvents"/>.</summary>
    public required IReadOnlyList<long> Events { get; init; }
    public required long EventCount { get; init; }
    /// <summary>The event that Open shows.</summary>
    public required long Main { get; init; }
    /// <summary>Where Trace starts. For a service or startup entry this is the program it runs, which has the richer story.</summary>
    public required long TraceFrom { get; init; }
    public long? Ticks { get; init; }
    /// <summary>Orders the list: more and stronger signs first. It is not a probability, so it is never shown.</summary>
    public int Order { get; init; }
    public string KindName => Kind switch { LeadKind.Guessing => "Password guessing", LeadKind.Program => "Program start", LeadKind.Persistence => "Set to start again", LeadKind.Account => "Account change", LeadKind.Tracks => "Covering tracks", LeadKind.Spreading => "Spreading", LeadKind.Known => "Known pattern", LeadKind.Secrets => "Password theft", LeadKind.Tunnel => "Hidden connection", _ => "Unusual here" };
    public string When => (Ticks is null ? "No time" : TimeText.Display(Ticks, "yyyy-MM-dd HH:mm:ss") + " " + TimeText.ZoneName(Ticks)) + ", " + LeadEngine.Hosts(Computers);
}

public sealed record DismissedLead(string Id, string Title);
/// <param name="NotChecked">What the logs did not allow EvTrace to check, and where.</param>
public sealed record LeadReport(IReadOnlyList<Lead> Leads, IReadOnlyList<string> NotChecked);

/// <summary>Finds places to start: a few patterns common to most incidents, and things that are rare in these logs.</summary>
public sealed partial class LeadEngine(IEventStore store)
{
    public const int MaxEvents = 500;
    const int StrongFrom = 2;
    static readonly string[] Sec = [EventCatalog.Security], Sys = [EventCatalog.Sysmon], Both = [EventCatalog.Security, EventCatalog.Sysmon];
    const string Scm = "Service Control Manager", Defender = "Microsoft-Windows-Windows Defender", Eventlog = "Microsoft-Windows-Eventlog";
    const RegexOptions Safe = RegexOptions.IgnoreCase | RegexOptions.NonBacktracking | RegexOptions.CultureInvariant;

    /// <summary>One reason. Signs about the same subject on the same computer become one lead.</summary>
    sealed record Sign(string Code, int Weight, string Text);
    sealed class Draft
    {
        public LeadKind Kind; public string Subject = "", Host = "", Title = "", Summary = "", Innocent = ""; public int TitleRank;
        public readonly Dictionary<string, Sign> Signs = []; public readonly List<string> Next = []; public readonly Dictionary<long, long> Events = []; public readonly SortedSet<string> Hosts = new(StringComparer.OrdinalIgnoreCase);
        public readonly Dictionary<(string Title, AlertLevel Level, string Author), HashSet<long>> Rules = []; public bool Own = true;
        public long Main, TraceFrom; public long? MainTicks;
        public void Add(string code, int weight, string text) { if (!Signs.TryGetValue(code, out var s) || weight > s.Weight) Signs[code] = new(code, weight, text); }
        public void Event(Fact f) { Events.TryAdd(f.Key, f.Ticks ?? 0); if (f.Computer.Length > 0) Hosts.Add(f.Computer); }
        public void Name(int rank, string title, string summary, string innocent, Fact main, params string[] next)
        {
            if (rank <= TitleRank) return;
            TitleRank = rank; Title = title.Trim(); Summary = summary; Innocent = innocent; Main = main.Key; MainTicks = main.Ticks; Next.InsertRange(0, next.Except(Next));
        }
    }

    readonly Dictionary<string, Draft> _drafts = new(StringComparer.OrdinalIgnoreCase);
    readonly List<string> _notes = [];
    CancellationToken _cancel;

    Draft For(LeadKind kind, string host, string subject)
    {
        string key = $"{host}|{subject}";
        if (!_drafts.TryGetValue(key, out var d)) _drafts[key] = d = new() { Kind = kind, Host = host, Subject = subject };
        return d;
    }

    public LeadReport Run(IProgress<string>? progress = null, CancellationToken cancel = default)
    {
        _cancel = cancel; _drafts.Clear(); _notes.Clear(); _starts = [];
        var types = store.ComputerTypes(cancel);
        void Step(string text, Action run) { cancel.ThrowIfCancellationRequested(); progress?.Report(text); run(); }
        Step("Checking logons", Logons);
        Step("Checking programs", () => Programs(types));
        Step("Checking for password theft, tunnels and copied programs", Techniques);
        Step("Checking services, tasks and startup entries", () => Persistence(types));
        Step("Checking accounts", Accounts);
        Step("Checking cleared logs and Defender", Tracks);
        Step("Adding Hayabusa alerts", Known);
        Gaps(types);

        var leads = _drafts.Values.Where(d => d.Title.Length > 0 && d.Signs.Count > 0).Select(Finish)
            .OrderBy(l => l.Weaker).ThenByDescending(l => l.Order).ThenBy(l => l.Ticks ?? long.MaxValue).ThenBy(l => l.Id, StringComparer.Ordinal).ToList();
        return new(leads, [.. _notes]);
    }

    static Lead Finish(Draft d)
    {
        var rules = d.Rules.Select(r => new RuleMatch(r.Key.Title, r.Key.Level, r.Value.Count, r.Key.Author)).OrderByDescending(r => r.Level).ThenBy(r => r.Events).ThenBy(r => r.Title, StringComparer.Ordinal).ToList(); AlertLevel top = rules.Count > 0 ? rules[0].Level : AlertLevel.Informational;
        var signs = d.Signs.Values.OrderByDescending(s => s.Weight).ToList(); 
        // Two independent sources that agree are worth more. Low and medium rules are too common for that.
        int sum = signs.Sum(s => s.Weight) + (!d.Own ? 0 : top switch { AlertLevel.Critical => 2, AlertLevel.High => 1, _ => 0 });
        var events = d.Events.OrderBy(e => e.Value).ThenBy(e => e.Key).Select(e => e.Key).ToList();
        var shown = events.Count <= MaxEvents ? events : [.. events.Take(MaxEvents - 1).Append(events[^1])];
        if (!shown.Contains(d.Main)) shown[^1] = d.Main;
        return new()
        {
            Id = $"{d.Kind}|{d.Host}|{d.Subject}|{string.Join(',', d.Signs.Keys.Concat(d.Own ? rules.Where(r => r.Level >= AlertLevel.High).Select(r => "rule " + r.Title) : []).Order(StringComparer.Ordinal))}".ToLowerInvariant(), Rules = rules, FromEvTrace = d.Own, Kind = d.Kind, Title = d.Title, Summary = d.Summary, Computers = [.. d.Hosts],
            Weaker = sum < StrongFrom, Why = signs.Count <= 8 ? [.. signs.Select(s => s.Text)] : [.. signs.Take(7).Select(s => s.Text), $"and {signs.Count - 7} more"], Innocent = d.Innocent, Next = [.. d.Next.Take(4)], Events = shown, EventCount = events.Count, Main = d.Main, TraceFrom = d.TraceFrom > 0 ? d.TraceFrom : d.Main, Ticks = d.MainTicks, Order = sum
        };
    }

    // ---- wording ----

    public static string Hosts(IReadOnlyCollection<string> h) => h.Count switch { 0 => "unknown computer", <= 3 => And([.. h]), _ => $"{h.Count} computers" };
    static string And(IReadOnlyList<string> x) => x.Count <= 1 ? string.Concat(x) : string.Join(", ", x.Take(x.Count - 1)) + " and " + x[^1];
    static string Some(IEnumerable<string> x, int n = 6) { var l = x.ToList(); return l.Count <= n ? And(l) : string.Join(", ", l.Take(n)) + $" and {l.Count - n:N0} more"; }
    static string N(long n, string one, string? many = null) => $"{n:N0} {(n == 1 ? one : many ?? one + "s")}";
    static string Span(long ticks)
    {
        var t = TimeSpan.FromTicks(Math.Abs(ticks));
        return t.TotalSeconds < 1 ? "under a second" : t.TotalSeconds < 120 ? N((long)Math.Round(t.TotalSeconds), "second") : t.TotalMinutes < 120 ? N((long)Math.Round(t.TotalMinutes), "minute") : t.TotalHours < 48 ? N((long)Math.Round(t.TotalHours), "hour") : N((long)Math.Round(t.TotalDays), "day");
    }
    static string Cut(string s, int n = 160) { s = s.ReplaceLineEndings(" ").Trim(); return s.Length > n ? s[..n] + "..." : s; }
    static string File(string p) => p[(p.LastIndexOfAny(['\\', '/']) + 1)..];
    static string Account(string domain, string user) => domain.Length > 0 && domain != "-" ? $@"{domain}\{user}" : user;

    // ---- logons: guessing, spreading and new places ----

    static bool Person(string user) => user.Length > 1 && !user.EndsWith('$') && user != "-" && !CorrelationEngine.IsServiceName(user) && !user.StartsWith("DWM-", StringComparison.OrdinalIgnoreCase) && !user.StartsWith("UMFD-", StringComparison.OrdinalIgnoreCase) && !user.Equals("ANONYMOUS LOGON", StringComparison.OrdinalIgnoreCase);
    /// <summary>Uses the short computer name in a line of text, unless two computers in the case would then look the same.</summary>
    public static string ShortHosts(string text, IEnumerable<string> hosts, IReadOnlyCollection<string> all)
    {
        foreach (var h in hosts.OrderByDescending(h => h.Length))
        {
            int dot = h.IndexOf('.'); if (dot <= 0 || System.Net.IPAddress.TryParse(h, out _)) continue; string s = h[..dot];
            if (!all.Any(o => !o.Equals(h, StringComparison.OrdinalIgnoreCase) && o.Split('.')[0].Equals(s, StringComparison.OrdinalIgnoreCase))) text = text.Replace(h, s, StringComparison.OrdinalIgnoreCase);
        }
        return text;
    }
    static string Short(string user) { user = user[(user.LastIndexOf('\\') + 1)..]; int at = user.IndexOf('@'); return at > 0 ? user[..at] : user; }

    sealed record Logon(Fact F, long At, string User, string Shown, string Ip, string Source, string Type);

    void Logons()
    {
        var bad = store.Facts(Sec, [4625, 4771, 4768, 4776], ["TargetUserName", "TargetDomainName", "IpAddress", "WorkstationName", "Status", "Workstation"], _cancel)
            // On these three a status of 0 means that the request worked.
            .Where(f => f.Ticks is not null && f.Values[0].Length > 0 && !f.Values[0].EndsWith('$') && (f.Id is 4625 or 4771 || CorrelationEngine.ParseNumber(f.Values[4]) is > 0))
            .Select(f => { string ip = CorrelationEngine.NormalizeIp(f.Values[2]) ?? "", ws = f.Id == 4776 ? f.Values[5] : f.Values[3]; return new Logon(f, f.Ticks!.Value, Short(f.Values[0]).ToLowerInvariant(), Account(f.Id == 4625 ? f.Values[1] : "", f.Values[0]), ip, ip.Length > 0 ? ip : ws.Trim('\\', '-', ' '), ""); }).OrderBy(l => l.At).ToList();
        // A domain controller can record one failure two or three times.
        bad = [.. bad.DistinctBy(l => (l.F.Computer.ToLowerInvariant(), l.User, l.At / TimeSpan.TicksPerSecond, l.F.Id == 4625 ? 1 : 0, l.F.Id == 4625 ? l.F.Key : 0))];
        var twice = bad.Where(l => l.F.Id == 4625).Select(l => (l.F.Computer.ToLowerInvariant(), l.User, l.At / TimeSpan.TicksPerSecond)).ToHashSet();
        bad.RemoveAll(l => l.F.Id != 4625 && twice.Contains((l.F.Computer.ToLowerInvariant(), l.User, l.At / TimeSpan.TicksPerSecond)));

        var good = store.Facts(Sec, [4624], ["TargetUserName", "TargetDomainName", "IpAddress", "LogonType", "WorkstationName"], _cancel)
            .Where(f => f.Ticks is not null && Person(f.Values[0]) && f.Values[3] is "2" or "3" or "7" or "8" or "9" or "10" or "11")
            .Select(f => new Logon(f, f.Ticks!.Value, Short(f.Values[0]).ToLowerInvariant(), Account(f.Values[1], f.Values[0]), CorrelationEngine.NormalizeIp(f.Values[2]) ?? "", CorrelationEngine.NormalizeIp(f.Values[2]) ?? f.Values[4].Trim('\\', '-', ' '), f.Values[3])).OrderBy(l => l.At).ToList();

        var used = new HashSet<long>();
        // One source: the address, or else the computer name it gave.
        foreach (var g in bad.Where(l => l.Source.Length > 0 && !Loopback(l.Source)).GroupBy(l => l.Source, StringComparer.OrdinalIgnoreCase)) Guessing([.. g], g.Key, good, used);
        // One account from many or unnamed sources.
        foreach (var g in bad.Where(l => !used.Contains(l.F.Key)).GroupBy(l => (l.F.Computer.ToLowerInvariant(), l.User))) Guessing([.. g], "", good, used);
        Spreading(good); NewPlaces(good);
    }

    static bool Loopback(string s) => s is "::1" || s.StartsWith("127.", StringComparison.Ordinal) || s.Equals("localhost", StringComparison.OrdinalIgnoreCase);

    void Guessing(List<Logon> all, string source, List<Logon> good, HashSet<long> used)
    {
        const long Window = 10 * TimeSpan.TicksPerMinute;
        // The busiest ten minutes decides whether this is guessing. A few typing mistakes a day are not.
        int most = 0, accounts = 0, from = 0, end = 0; var seen = new Dictionary<string, int>();
        for (int a = 0, b = 0; b < all.Count; b++)
        {
            seen[all[b].User] = seen.GetValueOrDefault(all[b].User) + 1;
            while (all[b].At - all[a].At > Window) { if (--seen[all[a].User] == 0) seen.Remove(all[a].User); a++; }
            if (b - a + 1 > most) { most = b - a + 1; from = a; end = b; }
            accounts = Math.Max(accounts, seen.Count);
        }
        if (most < 8 && accounts < 5) return;
        var users = all.Select(l => l.User).Distinct().ToList(); var shown = all.GroupBy(l => l.User).ToDictionary(g => g.Key, g => g.First().Shown);
        bool many = users.Count >= 5; string who = users.Count == 1 ? shown[users[0]] : N(users.Count, "account");
        var tried = users.ToHashSet(); long first = all[0].At, last = all[^1].At;
        // A logon only counts when the same source got in with an account it had already failed on.
        var hit = good.Find(l => tried.Contains(l.User) && l.At >= first && l.At <= last + TimeSpan.TicksPerHour && (source.Length > 0 ? l.Source.Equals(source, StringComparison.OrdinalIgnoreCase) : l.F.Computer.Equals(all[0].F.Computer, StringComparison.OrdinalIgnoreCase) && l.Type is not "7") && all.Count(x => x.User == l.User && x.At <= l.At) >= (many ? 1 : 5));
        var d = For(LeadKind.Guessing, source.Length > 0 ? "" : all[0].F.Computer, source.Length > 0 ? "from " + source : "account " + users[0]);
        foreach (var l in all) { d.Event(l.F); used.Add(l.F.Key); }
        string where = source.Length > 0 ? $" from {source}" : "", span = Span(all[end].At - all[from].At);
        d.Add("burst", most >= 20 || many ? 2 : 1, most == 1 ? "1 failed logon" : $"{N(most, "failed logon")} within {span}" + (all.Count > most ? $", and {all.Count:N0} in all" : ""));
        if (many) d.Add("many", 1, $"{N(users.Count, "different account")} tried: {Some(users.Select(u => shown[u]), 5)}");
        else if (source.Length > 0) d.Add("source", 0, $"All from {source}");
        if (hit is not null)
        {
            d.Event(hit.F); d.Add("success", 3, $"{hit.Shown} then logged on{(source.Length > 0 ? " from the same place" : "")} {Describe.LogonType(hit.Type)}, {(hit.At >= last ? Span(hit.At - last) + " after the last failure" : "while the attempts went on")}");
        }
        var main = hit?.F ?? all[from].F; string host = Hosts([.. d.Hosts]);
        d.Name(5, hit is not null ? $"Failed logons, then a success for {hit.Shown}" : many ? $"{(source.Length > 0 ? source : "Someone")} tried {N(users.Count, "account")}" : $"Many failed logons for {who}",
            $"{host}. {N(most, "failure")} in {span}{where}{(hit is not null ? ", then a logon" : "")}.",
            many ? "A scanner run by your own team, or a server with an old password for several accounts." : "A saved password that was out of date, or someone mistyping it many times.", main,
            [.. hit is not null ? new[] { $"What {hit.Shown} did after logging on", $"Whether {hit.Shown} really uses {(source.Length > 0 ? source : "this computer")}" } : [source.Length > 0 ? $"What {source} is, and who uses it" : "Where the attempts came from", "Whether any attempt worked later"]]);
    }

    void Spreading(List<Logon> good)
    {
        const long Window = 30 * TimeSpan.TicksPerMinute;
        foreach (var g in good.Where(l => l.Type is "3" or "10" && !Loopback(l.Source)).GroupBy(l => l.User))
        {
            // The first time this account reached each computer.
            var first = g.GroupBy(l => l.F.Computer, StringComparer.OrdinalIgnoreCase).Select(h => h.First()).OrderBy(l => l.At).ToList();
            if (first.Count < 3) continue;
            int bestA = 0, bestN = 0;
            for (int a = 0, b = 0; b < first.Count; b++) { while (first[b].At - first[a].At > Window) a++; if (b - a + 1 > bestN) { bestN = b - a + 1; bestA = a; } }
            if (bestN < 3) continue;
            var run = first.GetRange(bestA, bestN); var d = For(LeadKind.Spreading, "", "account " + g.Key); foreach (var l in run) d.Event(l.F);
            var sources = run.Select(l => l.Source).Where(s => s.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList(); string span = Span(run[^1].At - run[0].At), name = run[0].Shown;
            d.Add("spread", 2, $"First logons on {bestN} computers within {span}"); d.Add("hosts", 0, Some(run.Select(l => l.F.Computer)));
            if (sources.Count > 0) d.Add("from", 0, $"From {Some(sources, 4)}");
            d.Name(5, $"{name} reached {bestN} computers in {span}", $"{Some(run.Select(l => l.F.Computer), 3)}.", "Administrators, backup tools and scanners do this. The logs may also start too late to show earlier visits.", run[^1].F, $"Whether {name} normally uses these computers", sources.Count > 0 ? $"What {sources[^1]} is" : "Where the logons came from", "What the account did on each computer");
        }
    }

    /// <summary>An account with a settled routine that turns up somewhere new.</summary>
    void NewPlaces(List<Logon> good)
    {
        foreach (var g in good.Where(l => l.Ip.Length > 0 && !Loopback(l.Ip)).GroupBy(l => l.User))
        {
            var l = g.ToList(); long start = l[0].At, period = l[^1].At - start;
            if (l.Count < 30 || period < 5 * TimeSpan.TicksPerDay) continue;
            var fresh = l.GroupBy(x => x.Ip).Select(x => x.First()).Where(x => x.At - start > period * 0.6).ToList();
            if (fresh.Count is 0 or > 3) continue; // someone who moves around all the time has no routine to break
            var d = For(LeadKind.Unusual, "", "new address " + g.Key); foreach (var x in fresh) d.Event(x.F);
            d.Add("newip", 1, $"{fresh[0].Shown} first logged on from {Some(fresh.Select(x => x.Ip))} after {Span(fresh[0].At - start)} of using other addresses");
            d.Name(1, $"{fresh[0].Shown} logged on from a new address", $"{fresh[0].F.Computer}, from {Some(fresh.Select(x => x.Ip))}.", "Addresses change when someone moves desk, uses a VPN or gets a new computer.", fresh[0].F, $"What {fresh[0].Ip} is", $"Whether {fresh[0].Shown} knows about this logon");
        }
    }

    // ---- programs ----

    static readonly HashSet<string> Office = new(StringComparer.OrdinalIgnoreCase) { "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "msaccess.exe", "mspub.exe", "visio.exe", "eqnedt32.exe" };
    static readonly HashSet<string> Servers = new(StringComparer.OrdinalIgnoreCase) { "w3wp.exe", "httpd.exe", "nginx.exe", "php-cgi.exe", "tomcat.exe", "tomcat7.exe", "tomcat8.exe", "tomcat9.exe", "sqlservr.exe" };
    static readonly HashSet<string> Shells = new(StringComparer.OrdinalIgnoreCase) { "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "wmic.exe", "schtasks.exe", "msbuild.exe" };
    static string Friendly(string exe) => exe.ToLowerInvariant() switch { "winword.exe" => "Word", "excel.exe" => "Excel", "powerpnt.exe" => "PowerPoint", "outlook.exe" => "Outlook", "onenote.exe" => "OneNote", "powershell.exe" or "pwsh.exe" => "PowerShell", "cmd.exe" => "a command prompt", _ => exe };
    static readonly Regex Hidden = new(@"\s[-/]w[a-z]*\s+[""']?(h|hi|hid|hidd|hidde|hidden|1)[""']?(\s|$)", Safe);
    static readonly Regex Wipe = new(@"wevtutil(\.exe)?[""']?\s+(cl|clear-log)\s|clear-eventlog|remove-eventlog|vssadmin(\.exe)?[""']?\s+delete\s+shadows|fsutil(\.exe)?[""']?\s+usn\s+deletejournal", Safe);
    static readonly Regex DefenderOff = new(@"set-mppreference.*-disable[a-z]+\s+(\$?true|1)|add-mppreference.*-exclusion|(sc|net)(\.exe)?[""']?\s+(stop|delete)\s+[""']?windefend", Safe);
    static readonly Regex MakesTask = new(@"schtasks(\.exe)?[""']?\s.*[-/]create|register-scheduledtask|\sat(\.exe)?\s+\\\\", Safe);
    static readonly Regex MakesService = new(@"(^|\\|\s|"")sc(\.exe)?[""']?\s+(\\\\\S+\s+)?(create|config\s.*binpath)|new-service\s", Safe);
    static readonly Regex MakesRun = new(@"reg(\.exe)?[""']?\s+add\s.*\\currentversion\\run", Safe);
    static readonly Regex Numbers = new(@"\{?[0-9a-f]{8}-[0-9a-f-]{27}\}?|[0-9]+", Safe);
    static readonly Regex DropFolder = new(@"\\(temp|tmp|downloads)\\[^\\]+$|\\users\\public\\|\\\$recycle\.bin\\|\\perflogs\\|\\appdata\\(local|roaming|locallow)\\[^\\]+$|^[a-z]:\\programdata\\[^\\]+$", Safe);
    static readonly Regex TempInside = new(@"\\(temp|tmp)\\", Safe);

    static string Folder(string path) => path.Contains(@"\downloads\", StringComparison.OrdinalIgnoreCase) ? "the Downloads folder" : TempInside.IsMatch(path) ? "a Temp folder" : path.Contains(@"\users\public\", StringComparison.OrdinalIgnoreCase) ? "the Public folder" : path.Contains(@"\appdata\", StringComparison.OrdinalIgnoreCase) ? "the top of AppData" : path.Contains("recycle.bin", StringComparison.OrdinalIgnoreCase) ? "the Recycle Bin" : path.Contains(@"\programdata\", StringComparison.OrdinalIgnoreCase) ? "the top of ProgramData" : "an unusual folder";

    sealed record Start(Fact F, string Path, string Exe, string Command, string Parent, string Original, string Description);
    /// <summary>First start of each program file on each computer, used to connect services to the program they run.</summary>
    readonly Dictionary<string, Start> _firstRun = new(StringComparer.OrdinalIgnoreCase);

    List<Start> _starts = [];
    void Programs(IReadOnlyList<ComputerType> types)
    {
        _firstRun.Clear();
        var starts = store.Facts(Both, [1, 4688], ["Image", "NewProcessName", "CommandLine", "ParentImage", "ParentProcessName", "OriginalFileName", "Description"], _cancel)
            .Where(f => f.Ticks is not null && (f.Id == 1) == f.Provider.Equals(EventCatalog.Sysmon, StringComparison.OrdinalIgnoreCase))
            .Select(f => { string path = Clean(f.Id == 1 ? f.Values[0] : f.Values[1]); return new Start(f, path, File(path), f.Values[2], File(f.Id == 1 ? f.Values[3] : f.Values[4]), f.Values[5], f.Values[6]); }).Where(s => s.Exe.Length > 0).ToList();
        // Sysmon and process auditing both record a start. The Sysmon record says more, so the other one steps aside.
        var sysmon = starts.Where(s => s.F.Id == 1).Select(s => (s.F.Computer.ToLowerInvariant(), s.Exe.ToLowerInvariant(), s.F.Ticks!.Value / (2 * TimeSpan.TicksPerSecond))).ToHashSet();
        if (sysmon.Count > 0) starts.RemoveAll(s => { if (s.F.Id == 1) return false; var k = (s.F.Computer.ToLowerInvariant(), s.Exe.ToLowerInvariant(), s.F.Ticks!.Value / (2 * TimeSpan.TicksPerSecond)); return sysmon.Contains(k) || sysmon.Contains((k.Item1, k.Item2, k.Item3 - 1)) || sysmon.Contains((k.Item1, k.Item2, k.Item3 + 1)); });
        starts.Sort((a, b) => a.F.Ticks!.Value.CompareTo(b.F.Ticks!.Value));
        _starts = starts; foreach (var s in starts) _firstRun.TryAdd(s.F.Computer + "|" + s.Path, s);

        var encoded = new Dictionary<string, string?>(); var signed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        string? Decoded(string c) => c.Length < 20 ? null : encoded.TryGetValue(c, out var x) ? x : encoded[c] = CommandDecoder.IsEncoded(c) ? CommandDecoder.Decode(c) is { Count: > 0 } l ? l[^1] : "" : null;
        var inside = new List<Start>();
        foreach (var s in starts)
        {
            _cancel.ThrowIfCancellationRequested();
            bool shell = Shells.Contains(s.Exe), office = shell && Office.Contains(s.Parent), server = shell && Servers.Contains(s.Parent), ps = s.Exe.StartsWith("powershell", StringComparison.OrdinalIgnoreCase) || s.Exe.StartsWith("pwsh", StringComparison.OrdinalIgnoreCase);
            string? plain = shell ? Decoded(s.Command) : null; bool hidden = shell && s.Command.Contains("powershell", StringComparison.OrdinalIgnoreCase) && Hidden.IsMatch(s.Command);
            bool drop = DropFolder.IsMatch(s.Path), wipe = s.Command.Length > 0 && Wipe.IsMatch(s.Command), off = s.Command.Length > 0 && DefenderOff.IsMatch(plain is { Length: > 0 } ? s.Command + " " + plain : s.Command);
            string makes = s.Command.Length == 0 ? "" : MakesTask.IsMatch(s.Command) ? "scheduled task" : MakesService.IsMatch(s.Command) ? "service" : MakesRun.IsMatch(s.Command) ? "startup entry" : "";
            bool deep = !drop && TempInside.IsMatch(s.Path), scripted = deep && Shells.Contains(s.Parent);
            if (deep && !scripted) inside.Add(s);
            if (makes.Length > 0 && !wipe && !off)
            {
                bool odd = DropPath(s.Command) || Shells.Any(x => s.Command.LastIndexOf(x[..^4], StringComparison.OrdinalIgnoreCase) > 20);
                // cmd.exe /c schtasks ... and the schtasks.exe it starts are one action. What follows "create" is the same in both.
                int cut = Math.Max(s.Command.IndexOf("create", StringComparison.OrdinalIgnoreCase), s.Command.IndexOf(" add ", StringComparison.OrdinalIgnoreCase)); string same = new([.. s.Command[Math.Max(cut, 0)..].Where(c => !char.IsWhiteSpace(c) && c != '"')]);
                var m = For(LeadKind.Persistence, s.F.Computer, odd ? "makes " + makes + " " + Cut(Numbers.Replace(same, "#"), 200) : "makes ordinary " + makes); m.Event(s.F); signed.Add(s.F.Computer + "|" + s.Exe);
                m.Add(odd ? "makes" : "makes " + Cut(Numbers.Replace(same, "#"), 60), odd || m.Signs.Count == 0 ? 1 : 0, $"The command creates or changes a {makes}: {Cut(s.Command)}"); if (odd) m.Add("odd", 1, "What it sets up runs a command tool, or a file from an unusual folder");
                m.Name(4, $"A command set up a {makes}", $"{s.F.Computer}. {Cut(s.Command, 90)}", "Administrators and installers do this too.", s.F, $"What started {s.Exe}", $"What the {makes} runs", $"Whether the {makes} is still there");
            }
            if (!office && !server && plain is null && !hidden && !drop && !scripted && !wipe && !off) continue;
            string pattern = shell || !drop && !scripted ? "command " + s.Exe + " " + Cut(Numbers.Replace(plain is { Length: > 0 } ? plain : s.Command, "#"), 300) : "file " + s.Path;
            var d = For(wipe || off ? LeadKind.Tracks : LeadKind.Program, s.F.Computer, wipe ? "wipe" : off ? "defender command" : (office || server ? s.Parent + " " : "") + pattern); d.Event(s.F); signed.Add(s.F.Computer + "|" + s.Exe);
            string next = $"What started {s.Exe}", after = $"What {s.Exe} did next", host = s.F.Computer;
            if (wipe) { d.Add("wipe", 3, "The command deletes logs or backups"); d.Name(6, "A command cleared logs or backups", $"{host}. {Cut(s.Command, 90)}", "Administrators sometimes clear logs when setting up or testing a computer.", s.F, next, "Which account ran it"); }
            if (off) { d.Add("defoff", 3, "The command weakens Windows Defender"); d.Name(6, "A command weakened Windows Defender", $"{host}. {Cut(s.Command, 90)}", "Some software asks for Defender exclusions during installation.", s.F, next, "Whether Defender is on now"); }
            if (office) { d.Add("office", 3, $"{s.Parent} started {s.Exe}"); d.Name(5, $"{Friendly(s.Parent)} started {(hidden && ps ? "a hidden PowerShell" : Friendly(s.Exe))}", $"{host}. {Cut(s.Command, 90)}", "Some companies use Office macros or add-ins that run scripts.", s.F, "Which document was open, and where it came from", after); }
            if (server) { d.Add("server", 3, $"{s.Parent}, a web or database server, started {s.Exe}"); d.Name(5, $"A server program started {Friendly(s.Exe)}", $"{host}. {s.Parent} ran {Cut(s.Command, 80)}", "Some web applications run commands as part of their work.", s.F, $"Which request reached {s.Parent} at that time", after, "Whether new files appeared in the web folder"); }
            if (plain is not null) { d.Add("encoded", 2, "The command was encoded" + (plain.Length > 0 ? ". Decoded: " + Cut(plain) : "")); d.Name(4, $"Encoded {(ps ? "PowerShell" : Friendly(s.Exe))} command", $"{host}. {(plain.Length > 0 ? Cut(plain, 90) : "Open the event to read it.")}", "Some management and monitoring tools encode their commands.", s.F, next, after); }
            if (hidden) { d.Add("hidden", 1, "PowerShell was told to hide its window"); d.Name(2, "PowerShell ran with a hidden window", $"{host}. {Cut(s.Command, 90)}", "Many scheduled scripts hide their window so that it does not disturb the user.", s.F, next, after); }
            if (scripted) { d.Add("folder", 1, $"{s.Exe} ran from inside a Temp folder: {s.Path}"); d.Add("scripted", 1, $"It was started by {s.Parent}"); d.Name(3, $"{s.Exe} ran from inside a Temp folder", $"{host}. {s.Path}", "Installers often unpack themselves and run from here.", s.F, next, after, $"Whether the file is still on {host}"); }
            if (drop) { d.Add("folder", 2, $"{s.Exe} ran from {Folder(s.Path)}: {s.Path}"); d.Name(3, $"{s.Exe} ran from {Folder(s.Path)}", $"{host}. {s.Path}", "Installers and updaters often unpack themselves and run from here.", s.F, next, after, $"Whether the file is still on {host}"); }
        }

        foreach (var g in inside.Where(s => !signed.Contains(s.F.Computer + "|" + s.Exe)).GroupBy(s => s.F.Computer, StringComparer.OrdinalIgnoreCase))
        {
            var l = g.DistinctBy(s => s.Exe.ToLowerInvariant()).ToList(); var d = For(LeadKind.Program, g.Key, "inside temp"); foreach (var s in g) d.Event(s.F);
            d.Add("deep", 1, $"{N(l.Count, "program")} ran from inside a Temp folder: {Some(l.Select(s => s.Exe), 12)}");
            d.Name(1, l.Count == 1 ? $"{l[0].Exe} ran from inside a Temp folder" : $"{N(l.Count, "program")} ran from inside a Temp folder", $"{g.Key}. {Some(l.Select(s => s.Exe), 4)}.", "Installers often unpack themselves and run from here.", l[0].F, "Whether you know each program", "What started the ones you do not know");
        }

        // How often each computer ran each program, for "rare here" and "new here".
        var byHost = starts.GroupBy(s => s.F.Computer, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.ToList(), StringComparer.OrdinalIgnoreCase);
        Rare([.. starts.Select(s => (s.F, s.Exe))], "program", byHost.Count, (host, exe) => _drafts.Values.Where(d => d.Host.Equals(host, StringComparison.OrdinalIgnoreCase) && (d.Subject.StartsWith("file ", StringComparison.Ordinal) && d.Subject.EndsWith("\\" + exe, StringComparison.OrdinalIgnoreCase))), signed);
        Late(byHost, signed);
    }

    /// <summary>Things on only one or two computers. On their own they are a weaker lead, so they are listed together for each computer.</summary>
    void Rare(List<(Fact F, string Name)> all, string what, int hosts, Func<string, string, IEnumerable<Draft>> about, HashSet<string> known)
    {
        if (hosts < 3) return;
        var rare = all.GroupBy(x => x.Name, StringComparer.OrdinalIgnoreCase).Select(g => (Name: g.Key, On: g.GroupBy(x => x.F.Computer, StringComparer.OrdinalIgnoreCase).ToList())).Where(x => x.On.Count <= 2 && x.On.Count * 3 <= hosts).ToList();
        foreach (var (name, on) in rare) foreach (var h in on) foreach (var d in about(h.Key, name).ToList()) d.Add("rare", 1, $"Seen on only {on.Count} of the {hosts} computers that recorded {what}s");
        foreach (var g in rare.SelectMany(r => r.On.Select(o => (r.Name, Host: o.Key, F: o.First().F, Hosts: r.On.Count))).Where(x => !known.Contains(x.Host + "|" + x.Name)).GroupBy(x => x.Host, StringComparer.OrdinalIgnoreCase))
        {
            var l = g.OrderBy(x => x.F.Ticks).ToList(); var d = For(LeadKind.Unusual, g.Key, "rare " + what); foreach (var x in l) d.Event(x.F);
            d.Add("rare", 1, $"{N(l.Count, what)} seen on no more than 2 of {hosts} computers: {Some(l.Select(x => x.Name), 12)}");
            d.Name(1, l.Count == 1 ? $"{l[0].Name}: a {what} found only here" : $"{N(l.Count, what)} rarely seen elsewhere", $"{g.Key}. {Some(l.Select(x => x.Name), 4)}.", "Computers with a special job have software that others do not.", l[0].F, $"Whether you know each {what}", "What started the ones you do not know");
        }
    }

    /// <summary>Programs that appear for the first time after a long normal period.</summary>
    void Late(Dictionary<string, List<Start>> byHost, HashSet<string> known)
    {
        foreach (var (host, l) in byHost)
        {
            long start = l[0].F.Ticks!.Value, period = l[^1].F.Ticks!.Value - start;
            if (l.Count < 300 || period < 3 * TimeSpan.TicksPerDay) continue;
            var fresh = l.GroupBy(s => s.Exe, StringComparer.OrdinalIgnoreCase).Select(g => g.First()).Where(s => s.F.Ticks!.Value - start > period * 0.8).ToList();
            foreach (var s in fresh) foreach (var d in _drafts.Values.Where(d => d.Host.Equals(host, StringComparison.OrdinalIgnoreCase) && d.Subject.Equals("file " + s.Path, StringComparison.OrdinalIgnoreCase))) d.Add("late", 1, $"First seen here after {Span(s.F.Ticks!.Value - start)} without it");
            fresh = [.. fresh.Where(s => !known.Contains(host + "|" + s.Exe))];
            if (fresh.Count == 0) continue;
            var x = For(LeadKind.Unusual, host, "late programs"); foreach (var s in fresh) x.Event(s.F);
            x.Add("late", 1, $"{N(fresh.Count, "program")} first seen in the last fifth of a {Span(period)} log: {Some(fresh.Select(s => s.Exe), 12)}");
            x.Name(1, $"{N(fresh.Count, "program")} first seen late", $"{host}. {Some(fresh.Select(s => s.Exe), 4)}.", "Updates and newly installed software also appear this way.", fresh[0].F, "Whether you know each program", "What started the ones you do not know");
        }
    }

    // ---- services, tasks, startup entries ----

    static readonly Regex ExeIn = new(@"^\s*""(?<q>[^""]+)""|^\s*(?<p>[^""]*?\.(exe|sys|dll|bat|cmd|ps1|vbs|js|hta|scr|com))(\s|$|,)|^\s*(?<w>\S+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100));
    static readonly Regex TaskCommand = new(@"<Command>\s*(?<c>[^<]+?)\s*</Command>(\s*<Arguments>\s*(?<a>[^<]*?)\s*</Arguments>)?", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(200));
    static readonly Regex RunKey = new(@"\\currentversion\\(run|runonce|runservices|policies\\explorer\\run)\\[^\\]*$|\\currentversion\\winlogon\\(shell|userinit)$|\\image file execution options\\[^\\]+\\debugger$", Safe);
    static readonly Regex ServicePath = new(@"\\services\\[^\\]+\\imagepath$", Safe);
    static readonly Regex RemoteTool = new(@"psexe|paexec|csexec|remcom|winexe", Safe);

    static string Clean(string p)
    {
        p = p.Trim().Trim('"').Replace('/', '\\');
        if (p.StartsWith(@"\??\", StringComparison.Ordinal) || p.StartsWith(@"\\?\", StringComparison.Ordinal)) p = p[4..];
        foreach (var (v, r) in new[] { ("%systemroot%", @"C:\Windows"), ("%windir%", @"C:\Windows"), (@"\systemroot", @"C:\Windows"), ("%comspec%", @"C:\Windows\System32\cmd.exe"), ("%systemdrive%", "C:"), ("%programdata%", @"C:\ProgramData"), ("%temp%", @"C:\Temp"), ("%public%", @"C:\Users\Public") })
            if (p.StartsWith(v, StringComparison.OrdinalIgnoreCase)) return r + p[v.Length..];
        return p.StartsWith("system32\\", StringComparison.OrdinalIgnoreCase) ? @"C:\Windows\" + p : p;
    }
    static string Program(string command)
    {
        if (command.Length > 4000) command = command[..4000];
        try { var m = ExeIn.Match(command); return Clean(m.Groups["q"].Success ? m.Groups["q"].Value : m.Groups["p"].Success ? m.Groups["p"].Value : m.Groups["w"].Value); } catch (RegexMatchTimeoutException) { return ""; }
    }

    void Persistence(IReadOnlyList<ComputerType> types)
    {
        var plain = new List<(Fact F, string Kind, string Name)>(); var services = new List<(Fact F, string Name)>(); var tasks = new List<(Fact F, string Name)>();

        // kind: "service", "scheduled task" or "startup entry"
        void Item(Fact f, string kind, string name, string command, int rank)
        {
            string path = Program(command), exe = File(path); bool shell = Shells.Contains(exe) || exe.Equals("cmd", StringComparison.OrdinalIgnoreCase) || exe.Equals("powershell", StringComparison.OrdinalIgnoreCase);
            string? decoded = command.Length > 20 && CommandDecoder.IsEncoded(command) ? CommandDecoder.Decode(command)[^1] : null; bool drop = DropFolder.IsMatch(path) || TempInside.IsMatch(path);
            bool share = path.StartsWith(@"\\", StringComparison.Ordinal) || command.Contains(@"\\127.0.0.1\", StringComparison.OrdinalIgnoreCase), tool = kind == "service" && (RemoteTool.IsMatch(path) || RemoteTool.IsMatch(name)), hidden = kind == "startup entry" && name.Trim().Length == 0; if (hidden) name = "without a name";
            bool script = shell && (kind == "service" || decoded is not null || Hidden.IsMatch(command) || DropPath(command) || command.Contains("http", StringComparison.OrdinalIgnoreCase));
            if (!drop && !share && !script && !tool && !hidden && decoded is null) { if (f.Id != 13 || kind != "service") plain.Add((f, kind, name)); return; }
            // A program file in an unusual place ties its service, task and startup entry together.
            var d = For(LeadKind.Persistence, f.Computer, drop && !shell ? "file " + path : $"{kind} {Numbers.Replace(name, "#")}"); d.Kind = LeadKind.Persistence; d.Event(f);
            string shown = kind == "service" ? $"service {name}" : kind == "scheduled task" ? $"scheduled task {name}" : $"startup entry {name}", place = drop ? Folder(path) : "";
            d.Add(kind, 1, $"The new {shown} runs " + (command.Length > 0 ? Cut(command) : "a command that the log does not show"));
            if (drop) d.Add("folder", 2, $"Its program is in {place}: {path}");
            if (script) d.Add("script", 3, $"It starts {Friendly(exe)} and not a normal program");
            if (decoded is not null) d.Add("encoded", 2, $"The command was encoded. Decoded: {Cut(decoded)}");
            if (share) d.Add("share", 2, "Its program is on a network share");
            if (tool) d.Add("tool", 2, "The name matches a tool that runs commands on other computers, such as PsExec");
            if (hidden) d.Add("hidden name", 2, "It has no visible name, which hides it from normal tools");
            if (_firstRun.TryGetValue(f.Computer + "|" + path, out var run) && drop) { d.Event(run.F); d.TraceFrom = run.F.Key; long gap = f.Ticks is long t ? t - run.F.Ticks!.Value : 0; if (gap > TimeSpan.TicksPerSecond) d.Add("ran", 0, $"That program first ran {Span(gap)} earlier"); }
            d.Name(rank, $"New {shown} " + (script ? $"runs {Friendly(exe)}" : drop ? $"runs from {place}" : share ? "runs from a network share" : tool ? "belongs to a remote control tool" : ""), $"{f.Computer}. {Cut(command.Length > 0 ? command : name, 90)}",
                kind == "service" ? "Some installers and remote support tools create a short-lived service." : kind == "scheduled task" ? "Updaters and administrators create tasks like this." : "Some programs start themselves this way from a user's folder.", f,
                exe.Length > 0 && !shell ? $"What started {exe}" : $"Who created the {kind}", drop ? $"Whether the file is still on {f.Computer}" : "What it did when it ran", $"Whether the {kind} is still there");
        }

        foreach (var f in store.Facts([Scm, EventCatalog.Security], [7045, 4697], ["ServiceName", "ImagePath", "ServiceFileName"], _cancel).DistinctBy(f => (f.Computer.ToLowerInvariant(), f.Values[0], (f.Ticks ?? 0) / (5 * TimeSpan.TicksPerSecond))))
        { services.Add((f, f.Values[0])); Item(f, "service", f.Values[0], f.Id == 7045 ? f.Values[1] : f.Values[2], 9); }
        foreach (var f in store.Facts(Sec, [4698, 4702], ["TaskName", "TaskContent", "TaskContentNew"], _cancel))
        {
            string xml = f.Values[1].Length > 0 ? f.Values[1] : f.Values[2], cmd = ""; if (xml.Contains("&lt;", StringComparison.Ordinal)) xml = System.Net.WebUtility.HtmlDecode(xml);
            try { if (TaskCommand.Match(xml.Length > 100_000 ? xml[..100_000] : xml) is { Success: true } m) cmd = System.Net.WebUtility.HtmlDecode((m.Groups["c"].Value.Contains(' ') && !m.Groups["c"].Value.StartsWith('"') ? $"\"{m.Groups["c"].Value}\"" : m.Groups["c"].Value) + " " + m.Groups["a"].Value).Trim(); } catch (RegexMatchTimeoutException) { }
            if (f.Id == 4698) tasks.Add((f, f.Values[0]));
            Item(f, "scheduled task", f.Values[0].TrimStart('\\'), cmd, 8);
        }
        foreach (var f in store.Facts(Sys, [13], ["TargetObject", "Details"], _cancel)) if (RunKey.IsMatch(f.Values[0])) Item(f, "startup entry", File(f.Values[0]), f.Values[1], 7); else if (ServicePath.IsMatch(f.Values[0])) Item(f, "service", File(f.Values[0][..f.Values[0].LastIndexOf('\\')]), f.Values[1], 9);
        foreach (var f in store.Facts(Sys, [11], ["TargetFilename"], _cancel)) if (f.Values[0].Contains(@"\Start Menu\Programs\Startup\", StringComparison.OrdinalIgnoreCase) && !f.Values[0].EndsWith("desktop.ini", StringComparison.OrdinalIgnoreCase))
        {
            string file = File(f.Values[0]); if (!Regex.IsMatch(file, @"\.(exe|scr|com|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|dll)$", Safe)) { plain.Add((f, "startup entry", file)); continue; }
            var d = For(LeadKind.Persistence, f.Computer, "startup folder " + file); d.Event(f); d.Add("startup", 2, $"A program or script was put in the Startup folder: {f.Values[0]}");
            d.Name(7, $"{file} was put in the Startup folder", $"{f.Computer}. It runs at the next logon.", "Some programs place themselves here, though most use a shortcut.", f, $"What created {file}", $"Whether the file is still on {f.Computer}", "Whether it has run");
        }

        // Ordinary-looking ones are listed together, so that they can be read quickly.
        foreach (var g in plain.Where(p => !(p.Kind == "scheduled task" && (p.F.Id == 4702 || p.Name.StartsWith("Microsoft\\", StringComparison.OrdinalIgnoreCase)))).GroupBy(p => (Host: p.F.Computer.ToLowerInvariant(), p.Kind)))
        {
            var l = g.DistinctBy(p => Numbers.Replace(p.Name, "#").ToLowerInvariant()).ToList(); var d = For(LeadKind.Persistence, l[0].F.Computer, "ordinary " + g.Key.Kind); foreach (var p in g) d.Event(p.F);
            d.Add("new", 1, $"{N(l.Count, "new " + g.Key.Kind, g.Key.Kind == "startup entry" ? "new startup entries" : null)}: {Some(l.Select(p => p.Name), 12)}");
            d.Name(1, l.Count == 1 ? $"New {g.Key.Kind} {l[0].Name}" : $"{l.Count:N0} new {(g.Key.Kind == "startup entry" ? "startup entries" : g.Key.Kind + "s")}", $"{l[0].F.Computer}. {Some(l.Select(p => p.Name), 4)}.", "Updates and new software add these all the time.", l[0].F, $"Whether you know each {g.Key.Kind}", "What was installed at that time");
        }
        IEnumerable<Draft> About(string host, string name) => _drafts.Values.Where(d => d.Host.Equals(host, StringComparison.OrdinalIgnoreCase) && d.Kind == LeadKind.Persistence && d.TitleRank >= 8 && d.Title.Contains(" " + name.TrimStart('\\') + " ", StringComparison.OrdinalIgnoreCase));
        var system = types.Where(t => t.Provider.Equals(Scm, StringComparison.OrdinalIgnoreCase)).Select(t => t.Computer).Distinct(StringComparer.OrdinalIgnoreCase).Count();
        Mark("services", services, system, About); Mark("new tasks", tasks, tasks.Select(t => t.F.Computer).Distinct(StringComparer.OrdinalIgnoreCase).Count(), About);

        static void Mark(string what, List<(Fact F, string Name)> all, int hosts, Func<string, string, IEnumerable<Draft>> about)
        {
            if (hosts < 3) return;
            foreach (var g in all.GroupBy(x => x.Name, StringComparer.OrdinalIgnoreCase)) { var on = g.Select(x => x.F.Computer).Distinct(StringComparer.OrdinalIgnoreCase).ToList(); if (on.Count <= 2 && on.Count * 3 <= hosts) foreach (var h in on) foreach (var d in about(h, g.Key).ToList()) d.Add("rare", 1, $"Seen on only {on.Count} of the {hosts} computers that recorded {what}"); }
        }
    }

    static bool DropPath(string command) => TempInside.IsMatch(command) || command.Contains(@"\users\public\", StringComparison.OrdinalIgnoreCase) || command.Contains(@"\downloads\", StringComparison.OrdinalIgnoreCase) || command.Contains("%temp%", StringComparison.OrdinalIgnoreCase);

    // ---- accounts ----

    void Accounts()
    {
        var made = store.Facts(Sec, [4720], ["TargetUserName", "TargetDomainName", "TargetSid", "SubjectUserName", "SubjectDomainName"], _cancel).Where(f => !BuiltIn.IsMatch(f.Values[2])).ToList(); var bySid = new Dictionary<string, Fact>(StringComparer.OrdinalIgnoreCase);
        foreach (var f in made)
        {
            if (f.Values[2].Length > 0) bySid[f.Values[2]] = f;
            string who = Account(f.Values[1], f.Values[0]), by = Account(f.Values[4], f.Values[3]); var d = For(LeadKind.Account, f.Computer, "account " + (f.Values[2].Length > 0 ? f.Values[2] : f.Values[0])); d.Event(f);
            d.Add("created", 2, $"The account {who} was created" + (by.Length > 1 ? $" by {by}" : ""));
            if (f.Values[0].EndsWith('$')) d.Add("fake", 1, "Its name ends in $, like a computer's account, which hides it from some lists");
            d.Name(5, $"New account {who}", $"{f.Computer}. Created{(by.Length > 1 ? " by " + by : "")}.", by.EndsWith('$') ? "Windows Setup does this when a computer is first installed." : "IT staff and some installers create accounts.", f, "Whether this account was asked for", $"What {(by.Length > 1 ? by : "the creator")} did around that time", "Whether the account has been used");
        }
        foreach (var f in store.Facts(Sec, [4728, 4732, 4756], ["TargetUserName", "TargetSid", "MemberSid", "MemberName", "SubjectUserName", "SubjectDomainName"], _cancel))
        {
            string sid = f.Values[1]; bool admin = sid is "S-1-5-32-544" or "S-1-5-32-548" or "S-1-5-32-551" || Regex.IsMatch(sid, "-(512|518|519|520)$") || (sid.Length == 0 && f.Values[0].Contains("admin", StringComparison.OrdinalIgnoreCase)); if (!admin) continue;
            string member = bySid.TryGetValue(f.Values[2], out var born) ? Account(born.Values[1], born.Values[0]) : f.Values[3].Length > 1 ? MemberName(f.Values[3]) : SidName(f.Values[2]), by = Account(f.Values[5], f.Values[4]); var d = For(LeadKind.Account, f.Computer, "account " + f.Values[2]); d.Event(f);
            d.Add("admin", 2, $"{member} was added to {f.Values[0]}" + (by.Length > 1 ? $" by {by}" : "")); if (born?.Ticks is long a && f.Ticks is long b && b >= a) d.Add("quick", 1, $"That was {Span(b - a)} after the account was created");
            d.Name(born is null ? 6 : 7, born is null ? $"{member} was added to {f.Values[0]}" : $"New account {member} was made an administrator", $"{f.Computer}. Group {f.Values[0]}{(by.Length > 1 ? ", changed by " + by : "")}.", by.EndsWith('$') ? "Windows Setup does this when a computer is first installed." : "IT staff give people administrator rights as part of their work.", f, "Whether this change was asked for", $"What {(by.Length > 1 ? by : "the person who did it")} did around that time", $"What {member} did afterwards");
        }
    }
    /// <summary>Accounts that Windows itself makes on every computer.</summary>
    static readonly Regex BuiltIn = new("^S-1-5-21-.*-50[0-4]$", Safe);
    static string SidName(string sid) => sid switch { "S-1-5-20" => "NETWORK SERVICE", "S-1-5-19" => "LOCAL SERVICE", "S-1-5-18" => "SYSTEM", "S-1-1-0" => "Everyone", "S-1-5-11" => "Authenticated Users", "S-1-5-7" => "Anonymous", _ => sid.StartsWith("S-1-5-21-", StringComparison.Ordinal) && sid.EndsWith("-501", StringComparison.Ordinal) ? "The Guest account" : sid.StartsWith("S-1-5-21-", StringComparison.Ordinal) && sid.EndsWith("-513", StringComparison.Ordinal) ? "Domain Users" : $"The account {sid}" };
    static string MemberName(string dn) => dn.StartsWith("CN=", StringComparison.OrdinalIgnoreCase) ? dn[3..].Split(',')[0] : dn;

    // ---- covering tracks ----

    void Tracks()
    {
        foreach (var f in store.Facts([Eventlog], [1102, 104], ["SubjectUserName", "SubjectDomainName", "Channel"], _cancel))
        {
            string log = f.Id == 1102 ? "Security" : f.Values[2].Length > 0 ? f.Values[2] : "event", by = Account(f.Values[1], f.Values[0]); var d = For(LeadKind.Tracks, f.Computer, "cleared"); d.Event(f);
            d.Add("cleared " + log, f.Id == 1102 || log is "System" or "Application" || log.Contains("Sysmon") || log.Contains("PowerShell") ? 2 : 1, log == "event" ? "An event log was cleared" : $"The {log} log was cleared" + (by.Length > 1 ? $" by {by}" : "")); d.Name(f.Id == 1102 ? 6 : 5, log == "event" ? "An event log was cleared" : $"The {log} log was cleared", $"{f.Computer}{(by.Length > 1 ? ", by " + by : "")}.", "Administrators clear logs when setting up or testing a computer.", f, "What happened just before", $"What {(by.Length > 1 ? by : "the account that did it")} did around that time", "Whether copies of the log exist elsewhere");
        }
        foreach (var f in store.Facts([Defender], [5001, 5010, 5012, 5007, 1116, 1117, 1006, 1015], ["New Value", "Threat Name", "Path"], _cancel))
        {
            if (f.Id is 1116 or 1117 or 1006 or 1015)
            {
                string threat = f.Values[1].Length > 0 ? f.Values[1] : "a threat"; var d = For(LeadKind.Tracks, f.Computer, "defender found"); d.Event(f); d.Kind = LeadKind.Program;
                d.Add("found " + threat, d.Signs.Count == 0 ? 3 : 0, threat + (f.Values[2].Length > 0 ? ": " + Cut(f.Values[2]) : "")); d.Name(6, $"Defender reported {threat}", $"{f.Computer}. {Cut(f.Values[2], 90)}", "Defender sometimes flags harmless tools, or files used for testing.", f, "Whether Defender removed it", "What created the file");
                continue;
            }
            bool exclusion = f.Id == 5007 && f.Values[0].Contains(@"\Exclusions\", StringComparison.OrdinalIgnoreCase); if (f.Id == 5007 && !exclusion) continue;
            var x = For(LeadKind.Tracks, f.Computer, exclusion ? "exclusion" : "defender off"); x.Event(f);
            if (exclusion) { x.Add("exclusion", 2, $"Defender was told to ignore {Cut(f.Values[0][(f.Values[0].IndexOf(@"\Exclusions\", StringComparison.OrdinalIgnoreCase) + 12)..])}"); x.Name(5, "Defender was told to ignore something", $"{f.Computer}. {Cut(f.Values[0], 90)}", "Some software asks for this during installation.", f, "Who added it", "What is in that place"); }
            else { x.Add("off", 2, f.Id == 5001 ? "Defender's real-time protection was turned off" : "Part of Defender was turned off"); x.Name(5, "Windows Defender was turned off", $"{f.Computer}.", "Installing another antivirus product turns Defender off.", f, "Whether another antivirus was installed", "What happened just after", "Whether Defender is on now"); }
        }
    }

    // ---- Hayabusa ----

    /// <summary>Folds rule matches into the list: onto a lead about the same event, or else one lead for each rule and computer.</summary>
    void Known()
    {
        var hits = store.Alerts(_cancel).Where(a => a.Level > AlertLevel.Informational).ToList(); if (hits.Count == 0) return;
        var owner = new Dictionary<long, Draft>(); foreach (var d in _drafts.Values.Where(d => d.TitleRank > 1)) foreach (long k in d.Events.Keys) owner.TryAdd(k, d); // lists of ordinary things do not own their events
        var total = hits.CountBy(h => (h.Computer, h.Title)).ToDictionary(x => x.Key, x => x.Value);
        static void Rule(Draft d, AlertHit h) { if (!d.Rules.TryGetValue((h.Title, h.Level, h.Author), out var l)) d.Rules[(h.Title, h.Level, h.Author)] = l = []; l.Add(h.Key); }
        foreach (var g in hits.GroupBy(h => h.Key))
        {
            _cancel.ThrowIfCancellationRequested();
            if (owner.TryGetValue(g.Key, out var d)) { foreach (var h in g) Rule(d, h); continue; }
            // Several rules can match one event. The most serious names the lead, and between equals the rarest says most.
            var first = g.OrderByDescending(h => h.Level).ThenBy(h => total[(h.Computer, h.Title)]).ThenBy(h => h.Title, StringComparer.Ordinal).First(); bool low = first.Level == AlertLevel.Low;
            d = For(LeadKind.Known, first.Computer, low ? "low rules" : "rule " + first.Title); d.Own = false; d.Events.TryAdd(g.Key, first.Ticks ?? 0); if (first.Computer.Length > 0) d.Hosts.Add(first.Computer); foreach (var h in g) Rule(d, h);
            if (d.Title.Length > 0) continue;
            d.Title = low ? "Low-level rule matches" : first.Title; d.Main = first.Key; d.MainTicks = first.Ticks; d.TitleRank = 1; d.Add(low ? "low" : "rule", first.Level switch { AlertLevel.Critical => 3, AlertLevel.High => 2, _ => 1 }, "");
            d.Innocent = low ? "Most low-level matches are normal activity. They are most useful when something else already points at the same computer." : "Rules also match normal administration, installers and security tools. Read the event before you decide.";
            d.Next.AddRange(low ? ["Whether any of these fit what you already found"] : [$"Whether this was expected on {(first.Computer.Length > 0 ? first.Computer : "this computer")}", "What led to it, using Trace"]);
        }
        foreach (var d in _drafts.Values.Where(d => !d.Own))
        {
            string code = d.Signs.Keys.First(); d.Signs[code] = d.Signs[code] with { Text = $"{N(d.Events.Count, "event")} matched {(d.Rules.Count == 1 ? "a Hayabusa rule" : $"{d.Rules.Count:N0} Hayabusa rules")}" };
            if (d.Subject == "low rules") d.Summary = $"{d.Host}. {N(d.Events.Count, "event")}, {N(d.Rules.Count, "rule")}."; else try { d.Summary = $"{d.Host}. {Cut(Describe.Event(store.Load(d.Main)))}"; } catch (KeyNotFoundException) { d.Summary = d.Host; }
        }
    }

    // ---- what could not be checked ----

    void Gaps(IReadOnlyList<ComputerType> types)
    {
        // PC1 and PC1.corp.local count as one computer here when no other domain has a PC1.
        var named = types.Select(t => t.Computer).Where(c => c.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        string One(string c) { var same = named.Where(n => n.Contains('.') && n.Split('.')[0].Equals(c, StringComparison.OrdinalIgnoreCase)).ToList(); return !c.Contains('.') && same.Count == 1 ? same[0] : c; }
        var hosts = types.Where(t => t.Computer.Length > 0).GroupBy(t => One(t.Computer), StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.ToList(), StringComparer.OrdinalIgnoreCase);
        void Gap(string text, Func<List<ComputerType>, bool> has) { var l = hosts.Where(h => !has(h.Value)).Select(h => h.Key).Order(StringComparer.OrdinalIgnoreCase).ToList(); if (l.Count > 0) _notes.Add($"{text}: not recorded on {(l.Count == hosts.Count && l.Count > 3 ? $"any of the {l.Count} computers" : Some(l, 4))}."); }
        static bool Has(List<ComputerType> l, string p, params int[] ids) => l.Any(t => t.Provider.Equals(p, StringComparison.OrdinalIgnoreCase) && (ids.Length == 0 || ids.Contains(t.Id)));
        Gap("Logons", l => Has(l, EventCatalog.Security, 4624, 4625));
        Gap("Programs that ran", l => Has(l, EventCatalog.Security, 4688) || Has(l, EventCatalog.Sysmon, 1));
        Gap("New services", l => Has(l, Scm) || Has(l, EventCatalog.Security, 4697));
        Gap("New scheduled tasks", l => Has(l, EventCatalog.Security, 4698, 4702));
        Gap("Startup entries in the registry", l => Has(l, EventCatalog.Sysmon, 13));
        Gap("Password theft from memory", l => Has(l, EventCatalog.Sysmon, 10));
        Gap("Files copied over the network", l => Has(l, EventCatalog.Security, 5145));
        Gap("Windows Defender", l => Has(l, Defender));
        if (hosts.Count < 3) _notes.Add($"What is rare: these logs come from {N(hosts.Count, "computer")}. EvTrace needs at least 3 to compare them.");
    }
}
