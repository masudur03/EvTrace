using System.Globalization;

namespace EvTrace.Core;

public enum PivotKind { ProcessGuid, LogonGuid, LogonId, ProcessId, FileHash, UserSid, UserName, IpAddress, FilePath, RegistryPath, HostActivity }

/// <summary>How much a shared identifier says about a relationship. None of these is proof of malicious activity.</summary>
public enum LinkStrength
{
    /// <summary>The identifier is designed to be unique (Sysmon process GUID, Kerberos logon GUID).</summary>
    Strong,
    /// <summary>Unique only inside a scope that EvTrace could establish from other events.</summary>
    Scoped,
    /// <summary>A shared value that unrelated activity can also have. A lead, not a relationship.</summary>
    Candidate
}

public sealed record Pivot(PivotKind Kind, string Field, string Value, LinkStrength Strength, string Meaning)
{
    public string Label => $"{Field} = {(Value.Length > 70 ? Value[..70] + "..." : Value)}";
}

public sealed record CorrelatedEvent(EventRow Row, LinkStrength Strength, string MatchedFields, string Explanation, int Copies)
{
    public string StrengthText => Strength.ToString();
    public string CopiesText => Copies > 1 ? $"{Copies} copies" : "";
}

public sealed record CorrelationResult(Pivot Pivot, LinkStrength Strength, string Scope, IReadOnlyList<CorrelatedEvent> Events, IReadOnlyList<string> Notes, bool Truncated);

/// <summary>Finds events that share an identifier with a chosen event, across all indexed evidence.</summary>
public sealed class CorrelationEngine(IEventStore store)
{
    public const int MaxResults = 500;

    static readonly string[] GuidRoles = ["ProcessGuid", "ParentProcessGuid", "SourceProcessGuid", "TargetProcessGuid"];
    static readonly string[] LogonGuidRoles = ["LogonGuid", "TargetLogonGuid"];
    static readonly string[] LogonIdRoles = ["TargetLogonId", "SubjectLogonId", "LogonId", "TargetLinkedLogonId", "ParentLogonId"];
    static readonly string[] PidRoles = ["ProcessId", "ParentProcessId", "SourceProcessId", "TargetProcessId", "NewProcessId", "CallerProcessId", "ClientProcessId"];
    static readonly string[] SidRoles = ["SubjectUserSid", "TargetUserSid", "TargetSid", "MemberSid", "UserSid", "System/Security/@UserID"];
    static readonly string[] UserRoles = ["TargetUserName", "SubjectUserName", "User", "SourceUser", "TargetUser", "ParentUser", "AccountName", "SamAccountName"];
    static readonly string[] IpRoles = ["IpAddress", "SourceIp", "DestinationIp", "SourceAddress", "DestAddress", "ClientAddress"];
    static readonly string[] HashRoles = ["Hashes/SHA256", "Hashes/SHA1", "Hashes/MD5", "Hashes/IMPHASH", "Hash/SHA256", "Hash/SHA1", "Hash/MD5", "Hash/IMPHASH"];
    static readonly string[] PathRoles = ["Image", "ParentImage", "SourceImage", "TargetImage", "TargetFilename", "ImageLoaded", "NewProcessName", "ParentProcessName", "ProcessName", "ImagePath", "ServiceFileName", "SourceFilename"];
    static readonly string[] RegistryRoles = ["TargetObject", "NewName"];

    static bool In(string[] roles, string name) => roles.Contains(name, StringComparer.OrdinalIgnoreCase);
    static bool IsSecurityOrSysmon(string p) => p.Equals(EventCatalog.Security, StringComparison.OrdinalIgnoreCase) || p.Equals(EventCatalog.Sysmon, StringComparison.OrdinalIgnoreCase);

    /// <summary>Identifiers in this event that can be followed. Placeholder and built-in values are left out.</summary>
    public static IReadOnlyList<Pivot> Pivots(EventDetail ev)
    {
        var list = new List<Pivot>();
        foreach (var f in ev.Fields)
            if (PivotFor(ev, f) is { } p && !list.Contains(p)) list.Add(p);
        if (ev.Row.Ticks is not null && ev.Row.Computer.Length > 0)
            list.Add(new(PivotKind.HostActivity, "System/Computer", ev.Row.Computer, LinkStrength.Candidate, "Everything recorded on this host within 5 minutes"));
        return [.. list.OrderBy(p => p.Kind)];
    }

    public static Pivot? PivotFor(EventDetail ev, EventField f)
    {
        string v = f.Value.Trim();
        if (v.Length == 0 || v == "-") return null;
        bool sysmon = ev.Row.Provider.Equals(EventCatalog.Sysmon, StringComparison.OrdinalIgnoreCase);
        if (In(GuidRoles, f.Name)) return sysmon && ParseGuid(v) is not null ? new(PivotKind.ProcessGuid, f.Name, v, LinkStrength.Strong, "Sysmon's unique id for one process on one host") : null;
        if (In(LogonGuidRoles, f.Name)) return ParseGuid(v) is not null
            ? sysmon ? new(PivotKind.LogonGuid, f.Name, v, LinkStrength.Strong, "Sysmon's unique id for one logon session") : new(PivotKind.LogonGuid, f.Name, v, LinkStrength.Strong, "Kerberos logon id; can link a logon to its domain controller record") : null;
        if (In(LogonIdRoles, f.Name)) return IsSecurityOrSysmon(ev.Row.Provider) && ParseNumber(v) is ulong id && !IsBuiltInLogon(id)
            ? new(PivotKind.LogonId, f.Name, v, LinkStrength.Scoped, "Logon session id; unique on one host until it restarts") : null;
        if (In(PidRoles, f.Name)) return ParseNumber(v) is > 4 ? new(PivotKind.ProcessId, f.Name, v, LinkStrength.Candidate, "Windows reuses process ids, so this is only a lead") : null;
        if (In(HashRoles, f.Name)) return v.Trim('0').Length > 0
            ? new(PivotKind.FileHash, f.Name, v, LinkStrength.Candidate, f.Name.EndsWith("IMPHASH", StringComparison.OrdinalIgnoreCase) ? "Same import table; unrelated files can share it" : "Same file content, not the same activity") : null;
        if (In(SidRoles, f.Name)) return v.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase) && v is not ("S-1-0-0" or "S-1-5-18" or "S-1-5-19" or "S-1-5-20" or "S-1-5-7")
            ? new(PivotKind.UserSid, f.Name, v, LinkStrength.Candidate, "Same account, possibly different sessions") : null;
        if (In(UserRoles, f.Name)) return IsServiceName(v) ? null : new(PivotKind.UserName, f.Name, v, LinkStrength.Candidate, "Same account name; different domains or hosts can reuse it");
        if (In(IpRoles, f.Name)) return NormalizeIp(v) is null ? null : new(PivotKind.IpAddress, f.Name, v, LinkStrength.Candidate, "Same address; NAT and DHCP let many machines share it");
        if (In(PathRoles, f.Name)) return new(PivotKind.FilePath, f.Name, v, LinkStrength.Candidate, "Same path; the file behind it can differ");
        if (In(RegistryRoles, f.Name)) return new(PivotKind.RegistryPath, f.Name, v, LinkStrength.Candidate, "Same registry path");
        return null;
    }

    /// <summary>The search behind "Show everything about this". Null when the value is a placeholder or not an identifier.</summary>
    public static Clue? ClueFor(EventDetail ev, EventField f)
    {
        if (f.Name.Equals("System/Computer", StringComparison.OrdinalIgnoreCase)) return f.Value.Length > 0 ? new(f.Value, ["System/Computer", "WorkstationName", "SourceHostname", "DestinationHostname", "TargetServerName"], [f.Value]) : null;
        if (PivotFor(ev, f) is not { } p) return null;
        return p.Kind switch
        {
            PivotKind.UserName => new(p.Value, UserRoles, UserSpellings(ev, p)),
            PivotKind.UserSid => new(p.Value, SidRoles, [p.Value]),
            PivotKind.IpAddress => new(NormalizeIp(p.Value) ?? p.Value, IpRoles, IpSpellings(p.Value)),
            PivotKind.FileHash => new(p.Value, HashRoles, [p.Value]),
            // A copied program keeps its name but not its folder, so files are followed by name.
            PivotKind.FilePath => new(FileName(p.Value), [], [FileName(p.Value)]),
            PivotKind.RegistryPath => new(p.Value, RegistryRoles, [p.Value]),
            _ => null
        };
    }
    static string FileName(string path) { var m = System.Text.RegularExpressions.Regex.Match(path.Length > 2000 ? path[..2000] : path, @"[^\s""\\/]+\.[A-Za-z0-9]{2,5}", System.Text.RegularExpressions.RegexOptions.NonBacktracking); var t = path.Trim('"'); var n = t[(t.LastIndexOfAny(['\\', '/']) + 1)..]; return n.Contains(' ') && m.Success ? m.Value : n; }

    /// <summary>The same search, starting from an item listed on the Findings page.</summary>
    public static Clue ClueFor(Affected a) => a.Kind switch
    {
        "Accounts" => new(a.Value, UserRoles, [.. new[] { a.Value, a.Value[(a.Value.LastIndexOf('\\') + 1)..] }.Distinct()]),
        "Computers" => new(a.Value, ["System/Computer", "WorkstationName", "SourceHostname", "DestinationHostname", "TargetServerName"], [a.Value]),
        "Addresses" => new(a.Value, [.. IpRoles, "DestinationHostname", "QueryName"], IpSpellings(a.Value)),
        "Files" => new(FileName(a.Value), [], [FileName(a.Value)]),
        _ => new(a.Value, [], [a.Value])
    };

    /// <summary>The users, addresses, computer and programs in one event that can be followed.</summary>
    public static IReadOnlyList<Clue> Clues(EventDetail ev)
    {
        var list = new List<Clue>();
        foreach (var f in ev.Fields) if (ClueFor(ev, f) is { } c && !f.Name.Contains("Hash", StringComparison.Ordinal) && !list.Exists(x => x.Label.Equals(c.Label, StringComparison.OrdinalIgnoreCase))) list.Add(c);
        return list;
    }

    public CorrelationResult Correlate(EventDetail seed, Pivot pivot, CancellationToken cancel = default)
    {
        var notes = new List<string>();
        string host = seed.Row.Computer;
        var strength = pivot.Strength;
        IdentifierQuery q; string scope;
        switch (pivot.Kind)
        {
            case PivotKind.ProcessGuid:
                if (host.Length == 0) return Empty(pivot, "The event has no computer name, so a process GUID cannot be scoped to a host.");
                q = new(GuidRoles, GuidSpellings(pivot.Value)) { Computer = host, Providers = [EventCatalog.Sysmon] };
                scope = $"Sysmon events on {host}";
                break;
            case PivotKind.LogonGuid:
                q = new(LogonGuidRoles, GuidSpellings(pivot.Value));
                // Sysmon builds its own logon GUIDs; they are not the Kerberos GUIDs in the Security log.
                bool sysmon = seed.Row.Provider.Equals(EventCatalog.Sysmon, StringComparison.OrdinalIgnoreCase);
                q = q with { Providers = [seed.Row.Provider], Computer = sysmon ? host : "" };
                scope = sysmon ? $"Sysmon events on {host}" : "Security events on all hosts";
                break;
            case PivotKind.LogonId:
                if (host.Length == 0 || seed.Row.Ticks is null) return Empty(pivot, "A logon id needs a computer name and a timestamp to be scoped.");
                (q, scope, strength) = ScopeLogon(seed, pivot, notes, cancel);
                break;
            case PivotKind.ProcessId:
                if (host.Length == 0 || seed.Row.Ticks is null) return Empty(pivot, "A process id needs a computer name and a timestamp to be scoped.");
                (q, scope) = ScopePid(seed, pivot, notes, cancel);
                break;
            case PivotKind.HostActivity:
                if (seed.Row.Ticks is not long at) return Empty(pivot, "The event has no timestamp.");
                q = new(["System/Computer"], [host]) { StartTicks = at - 5 * TimeSpan.TicksPerMinute, EndTicks = at + 5 * TimeSpan.TicksPerMinute + 1 };
                scope = $"{host}, 5 minutes either side";
                notes.Add("Closeness in time does not show that events are related.");
                break;
            default:
                var (roles, values) = pivot.Kind switch
                {
                    PivotKind.FileHash => ([.. HashRoles.Where(r => r.EndsWith(pivot.Field[(pivot.Field.IndexOf('/') + 1)..], StringComparison.OrdinalIgnoreCase))], [pivot.Value]),
                    PivotKind.UserSid => (SidRoles, [pivot.Value]),
                    PivotKind.UserName => (UserRoles, UserSpellings(seed, pivot)),
                    PivotKind.IpAddress => (IpRoles, IpSpellings(pivot.Value)),
                    PivotKind.FilePath => (PathRoles, [pivot.Value]),
                    _ => (RegistryRoles, new[] { pivot.Value })
                };
                q = new(roles, values);
                scope = "All indexed evidence, all hosts";
                notes.Add($"{pivot.Meaning}.");
                break;
        }
        var rows = store.FindByIdentifier(q with { Limit = MaxResults + 1 }, cancel);
        bool truncated = rows.Count > MaxResults;
        if (truncated) notes.Add($"Only the oldest {MaxResults} matches are shown. Search the value in Explorer to see all of them.");
        var hits = new List<CorrelatedEvent>();
        var wanted = new HashSet<string>(q.Values, StringComparer.OrdinalIgnoreCase);
        foreach (var (row, copies) in Collapse(rows.Take(MaxResults)))
        {
            if (row.Key == seed.Row.Key || SameRecord(row, seed.Row)) continue;
            cancel.ThrowIfCancellationRequested();
            var matched = store.Load(row.Key).Fields.Where(f => q.Names.Contains(f.Name, StringComparer.OrdinalIgnoreCase) && wanted.Contains(f.Value)).Select(f => f.Name).Distinct(StringComparer.OrdinalIgnoreCase);
            string names = string.Join(", ", matched);
            hits.Add(new(row, strength, names, Explain(pivot, names, row, host), copies));
        }
        return new(pivot, strength, scope, hits, notes, truncated);
    }

    static CorrelationResult Empty(Pivot p, string why) => new(p, p.Strength, "Not searched", [], [why], false);

    static string Explain(Pivot p, string matched, EventRow row, string host)
    {
        if (p.Kind == PivotKind.HostActivity) return "Recorded on the same host at about the same time";
        string where = row.Computer.Equals(host, StringComparison.OrdinalIgnoreCase) ? "same host" : $"different host ({row.Computer})";
        return matched.Equals(p.Field, StringComparison.OrdinalIgnoreCase) ? $"Same {p.Field}, {where}" : $"{p.Field} here appears as {matched} there, {where}";
    }

    // ---- scoping ----

    (IdentifierQuery, string, LinkStrength) ScopeLogon(EventDetail seed, Pivot pivot, List<string> notes, CancellationToken cancel)
    {
        string host = seed.Row.Computer; long at = seed.Row.Ticks!.Value;
        var values = NumberSpellings(pivot.Value);
        var logons = Distinct(store.FindByIdentifier(new(["TargetLogonId"], values) { Computer = host, Providers = [EventCatalog.Security], Ids = [4624] }, cancel));
        var boots = Boots(host, cancel);
        // Audit records written during logon can be stamped slightly before 4624 itself.
        const long slack = 5 * TimeSpan.TicksPerSecond;
        var start = logons.LastOrDefault(l => l.Ticks <= at + slack);
        long bootBefore = boots.LastOrDefault(b => b <= at), bootAfter = boots.FirstOrDefault(b => b > at);
        if (start is not null && start.Ticks < bootBefore) start = null; // that logon ended when the host restarted
        var q = new IdentifierQuery(LogonIdRoles, values) { Computer = host, Providers = [EventCatalog.Security, EventCatalog.Sysmon] };
        if (logons.Count > 1) notes.Add($"This logon id was issued {logons.Count} times on {host}. Only the session around this event is included.");
        if (start is null)
        {
            long window = 12 * TimeSpan.TicksPerHour;
            notes.Add("No matching successful-logon record (4624) is indexed, so the session's start is unknown. Matches are leads.");
            return (q with { StartTicks = Math.Max(at - window, bootBefore), EndTicks = bootAfter > 0 ? Math.Min(at + window, bootAfter) : at + window }, $"{host}, up to 12 hours either side, not across a recorded restart", LinkStrength.Candidate);
        }
        long end = logons.FirstOrDefault(l => l.Ticks > start.Ticks && l.Ticks > at + slack)?.Ticks ?? 0;
        if (bootAfter > 0 && (end == 0 || bootAfter < end)) end = bootAfter;
        bool logoff = store.FindByIdentifier(new(["TargetLogonId"], values) { Computer = host, Providers = [EventCatalog.Security], Ids = [4634, 4647], StartTicks = start.Ticks, EndTicks = end == 0 ? null : end, Limit = 1 }, cancel).Count > 0;
        if (!logoff) notes.Add("No logoff record is indexed for this session.");
        return (q with { StartTicks = start.Ticks - slack, EndTicks = end == 0 ? null : end },
            $"{host}, session starting {start.Utc} UTC" + (end == 0 ? "" : $", before {TimeText.Format(end)} UTC"), LinkStrength.Scoped);
    }

    /// <summary>Restarts seen on a host. A logon id is only unique between two of them.</summary>
    internal List<long> Boots(string host, CancellationToken cancel)
    {
        var rows = store.FindByIdentifier(new([], []) { Ids = [4608, 6005, 12], Computer = host, Providers = [EventCatalog.Security, "EventLog", "Microsoft-Windows-Kernel-General"], Limit = 5000 }, cancel);
        return [.. rows.Where(r => r.Ticks is not null).Select(r => r.Ticks!.Value)];
    }

    (IdentifierQuery, string) ScopePid(EventDetail seed, Pivot pivot, List<string> notes, CancellationToken cancel)
    {
        string host = seed.Row.Computer; long at = seed.Row.Ticks!.Value;
        var values = NumberSpellings(pivot.Value);
        var made = Distinct([
            .. store.FindByIdentifier(new(["ProcessId"], values) { Computer = host, Providers = [EventCatalog.Sysmon], Ids = [1] }, cancel),
            .. store.FindByIdentifier(new(["NewProcessId"], values) { Computer = host, Providers = [EventCatalog.Security], Ids = [4688] }, cancel)]);
        var ended = Distinct(store.FindByIdentifier(new(["ProcessId"], values) { Computer = host, Providers = [EventCatalog.Security, EventCatalog.Sysmon], Ids = [5, 4689] }, cancel));
        // Sysmon and Security both log one creation, a moment apart. Treat creations within 2 seconds as one process.
        const long same = 2 * TimeSpan.TicksPerSecond;
        long start = 0;
        foreach (var m in made) if (m.Ticks is long t && t <= at + same && t - start > same) start = t;
        notes.Add("Process ids are reused. A shared id never proves that two events involve the same process.");
        var q = new IdentifierQuery(PidRoles, values) { Computer = host };
        if (start == 0)
        {
            notes.Add("No creation record for this process id is indexed, so only 10 minutes either side are searched.");
            return (q with { StartTicks = at - 10 * TimeSpan.TicksPerMinute, EndTicks = at + 10 * TimeSpan.TicksPerMinute }, $"{host}, 10 minutes either side");
        }
        long end = made.FirstOrDefault(m => m.Ticks > start + same)?.Ticks ?? long.MaxValue;
        if (ended.FirstOrDefault(e => e.Ticks >= Math.Max(start, at)) is { Ticks: long stop } && stop + same < end) end = stop + same;
        if (end == long.MaxValue) notes.Add("No exit record is indexed, so later events may belong to a different process with this id.");
        return (q with { StartTicks = start - same, EndTicks = end == long.MaxValue ? null : end }, $"{host}, from process creation at {TimeText.Format(start)} UTC");
    }

    // ---- duplicate evidence ----

    /// <summary>True when two rows are one Windows record that was imported from two files.</summary>
    internal static bool SameRecord(EventRow a, EventRow b) =>
        a.Key != b.Key && a.RecordId.Length > 0 && a.RecordId == b.RecordId && a.Ticks == b.Ticks && a.Id == b.Id && a.EvidenceId != b.EvidenceId
        && a.Computer.Equals(b.Computer, StringComparison.OrdinalIgnoreCase) && a.Channel.Equals(b.Channel, StringComparison.OrdinalIgnoreCase);

    internal static IEnumerable<(EventRow Row, int Copies)> Collapse(IEnumerable<EventRow> rows) =>
        rows.GroupBy(r => r.RecordId.Length == 0 ? (object)r.Key : (r.RecordId, r.Ticks, r.Id, r.Computer.ToUpperInvariant(), r.Channel.ToUpperInvariant())).Select(g => (g.First(), g.Select(r => r.EvidenceId).Distinct().Count()));

    static List<EventRow> Distinct(IEnumerable<EventRow> rows) => [.. Collapse(rows).Select(r => r.Row).Where(r => r.Ticks is not null).OrderBy(r => r.Ticks)];

    // ---- identifier normalization ----

    public static Guid? ParseGuid(string s) => Guid.TryParse(s, out var g) && g != Guid.Empty ? g : null;
    internal static string[] GuidSpellings(string s) { var g = ParseGuid(s) ?? Guid.Empty; return [g.ToString("B"), g.ToString("D")]; }

    public static ulong? ParseNumber(string s) =>
        s.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
            ? ulong.TryParse(s.AsSpan(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var h) ? h : null
            : ulong.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out var d) ? d : null;

    /// <summary>Security logs numbers in hex and Sysmon logs process ids in decimal, so look for both.</summary>
    internal static string[] NumberSpellings(string s) => ParseNumber(s) is ulong n ? [.. new[] { s, $"0x{n:x}", n.ToString(CultureInfo.InvariantCulture) }.Distinct(StringComparer.OrdinalIgnoreCase)] : [s];

    /// <summary>Null, SYSTEM, LOCAL SERVICE, NETWORK SERVICE and anonymous sessions exist on every host and link nothing.</summary>
    internal static bool IsBuiltInLogon(ulong id) => id is 0 or 0x3e7 or 0x3e5 or 0x3e4 or 0x3e6;

    internal static bool IsServiceName(string v)
    {
        string n = v[(v.LastIndexOf('\\') + 1)..];
        return n.ToUpperInvariant() is "SYSTEM" or "LOCAL SERVICE" or "NETWORK SERVICE" or "ANONYMOUS LOGON" or "LOCALSYSTEM" or "-";
    }

    internal static string? NormalizeIp(string v)
    {
        if (!System.Net.IPAddress.TryParse(v, out var ip)) return null;
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        return System.Net.IPAddress.IsLoopback(ip) || ip.Equals(System.Net.IPAddress.Any) || ip.Equals(System.Net.IPAddress.IPv6Any) ? null : ip.ToString();
    }

    internal static string[] IpSpellings(string v) { string n = NormalizeIp(v) ?? v; return [.. new[] { v, n, "::ffff:" + n }.Distinct(StringComparer.OrdinalIgnoreCase)]; }

    /// <summary>Sysmon writes DOMAIN\user in one field; Security splits it into two.</summary>
    static string[] UserSpellings(EventDetail seed, Pivot p)
    {
        int slash = p.Value.LastIndexOf('\\');
        if (slash >= 0) return [p.Value, p.Value[(slash + 1)..]];
        string domain = p.Field switch { "TargetUserName" => seed.Get("TargetDomainName"), "SubjectUserName" => seed.Get("SubjectDomainName"), _ => "" };
        return domain.Length > 1 ? [p.Value, $@"{domain}\{p.Value}"] : [p.Value];
    }
}
