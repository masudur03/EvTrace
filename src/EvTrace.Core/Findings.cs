using System.Globalization;
using System.Text;

namespace EvTrace.Core;

/// <summary>The handler's judgement. EvTrace never sets it.</summary>
public enum FindingStatus { RuledOut = 0, Suspected = 1, Confirmed = 2 }

/// <summary>Points at one record by file hash and position, so it still resolves after the file is imported again.</summary>
public sealed record FindingEvent(string Sha256, long Ordinal, string RecordId, long? Ticks, int EventId, string Provider, string Computer, string Channel, string SourcePath, string What)
{
    public string Time => TimeText.Display(Ticks);
    /// <summary>Equal for two copies of one record. A record without a number or time is only equal to itself.</summary>
    public static object Same(FindingEvent e) => e.RecordId.Length > 0 && e.Ticks is not null ? (e.Computer.ToLowerInvariant(), e.Channel.ToLowerInvariant(), e.Provider, e.EventId, e.RecordId, e.Ticks) : (e.Sha256, e.Ordinal);
    public string Source => $"{EventId} {EventCatalog.Describe(Provider, EventId)}, {Computer}, record {RecordId}";
}

public sealed record Affected(string Kind, string Value);

public sealed class Finding
{
    public long Id { get; init; }
    public string Title { get; init; } = "";
    public FindingStatus Status { get; init; }
    public string Note { get; init; } = "";
    public IReadOnlyList<FindingEvent> Events { get; init; } = [];
    public IReadOnlyList<Affected> Affected { get; init; } = [];
    /// <summary>The same record can be in two files, such as an export and an older copy of the log. It is listed once here. <see cref="Events"/> keeps every link.</summary>
    [System.Text.Json.Serialization.JsonIgnore] public IReadOnlyList<FindingEvent> Records => [.. Events.GroupBy(FindingEvent.Same).Select(g => g.First())];
    public long? Ticks => Events.Min(e => e.Ticks);
    public string TimeOfDay => TimeText.Display(Ticks, "HH:mm:ss");
    public string Date => Ticks is null ? "No time" : TimeText.Display(Ticks, "yyyy-MM-dd");
    public string StatusText => Name(Status);
    public override string ToString() => Title;
    public string Count => Records.Count == 1 ? "1 event" : $"{Records.Count:N0} events";
    public static string Name(FindingStatus s) => s switch { FindingStatus.Confirmed => "Confirmed", FindingStatus.Suspected => "Suspected", _ => "Ruled out" };
}

/// <summary>Picks the accounts, computers, addresses, files and services named in an event.</summary>
public static class AffectedItems
{
    public static readonly string[] Kinds = ["Accounts", "Computers", "Addresses", "Files", "Services", "Tasks"];

    public static IEnumerable<Affected> From(EventDetail d)
    {
        if (d.Row.Computer.Length > 0) yield return new("Computers", d.Row.Computer);
        foreach (var role in new[] { "Target", "Subject" })
            if (Describe.User(d, role) is { Length: > 0 } u && !CorrelationEngine.IsServiceName(u) && !u.EndsWith('$') && !(d.Row.Id == 4624 && role == "Subject")) yield return new("Accounts", u);
        if (d.Get("User") is { Length: > 1 } s && !CorrelationEngine.IsServiceName(s)) yield return new("Accounts", s);
        foreach (var f in new[] { "IpAddress", "DestinationIp", "SourceIp", "DestAddress" }) if (CorrelationEngine.NormalizeIp(d.Get(f)) is { } ip) yield return new("Addresses", ip);
        if (d.Get("DestinationHostname") is { Length: > 1 } host) yield return new("Addresses", host);
        if (d.Get("QueryName") is { Length: > 1 } q) yield return new("Addresses", q);
        foreach (var f in new[] { "Image", "NewProcessName", "TargetFilename", "SourceImage" }) if (d.Get(f) is { Length: > 1 } p) yield return new("Files", p);
        if (d.Get("ServiceName") is { Length: > 1 } svc && d.Row.Id is 7045 or 4697) yield return new("Services", d.Get("ServiceName"));
        if (d.Get("TaskName") is { Length: > 1 } task) yield return new("Tasks", task);
    }
}

/// <summary>Plain text for a ticket, an email or the next shift. Always in UTC.</summary>
public static class CaseSummary
{
    static string Utc(long? t) => t is long x ? new DateTime(x, DateTimeKind.Utc).ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) + " UTC" : "Time unknown";

    public static string Build(string caseName, IReadOnlyList<Finding> findings, IReadOnlyList<EvidenceItem> evidence, IReadOnlyList<(string Computer, IReadOnlyList<string> Gaps)> gaps, DateTime nowUtc)
    {
        var b = new StringBuilder();
        void Line(string s = "") => b.Append(s).Append("\r\n");
        Line(caseName.Length > 0 ? caseName : "Untitled case"); Line($"Status at {Utc(nowUtc.Ticks)}"); Line();
        void Section(FindingStatus status, string heading, string none)
        {
            Line(heading.ToUpperInvariant());
            var list = findings.Where(f => f.Status == status).OrderBy(f => f.Ticks ?? long.MaxValue).ToList();
            if (list.Count == 0) Line(none);
            foreach (var f in list)
            {
                Line($"- {Utc(f.Ticks)}  {f.Title}"); if (f.Note.Length > 0) Line("  " + f.Note.ReplaceLineEndings("\r\n  "));
                foreach (var e in f.Records.OrderBy(e => e.Ticks).Take(3)) Line($"  Evidence: event {e.EventId}, {e.Computer}, {e.Channel}, record {e.RecordId}");
                if (f.Records.Count > 3) Line($"  Evidence: {f.Records.Count - 3} more {(f.Records.Count == 4 ? "event" : "events")}");
            }
            Line();
        }
        Section(FindingStatus.Confirmed, "Confirmed", "Nothing confirmed yet.");
        Section(FindingStatus.Suspected, "Suspected, still to check", "Nothing open.");
        Section(FindingStatus.RuledOut, "Checked and ruled out", "Nothing ruled out.");
        var items = InScope(findings);
        Line("SEEN IN CONFIRMED AND SUSPECTED FINDINGS"); if (items.Count == 0) Line("None listed.");
        foreach (var kind in AffectedItems.Kinds) if (items.Where(i => i.Kind == kind).Select(i => i.Value).ToList() is { Count: > 0 } v) Line($"{kind}: {string.Join(", ", v)}");
        Line();
        Line("WHAT THE LOGS CANNOT SHOW"); if (gaps.Count == 0) Line("No missing log types were found. This does not show that the logs are complete.");
        foreach (var (c, g) in gaps) { Line(c); foreach (var x in g) Line("- " + x); }
        Line();
        Line("EVIDENCE FILES"); foreach (var e in evidence) Line($"- {e.Name}  SHA-256 {e.Sha256}  {e.Events:N0} events");
        return b.ToString();
    }

    /// <summary>Everything named in findings that were not ruled out.</summary>
    public static IReadOnlyList<Affected> InScope(IReadOnlyList<Finding> findings) =>
        [.. findings.Where(f => f.Status != FindingStatus.RuledOut).SelectMany(f => f.Affected).DistinctBy(a => (a.Kind, a.Value.ToUpperInvariant())).OrderBy(a => Array.IndexOf(AffectedItems.Kinds, a.Kind)).ThenBy(a => a.Value, StringComparer.OrdinalIgnoreCase)];
}
