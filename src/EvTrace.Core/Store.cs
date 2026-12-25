namespace EvTrace.Core;

public enum MatchMode { Contains, Equals, NotEquals }

/// <summary>A literal search. Nothing here is ever evaluated as code, a pattern or SQL.</summary>
public sealed record EventQuery
{
    public string Keyword { get; init; } = "";
    /// <summary>Restrict matching to one field; blank searches every field.</summary>
    public string Field { get; init; } = "";
    public MatchMode Mode { get; init; } = MatchMode.Contains;
    public IReadOnlyList<int> Ids { get; init; } = [];
    public string Provider { get; init; } = "";
    public string Computer { get; init; } = "";
    public long? StartTicks { get; init; }
    /// <summary>Exclusive upper bound.</summary>
    public long? EndTicks { get; init; }
    /// <summary>Follow one user, address or computer in every field that can hold it.</summary>
    public Clue? Clue { get; init; }
    /// <summary>Only these events, for example the ones behind a lead.</summary>
    public IReadOnlyList<long>? Keys { get; init; }
    /// <summary>Only events from this evidence file. 0 means all files.</summary>
    public long EvidenceId { get; init; }
    /// <summary>Most rows to load for display. Totals and statistics always cover every match.</summary>
    public int Limit { get; init; } = 10_000;

    public bool HasTextFilter => Field.Length > 0 || Keyword.Length > 0;

    public void Validate()
    {
        if (StartTicks is long s && EndTicks is long e && s >= e) throw new ArgumentException("The From UTC time must be earlier than the Before UTC time.");
        if (Mode == MatchMode.NotEquals && Field.Length == 0) throw new ArgumentException("Select a specific field before using NotEquals.");
        if (Limit < 1) throw new ArgumentException("The result limit must be at least 1.");
    }

    public static IReadOnlyList<int> ParseIds(string? text)
    {
        var ids = new SortedSet<int>();
        foreach (var part in (text ?? "").Split([',', ' ', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (!int.TryParse(part, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out int id) || id > 65535)
                throw new FormatException("Event IDs must be whole numbers from 0 to 65535, separated by commas.");
            ids.Add(id);
        }
        return [.. ids];
    }
}

/// <summary>One identifier in all its spellings and field roles, for example DOMAIN\\user in Sysmon and user in Security.</summary>
public sealed record Clue(string Label, IReadOnlyList<string> Names, IReadOnlyList<string> Values);

public sealed record FieldStat(string Name, long Events);
public sealed record ValueStat(string Value, long Events, double Percent)
{
    public string Preview => Value.Length == 0 ? "(empty)" : Value.Length > 180 ? Value[..180] + "..." : Value;
}
public sealed record ValueStats(long Distinct, IReadOnlyList<ValueStat> Rows);
public sealed record TypeStat(int Id, string Provider, long Events) { public string Description => EventCatalog.Describe(Provider, Id); }
public sealed record HostType(string Provider, int Id, long Events, long? FirstTicks, long? LastTicks);
public sealed record TimeBucket(long StartTicks, long EndTicks, long Count, double Percent)
{
    public string Label => TimeText.Display(StartTicks, "yyyy-MM-dd HH:mm:ss");
}

/// <summary>One completed search. Statistics cover all matches, not only the loaded rows.</summary>
public interface ISearchSession : IDisposable
{
    EventQuery Query { get; }
    long Total { get; }
    IReadOnlyList<EventRow> Rows { get; }
    IReadOnlyList<FieldStat> FieldStats(CancellationToken cancel = default);
    IReadOnlyList<TypeStat> TypeStats(CancellationToken cancel = default);
    IReadOnlyList<string> Computers(CancellationToken cancel = default);
    ValueStats ValueStats(string field, int limit = 100, CancellationToken cancel = default);
    IReadOnlyList<TimeBucket> Timeline(CancellationToken cancel = default);
}

/// <param name="Names">Field names (roles) in which the value may appear.</param>
/// <param name="Values">Equivalent spellings of the same identifier.</param>
public sealed record IdentifierQuery(IReadOnlyList<string> Names, IReadOnlyList<string> Values)
{
    public string Computer { get; init; } = "";
    public IReadOnlyList<string> Providers { get; init; } = [];
    public IReadOnlyList<int> Ids { get; init; } = [];
    public long? StartTicks { get; init; }
    public long? EndTicks { get; init; }
    public int Limit { get; init; } = 500;
}

public sealed record ImportProgress(string File, string Stage, long Events, long BytesDone, long BytesTotal);
public sealed record ImportResult(EvidenceItem? Item, bool AlreadyIndexed, string Message);

public sealed class Bookmark
{
    public long Id { get; init; }
    public required string Sha256 { get; init; }
    public string RecordId { get; init; } = "";
    public long? Ticks { get; init; }
    public int EventId { get; init; }
    public string Provider { get; init; } = "";
    public string Computer { get; init; } = "";
    public string Channel { get; init; } = "";
    public string SourcePath { get; init; } = "";
    public string Note { get; set; } = "";
    public string Utc => TimeText.Format(Ticks);
    public string Description => EventCatalog.Describe(Provider, EventId);
}

public sealed record HistoryEntry(DateTime WhenUtc, string Keyword, string Ids, string Field, MatchMode Mode, string Start, string End)
{
    public string When => WhenUtc.ToString("yyyy-MM-dd HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture);
}

public interface IEventStore : IDisposable
{
    ImportResult Import(string path, IEventSource source, IProgress<ImportProgress>? progress, CancellationToken cancel);
    IReadOnlyList<EvidenceItem> Evidence();
    void RemoveEvidence(long id, CancellationToken cancel = default);
    ISearchSession Search(EventQuery query, CancellationToken cancel = default);
    EventDetail Load(long key);
    /// <summary>Values of one field for the given events. Repeated values are joined with " | ".</summary>
    IReadOnlyDictionary<long, string> FieldValues(string field, IReadOnlyCollection<long> keys, CancellationToken cancel = default);
    /// <summary>Exact, case-insensitive identifier lookup across all indexed evidence, oldest first.</summary>
    IReadOnlyList<EventRow> FindByIdentifier(IdentifierQuery query, CancellationToken cancel = default);
    /// <summary>What was recorded on one computer: event types with counts and time range.</summary>
    IReadOnlyList<HostType> HostTypes(string computer, CancellationToken cancel = default);
    /// <summary>What was recorded on every computer.</summary>
    IReadOnlyList<ComputerType> ComputerTypes(CancellationToken cancel = default);
    /// <summary>Chosen fields of every event of these kinds, without opening the events. A record imported from two files is returned once.</summary>
    IReadOnlyList<Fact> Facts(IReadOnlyList<string> providers, IReadOnlyList<int> ids, IReadOnlyList<string> fields, CancellationToken cancel = default);
    /// <summary>Stores what Hayabusa found in one file, replacing an earlier scan of it. Returns how many alerts matched no event.</summary>
    /// <param name="onlyMatched">For results that may belong to another file: count only what matched, and change nothing if none did.</param>
    long SaveScan(long evidenceId, string version, string rulesDate, IReadOnlyList<Alert> alerts, CancellationToken cancel = default, bool onlyMatched = false);
    IReadOnlyList<ScanInfo> Scans();
    IReadOnlyList<AlertHit> Alerts(CancellationToken cancel = default);
    void RemoveScans();
    IReadOnlyList<DismissedLead> DismissedLeads();
    void DismissLead(string id, string title);
    void RestoreLead(string id);
    IReadOnlyList<EventRow> Rows(IReadOnlyCollection<long> keys, CancellationToken cancel = default);
    IReadOnlyList<Bookmark> Bookmarks();
    Bookmark AddBookmark(EventRow row);
    void SaveNote(long bookmarkId, string note);
    void RemoveBookmark(long bookmarkId);
    long? ResolveBookmark(Bookmark bookmark);
    IReadOnlyList<Finding> Findings();
    /// <summary>Creates a finding, or changes one whose id is not 0. Returns its id.</summary>
    long SaveFinding(long id, string title, FindingStatus status, string note);
    /// <summary>Links events to a finding. An event already linked is left as it is.</summary>
    void AddEvidence(long findingId, IReadOnlyCollection<long> eventKeys, CancellationToken cancel = default);
    void RemoveFinding(long id);
    long? Resolve(FindingEvent e);
    /// <summary>Events that are part of findings, with their strongest status.</summary>
    IReadOnlyDictionary<long, FindingStatus> Flags();
    string CaseName { get; set; }
    /// <summary>Text the handler wrote about the whole case, such as the report summary.</summary>
    string CaseText(string key);
    void SetCaseText(string key, string value);
    /// <summary>Adds findings from a case file as they are. They connect to events when the same log files are indexed.</summary>
    void AddFindings(IReadOnlyList<Finding> findings);
    IReadOnlyList<HistoryEntry> History(int limit = 50);
    void AddHistory(HistoryEntry entry);
}
