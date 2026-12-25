using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Runtime.CompilerServices;
using EvTrace.Core;
using EvTrace.Data;
using EvTrace.Windows;

namespace EvTrace.App;

public abstract class Observable : INotifyPropertyChanged
{
    public event PropertyChangedEventHandler? PropertyChanged;
    protected void Raise([CallerMemberName] string? name = null) => PropertyChanged?.Invoke(this, new(name));
    protected bool Set<T>(ref T field, T value, [CallerMemberName] string? name = null) { if (EqualityComparer<T>.Default.Equals(field, value)) return false; field = value; Raise(name); return true; }
}

/// <summary>A row on the Trace page: a heading, a remark, or a step.</summary>
public sealed class StoryLine : Observable
{
    public StoryLine(TraceStep step) { Step = step; Children = step.Folded; }
    public StoryLine(string heading, IReadOnlyList<TraceStep>? children = null) { Heading = heading; Children = children ?? []; }
    public static StoryLine Note(string text) => new("") { Remark = text };
    public TraceStep? Step { get; }
    public string Heading { get; } = "";
    public string Remark { get; private init; } = "";
    public bool Child { get; init; }
    public IReadOnlyList<TraceStep> Children { get; }
    public bool CanExpand => Children.Count > 0;
    bool _expanded; public bool Expanded { get => _expanded; set { Set(ref _expanded, value); Raise(nameof(ExpandText)); } }
    public string ExpandText => Expanded ? "Hide" : $"Show {Children.Count:N0}";
    public string Kind => Step is not null ? Step.Link.ToString() : Remark.Length > 0 ? "Remark" : "Heading";
    /// <summary>The day of the event the story is about. Other days are written out, so that a line never looks closer in time than it is.</summary>
    public string Day { get; init; } = "";
    public string TimeOfDay => Step is null ? "" : Step.Row.Ticks is long t ? TimeText.Display(t, "HH:mm:ss.fff") : "No time";
    public string Date => Step?.Row.Ticks is long t && TimeText.Display(t, "yyyy-MM-dd") is var d && d != Day ? d : "";
    public string Id => Step?.Row.Id.ToString() ?? "";
    public string Why => Step is null or { IsSelected: true } ? "" : (Step.Why.IndexOf(". ", StringComparison.Ordinal) is > 0 and var i ? Step.Why[..i] : Step.Why);
    public string Tip => Step is null ? "" : $"{Step.Text}\n\n{Step.Row.Id} {Step.Row.Description}, {Step.Row.Computer}, record {Step.Row.RecordId}\n{(Step.Why.Length > 0 ? "Connected by: " + Step.Why + "\n" : "")}{TimeText.Display(Step.Row.Ticks)}\nDouble-click for the original event.";
}

public sealed record AffectedGroup(string Kind, IReadOnlyList<Affected> Items) { public string CopyText => string.Join("\r\n", Items.Select(i => i.Value)); }
/// <summary>A choice in the File filter. Id 0 stands for all files.</summary>
public sealed record FileChoice(long Id, string Name, string Path);

public sealed record GapGroup(string Computer, IReadOnlyList<string> Gaps);

/// <summary>One card on the Leads page.</summary>
public sealed record LeadLine(Lead Lead, bool InFindings, string Line);
/// <summary>An event close to the selected lead, from the same trail that the Trace page follows.</summary>
public sealed record NearEvent(long Key, string Time, string What, string Tip, bool IsLead);
public sealed record LeadEvent(long Key, string Time, string What, string Source);

public sealed record Chip(string Key, string Text);
public sealed record Preset(string Name, string Ids) { public override string ToString() => Name; }
public sealed record CustomColumn(string Field, string Key);

/// <summary>State and actions behind the main window. Index work runs on background threads, one operation at a time.</summary>
public sealed class MainViewModel(EventStore store, string? root = null) : Observable
{
    public const string AllFields = "(All fields)";
    readonly IEventSource[] _sources = [new EvtxSource(), new XmlExportSource()];
    CancellationTokenSource? _cancel;
    ISearchSession? _session;
    int _previewRequest;

    public EventStore Store => store;
    /// <summary>The folder of the open case.</summary>
    public string Folder => Path.GetDirectoryName(store.IndexPath)!;
    /// <summary>Set by the window. Opens a colleague's case file as a case of its own.</summary>
    public Action<string> OpenCaseFile { get; set; } = _ => { };
    public bool IsEmpty => Evidence.Count == 0 && Findings.Count == 0 && CaseName.Length == 0 && store.CaseText("summary").Length + store.CaseText("next").Length == 0;
    public bool AllIdle => Idle && !HayaBusy;
    /// <summary>Set by the window to show problems that need the analyst's attention.</summary>
    public Action<string> Alert { get; set; } = _ => { };
    public Action<string> Navigate { get; set; } = _ => { };

    // ---- filters ----
    string _keyword = "", _ids = "", _from = "", _before = "", _field = AllFields, _computer = "", _provider = ""; int _mode, _limit = 1;
    public string Keyword { get => _keyword; set => Set(ref _keyword, value); }
    public string Ids { get => _ids; set { Set(ref _ids, value); } }
    public string From { get => _from; set { Set(ref _from, value); } }
    public string Before { get => _before; set { Set(ref _before, value); } }
    public string Field { get => _field; set { Set(ref _field, value ?? AllFields); } }
    public string Computer { get => _computer; set { Set(ref _computer, value ?? ""); } }
    /// <summary>Set by event-type pivots so that an ID is never confused with the same number from another provider.</summary>
    static readonly FileChoice AllFiles = new(0, "All files", "");
    public ObservableCollection<FileChoice> Files { get; } = [AllFiles];
    FileChoice _file = AllFiles;
    /// <summary>Limits Explorer to one log file. Leads and Trace always use every file.</summary>
    public FileChoice File { get => _file; set { if (value is not null) Set(ref _file, value); } }
    /// <summary>The filter names files as the Evidence page does. Two files with one name also show their folder.</summary>
    void ShowFiles()
    {
        long chosen = _file.Id; var twice = Evidence.GroupBy(e => e.Name, StringComparer.OrdinalIgnoreCase).Where(g => g.Count() > 1).Select(g => g.Key).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var list = Evidence.Select(e => new FileChoice(e.Id, twice.Contains(e.Name) ? $"{e.Name} ({System.IO.Path.GetFileName(System.IO.Path.GetDirectoryName(e.Path)) ?? ""})" : e.Name, e.Path)).OrderBy(f => f.Name, StringComparer.OrdinalIgnoreCase).Prepend(AllFiles).ToList();
        // The list is never emptied, because the box would then lose its choice and stay blank.
        for (int i = 0; i < list.Count; i++) if (!Files.Contains(list[i])) Files.Insert(Math.Min(i, Files.Count), list[i]);
        File = list.Find(f => f.Id == chosen) ?? AllFiles; foreach (var gone in Files.Except(list).ToList()) Files.Remove(gone);
    }
    public Task ShowFileAsync(EvidenceItem e) { if (Busy) return Task.CompletedTask; ResetFilters(); File = Files.FirstOrDefault(f => f.Id == e.Id) ?? AllFiles; Navigate("Explorer"); return SearchAsync(false); }
    Clue? _clue; public Clue? Clue { get => _clue; set { Set(ref _clue, value); } }
    public string Provider { get => _provider; set { Set(ref _provider, value ?? ""); } }
    public int Mode { get => _mode; set { Set(ref _mode, value); } }
    public int LimitIndex { get => _limit; set { Set(ref _limit, value); } }
    public static int[] Limits { get; } = [1_000, 10_000, 50_000, 100_000];
    public static string[] Modes { get; } = ["Contains", "Equals", "NotEquals"];
    public static Preset[] Presets { get; } = [new("Choose an ID set", ""), new("Authentication", "4624, 4625, 4648, 4672"), new("Process creation", "1, 4688"), new("Network and DNS", "3, 22"), new("PowerShell", "4103, 4104"), new("Persistence", "12, 13, 14, 4697, 4698, 7045"), new("Log clearing", "104, 1102")];
    public ObservableCollection<string> FieldNames { get; } = [AllFields];
    public ObservableCollection<string> Computers { get; } = [""];
    public ObservableCollection<Chip> Chips { get; } = [];

    // ---- results ----
    public ObservableCollection<EvidenceItem> Evidence { get; } = [];
    public ObservableCollection<Finding> Findings { get; } = [];
    public ObservableCollection<AffectedGroup> InScope { get; } = [];
    public ObservableCollection<GapGroup> Unknowns { get; } = [];
    public ObservableCollection<HistoryEntry> History { get; } = [];
    public List<CustomColumn> Columns { get; } = [];
    IReadOnlyList<EventRow> _rows = []; public IReadOnlyList<EventRow> Rows { get => _rows; private set { _rows = value; Raise(); Raise(nameof(HasRows)); Raise(nameof(EmptyText)); Raise(nameof(CanExport)); } }
    IReadOnlyList<FieldStat> _allFields = [], _fields = []; public IReadOnlyList<FieldStat> Fields { get => _fields; private set => Set(ref _fields, value); }
    IReadOnlyList<TypeStat> _types = []; public IReadOnlyList<TypeStat> Types { get => _types; private set => Set(ref _types, value); }
    IReadOnlyList<ValueStat> _values = []; public IReadOnlyList<ValueStat> Values { get => _values; private set => Set(ref _values, value); }
    IReadOnlyList<TimeBucket> _buckets = []; public IReadOnlyList<TimeBucket> Buckets { get => _buckets; private set { Set(ref _buckets, value); Raise(nameof(TimelineCaption)); Raise(nameof(ChartStart)); Raise(nameof(ChartEnd)); } }
    public string TimelineCaption => Buckets.Count == 0 ? "No timestamped events in the current results." : $"{Count(Buckets.Sum(b => b.Count), "event")} in {Count(Buckets.Count, "period")}, busiest {Buckets.Max(b => b.Count):N0}. Drag across the chart to choose a time range.";
    public bool NoEvidence => Evidence.Count == 0; public bool FirstRun => NoEvidence && !HasMissingLogs;
    public string EvidenceText => Evidence.Count == 0 ? "Add the event logs that you want to look through." : $"{Count(Evidence.Count, "file")}, {Count(Evidence.Sum(e => e.Events), "event")}. Opened read-only and hashed.";
    void ShowEvidence() { Refill(Evidence, store.Evidence()); ShowFiles(); foreach (var n in new[] { nameof(EvidenceText), nameof(NoEvidence), nameof(FirstRun), nameof(MissingLogs), nameof(HasMissingLogs), nameof(MissingText) }) Raise(n); }
    public bool HasRows => Rows.Count > 0;
    bool _notes, _chart;
    /// <summary>Shows EvTrace's own sentence beside the log. Off until the handler asks for it, so that the record comes first.</summary>
    public bool ShowNotes { get => _notes; set { if (Set(ref _notes, value)) Raise(nameof(NotesText)); } }
    public string NotesText => ShowNotes ? "Hide EvTrace notes" : "Show EvTrace notes";
    public bool ShowChart { get => _chart; set { if (Set(ref _chart, value)) Raise(nameof(ChartText)); } }
    public string ChartText => ShowChart ? "Hide chart" : "Show chart";
    public string EmptyText => HasRows || Busy ? "" : Evidence.Count == 0 ? "No evidence yet.\nDrop EVTX files or a whole folder here, or press Ctrl+O." : "No events match these filters.";
    string _valueField = "", _valueTitle = "Select a discovered field in Explorer, then click Values.";
    public string ValueField { get => _valueField; private set => Set(ref _valueField, value); }
    public string ValueTitle { get => _valueTitle; private set => Set(ref _valueTitle, value); }
    string _fieldFilter = ""; public string FieldFilter { get => _fieldFilter; set { if (Set(ref _fieldFilter, value)) FilterFields(); } }

    EventRow? _selected; public EventRow? Selected { get => _selected; set { if (Set(ref _selected, value)) _ = LoadPreviewAsync(); } }
    EventDetail? _detail; public EventDetail? Detail { get => _detail; private set { Set(ref _detail, value); Raise(nameof(StripText)); Raise(nameof(StripNote)); Raise(nameof(HasDetail)); } }
    public bool HasDetail => Detail is not null;
    public string StripText => Detail is null ? "Select an event" : $"{Detail.Row.Id} {Detail.Row.Description}, {Detail.Row.Computer}, {Detail.Row.Channel} log, record {Detail.Row.RecordId}";
    public string StripNote => Detail is null ? "" : "EvTrace note: " + Describe.Event(Detail);

    // ---- trace ----
    string _day = ""; TraceStory? _story; readonly Stack<long> _back = new();
    public ObservableCollection<StoryLine> Story { get; } = [];
    public IReadOnlyList<TraceFact> StoryFacts => _story?.Facts ?? [];
    public IReadOnlyList<string> StoryMissing => _story?.NotRecorded ?? [];
    public bool HasStory => _story is not null; public long StoryEvent => _story?.Seed.Key ?? 0;
    public bool NoStory => _story is null;
    public bool CanGoBack => _back.Count > 0;
    public string StoryTitle => _story is { } s ? $"Around event {s.Seed.Id} on {s.Seed.Computer}, {TimeText.Display(s.Seed.Ticks, "yyyy-MM-dd HH:mm:ss")} {TimeText.ZoneName(s.Seed.Ticks)}" : "What led to an event, and what came next.";

    /// <summary>Builds the story and the process tree for one event, and opens the Trace page.</summary>
    /// <param name="page">Which tab to open: Trace for the story, or Tree.</param>
    public async Task<bool> StoryAsync(long key, bool back = false, string page = "Trace")
    {
        long? previous = _story?.Seed.Key;
        return await RunAsync("Tracing...", async c =>
        {
            var (d, s, t) = await Task.Run(() => { var e = store.Load(key); return (e, new TraceEngine(store).Trace(e, c), new ProcessTracer(store).For(e, null, c)); }, c);
            if (!back && previous is long p && p != key) _back.Push(p);
            ShowStory(s); ShowTree(d, t); Navigate(page);
            Status = "";
        });
    }
    public Task BackAsync(string page = "Trace") => !Busy && _back.TryPop(out long key) ? StoryAsync(key, true, page) : Task.CompletedTask;

    void ShowStory(TraceStory? s)
    {
        _story = s; Story.Clear();
        if (s is not null)
        {
            string day = _day = TimeText.Display(s.Seed.Ticks, "yyyy-MM-dd");
            Story.Add(new("Before")); if (s.Before.Count == 0) Story.Add(StoryLine.Note("Nothing earlier in the indexed evidence is connected to this event."));
            foreach (var x in s.Before) Story.Add(new(x) { Day = day }); Story.Add(new(s.Selected) { Day = day });
            Story.Add(new("After")); if (s.After.Count == 0) Story.Add(StoryLine.Note("Nothing later in the indexed evidence is connected to this event."));
            foreach (var x in s.After) Story.Add(new(x) { Day = day });
            if (s.Nearby.Count > 0) Story.Add(new($"Only close in time ({s.Nearby.Count})", s.Nearby));
        }
        foreach (var n in new[] { nameof(StoryFacts), nameof(StoryMissing), nameof(HasStory), nameof(NoStory), nameof(CanGoBack), nameof(StoryTitle) }) Raise(n);
    }
    /// <summary>Opens or closes a folded line in place.</summary>
    public void Toggle(StoryLine line)
    {
        int i = Story.IndexOf(line); if (i < 0 || line.Children.Count == 0) return;
        if (line.Expanded) for (int n = 0; n < line.Children.Count; n++) Story.RemoveAt(i + 1);
        else foreach (var c in line.Children.Reverse()) Story.Insert(i + 1, new StoryLine(c) { Child = true, Day = _day });
        line.Expanded = !line.Expanded;
    }

    // The tree is always the one for the event of the story. It has no selection of its own.
    ProcessTreeResult? _tree; EventDetail? _treeEvent; ProcessChoice? _treeRole;
    public ProcessTrace? Trace => _tree?.Trace;
    public IReadOnlyList<ProcessNode> TraceRoots => Trace is null ? [] : [Trace.Root];
    public bool HasTree => Trace is not null; public bool NoTree => Trace is null;
    public string TreeTitle => _tree?.Title ?? "Nothing traced yet"; public string TreeReason => _tree is null ? "Pick an event in Explorer or a lead, then click Trace." : _tree.Reason;
    public bool TreeWarns => HasTree && TreeTitle.Length > 0;
    public string TraceNotes => Trace is null ? "" : string.Join("\n", new[] { _tree!.Remark }.Concat(Trace.Notes).Where(n => n.Length > 0));
    public string ActivityText => Trace is null ? "" : $"{Count(Trace.Related.Count, "event")} for {ProcessTracer.Selected(Trace.Root)?.Program ?? "this program"}";
    public IReadOnlyList<ProcessChoice> TreeRoles { get; private set; } = []; public bool HasTreeRoles => TreeRoles.Count > 1;
    /// <summary>Which of the two programs in a Sysmon event the tree is for.</summary>
    public ProcessChoice? TreeRole
    {
        get => _treeRole;
        set { if (value is null || value == _treeRole || _treeEvent is not { } d || Busy) return; _ = RunAsync("Tracing...", async c => { var t = await Task.Run(() => new ProcessTracer(store).For(d, value.Role, c), c); if (_treeEvent != d) return; _treeRole = value; _tree = t; RaiseTree(); Status = ""; }); }
    }
    void ShowTree(EventDetail? d, ProcessTreeResult? t) { _treeEvent = d; _tree = t; TreeRoles = d is null ? [] : ProcessTracer.Choices(d); _treeRole = TreeRoles.FirstOrDefault(); RaiseTree(); }
    void RaiseTree() { foreach (var n in new[] { nameof(Trace), nameof(TraceRoots), nameof(HasTree), nameof(NoTree), nameof(TreeTitle), nameof(TreeReason), nameof(TreeWarns), nameof(TraceNotes), nameof(ActivityText), nameof(TreeRoles), nameof(HasTreeRoles), nameof(TreeRole) }) Raise(n); }

    // ---- leads ----
    LeadReport? _report; CancellationTokenSource? _leadCancel; Task _leadTask = Task.CompletedTask; HashSet<string> _dismissed = []; int _leadRequest;
    public ObservableCollection<LeadLine> Leads { get; } = [];
    public ObservableCollection<DismissedLead> DismissedLeads { get; } = [];
    public ObservableCollection<LeadEvent> LeadEvents { get; } = [];
    public ObservableCollection<NearEvent> Near { get; } = [];
    string _nearText = ""; public string NearText { get => _nearText; private set => Set(ref _nearText, value); }
    CancellationTokenSource? _nearCancel;
    bool _gapsOpen; public bool GapsOpen { get => _gapsOpen; set { if (Set(ref _gapsOpen, value)) Raise(nameof(GapsButton)); } }
    public string GapsButton => GapsOpen ? "Hide" : "Show";
    public string GapsText => $"{Count(LeadGaps.Count, "thing")} could not be checked";
    public IReadOnlyList<string> LeadGaps => _report?.NotChecked ?? [];
    public bool HasLeadGaps => LeadGaps.Count > 0 && !LeadsBusy;
    public bool HasDismissed => DismissedLeads.Count > 0;
    LeadLine? _lead; public LeadLine? SelectedLead { get => _lead; set { if (Set(ref _lead, value)) { Raise(nameof(HasLead)); Raise(nameof(LeadEventsText)); Raise(nameof(LeadRules)); _ = LoadLeadEventsAsync(); } } }
    public bool HasLead => SelectedLead is not null;
    bool _weaker; public bool ShowWeaker { get => _weaker; set { if (Set(ref _weaker, value)) FillLeads(); } }
    IEnumerable<Lead> Active => (_report?.Leads ?? []).Where(l => !_dismissed.Contains(l.Id));
    public string WeakerText => ShowWeaker ? "Hide weaker leads" : $"Show weaker leads ({Active.Count(l => l.Weaker)})";
    public bool CanShowWeaker => Active.Any(l => l.Weaker);
    /// <summary>Shown beside the page name, so that new leads are noticed from any page.</summary>
    public string LeadBadge => LeadsBusy ? "..." : Active.Count(l => !l.Weaker) is > 0 and var n ? n > 99 ? "99+" : n.ToString() : "";
    bool _leadsBusy; public bool LeadsBusy { get => _leadsBusy; private set { Set(ref _leadsBusy, value); foreach (var n in new[] { nameof(HasLeadGaps), nameof(LeadBadge), nameof(LeadsEmpty), nameof(CanCheck) }) Raise(n); } }
    public bool CanCheck => !LeadsBusy && Evidence.Count > 0;
    string _leadStatus = ""; public string LeadStatus { get => _leadStatus; private set => Set(ref _leadStatus, value); }
    public string LeadsEmpty => LeadsBusy || Leads.Count > 0 ? "" : Evidence.Count == 0 ? "Add event logs to see leads." : _report is null ? "The check did not finish. Click Check again." : CanShowWeaker ? "No strong leads. There are weaker ones to look through." : "No leads found. That does not mean the computers are safe.\nSee what was not checked, below.";

    /// <summary>Looks for leads in the background. Searching and tracing keep working meanwhile.</summary>
    public async Task FindLeadsAsync()
    {
        await StopLeadsAsync(); if (Evidence.Count == 0) { _report = null; FillLeads(); return; }
        using var c = new CancellationTokenSource(); _leadCancel = c; LeadsBusy = true; LeadStatus = "Looking for leads"; var clock = System.Diagnostics.Stopwatch.StartNew();
        var progress = new Progress<string>(s => { if (LeadsBusy) LeadStatus = s; });
        var work = Task.Run(() => (Report: new LeadEngine(store).Run(progress, c.Token), Dismissed: store.DismissedLeads()), c.Token); _leadTask = work;
        try
        {
            var r = await work; _report = r.Report; _dismissed = [.. r.Dismissed.Select(d => d.Id)]; Refill(DismissedLeads, r.Dismissed.Where(d => r.Report.Leads.Any(l => l.Id == d.Id)));
            LeadStatus = $"Checked {Count(Evidence.Sum(e => e.Events), "event")} in {clock.Elapsed.TotalSeconds:0.0} s"; Note($"Leads: {r.Report.Leads.Count(l => !l.Weaker)} strong, {r.Report.Leads.Count(l => l.Weaker)} weaker, {clock.ElapsedMilliseconds} ms");
        }
        catch (Exception ex) when (ex is OperationCanceledException || c.IsCancellationRequested) { _report = null; LeadStatus = "Cancelled."; }
        catch (Exception ex) { _report = null; LeadStatus = "The check failed. See Diagnostics."; Note("ERROR leads: " + ex.Message); }
        finally { if (_leadCancel == c) _leadCancel = null; LeadsBusy = false; FillLeads(); }
    }
    public void CancelLeads() => _leadCancel?.Cancel();
    async Task StopLeadsAsync() { CancelLeads(); try { await _leadTask; } catch { /* reported where it ran */ } while (LeadsBusy) await Task.Delay(20); }

    /// <summary>Kept from the last time findings were read, so that filling the list never waits for a trace in the background.</summary>
    IReadOnlyDictionary<long, FindingStatus> _flags = new Dictionary<long, FindingStatus>();
    void FillLeads()
    {
        string? was = SelectedLead?.Lead.Id; int at = SelectedLead is { } x ? Leads.IndexOf(x) : 0;
        if (!HasSources) _leadSource = 0; string[] hosts = [.. (_report?.Leads ?? []).SelectMany(l => l.Computers).Distinct(StringComparer.OrdinalIgnoreCase)];
        Refill(Leads, Visible(_leadSource).Select(l => new LeadLine(l, _flags.ContainsKey(l.Main), LeadEngine.ShortHosts(l.Summary, l.Computers, hosts))));
        SelectedLead = Leads.FirstOrDefault(l => l.Lead.Id == was) ?? (Leads.Count == 0 ? null : Leads[Math.Clamp(at, 0, Leads.Count - 1)]);
        foreach (var n in new[] { nameof(LeadGaps), nameof(GapsText), nameof(HasLeadGaps), nameof(HasDismissed), nameof(WeakerText), nameof(CanShowWeaker), nameof(LeadBadge), nameof(LeadsEmpty), nameof(CanCheck), nameof(HasSources), nameof(SourceAll), nameof(SourceOwn), nameof(SourceHaya), nameof(SourceAllText), nameof(SourceOwnText), nameof(SourceHayaText) }) Raise(n); RaiseHaya();
    }
    async Task LoadLeadEventsAsync()
    {
        int request = ++_leadRequest; _nearCancel?.Cancel(); LeadEvents.Clear(); Near.Clear(); NearText = ""; if (SelectedLead?.Lead is not { } l) return;
        try
        {
            // The event that matters most, then the first ones.
            var rows = await Task.Run(() => store.Rows([.. l.Events.Take(4).Append(l.Main).Distinct()]).Select(r => new LeadEvent(r.Key, TimeText.Display(r.Ticks, "HH:mm:ss"), Sentence(r), $"{r.Id} {r.Description}, {r.Computer}")).ToList());
            if (request != _leadRequest) return; Refill(LeadEvents, rows); NearText = "Looking...";
            using var c = new CancellationTokenSource(); _nearCancel = c;
            try { var near = await Task.Run(() => Around(l, c.Token), c.Token); if (request == _leadRequest) { Refill(Near, near); NearText = near.Count > 1 ? "" : "Nothing else in these logs is connected to it."; } }
            finally { if (_nearCancel == c) _nearCancel = null; }
        }
        catch (OperationCanceledException) { }
        catch (KeyNotFoundException) { NearText = ""; }
        catch (Exception ex) when (ex is SqliteException or ObjectDisposedException) { Note("ERROR " + ex.Message); }
    }
    /// <summary>Up to three connected events on each side of the lead. It uses the same links as the Trace page, so it does not list noise that was merely close in time.</summary>
    List<NearEvent> Around(Lead l, CancellationToken cancel)
    {
        var s = new TraceEngine(store).Trace(store.Load(l.TraceFrom), cancel); var all = s.Before.Append(s.Selected).Concat(s.After).ToList();
        bool Has(TraceStep x) => x.Row.Key == l.Main || x.Folded.Any(f => f.Row.Key == l.Main); int at = all.FindIndex(x => Has(x)); if (at < 0) at = s.Before.Count;
        string day = TimeText.Display(all[at].Row.Ticks, "yyyy-MM-dd"); int from = Math.Max(0, at - 3);
        return [.. all.Skip(from).Take(at + 4 - from).Select((x, i) => { string d = TimeText.Display(x.Row.Ticks, "yyyy-MM-dd"); return new NearEvent(x.Row.Key, TimeText.Display(x.Row.Ticks, d == day ? "HH:mm:ss" : "MM-dd HH:mm"), x.Text, $"{x.Text}\n\n{x.Row.Id} {x.Row.Description}, {x.Row.Computer}, {TimeText.Display(x.Row.Ticks)}{(x.Why.Length > 0 ? "\n" + x.Why : "")}\nClick for the original event.", from + i == at); })];
    }
    public IReadOnlyList<string> LeadRules => SelectedLead?.Lead.Rules is not { Count: > 0 } r ? [] : r.Count <= 8 ? [.. r.Select(x => x.Text)] : [.. r.Take(7).Select(x => x.Text), $"and {r.Count - 7:N0} more"];
    public string LeadEventsText => SelectedLead?.Lead is not { } l ? "" : l.EventCount == 1 ? "The event behind it" : $"The {l.EventCount:N0} events behind it";
    public void Dismiss(Lead l)
    {
        try { store.DismissLead(l.Id, l.Title); _dismissed.Add(l.Id); DismissedLeads.Add(new(l.Id, l.Title)); FillLeads(); Status = "Dismissed. It is listed under Dismissed, where you can bring it back."; } catch (SqliteException ex) { Alert(ex.Message); }
    }
    public void Restore(DismissedLead d)
    {
        try { store.RestoreLead(d.Id); _dismissed.Remove(d.Id); DismissedLeads.Remove(d); if (_report?.Leads.FirstOrDefault(l => l.Id == d.Id) is { Weaker: true }) { _weaker = true; Raise(nameof(ShowWeaker)); } FillLeads(); SelectedLead = Leads.FirstOrDefault(l => l.Lead.Id == d.Id) ?? SelectedLead; Status = "Brought back."; } catch (SqliteException ex) { Alert(ex.Message); }
    }
    IReadOnlyList<long>? _keys; string _keysLabel = "";
    public Task ShowLeadEventsAsync(Lead l) { if (Busy) return Task.CompletedTask; ResetFilters(); _keys = l.Events; _keysLabel = l.Title; Navigate("Explorer"); return SearchAsync(false); }

    // ---- Hayabusa, an optional separate program that the handler runs ----
    /// <summary>Holds the settings, which all cases share.</summary>
    string Data => root ?? Folder;
    /// <summary>True while the Leads page shows how to use Hayabusa instead of the leads.</summary>
    bool _hayaPage; public bool ShowHaya { get => _hayaPage; private set { if (Set(ref _hayaPage, value)) RaiseHaya(); } }
    public bool ShowLeads => !ShowHaya;
    bool _hayaBusy; public bool HayaBusy { get => _hayaBusy; private set { if (Set(ref _hayaBusy, value)) RaiseHaya(); } }
    public bool HayaIdle => !HayaBusy;
    string _hayaStatus = "", _hayaProblem = ""; public string HayaStatus { get => _hayaStatus; private set => Set(ref _hayaStatus, value); }
    /// <summary>A problem shown on the page itself, next to what the handler was doing.</summary>
    public string HayaProblem { get => _hayaProblem; private set { if (Set(ref _hayaProblem, value)) Raise(nameof(HasHayaProblem)); } }
    public bool HasHayaProblem => HayaProblem.Length > 0;
    CancellationTokenSource? _hayaCancel; Task _hayaTask = Task.CompletedTask; IReadOnlyList<ScanInfo> _scans = []; IReadOnlyList<string> _hayaNotes = []; long _lost;
    void RaiseHaya() { foreach (var n in new[] { nameof(ShowLeads), nameof(ShowHaya), nameof(HayaIdle), nameof(CardText), nameof(ShowCard), nameof(ShowToolLine), nameof(ScanNotes), nameof(HasScanNotes), nameof(HayaCommand), nameof(HasCommand), nameof(NoCommand), nameof(KnowsProgram), nameof(NeedsProgram), nameof(ProgramText), nameof(HowToOpen), nameof(CommandNote), nameof(WaitText), nameof(IsWaiting) }) Raise(n); }

    IEnumerable<EvidenceItem> Scannable => Evidence.Where(e => Path.GetExtension(e.Path).Equals(".evtx", StringComparison.OrdinalIgnoreCase));
    /// <summary>The version stored for results that came as a file. Hayabusa does not write its version into them.</summary>
    const string FromFile = "results file";
    public bool ShowCard => Evidence.Count > 0;
    public bool ShowToolLine => ShowCard && !HayaBusy && _scans.Count > 0;
    public string CardText
    {
        get
        {
            if (_scans.Count == 0) return ""; int all = Evidence.Count, done = Evidence.Count(e => _scans.Any(s => s.Sha256 == e.Sha256));
            string s = $"Hayabusa results: {Count(_scans.Sum(x => x.Alerts), "match", "matches")} in {Count(done, "log")}, grouped into the leads above."; if (all > done) s += $" No results for the other {Count(all - done, "log")}.";
            long lost = _scans.Sum(x => x.Unmatched) + _lost; if (lost > 0) s += $" {lost:N0} did not belong to an event in this case and {(lost == 1 ? "is" : "are")} not shown."; return s;
        }
    }
    public IReadOnlyList<string> ScanNotes => _hayaNotes;
    public bool HasScanNotes => _hayaNotes.Count > 0;

    // The command. The results get a new name each time, so an old file is never taken for a new one.
    HayabusaCommand? _command; string _resultsName = ""; bool _copied; List<long?> _sizes = [];
    static string Downloads { get { string d = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads"); return Directory.Exists(d) ? d : Environment.GetFolderPath(Environment.SpecialFolder.UserProfile); } }
    /// <summary>The extracted Hayabusa folder that the handler chose. The window keeps it in the settings.</summary>
    public string HayaFolder { get; set; } = "";
    public string HayaCommand => _command?.Text ?? ""; public bool HasCommand => HayaCommand.Length > 0; public bool NoCommand => !HasCommand; public static string OtherCommand => Hayabusa.OtherCommand;
    public bool KnowsProgram => _command is { Program.Length: > 0 }; public bool NeedsProgram => !KnowsProgram;
    public string ProgramText => KnowsProgram ? "Found: " + _command!.Program : "";
    public string HowToOpen => KnowsProgram ? "Press the Windows key, type powershell and press Enter. Then paste the command and press Enter." : "Open the extracted Hayabusa folder, click its address bar, type powershell and press Enter. Paste the command, change the program name if yours is different, and press Enter.";
    public string CommandNote => _command is not { Folders.Count: > 0 } c ? "" : $"It scans {(c.Folders.Count == 1 ? c.Folders[0] : $"{c.Folders.Count} folders, one after another")} and saves the results in {Path.GetDirectoryName(c.Outputs[0])}.";
    public bool IsWaiting => ShowHaya && _copied && HayaIdle;
    public string WaitText => _command is null ? "" : _command.Outputs.Count == 1 ? $"Waiting for {Path.GetFileName(_command.Outputs[0])}" : $"Waiting for {_command.Outputs.Count} results files";

    /// <summary>For the security team of a work computer. Nothing is sent.</summary>
    public const string TeamMessage = "Hello,\n\nPlease review Hayabusa, an open-source tool from Yamato Security that searches Windows event logs for signs of attack. I would like to use it on copies of log files for a case.\n\nSecurity software on this computer blocks it. That can happen because its detection rules contain pieces of real attack commands.\n\nSource: " + Hayabusa.DownloadPage + "\nThe page lists the SHA-256 of each file.\n\nIf you approve it, please allow this file only. If not, I will scan the logs on another computer.\n\nThank you.";

    void LoadHayabusa() { Hayabusa.CleanUp(Data); _scans = store.Scans(); _command = null; _resultsName = ""; _copied = false; _hayaNotes = []; _lost = 0; RaiseHaya(); }
    void MakeCommand()
    {
        if (_resultsName.Length == 0) { _resultsName = "hayabusa-results-" + DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture); _copied = false; }
        string? program = HayaFolder.Length > 0 ? Hayabusa.FindProgram(HayaFolder) : null; program ??= Hayabusa.FindProgram(Downloads); var logs = Scannable.Select(e => e.Path).Where(System.IO.File.Exists).ToList();
        var c = logs.Count == 0 ? null : Hayabusa.Command(logs, program, Path.Combine(Downloads, _resultsName)); if (c?.Text == _command?.Text) return; _command = c; _sizes = []; RaiseHaya();
    }
    public void OpenHaya() { HayaProblem = ""; MakeCommand(); ShowHaya = true; RaiseHaya(); Navigate("Leads"); }
    public void CloseHaya() => ShowHaya = false;
    public void CommandCopied() { _copied = true; RaiseHaya(); }
    /// <summary>Remembers where Hayabusa is, so that the command is complete. False if the folder does not have it.</summary>
    public bool ChooseHaya(string folder)
    {
        if (Hayabusa.FindProgram(folder) is not { } p) { HayaProblem = "There is no hayabusa-...exe in that folder. Choose the folder that you extracted from the ZIP."; return false; }
        HayaFolder = Path.GetDirectoryName(p)!; HayaProblem = ""; MakeCommand(); return true;
    }
    /// <summary>Runs every two seconds. Looks for an extracted Hayabusa while the page is open, and takes the results once all files are complete.</summary>
    public async Task LookAsync()
    {
        if (HayaBusy || Busy) return; if (ShowHaya && NeedsProgram) MakeCommand(); if (_command is not { Outputs.Count: > 0 } c) return;
        var now = c.Outputs.Select(Hayabusa.Finished).ToList(); bool ready = now.All(x => x is not null) && now.SequenceEqual(_sizes); _sizes = now; if (ready) { _sizes = []; await AddResultsAsync(c.Outputs, c); }
    }

    async Task HayaAsync(string start, Func<IProgress<string>, CancellationToken, Task> work)
    {
        if (HayaBusy) return; using var c = new CancellationTokenSource(); _hayaCancel = c; HayaProblem = ""; HayaBusy = true; HayaStatus = start; var progress = new Progress<string>(s => { if (HayaBusy) HayaStatus = s; });
        try { var t = work(progress, c.Token); _hayaTask = t; await t; }
        catch (OperationCanceledException) { Status = "Stopped."; Note("Reading the Hayabusa results was stopped."); }
        catch (Exception e) when (e is HayabusaException or IOException or UnauthorizedAccessException or SqliteException or InvalidDataException) { Note("ERROR Hayabusa: " + e.Message); MakeCommand(); HayaProblem = e.Message; ShowHaya = true; Navigate("Leads"); }
        finally { _hayaCancel = null; HayaBusy = false; RaiseHaya(); }
    }
    public void CancelHaya() => _hayaCancel?.Cancel();

    /// <summary>Adds results that Hayabusa wrote. Each is kept only if an event in this case agrees with it.</summary>
    /// <param name="own">Given when the files come from the command, which covers every log in its folders. Logs without results then count as scanned.</param>
    public async Task AddResultsAsync(IReadOnlyList<string> paths, HayabusaCommand? own = null)
    {
        if (HayaBusy || paths.Count == 0) return; if (Evidence.Count == 0) { Alert("Add the event logs first. Then add the Hayabusa results for them."); return; }
        await StopLeadsAsync(); bool done = false;
        await HayaAsync("Reading the Hayabusa results", async (p, c) =>
        {
            var files = Evidence.Select(e => new ScanFile(e.Id, e.Path, e.Name, e.Sha256, e.Size)).ToList(); var covered = own is null ? [] : Scannable.Where(e => System.IO.File.Exists(e.Path)).Select(e => e.Id).ToHashSet(); long all = 0, kept = 0; var missing = new List<string>(); var byFile = new Dictionary<long, List<Alert>>(); var any = new List<Alert>();
            await Task.Run(() =>
            {
                foreach (var path in paths) { var r = Hayabusa.ReadResults(path, files, c); all += r.All; missing.AddRange(r.Missing); any.AddRange(r.AnyFile); foreach (var (id, a) in r.ByFile) { if (!byFile.TryGetValue(id, out var l)) byFile[id] = l = []; l.AddRange(a); } }
                p.Report("Matching the results to events");
                foreach (var f in files)
                {
                    IReadOnlyList<Alert> mine = byFile.TryGetValue(f.EvidenceId, out var l) ? any.Count == 0 ? l : [.. l, .. any] : any; long here = mine.Count == 0 ? 0 : mine.Count - store.SaveScan(f.EvidenceId, FromFile, "", mine, c, true);
                    kept += here; if (here == 0 && covered.Contains(f.EvidenceId)) store.SaveScan(f.EvidenceId, FromFile, "", [], c);
                }
            }, c);
            _lost = Math.Max(0, all - kept); _hayaNotes = [.. missing.Distinct().Take(8).Select(m => $"{m} is in the results, but not in this case")];
            if (all > 0 && kept == 0) throw new HayabusaException("None of these results belong to the logs in this case. Add the same .evtx files that Hayabusa scanned.");
            Status = all == 0 ? "Hayabusa found nothing in these logs." : $"Added {Count(kept, "match", "matches")} from Hayabusa."; Note(Status + " " + string.Join(", ", paths)); done = true;
        });
        _scans = store.Scans(); if (done) ShowHaya = false;
        // The command stays until its results are read. Without one, the page would say that the logs have moved.
        if (own is not null) { _command = null; _resultsName = ""; _copied = false; if (!done) MakeCommand(); }
        RaiseHaya(); await FindLeadsAsync();
    }
    public async Task RemoveHayabusaAsync()
    {
        if (HayaBusy) return; await StopLeadsAsync();
        await HayaAsync("Removing the results", async (_, c) => { await Task.Run(store.RemoveScans, c); _scans = []; _hayaNotes = []; _lost = 0; ShowHaya = false; Status = "The Hayabusa results were removed. Saved findings stay."; });
        await FindLeadsAsync();
    }

    // ---- where leads come from ----
    int _leadSource; void SetSource(int i, bool on) { if (!on || _leadSource == i) return; _leadSource = i; FillLeads(); }
    public bool SourceAll { get => _leadSource == 0; set => SetSource(0, value); }
    public bool SourceOwn { get => _leadSource == 1; set => SetSource(1, value); }
    public bool SourceHaya { get => _leadSource == 2; set => SetSource(2, value); }
    IEnumerable<Lead> Visible(int source) => Active.Where(l => (ShowWeaker || !l.Weaker) && (source == 0 || (source == 1 ? l.FromEvTrace : l.FromHayabusa)));
    public string SourceAllText => $"All {Visible(0).Count():N0}"; public string SourceOwnText => $"EvTrace {Visible(1).Count():N0}"; public string SourceHayaText => $"Hayabusa {Visible(2).Count():N0}";
    public bool HasSources => Active.Any(l => l.FromHayabusa);

    // ---- case and findings ----
    string _case = "";
    public string CaseName { get => _case; set { value = value.Trim(); if (Set(ref _case, value)) try { store.CaseName = value; CaseList.Note(Folder, value); RefreshSummary(); } catch (SqliteException ex) { Alert(ex.Message); } } }
    public bool NoFindings => Findings.Count == 0; public bool HasFindings => Findings.Count > 0;
    string _summaryText = ""; /// <summary>The preview on the Findings page. Copying uses exactly this text.</summary>
    public string SummaryText { get => _summaryText; private set => Set(ref _summaryText, value); }
    public string RefreshSummary() => SummaryText = Summary();
    public string FindingsText => Findings.Count == 0 ? "" : $"{Count(Findings.Count, "finding")}: {Findings.Count(f => f.Status == FindingStatus.Confirmed)} confirmed, {Findings.Count(f => f.Status == FindingStatus.Suspected)} suspected, {Findings.Count(f => f.Status == FindingStatus.RuledOut)} ruled out";

    Finding? _finding; public Finding? SelectedFinding { get => _finding; set { Set(ref _finding, value); Raise(nameof(HasSelectedFinding)); } }
    public bool HasSelectedFinding => _finding is not null;
    /// <summary>Filling the list again clears the selection, so the same finding is chosen again afterwards.</summary>
    void ShowFindings(IReadOnlyList<Finding> list, long select = 0) { long was = select > 0 ? select : _finding?.Id ?? 0; Refill(Findings, list); SelectedFinding = Findings.FirstOrDefault(f => f.Id == was) ?? Findings.FirstOrDefault(); }

    public async Task LoadFindingsAsync()
    {
        try
        {
            var (list, flags, gaps) = await Task.Run(() =>
            {
                var f = store.Findings(); var hosts = CaseSummary.InScope(f).Where(a => a.Kind == "Computers").Select(a => a.Value).Take(20);
                return (f, store.Flags(), hosts.Select(h => new GapGroup(h, store.HostTypes(h) is { Count: > 0 } t ? HostGaps.For(store, h, t) : ["The logs from this computer are not loaded in this case, so EvTrace cannot tell what they lack."])).Where(g => g.Gaps.Count > 0).ToList());
            });
            _flags = flags; ShowFindings(list); Refill(Unknowns, gaps);
            Refill(InScope, CaseSummary.InScope(list).GroupBy(a => a.Kind).Select(g => new AffectedGroup(g.Key, [.. g])));
            foreach (var r in Rows) r.Flag = flags.TryGetValue(r.Key, out var st) ? st : null;
            Raise(nameof(NoFindings)); Raise(nameof(HasFindings)); Raise(nameof(FindingsText)); RefreshSummary(); if (_report is not null && !LeadsBusy) FillLeads();
        }
        catch (Exception ex) when (ex is SqliteException or ObjectDisposedException) { Note("ERROR " + ex.Message); }
    }

    /// <summary>Saves the handler's judgement and links the chosen events to it.</summary>
    public async Task<bool> SaveFindingAsync(long id, string title, FindingStatus status, string note, IReadOnlyCollection<long> events)
    {
        bool ok = await RunAsync("Saving finding...", c => Task.Run(() => { long f = store.SaveFinding(id, title, status, note); if (events.Count > 0) store.AddEvidence(f, events, c); }, c));
        if (ok) { await LoadFindingsAsync(); Status = $"Saved in findings as {Finding.Name(status).ToLowerInvariant()}."; }
        return ok;
    }
    public async Task RemoveFindingAsync(Finding f) { if (await RunAsync("Removing finding...", c => Task.Run(() => store.RemoveFinding(f.Id), c))) { await LoadFindingsAsync(); Status = "Finding removed. The events are still in the evidence."; } }
    public string Summary() => CaseSummary.Build(CaseName, Findings, Evidence, [.. Unknowns.Select(u => (u.Computer, u.Gaps))], DateTime.UtcNow);
    public void SaveSummary(string path) { try { Exporter.Text(path, RefreshSummary()); Status = "Summary saved."; } catch (Exception ex) when (ex is IOException or ArgumentException or UnauthorizedAccessException) { Alert(ex.Message); } }

    // ---- report, handover and case files ----
    public ReportInput ReportInput() => new() { Case = CaseName, Findings = [.. Findings], Evidence = [.. Evidence], Gaps = [.. Unknowns.Select(u => (u.Computer, u.Gaps))], OpenLeads = [.. Active.Where(l => !l.Weaker && !_flags.ContainsKey(l.Main))], Scans = _scans, Version = Version, NowUtc = DateTime.UtcNow };
    public static string Version => (System.Reflection.CustomAttributeExtensions.GetCustomAttribute<System.Reflection.AssemblyInformationalVersionAttribute>(typeof(MainViewModel).Assembly)?.InformationalVersion ?? "");
    public CaseFile MakeCaseFile(string author) => new() { Name = CaseName, Author = author, Summary = store.CaseText("summary"), NextSteps = store.CaseText("next"), SavedUtc = DateTime.UtcNow, Findings = [.. store.Findings()], Dismissed = [.. store.DismissedLeads()], Logs = [.. Evidence.Select(e => new CaseLog(e.Name, e.Sha256, e.Size))] };
    public bool TrySave(string path, Action save) { try { save(); Note("Saved " + path); return true; } catch (Exception ex) when (ex is IOException or ArgumentException or UnauthorizedAccessException or SqliteException) { Alert(ex.Message); return false; } }
    /// <summary>Fills this new case from a colleague's file and says which logs are still needed.</summary>
    public async Task<string> FillFromAsync(CaseFile c)
    {
        store.AddFindings(c.Findings); foreach (var d in c.Dismissed) store.DismissLead(d.Id, d.Title); store.SetCaseText("summary", c.Summary); store.SetCaseText("next", c.NextSteps); store.SetCaseText("logs", string.Join("\n", c.Logs.Select(l => l.Sha256 + " " + l.Name.ReplaceLineEndings(" "))));
        CaseName = c.Name; await LoadFindingsAsync(); Raise(nameof(FirstRun)); Raise(nameof(MissingLogs)); Raise(nameof(HasMissingLogs)); Raise(nameof(MissingText)); Navigate("Findings"); return $"Opened {Count(c.Findings.Count, "finding")}{(c.Author.Length > 0 ? " from " + c.Author : "")}.{(HasMissingLogs ? " Now add the log files on the Evidence page." : "")}";
    }
    /// <summary>Logs that a colleague's case file is about and that are not in this case yet.</summary>
    public IReadOnlyList<string> MissingLogs => [.. store.CaseText("logs").Split('\n', StringSplitOptions.RemoveEmptyEntries).Where(l => l.Length > 65 && !Evidence.Any(e => e.Sha256 == l[..64])).Select(l => l[65..])];
    public bool HasMissingLogs => MissingLogs.Count > 0;
    public string MissingText => MissingLogs is not { Count: > 0 } m ? "" : $"This case also needs {string.Join(", ", m.Take(6))}{(m.Count > 6 ? $" and {m.Count - 6} more" : "")}. Add the same {(m.Count == 1 ? "file" : "files")}, and the findings connect to their events. EvTrace recognizes them by SHA-256.";

    // ---- time zone ----
    public bool UseLocal
    {
        get => !TimeText.IsUtc;
        set
        {
            if (value == UseLocal) return;
            // Typed times keep their meaning when the zone changes.
            long? a = null, b = null; bool good = true; try { a = TimeText.ParseBound(From); b = TimeText.ParseBound(Before); } catch (FormatException) { good = false; }
            TimeText.Zone = value ? TimeZoneInfo.Local : TimeZoneInfo.Utc;
            if (good) { From = Typed(a); Before = Typed(b); }
            foreach (var n in new[] { nameof(UseLocal), nameof(UseUtc), nameof(ZoneText), nameof(StripNote), nameof(TimelineCaption), nameof(ChartStart), nameof(ChartEnd) }) Raise(n);
            if (_story is { } st) ShowStory(st); if (_report is not null) { FillLeads(); _ = LoadLeadEventsAsync(); } ShowFindings(Findings.ToList()); ZoneChanged();
        }
    }
    public bool UseUtc { get => !UseLocal; set => UseLocal = !value; }
    public string ZoneText => TimeText.IsUtc ? "UTC" : $"local, {TimeText.ZoneName(Rows.FirstOrDefault()?.Ticks)}";
    public Action ZoneChanged { get; set; } = () => { };
    static string Typed(long? t) => TimeText.Display(t, "yyyy-MM-dd HH:mm:ss.FFFFFFF");
    public string ChartStart => Buckets.Count == 0 ? "" : Buckets[0].Label;
    public string ChartEnd => Buckets.Count == 0 ? "" : TimeText.Display(Buckets[^1].EndTicks, "yyyy-MM-dd HH:mm:ss");

    // ---- status ----
    bool _busy; public bool Busy { get => _busy; private set { Set(ref _busy, value); Raise(nameof(Idle)); Raise(nameof(EmptyText)); if (value) _ = SlowAsync(++_work); else { _work++; Ready = true; } } }
    public bool Idle => !Busy;
    int _work; bool _ready = true;
    /// <summary>
    /// False while something takes longer than a moment. Buttons and boxes follow this and not Idle: a search takes a few milliseconds,
    /// and turning everything off and on again each time makes other programs that listen to the window hold it up.
    /// </summary>
    public bool Ready { get => _ready; private set { if (_ready == value) return; Set(ref _ready, value); Raise(nameof(CanExport)); } }
    async Task SlowAsync(int work) { await Task.Delay(400); if (work == _work && Busy) Ready = false; }
    /// <summary>For a click or key that comes while a short piece of work is still running.</summary>
    public async Task WhenIdleAsync() { while (Busy && Ready) await Task.Delay(15); }
    public bool CanExport => Ready && HasRows;
    string _status = ""; /// <summary>Raised even when the text repeats, so that the same message can be shown again.</summary>
    public string Status { get => _status; private set { _status = value; Raise(); } }
    string _summary = ""; /// <summary>Shown only when the list does not hold every match, or the search failed.</summary>
    public string Matches { get => _summary; private set => Set(ref _summary, value); }
    string _metrics = ""; public string Metrics { get => _metrics; private set => Set(ref _metrics, value); }
    string _log = ""; public string Log { get => _log; private set => Set(ref _log, value); }
    public string About => $"EvTrace {Version}. GPL-3.0-only. No warranty.\nLocal index: {store.IndexPath}\nSQLite {EventStore.SqliteVersion}, .NET {Environment.Version}";

    public void Note(string text) { var s = Log + $"{DateTime.UtcNow:HH:mm:ss} UTC  {text}\n"; Log = s.Length > 200_000 ? s[^150_000..] : s; }
    public void Say(string text) => Status = text;

    public void LoadSaved()
    {
        ShowEvidence(); Refill(History, store.History()); _case = store.CaseName; CaseList.Note(Folder, _case); Raise(nameof(CaseName)); LoadHayabusa(); _ = LoadFindingsAsync(); _ = FindLeadsAsync();
        Note($"Index opened: {store.IndexPath}"); if (Heartbeat.LastFreeze(Folder) is { Length: > 0 } last) Note(last);
    }
    static void Refill<T>(ObservableCollection<T> to, IEnumerable<T> from) { to.Clear(); foreach (var x in from) to.Add(x); }

    /// <summary>Runs one cancellable background operation and reports how it ended.</summary>
    async Task<bool> RunAsync(string status, Func<CancellationToken, Task> work, bool quiet = false)
    {
        if (Busy) return false;
        using var c = new CancellationTokenSource(); _cancel = c; Busy = true; Status = status;
        try { await work(c.Token); return true; }
        catch (OperationCanceledException) { Status = "Cancelled."; Note("Cancelled."); return false; }
        catch (Exception ex) { Status = "Failed. See the message or Diagnostics."; Note($"ERROR {ex.Message}"); if (!quiet) Alert(ex.Message); return false; }
        finally { _cancel = null; Busy = false; }
    }
    public void Cancel() { if (_cancel is { } c) { Status = "Cancelling..."; c.Cancel(); } }

    // ---- evidence ----
    public async Task ImportAsync(IReadOnlyList<string> paths)
    {
        if (paths.FirstOrDefault(CaseFile.LooksLike) is { } shared) { OpenCaseFile(shared); return; }
        if (paths.FirstOrDefault(p => Hayabusa.LooksLikePackage(p) || Hayabusa.LooksLikeFolder(p)) is { } tool)
        {
            OpenHaya(); if (Directory.Exists(tool)) ChooseHaya(tool); else HayaProblem = "Extract this ZIP first: right-click it and choose Extract All."; paths = [.. paths.Where(p => p != tool)]; if (paths.Count == 0) return;
        }
        var results = await Task.Run(() => Hayabusa.FindResults(paths)); paths = [.. paths.Where(p => !results.Contains(p))]; if (paths.Count == 0 && results.Count > 0) { await AddResultsAsync(results); return; }
        var files = EvidenceFiles.Expand(paths).Where(p => _sources.Any(s => s.CanRead(p))).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (files.Count == 0) { Status = "Nothing added. EvTrace reads .evtx files, folders that contain them, and Event Viewer .xml exports."; return; }
        await StopLeadsAsync();
        int added = 0; var problems = new List<string>(); string last = "";
        await RunAsync("Importing...", async cancel =>
        {
            var progress = new Progress<ImportProgress>(p => { if (Busy && !cancel.IsCancellationRequested) Status = p.Stage == "Hashing" ? $"Hashing {p.File}, {(p.BytesTotal == 0 ? 100 : 100 * p.BytesDone / p.BytesTotal)}%" : $"{p.Stage} {p.File}, {p.Events:N0} events"; });
            int n = 0;
            foreach (var file in files)
            {
                Note($"Reading {++n} of {files.Count}: {file}");
                try
                {
                    var r = await Task.Run(() => store.Import(file, _sources.First(s => s.CanRead(file)), progress, cancel), cancel);
                    last = $"{Path.GetFileName(file)}: {r.Message}"; Note(last);
                    if (!r.AlreadyIndexed) added++;
                    if (r.Item is { Notes.Length: > 0 } && !r.AlreadyIndexed) Note(r.Item.Notes);
                }
                catch (Exception ex) when (ex is not OperationCanceledException) { problems.Add($"{Path.GetFileName(file)}: {ex.Message}"); Note("ERROR " + problems[^1]); }
            }
        });
        ShowEvidence(); // files finished before a cancel stay indexed
        if (problems.Count > 0) Status = "Some files were not indexed. See Diagnostics.";
        if (problems.Count > 0) Alert("These files were not indexed:\n\n" + string.Join("\n", problems.Take(8)) + (problems.Count > 8 ? $"\n...and {problems.Count - 8} more, listed in Diagnostics." : ""));
        if (added > 0 && HasFindings) await LoadFindingsAsync(); // new logs can connect findings and fill gaps
        if (added > 0) { ResetFilters(); await SearchAsync(false); Navigate(results.Count > 0 ? "Leads" : "Explorer"); }
        else if (problems.Count == 0 && last.Length > 0) Status = last;
        if (results.Count > 0 && Evidence.Count > 0) { await AddResultsAsync(results); return; }
        if (added > 0 || _report is null) _ = FindLeadsAsync();
    }

    public async Task RemoveEvidenceAsync(EvidenceItem item)
    {
        await StopLeadsAsync();
        if (await RunAsync($"Removing {item.Name} from the index...", c => Task.Run(() => store.RemoveEvidence(item.Id, c), c)))
        { ShowEvidence(); _scans = store.Scans(); Note($"Removed {item.Name} from the index. The original file was not touched."); await LoadFindingsAsync(); Detail = null; _back.Clear(); ShowStory(null); ShowTree(null, null); ResetFilters(); await SearchAsync(false); }
        await FindLeadsAsync();
    }

    public Task VerifyAsync(EvidenceItem item) => RunAsync($"Hashing {item.Name}...", async c =>
    {
        string now = await Task.Run(() => EventStore.HashFile(item.Path, null, c), c);
        bool same = now == item.Sha256;
        Note($"Hash check {item.Name}: {(same ? "unchanged" : "CHANGED")} since import. SHA-256 now {now}, at import {item.Sha256}.");
        Status = same ? $"{item.Name} is unchanged since import (SHA-256 matches)." : $"{item.Name} has CHANGED since import.";
        if (!same) Alert($"{item.Name} is not the file that was imported. Its SHA-256 is different.");
    });

    // ---- search ----
    public void ResetFilters() { Keyword = Ids = From = Before = Computer = Provider = ""; Clue = null; _keys = null; File = AllFiles; Field = AllFields; Mode = 0; }

    EventQuery BuildQuery()
    {
        var q = new EventQuery { Keyword = Keyword, Field = Field == AllFields ? "" : Field, Mode = (MatchMode)Mode, Ids = EventQuery.ParseIds(Ids), Computer = Computer, Provider = Provider, Clue = Clue, Keys = _keys, EvidenceId = File.Id, StartTicks = TimeText.ParseBound(From), EndTicks = TimeText.ParseBound(Before), Limit = Limits[LimitIndex] };
        q.Validate(); return q;
    }

    public async Task SearchAsync(bool remember = true)
    {
        if (Busy) return;
        EventQuery q;
        try { q = BuildQuery(); } catch (Exception ex) when (ex is FormatException or ArgumentException) { Status = "Search not started."; Alert(ex.Message); return; }
        // The boxes stay usable during the search, so what was searched for is noted now.
        var tags = Tags(); var entry = new HistoryEntry(DateTime.UtcNow, Keyword, Ids, Field, (MatchMode)Mode, TimeText.UtcText(q.StartTicks), TimeText.UtcText(q.EndTicks)); string file = File.Id == 0 ? "" : File.Name;
        await RunAsync("Searching...", async cancel =>
        {
            var clock = System.Diagnostics.Stopwatch.StartNew();
            var old = _session; _session = null;
            var r = await Task.Run(() =>
            {
                old?.Dispose();
                var s = store.Search(q, cancel);
                try
                {
                    foreach (var c in Columns) Fill(s.Rows, c, cancel);
                    // Read what the first screen needs here, so that the window does not wait for the disk.
                    foreach (var row in s.Rows) { row.Read = LogData; row.Explain = Sentence; }
                    foreach (var row in s.Rows.Take(FirstScreen)) { cancel.ThrowIfCancellationRequested(); _ = row.Data; if (ShowNotes) _ = row.What; }
                    return (S: s, Fields: s.FieldStats(cancel), Types: s.TypeStats(cancel), Hosts: s.Computers(cancel), Buckets: s.Timeline(cancel), Flags: store.Flags());
                }
                catch { s.Dispose(); throw; }
            }, cancel);
            Heartbeat.Step = "showing the results of a search"; _session = r.S; if (!tags.SequenceEqual(Chips)) Refill(Chips, tags);
            foreach (var row in r.S.Rows) { row.Flag = r.Flags.TryGetValue(row.Key, out var st) ? st : null; }
            Rows = r.S.Rows; _allFields = r.Fields; FilterFields(); Types = r.Types; Buckets = r.Buckets; Values = []; ValueField = ""; ValueTitle = "Select a discovered field in Explorer, then click Values.";
            // Keep choices from earlier results so that a zero-hit search does not lose the chosen field or host.
            foreach (var f in r.Fields.Select(f => f.Name).Except(FieldNames, StringComparer.OrdinalIgnoreCase).ToList()) Insert(FieldNames, f, 1);
            foreach (var h in r.Hosts.Except(Computers, StringComparer.OrdinalIgnoreCase).ToList()) Insert(Computers, h, 1);
            Metrics = Evidence.Count == 0 ? "" : $"{(Chips.Count == 0 && entry.Keyword.Length == 0 ? Count(r.S.Total, "event") : Count(r.S.Total, "match", "matches"))}, {Count(r.Hosts.Count, "computer")}";
            Matches = r.S.Total > Rows.Count ? $"{r.S.Total:N0} matches. The newest {Rows.Count:N0} are listed; counts, timeline and field values cover all of them." : "";
            Status = "";
            Note($"Search keyword='{q.Keyword}' field='{q.Field}' mode={q.Mode} ids='{entry.Ids}' host='{q.Computer}' file='{file}' provider='{q.Provider}' everything about='{q.Clue?.Label}' from='{entry.Start}' before='{entry.End}': {r.S.Total:N0} matches, {clock.ElapsedMilliseconds} ms");
            if (remember) _ = Remember(entry);
        });
        Heartbeat.Step = "selecting the first event"; Selected = Rows.FirstOrDefault(); Heartbeat.Step = "";
        if (_session is null) { Rows = []; Fields = []; Types = []; Buckets = []; Values = []; Matches = "The last search did not finish. Search again to see results."; }
    }

    const int FirstScreen = 40; Task _remembering = Task.CompletedTask;
    /// <summary>Saves a search in the background, one after the other. The window does not wait for the disk.</summary>
    async Task Remember(HistoryEntry entry)
    {
        var before = _remembering; var mine = Task.Run(async () => { await before.ConfigureAwait(false); try { store.AddHistory(entry); return store.History(); } catch (Exception ex) when (ex is SqliteException or ObjectDisposedException) { return null; } }); _remembering = mine;
        if (await mine is { } list && _remembering == mine) Refill(History, list);
    }
    string LogData(EventRow r) { using var _ = new Named("reading an event for the list"); try { return EventCatalog.LogData(store.Load(r.Key)); } catch (Exception ex) when (ex is KeyNotFoundException or SqliteException or InvalidDataException) { return r.Preview; } }
    readonly struct Named : IDisposable { readonly string _was; readonly bool _mine; public Named(string step) { _was = Heartbeat.Step; _mine = System.Windows.Application.Current?.Dispatcher.CheckAccess() == true; if (_mine) Heartbeat.Step = step; } public void Dispose() { if (_mine) Heartbeat.Step = _was; } }
    string Sentence(EventRow r) { try { return Describe.Event(store.Load(r.Key)); } catch (Exception ex) when (ex is KeyNotFoundException or SqliteException or InvalidDataException) { return ""; } }
    static string Count(long n, string one, string? many = null) => $"{n:N0} {(n == 1 ? one : many ?? one + "s")}";
    static void Insert(ObservableCollection<string> list, string s, int from) { int i = from; while (i < list.Count && string.Compare(list[i], s, StringComparison.OrdinalIgnoreCase) < 0) i++; list.Insert(i, s); }
    void FilterFields() => Fields = [.. _allFields.Where(f => f.Name.Contains(FieldFilter, StringComparison.OrdinalIgnoreCase))];

    /// <summary>The tags name the filters that made the list. They change once, with a search, so typing never moves the page.</summary>
    List<Chip> Tags()
    {
        var now = new List<Chip>();
        void Add(string key, string label, string v) { if (v.Length > 0) now.Add(new(key, $"{label}: {(v.Length > 38 ? v[..38] + "..." : v)}   \u00D7")); }
        Add("Keys", "Lead", _keys is null ? "" : _keysLabel); Add(nameof(Clue), "Everything about", Clue?.Label ?? ""); Add(nameof(Ids), "IDs", Ids); Add(nameof(Provider), "Provider", Provider); Add(nameof(Field), "Field", Field == AllFields ? "" : Field); Add(nameof(Mode), "Match", Mode == 0 ? "" : Modes[Mode]);
        Add(nameof(Computer), "Computer", Computer); Add(nameof(File), "File", File.Id == 0 ? "" : File.Name); Add(nameof(From), "From", From); Add(nameof(Before), "Before", Before); Add(nameof(LimitIndex), "List up to", LimitIndex == 1 ? "" : Limits[LimitIndex].ToString("N0"));
        return now;
    }
    public Task RemoveChipAsync(string key)
    {
        if (Busy) return Task.CompletedTask;
        switch (key)
        {
            case "Keys": _keys = null; break; case nameof(Clue): Clue = null; break; case nameof(Ids): Ids = ""; Provider = ""; break; case nameof(Provider): Provider = ""; break; case nameof(Field): Field = AllFields; Mode = 0; break; case nameof(Mode): Mode = 0; break;
            case nameof(Computer): Computer = ""; break; case nameof(File): File = AllFiles; break; case nameof(From): From = ""; break; case nameof(Before): Before = ""; break; case nameof(LimitIndex): LimitIndex = 1; break;
        }
        return SearchAsync();
    }

    /// <summary>Exact search or exclusion for one value. From an event it starts fresh, so old filters cannot hide related evidence.</summary>
    public Task PivotAsync(string field, string value, bool exclude, bool keepFilters)
    {
        if (Busy) return Task.CompletedTask;
        if (!keepFilters) ResetFilters();
        if (!FieldNames.Contains(field)) Insert(FieldNames, field, 1);
        Field = field; Keyword = value; Mode = exclude ? 2 : 1; Navigate("Explorer");
        return SearchAsync();
    }
    /// <summary>Every event, on every computer, that names this user, address, computer or file.</summary>
    public Task ShowEverythingAsync(Clue clue) { if (Busy) return Task.CompletedTask; ResetFilters(); Clue = clue; Navigate("Explorer"); return SearchAsync(); }
    public Task PivotTypeAsync(TypeStat t) { if (Busy) return Task.CompletedTask; Ids = t.Id < 0 ? "" : t.Id.ToString(); Provider = t.Provider; Navigate("Explorer"); return SearchAsync(); }
    public Task PivotTimeAsync(TimeBucket from, TimeBucket to) { if (Busy) return Task.CompletedTask; From = Typed(from.StartTicks); Before = Typed(to.EndTicks); Navigate("Explorer"); return SearchAsync(); }
    public Task RestoreAsync(HistoryEntry h) { if (Busy) return Task.CompletedTask; ResetFilters(); if (!FieldNames.Contains(h.Field)) Insert(FieldNames, h.Field, 1); Keyword = h.Keyword; Ids = h.Ids; Field = h.Field; Mode = (int)h.Mode; From = TimeText.Display(TimeText.Utc(h.Start), "yyyy-MM-dd HH:mm:ss.FFFFFFF"); Before = TimeText.Display(TimeText.Utc(h.End), "yyyy-MM-dd HH:mm:ss.FFFFFFF"); Navigate("Explorer"); return SearchAsync(); }

    public Task ShowValuesAsync(string field) => _session is not { } s ? Task.CompletedTask : RunAsync($"Counting values of {field}...", async c =>
    {
        var v = await Task.Run(() => s.ValueStats(field, 100, c), c);
        ValueField = field; Values = v.Rows; ValueTitle = $"{field}: {v.Distinct:N0} distinct values{(v.Distinct > v.Rows.Count ? $", {v.Rows.Count} most common shown" : "")}. Percentages are of all {s.Total:N0} matches.";
        Status = ""; Navigate("Values");
    });

    // ---- columns ----
    void Fill(IReadOnlyList<EventRow> rows, CustomColumn c, CancellationToken cancel) { var v = store.FieldValues(c.Field, rows.Select(r => r.Key).ToHashSet(), cancel); foreach (var r in rows) r.Extra[c.Key] = v.GetValueOrDefault(r.Key, ""); }
    int _columnSerial;
    public async Task<CustomColumn?> AddColumnAsync(string field)
    {
        if (Columns.Any(c => c.Field.Equals(field, StringComparison.OrdinalIgnoreCase))) { Status = "That column is already in the table."; return null; }
        if (Columns.Count >= 12) { Status = "The table has 12 added columns, which is the most allowed. Reset columns to start over."; return null; }
        var col = new CustomColumn(field, "c" + ++_columnSerial); var rows = Rows;
        return await RunAsync($"Adding {field}...", async c => { await Task.Run(() => Fill(rows, col, c), c); Columns.Add(col); Status = $"Added column {field}."; }) ? col : null;
    }

    // ---- events ----
    async Task LoadPreviewAsync()
    {
        int request = ++_previewRequest; var row = Selected;
        if (row is null) { Detail = null; return; }
        try { var d = await Task.Run(() => store.Load(row.Key)); if (request == _previewRequest) Detail = d; }
        catch (Exception ex) when (ex is KeyNotFoundException or SqliteException or InvalidDataException) { if (request == _previewRequest) { Detail = null; Note("ERROR " + ex.Message); Status = ex.Message; } }
    }
    public Task ExportAsync(string path) => RunAsync("Exporting...", async c =>
    {
        var rows = Rows;
        await Task.Run(() => { if (Path.GetExtension(path).Equals(".csv", StringComparison.OrdinalIgnoreCase)) Exporter.Csv(path, rows, [.. Columns.Select(x => (x.Field, x.Key))], c); else Exporter.EventsJson(path, rows, store.Load, c); }, c);
        Status = $"Exported {rows.Count:N0} listed events to {path}" + (_session is { } s && s.Total > rows.Count ? $" ({s.Total:N0} match in total; raise the limit to export more)" : ""); Note(Status);
    });

    public void Close() { _nearCancel?.Cancel(); CancelLeads(); CancelHaya(); try { Task.WaitAll([_leadTask, _remembering, Task.Run(async () => { try { await _hayaTask.ConfigureAwait(false); } catch { } })], 8000); } catch (AggregateException) { } _session?.Dispose(); _session = null; }
}
