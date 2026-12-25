namespace EvTrace.Core;

public sealed class ProcessNode
{
    public required string Guid { get; init; }
    public string Image { get; set; } = "";
    public string CommandLine { get; set; } = "";
    /// <summary>The creation record that supports this node, or null when it is missing or contradictory.</summary>
    public EventRow? Event { get; set; }
    public string State { get; set; } = "";
    public bool IsSelected { get; set; }
    public string? ParentGuid { get; set; }
    public List<ProcessNode> Children { get; } = [];
    public string Title => Image.Length > 0 ? Image : "Unknown process";
    public string Program => Title[(Title.LastIndexOfAny(['\\', '/']) + 1)..];
    public string Started => Event is { } e ? TimeText.Display(e.Ticks, "yyyy-MM-dd HH:mm:ss") : "";
    public bool HasState => State.Length > 0;
    /// <summary>What was run. The full path stands in when no command line was recorded.</summary>
    public string Line => CommandLine.Length > 0 ? CommandLine : Image;
    public string Detail => string.Join("\n", new[] { Image, CommandLine, State, Event?.Utc is { Length: > 0 } u ? $"Started {u} UTC" : "", Guid }.Where(s => s.Length > 0));
}

/// <summary>One of the processes that an event names.</summary>
public sealed record ProcessChoice(string Role, string Program, string Part) { public string Text => Part.Length > 0 ? $"{Program}, which {Part}" : Program; }

/// <summary>A tree, a tree with a warning, or no tree and the reason. Title and Reason are empty when there is nothing to explain.</summary>
public sealed record ProcessTreeResult(ProcessTrace? Trace, string Title, string Reason, string Remark = "");

public sealed record ProcessTrace(ProcessNode Root, string Computer, IReadOnlyList<CorrelatedEvent> Related, IReadOnlyList<string> Notes);

/// <summary>Builds a process tree from Sysmon GUIDs across all indexed evidence. Gaps and conflicts are shown, never guessed.</summary>
public sealed class ProcessTracer(IEventStore store)
{
    const int MaxAncestors = 32, MaxDepth = 6, MaxNodes = 1000;
    public static readonly string[] Roles = ["ProcessGuid", "SourceProcessGuid", "TargetProcessGuid", "ParentProcessGuid"];

    /// <summary>The first process role in this event with a usable GUID, or null.</summary>
    public static string? DefaultRole(EventDetail ev) =>
        ev.Row.Provider.Equals(EventCatalog.Sysmon, StringComparison.OrdinalIgnoreCase) ? Roles.FirstOrDefault(r => CorrelationEngine.ParseGuid(ev.Get(r)) is not null) : null;

    /// <summary>The processes this event names. Some Sysmon events have two: one that acted, and one that it was done to.</summary>
    public static IReadOnlyList<ProcessChoice> Choices(EventDetail ev) => DefaultRole(ev) is null ? [] :
        [.. Roles.Where(r => r != "ParentProcessGuid" && CorrelationEngine.ParseGuid(ev.Get(r)) is not null)
            .Select(r => new ProcessChoice(r, Name(ImageOf(ev, r)) is { Length: > 0 } n ? n : "Unknown program", r switch { "SourceProcessGuid" => "did it", "TargetProcessGuid" => "had it done to it", _ => "" }))];

    static string ImageOf(EventDetail ev, string role) => ev.Get(role switch { "SourceProcessGuid" => "SourceImage", "TargetProcessGuid" => "TargetImage", "ParentProcessGuid" => "ParentImage", _ => "Image" });
    static string Name(string path) => path[(path.LastIndexOfAny(['\\', '/']) + 1)..];

    /// <summary>
    /// The tree for any event, or the reason why there is none. The Story follows the same process, so the two always agree.
    /// </summary>
    public ProcessTreeResult For(EventDetail ev, string? role = null, CancellationToken cancel = default)
    {
        const string NoTree = "No process tree for this event", StoryHelps = " The Story tab still shows the events that are connected to it.";
        string host = ev.Row.Computer;
        if (host.Length == 0) return new(null, NoTree, "The event does not name a computer, so it cannot be connected to a program.");
        if (ev.Row.Ticks is null) return new(null, NoTree, "The event has no usable time, so it cannot be connected to a program.");
        ProcessTreeResult Nothing(string reason) => HasStarts(host, cancel) ? new(null, NoTree, reason + StoryHelps)
            : new(null, "A process tree cannot be made from these logs", $"The logs from {host} have no program starts: no Sysmon event 1 and no Security event 4688. Nothing in them says which program started which.{StoryHelps}\n\nIf you have the Security or Sysmon log of this computer, add it on the Evidence page. To have program starts recorded in future, turn on Audit Process Creation in Windows, or install Sysmon.");

        if (DefaultRole(ev) is { } own)
        {
            var use = role is not null && CorrelationEngine.ParseGuid(ev.Get(role)) is not null ? role : own;
            var t = Trace(ev, use, cancel)!; var me = Selected(t.Root)!; string name = Name(me.Image) is { Length: > 0 } n ? n : "this program";
            if (me.Event is not null) return new(t, "", "");
            if (me.State.StartsWith("Conflict", StringComparison.Ordinal)) return new(t, $"The start of {name} is unclear", "Different records claim to have started it under one ID, so EvTrace does not choose a parent.");
            if (t.Root == me && me.Children.Count == 0 && !HasStarts(host, cancel)) return Nothing("");
            return new(t, $"The start of {name} was not recorded", "It may have been running before these logs begin. EvTrace cannot tell what started it." + (me.Children.Count > 0 ? " The programs that it started are shown." : " No program that it started was recorded either."));
        }
        if (SecurityProcesses.IsCreation(ev)) return new(TraceSecurity(ev, cancel), "", "");

        var made = CreationFor(ev, out string named, out string problem, cancel);
        if (made is not null)
        {
            var t = SecurityProcesses.IsCreation(made) ? TraceSecurity(made, cancel) : Trace(made, "ProcessGuid", cancel);
            if (t is not null) return new(t, "", "", $"This event names a program only by its process ID. {Name(Selected(t.Root)!.Image)} had that ID at the time, so the link is probable, not certain.");
        }
        return Nothing(problem.Length > 0 ? $"It names {(named.Length > 0 ? named : "a program")} by its process ID, but that program cannot be followed. {problem}" : $"\u201c{ev.Row.Description}\u201d does not say which program on this computer was behind it.");
    }

    /// <summary>The program that the tree was made for.</summary>
    public static ProcessNode? Selected(ProcessNode n) => n.IsSelected ? n : n.Children.Select(Selected).FirstOrDefault(x => x is not null);
    bool HasStarts(string host, CancellationToken cancel) =>
        store.FindByIdentifier(new([], []) { Computer = host, Providers = [EventCatalog.Sysmon], Ids = [1], Limit = 1 }, cancel).Count > 0
        || store.FindByIdentifier(new([], []) { Computer = host, Providers = [EventCatalog.Security], Ids = [4688], Limit = 1 }, cancel).Count > 0;

    /// <summary>The recorded start of the process that an event without a Sysmon GUID names by process ID, or null.</summary>
    /// <param name="problem">Why it cannot be followed. Empty when the event names no process.</param>
    public EventDetail? CreationFor(EventDetail ev, out string named, out string problem, CancellationToken cancel = default)
    {
        named = problem = ""; if (ev.Row.Ticks is not long at || ev.Row.Computer.Length == 0) return null;
        if (SecurityProcesses.IsCreation(ev)) return ev;
        var procs = new SecurityProcesses(store, ev.Row.Computer);
        if (ev.Row.Provider is "Microsoft-Windows-PowerShell" or "PowerShellCore")
        {
            string pid = ev.Get("System/Execution/@ProcessID"); if (CorrelationEngine.ParseNumber(pid) is not > 4) return null;
            named = "PowerShell"; return procs.Creation(pid, at, "", out problem, cancel) ?? SysmonByPid(ev.Row.Computer, pid, at, cancel);
        }
        if (!ev.Row.Provider.Equals(EventCatalog.Security, StringComparison.OrdinalIgnoreCase) || CorrelationEngine.ParseNumber(ev.Get("ProcessId")) is not > 4) return null;
        named = Name(ev.Get("ProcessName")); if (named == "-") named = "";
        return procs.Creation(ev.Get("ProcessId"), at, ev.Get("ProcessName"), out problem, cancel);
    }

    EventDetail? SysmonByPid(string host, string pid, long at, CancellationToken cancel)
    {
        var row = store.FindByIdentifier(new(["ProcessId"], CorrelationEngine.NumberSpellings(pid)) { Computer = host, Providers = [EventCatalog.Sysmon], Ids = [1, 5], EndTicks = at + 1, Limit = 5000 }, cancel).LastOrDefault();
        return row?.Id == 1 ? store.Load(row.Key) : null;
    }

    /// <summary>Tree from Security 4688 records. Links use process id, time and the recorded parent name.</summary>
    public ProcessTrace? TraceSecurity(EventDetail ev, CancellationToken cancel = default)
    {
        if (!SecurityProcesses.IsCreation(ev) || ev.Row.Computer.Length == 0 || ev.Row.Ticks is null) return null;
        var procs = new SecurityProcesses(store, ev.Row.Computer); var notes = new List<string> { "Built from Windows process auditing (4688). Windows reuses process IDs, so these links are probable, not certain." };
        static ProcessNode Make(EventDetail d) => new() { Guid = "PID " + (CorrelationEngine.ParseNumber(d.Get("NewProcessId"))?.ToString() ?? "?"), Image = d.Get("NewProcessName"), CommandLine = d.Get("CommandLine"), Event = d.Row };
        var selected = Make(ev); selected.IsSelected = true; var seen = new HashSet<long> { ev.Row.Key }; var root = selected; var cur = ev;
        for (int i = 0; i < MaxAncestors; i++)
        {
            var parent = procs.Parent(cur, out string problem, cancel);
            if (parent is null) { if (cur.Get("ParentProcessName").Length > 1) { var p = new ProcessNode { Guid = "", Image = cur.Get("ParentProcessName"), State = "Name reported by its child. " + problem }; p.Children.Add(root); root = p; } break; }
            if (!seen.Add(parent.Row.Key)) break;
            var n = Make(parent); n.Children.Add(root); root = n; cur = parent;
        }
        int nodes = seen.Count;
        void Down(ProcessNode node, EventDetail d, int depth)
        {
            if (depth >= MaxDepth) return;
            foreach (var c in procs.Children(d, cancel)) { if (nodes >= MaxNodes || !seen.Add(c.Row.Key)) continue; nodes++; var n = Make(c); node.Children.Add(n); Down(n, c, depth + 1); }
        }
        Down(selected, ev, 0);
        if (nodes >= MaxNodes) notes.Add($"The tree stops at {MaxNodes} processes.");
        var pivot = new Pivot(PivotKind.ProcessId, "NewProcessId", ev.Get("NewProcessId"), LinkStrength.Candidate, "");
        var links = new CorrelationEngine(store).Correlate(ev, pivot, cancel);
        var related = links.Events.Append(new CorrelatedEvent(ev.Row, LinkStrength.Strong, "NewProcessId", "The selected event", 1)).OrderBy(e => e.Row.Ticks).ToList();
        return new(root, ev.Row.Computer, related, notes);
    }

    public ProcessTrace? Trace(EventDetail ev, string role, CancellationToken cancel = default)
    {
        string host = ev.Row.Computer;
        if (host.Length == 0 || !ev.Row.Provider.Equals(EventCatalog.Sysmon, StringComparison.OrdinalIgnoreCase) || CorrelationEngine.ParseGuid(ev.Get(role)) is not { } guid) return null;
        var notes = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var selected = Node(host, guid.ToString("B"), cancel); if (selected.Image.Length == 0) selected.Image = ImageOf(ev, role);
        selected.IsSelected = true; seen.Add(selected.Guid);

        var root = selected;
        for (int i = 0; root.ParentGuid is { } parentGuid; i++)
        {
            if (!seen.Add(parentGuid)) { notes.Add("The records describe a parent loop, which is not possible. The chain stops there."); break; }
            if (i >= MaxAncestors) { notes.Add($"Only {MaxAncestors} ancestors are shown."); break; }
            var parent = Node(host, parentGuid, cancel);
            if (parent.Event is null && parent.Image.Length == 0 && root.Event is { } child)
            {
                var d = store.Load(child.Key);
                parent.Image = d.Get("ParentImage"); parent.CommandLine = d.Get("ParentCommandLine");
                if (parent.Image.Length > 0) parent.State += ", name reported by its child";
            }
            parent.Children.Add(root); root = parent;
        }
        int nodes = seen.Count;
        AddChildren(selected, 0);
        if (nodes >= MaxNodes) notes.Add($"The tree stops at {MaxNodes} processes.");

        void AddChildren(ProcessNode node, int depth)
        {
            if (depth >= MaxDepth) { notes.Add($"Descendants deeper than {MaxDepth} levels are not shown."); return; }
            var rows = store.FindByIdentifier(new(["ParentProcessGuid"], CorrelationEngine.GuidSpellings(node.Guid)) { Computer = host, Providers = [EventCatalog.Sysmon], Ids = [1], Limit = MaxNodes }, cancel);
            foreach (var g in rows.Select(r => CorrelationEngine.ParseGuid(store.Load(r.Key).Get("ProcessGuid"))).OfType<Guid>().Select(g => g.ToString("B")).Distinct())
            {
                if (nodes >= MaxNodes) return;
                if (!seen.Add(g)) continue;
                var c = Node(host, g, cancel); node.Children.Add(c); nodes++;
                AddChildren(c, depth + 1);
            }
        }

        var pivot = new Pivot(PivotKind.ProcessGuid, role, ev.Get(role), LinkStrength.Strong, "");
        var links = new CorrelationEngine(store).Correlate(ev, pivot, cancel);
        // The traced event itself belongs in the activity list.
        var self = new CorrelatedEvent(ev.Row, LinkStrength.Strong, role, "The selected event", 1);
        var related = links.Events.Append(self).OrderBy(e => e.Row.Ticks).ThenBy(e => e.Row.Key).ToList();
        notes.AddRange(links.Notes);
        if (!related.Any(e => e.Row.Id == 5)) notes.Add("When this program ended was not recorded.");
        return new(root, host, related, [.. notes.Distinct()]);
    }

    ProcessNode Node(string host, string guid, CancellationToken cancel)
    {
        var rows = store.FindByIdentifier(new(["ProcessGuid"], CorrelationEngine.GuidSpellings(guid)) { Computer = host, Providers = [EventCatalog.Sysmon], Ids = [1], Limit = 20 }, cancel);
        var made = CorrelationEngine.Collapse(rows).Select(r => store.Load(r.Row.Key)).ToList();
        var node = new ProcessNode { Guid = guid };
        if (made.Count == 0) { node.State = "Start not recorded"; return node; }
        var first = made[0];
        bool conflict = made.Skip(1).Any(m => m.Row.Ticks != first.Row.Ticks || !m.Get("Image").Equals(first.Get("Image"), StringComparison.OrdinalIgnoreCase)
            || CorrelationEngine.ParseGuid(m.Get("ParentProcessGuid")) != CorrelationEngine.ParseGuid(first.Get("ParentProcessGuid")));
        if (conflict) { node.State = $"Conflict: {made.Count} different creation records share this GUID"; return node; }
        node.Event = first.Row; node.Image = first.Get("Image"); node.CommandLine = first.Get("CommandLine");
        node.ParentGuid = CorrelationEngine.ParseGuid(first.Get("ParentProcessGuid"))?.ToString("B");
        return node;
    }
}
