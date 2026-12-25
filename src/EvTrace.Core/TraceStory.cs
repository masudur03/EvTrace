namespace EvTrace.Core;

public enum TraceLink { Selected, Strong, Probable, Lead, TimeOnly }

/// <summary>One line of a story: an event, or several similar events folded together.</summary>
public sealed class TraceStep
{
    public required EventRow Row { get; init; }
    public required TraceLink Link { get; init; }
    public required string Text { get; init; }
    /// <summary>Why EvTrace put this event in the story.</summary>
    public required string Why { get; init; }
    public IReadOnlyList<TraceStep> Folded { get; init; } = [];
    public string Time => Row.Ticks is long t ? new DateTime(t, DateTimeKind.Utc).ToString("yyyy-MM-dd  HH:mm:ss.fff", System.Globalization.CultureInfo.InvariantCulture) : "No time";
    public string LinkText => Link switch { TraceLink.Selected => "You selected this", TraceLink.Strong => "Strong", TraceLink.Probable => "Probable", TraceLink.Lead => "Lead", _ => "Time only" };
    public bool IsSelected => Link == TraceLink.Selected;
}

public sealed record TraceFact(string Label, string Value);

public sealed record TraceStory(EventRow Seed, IReadOnlyList<TraceFact> Facts, IReadOnlyList<TraceStep> Before, TraceStep Selected, IReadOnlyList<TraceStep> After, IReadOnlyList<TraceStep> Nearby, IReadOnlyList<string> NotRecorded);

/// <summary>
/// Answers "what led to this, and what came next?" for any event. It follows the logon session, the process, and then weaker clues,
/// and says how each event is connected. It reports what was not recorded, so that silence is not read as innocence.
/// </summary>
public sealed class TraceEngine(IEventStore store)
{
    const int MaxAncestors = 16, MaxDescendants = 40, FoldAbove = 3;
    static readonly string[] Sec = [EventCatalog.Security], Sys = [EventCatalog.Sysmon];
    /// <summary>Events that mean something on their own. Others in a session are left out and counted.</summary>
    static readonly HashSet<int> SessionEvents = [4624, 4634, 4647, 4648, 4672, 4688, 4697, 4698, 4699, 4702, 4719, 4720, 4722, 4724, 4726, 4728, 4732, 4738, 4756, 5140, 5142, 5145];
    static readonly (string Provider, int[] Ids)[] Notable =
    [
        ("Service Control Manager", [7045]), (EventCatalog.Security, [4697, 4698, 4702, 4719, 4720, 4726, 4728, 4732, 4756]), ("Microsoft-Windows-Eventlog", [104, 1102]),
        ("Microsoft-Windows-TaskScheduler", [106, 140]), ("Microsoft-Windows-Windows Defender", [1116, 1117, 5001]), ("Microsoft-Windows-WMI-Activity", [5861])
    ];

    static bool Is(EventRow r, string provider) => r.Provider.Equals(provider, StringComparison.OrdinalIgnoreCase);
    static string Name(string path) => path[(path.LastIndexOfAny(['\\', '/']) + 1)..];

    public TraceStory Trace(EventDetail seed, CancellationToken cancel = default) => new Builder(store, seed, cancel).Build();

    sealed class Builder(IEventStore store, EventDetail seed, CancellationToken cancel)
    {
        readonly Dictionary<long, (EventRow Row, TraceLink Link, List<string> Why)> _items = [];
        readonly List<TraceFact> _facts = []; readonly List<string> _missing = [];
        readonly string _host = seed.Row.Computer; readonly CorrelationEngine _links = new(store);
        int _skipped;

        void Add(EventRow row, TraceLink link, string why)
        {
            if (row.Key == seed.Row.Key || CorrelationEngine.SameRecord(row, seed.Row)) return;
            foreach (var x in _items.Values) if (x.Row.Key != row.Key && CorrelationEngine.SameRecord(x.Row, row)) { row = x.Row; break; }
            if (!_items.TryGetValue(row.Key, out var old)) { _items[row.Key] = (row, link, [why]); return; }
            if (!old.Why.Contains(why)) { if (link < old.Link) old.Why.Insert(0, why); else old.Why.Add(why); }
            if (link < old.Link) _items[row.Key] = (old.Row, link, old.Why);
        }

        public TraceStory Build()
        {
            var types = _host.Length > 0 ? store.HostTypes(_host, cancel) : [];
            string logonId = "", logonField = "";
            if (_host.Length == 0) _missing.Add("The event does not name a computer, so it cannot be connected to other events.");
            else if (seed.Row.Ticks is null) _missing.Add("The event has no usable time, so it cannot be placed in a story.");
            else
            {
                var processLogon = Processes();
                (logonField, logonId) = LogonOf(seed);
                var sessionSeed = seed;
                if (logonId.Length == 0 && processLogon is { } pl) { (logonField, logonId) = LogonOf(pl); sessionSeed = pl; }
                if (logonId.Length > 0) Session(sessionSeed, logonField, logonId);
                if (seed.Row.Id is 4624 or 4625 && Is(seed.Row, EventCatalog.Security)) FailedLogons(seed);
                ServiceFile();
                Nearby();
                MergeDoubleRecords();
            }
            NotRecorded(types);
            if (_skipped > 0) _missing.Add($"{_skipped:N0} routine events from the same session are left out. Use Related events on the logon to list them.");

            var all = _items.Values.Select(i => Step(i.Row, i.Link, string.Join(". ", i.Why))).ToList();
            var self = Step(seed.Row, TraceLink.Selected, "");
            // Equal times are common, so the record number breaks ties within one log.
            bool Earlier(EventRow r) => r.Ticks != seed.Row.Ticks ? r.Ticks < seed.Row.Ticks : r.EvidenceId == seed.Row.EvidenceId && r.Key < seed.Row.Key;
            var main = all.Where(s => s.Link != TraceLink.TimeOnly).OrderBy(s => s.Row.Ticks).ThenBy(s => s.Row.Key).ToList();
            var near = all.Where(s => s.Link == TraceLink.TimeOnly).OrderBy(s => s.Row.Ticks).ToList();
            return new(seed.Row, _facts, Fold(main.Where(s => Earlier(s.Row))), self, Fold(main.Where(s => !Earlier(s.Row))), near, _missing);
        }

        TraceStep Step(EventRow r, TraceLink link, string why) { cancel.ThrowIfCancellationRequested(); return new() { Row = r, Link = link, Text = Describe.Event(r.Key == seed.Row.Key ? seed : store.Load(r.Key)), Why = why }; }

        /// <summary>Folds runs of the same kind of event, so 200 loaded DLLs take one line. Nothing is removed.</summary>
        static List<TraceStep> Fold(IEnumerable<TraceStep> steps)
        {
            var list = new List<TraceStep>();
            foreach (var g in steps.GroupBy(s => (s.Row.Provider, s.Row.Id, s.Link, s.Why)))
            {
                var items = g.ToList();
                // Process starts are the backbone of the story and stay visible for longer.
                int keep = g.Key.Id is 1 or 4688 ? 12 : g.Key.Id is 7 ? 0 : FoldAbove;
                if (items.Count <= Math.Max(keep, 1)) { list.AddRange(items); continue; }
                list.Add(new() { Row = items[0].Row, Link = items[0].Link, Why = items[0].Why, Folded = items, Text = $"{items.Count:N0} × {items[0].Row.Description.ToLowerInvariant()}, first: {items[0].Text}" });
            }
            return [.. list.OrderBy(s => s.Row.Ticks).ThenBy(s => s.Row.Key)];
        }

        // ---- logon session ----

        static (string Field, string Id) LogonOf(EventDetail d)
        {
            // A new logon and a new process carry the session they start in Target; most other events carry it in Subject.
            string[] order = d.Row.Id is 4624 or 4634 or 4647 or 4688 ? ["TargetLogonId", "SubjectLogonId", "LogonId"] : ["SubjectLogonId", "LogonId", "TargetLogonId"];
            if (!Is(d.Row, EventCatalog.Security) && !Is(d.Row, EventCatalog.Sysmon)) return ("", "");
            foreach (var f in order) if (CorrelationEngine.ParseNumber(d.Get(f)) is ulong n && !CorrelationEngine.IsBuiltInLogon(n)) return (f, d.Get(f));
            return ("", "");
        }

        void Session(EventDetail from, string field, string id)
        {
            var r = _links.Correlate(from, new(PivotKind.LogonId, field, id, LinkStrength.Scoped, ""), cancel);
            bool anchored = r.Strength == LinkStrength.Scoped;
            var link = anchored ? TraceLink.Strong : TraceLink.Lead;
            string why = anchored ? "Same logon session" : "Same logon ID, but the start of the session was not recorded";
            EventDetail? logon = from.Row.Id == 4624 ? from : null;
            foreach (var e in r.Events)
            {
                bool sec = Is(e.Row, EventCatalog.Security);
                if (sec ? !SessionEvents.Contains(e.Row.Id) : e.Row.Id != 1) { if (!_items.ContainsKey(e.Row.Key)) _skipped++; continue; }
                Add(e.Row, link, why);
                if (sec && e.Row.Id == 4624 && logon is null && e.MatchedFields.Contains("TargetLogonId", StringComparison.OrdinalIgnoreCase)) logon = store.Load(e.Row.Key);
            }
            if (r.Truncated) _missing.Add($"This session has more than {CorrelationEngine.MaxResults} events. Only the oldest are included.");
            if (logon is null) return;
            _facts.Add(new("Session", $"{Describe.Event(logon)}, {logon.Row.Utc[..19]} UTC"));
            if (logon.Row.Key != seed.Row.Key) FailedLogons(logon);
            if (CorrelationEngine.ParseGuid(logon.Get("LogonGuid")) is not null)
                foreach (var e in _links.Correlate(logon, new(PivotKind.LogonGuid, "LogonGuid", logon.Get("LogonGuid"), LinkStrength.Strong, ""), cancel).Events)
                    if (!e.Row.Computer.Equals(_host, StringComparison.OrdinalIgnoreCase)) Add(e.Row, TraceLink.Strong, $"Same Kerberos logon, recorded on {e.Row.Computer}");
        }

        /// <summary>Failed attempts in the hour before a logon that share its address or account.</summary>
        void FailedLogons(EventDetail logon)
        {
            if (logon.Row.Ticks is not long at) return;
            void Find(string[] names, string[] values, string why)
            {
                foreach (var row in store.FindByIdentifier(new(names, values) { Computer = _host, Providers = Sec, Ids = [4625], StartTicks = at - TimeSpan.TicksPerHour, EndTicks = at + TimeSpan.TicksPerMinute }, cancel)) Add(row, TraceLink.Lead, why);
            }
            if (CorrelationEngine.NormalizeIp(logon.Get("IpAddress")) is { } ip) Find(["IpAddress"], CorrelationEngine.IpSpellings(ip), $"Failed logon from the same address, {ip}, within the hour before");
            string user = logon.Get("TargetUserName");
            if (user.Length > 1 && !user.EndsWith('$') && !CorrelationEngine.IsServiceName(user)) Find(["TargetUserName"], [user], $"Failed logon for the same account, {user}, within the hour before");
        }

        // ---- processes ----

        /// <summary>Adds the process chain and returns the creation record that ties the process to a session, if any.</summary>
        EventDetail? Processes()
        {
            if (Is(seed.Row, EventCatalog.Sysmon) && ProcessTracer.DefaultRole(seed) is { } role) return SysmonChain(role);
            return SecurityChain();
        }

        EventDetail? SysmonCreation(Guid guid)
        {
            var made = CorrelationEngine.Collapse(store.FindByIdentifier(new(["ProcessGuid"], CorrelationEngine.GuidSpellings(guid.ToString())) { Computer = _host, Providers = Sys, Ids = [1], Limit = 20 }, cancel)).Select(r => store.Load(r.Row.Key)).ToList();
            if (made.Count > 1) _missing.Add($"{made.Count} different records claim to create {Name(made[0].Get("Image"))} under one ID, so its origin is unclear.");
            return made.Count == 1 ? made[0] : null;
        }

        EventDetail? SysmonChain(string role)
        {
            var guid = CorrelationEngine.ParseGuid(seed.Get(role))!.Value;
            var self = seed.Row.Id == 1 && role == "ProcessGuid" ? seed : SysmonCreation(guid);
            string name = self is not null ? Name(self.Get("Image")) : Name(seed.Get(role.StartsWith("Source", StringComparison.Ordinal) ? "SourceImage" : "Image"));
            if (name.Length == 0) name = "this process";
            var chain = new List<string> { name };
            if (self is not null) Add(self.Row, TraceLink.Strong, $"Started {name}, the process in the selected event");
            Activity(seed, role, name);

            var seen = new HashSet<Guid> { guid }; var child = self;
            for (int i = 0; child is not null && i < MaxAncestors; i++)
            {
                string reported = Name(child.Get("ParentImage")), childName = Name(child.Get("Image"));
                if (CorrelationEngine.ParseGuid(child.Get("ParentProcessGuid")) is not { } pg || !seen.Add(pg)) break;
                var parent = SysmonCreation(pg);
                if (reported.Length > 0) chain.Insert(0, reported);
                if (parent is null) { if (reported.Length > 0) _missing.Add($"The start of {reported}, the parent of {childName}, was not recorded. Its name comes from {childName}."); break; }
                Add(parent.Row, TraceLink.Strong, $"Parent process of {childName}"); if (i == 0) ParentActivity(parent); child = parent;
            }
            // What the children did is usually the point of the investigation.
            var queue = new Queue<(Guid Guid, string Name, int Depth)>(); queue.Enqueue((guid, name, 0)); int count = 0;
            while (queue.TryDequeue(out var p) && p.Depth < 5)
                foreach (var row in store.FindByIdentifier(new(["ParentProcessGuid"], CorrelationEngine.GuidSpellings(p.Guid.ToString())) { Computer = _host, Providers = Sys, Ids = [1], Limit = 200 }, cancel))
                {
                    var d = store.Load(row.Key);
                    if (CorrelationEngine.ParseGuid(d.Get("ProcessGuid")) is not { } g || !seen.Add(g)) continue;
                    if (++count > MaxDescendants) { _missing.Add($"Only the first {MaxDescendants} processes started from here are included."); queue.Clear(); break; }
                    string cn = Name(d.Get("Image")); Add(row, TraceLink.Strong, $"Started by {p.Name}"); Activity(d, "ProcessGuid", cn); queue.Enqueue((g, cn, p.Depth + 1));
                }
            _facts.Insert(0, new("Program", string.Join("  >  ", chain)));
            if (self is not null) ScriptBlocks(self.Get("ProcessId"), self.Row.Ticks, name);
            return self;
        }

        /// <summary>What the direct parent did on the network, to files and to the registry. Windows' own launchers do too much unrelated work.</summary>
        void ParentActivity(EventDetail parent)
        {
            string name = Name(parent.Get("Image"));
            if (name.ToLowerInvariant() is "explorer.exe" or "svchost.exe" or "services.exe" or "wininit.exe" or "winlogon.exe" or "") return;
            foreach (var row in store.FindByIdentifier(new(["ProcessGuid"], CorrelationEngine.GuidSpellings(parent.Get("ProcessGuid"))) { Computer = _host, Providers = Sys, Ids = [3, 11, 13, 22], Limit = 200 }, cancel)) Add(row, TraceLink.Strong, $"Done by {name}, the parent process");
        }

        void Activity(EventDetail d, string role, string name)
        {
            var r = _links.Correlate(d, new(PivotKind.ProcessGuid, role, d.Get(role), LinkStrength.Strong, ""), cancel);
            foreach (var e in r.Events)
            {
                if (e.Row.Id == 1) continue; // starts are added as parent or child with a clearer reason
                Add(e.Row, TraceLink.Strong, e.MatchedFields.Equals("TargetProcessGuid", StringComparison.OrdinalIgnoreCase) ? $"Done to {name} by another process" : $"Done by {name}");
            }
            if (r.Truncated) _missing.Add($"{name} has more than {CorrelationEngine.MaxResults} events. Only the oldest are included.");
        }

        EventDetail? SecurityChain()
        {
            var procs = new SecurityProcesses(store, _host); EventDetail? self; string problem;
            self = new ProcessTracer(store).CreationFor(seed, out _, out problem, cancel);
            if (self is null) return null;
            if (Is(self.Row, EventCatalog.Sysmon)) { Add(self.Row, TraceLink.Probable, "Same process ID, and running at that time"); _facts.Insert(0, new("Program", string.Join("  >  ", new[] { Name(self.Get("ParentImage")), Name(self.Get("Image")) }.Where(s => s.Length > 0)))); return self; }

            string name = Name(self.Get("NewProcessName")); var chain = new List<string> { name };
            if (self.Row.Key != seed.Row.Key) Add(self.Row, TraceLink.Probable, "Same process ID, and running at that time");
            var seen = new HashSet<long> { self.Row.Key }; var child = self;
            for (int i = 0; i < MaxAncestors; i++)
            {
                string childName = Name(child.Get("NewProcessName")), reported = Name(child.Get("ParentProcessName"));
                var parent = procs.Parent(child, out problem, cancel);
                if (parent is null) { if (reported.Length > 0) { chain.Insert(0, reported); _missing.Add($"{reported}, the parent of {childName}, cannot be followed further. {problem}"); } break; }
                if (!seen.Add(parent.Row.Key)) break;
                chain.Insert(0, Name(parent.Get("NewProcessName"))); Add(parent.Row, TraceLink.Probable, $"Probably the parent of {childName} (process ID and time)"); child = parent;
            }
            var queue = new Queue<(EventDetail D, int Depth)>(); queue.Enqueue((self, 0)); int count = 0;
            while (queue.TryDequeue(out var p) && p.Depth < 5)
            {
                string pn = Name(p.D.Get("NewProcessName"));
                if (procs.Exit(p.D, cancel) is { } exit) Add(exit, TraceLink.Probable, $"Probably the end of {pn} (process ID and time)");
                foreach (var d in procs.Children(p.D, cancel))
                {
                    if (!seen.Add(d.Row.Key)) continue;
                    if (++count > MaxDescendants) { _missing.Add($"Only the first {MaxDescendants} processes started from here are included."); queue.Clear(); break; }
                    Add(d.Row, TraceLink.Probable, $"Probably started by {pn} (process ID and time)"); queue.Enqueue((d, p.Depth + 1));
                }
            }
            _facts.Insert(0, new("Program", string.Join("  >  ", chain)));
            ScriptBlocks(self.Get("NewProcessId"), self.Row.Ticks, name, procs.End(self, cancel));
            return self;
        }

        /// <summary>PowerShell logs the id of the process that ran each script.</summary>
        void ScriptBlocks(string pid, long? start, string name, long? end = null)
        {
            if (start is not long s || !(name.Contains("powershell", StringComparison.OrdinalIgnoreCase) || name.StartsWith("pwsh", StringComparison.OrdinalIgnoreCase))) return;
            foreach (var row in store.FindByIdentifier(new(["System/Execution/@ProcessID"], CorrelationEngine.NumberSpellings(pid)) { Computer = _host, Providers = ["Microsoft-Windows-PowerShell", "PowerShellCore"], Ids = [4104], StartTicks = s, EndTicks = end is null ? s + TimeSpan.TicksPerDay : end + 1, Limit = 200 }, cancel))
                Add(row, TraceLink.Probable, $"Probably run by {name} (process ID and time)");
        }

        // ---- weaker clues ----

        /// <summary>Connects a service to the program file it runs, in either direction.</summary>
        void ServiceFile()
        {
            long at = seed.Row.Ticks!.Value;
            if (seed.Row.Id is not (7045 or 4697) || Program(seed) is not { } exe) return;
            foreach (var row in store.FindByIdentifier(new([], []) { Ids = [1, 4688], Computer = _host, Providers = [EventCatalog.Security, EventCatalog.Sysmon], StartTicks = at - TimeSpan.TicksPerHour, EndTicks = at + 10 * TimeSpan.TicksPerMinute, Limit = 5000 }, cancel))
            {
                var d = store.Load(row.Key); string image = d.Get(row.Id == 1 ? "Image" : "NewProcessName");
                // Before the service existed, only the very same file counts. Names such as svchost.exe are too common.
                if (row.Ticks < at - 10 * TimeSpan.TicksPerSecond) { if (image.Length > 3 && seed.Get(seed.Row.Id == 7045 ? "ImagePath" : "ServiceFileName").Contains(image, StringComparison.OrdinalIgnoreCase) && !image.Contains(@"\Windows\System32\", StringComparison.OrdinalIgnoreCase)) Add(row, TraceLink.Lead, $"An earlier start of the file that the service runs, {exe}"); continue; }
                if (Name(image).Equals(exe, StringComparison.OrdinalIgnoreCase)) Add(row, TraceLink.Lead, $"Same program name as the service runs, {exe}");
            }
        }

        void Nearby()
        {
            long at = seed.Row.Ticks!.Value;
            foreach (var (provider, ids) in Notable)
                foreach (var row in store.FindByIdentifier(new([], []) { Ids = ids, Computer = _host, Providers = [provider], StartTicks = at - 5 * TimeSpan.TicksPerMinute, EndTicks = at + 5 * TimeSpan.TicksPerMinute + 1, Limit = 100 }, cancel))
                    if (row.Id is 7045 or 4697 && Program(store.Load(row.Key)) is { } exe && InStory(exe)) Add(row, TraceLink.Lead, $"The service runs {exe}, a program in this story");
                    else Add(row, TraceLink.TimeOnly, "Same computer, within 5 minutes. Nothing else connects them");
        }

        static string? Program(EventDetail service)
        {
            string path = service.Get(service.Row.Id == 7045 ? "ImagePath" : "ServiceFileName");
            var m = System.Text.RegularExpressions.Regex.Match(path.Length > 2000 ? path[..2000] : path, @"[^\s""\\/]+\.exe", System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.NonBacktracking);
            return m.Success ? m.Value : null;
        }

        static string Started(EventDetail d) => d.Row.Id == 1 && Is(d.Row, EventCatalog.Sysmon) ? Name(d.Get("Image")) : SecurityProcesses.IsCreation(d) ? Name(d.Get("NewProcessName")) : "";
        bool InStory(string exe) => _items.Values.Select(i => i.Row).Where(r => r.Id is 1 or 4688).Select(r => store.Load(r.Key)).Append(seed).Any(d => Started(d).Equals(exe, StringComparison.OrdinalIgnoreCase));

        /// <summary>Sysmon and Security both record a process start. When both are present, the story shows the Sysmon record once.</summary>
        void MergeDoubleRecords()
        {
            var starts = _items.Values.Where(i => i.Row.Id is 1 or 4688).Select(i => store.Load(i.Row.Key)).Append(seed).Where(d => Started(d).Length > 0).ToList();
            foreach (var s in starts.Where(SecurityProcesses.IsCreation))
            {
                var twin = starts.Find(d => d.Row.Id == 1 && Math.Abs(d.Row.Ticks!.Value - s.Row.Ticks!.Value) < 2 * TimeSpan.TicksPerSecond && CorrelationEngine.ParseNumber(d.Get("ProcessId")) == CorrelationEngine.ParseNumber(s.Get("NewProcessId")) && Started(d).Equals(Started(s), StringComparison.OrdinalIgnoreCase));
                if (twin is null) continue;
                // The selected event always stays, so its twin is the one that folds away.
                var (gone, kept) = s.Row.Key == seed.Row.Key ? (twin, s) : (s, twin);
                if (!_items.Remove(gone.Row.Key, out var g)) continue;
                foreach (var w in g.Why) if (kept.Row.Key != seed.Row.Key) Add(kept.Row, g.Link, w);
                if (kept.Row.Key != seed.Row.Key) Add(kept.Row, TraceLink.TimeOnly, "Also in the Security log (4688)");
            }
        }

        // ---- gaps ----

        void NotRecorded(IReadOnlyList<HostType> types)
        {
            if (types.Count == 0) return;
            _missing.AddRange(HostGaps.For(store, _host, types, cancel));
            var security = types.Where(t => t.Provider.Equals(EventCatalog.Security, StringComparison.OrdinalIgnoreCase) && t.FirstTicks is not null).ToList();
            if (security.Count > 0 && seed.Row.Ticks is long at && security.Min(t => t.FirstTicks) is long first)
            {
                if (at < first) _missing.Add($"The Security log starts at {TimeText.Format(first)[..19]} UTC, after this event.");
                else if (at - first < TimeSpan.TicksPerHour) _missing.Add(at - first < 2 * TimeSpan.TicksPerSecond ? "The Security log starts right before this event, so earlier steps are missing." : $"The Security log starts only {Span(at - first)} before this event, so earlier steps may be missing.");
            }
        }
        static string Span(long ticks) { var s = TimeSpan.FromTicks(ticks); return s.TotalSeconds >= 90 ? $"{s.TotalMinutes:0} minutes" : $"{s.TotalSeconds:0} seconds"; }
    }
}
