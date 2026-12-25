namespace EvTrace.Core;

/// <summary>
/// Links processes using ordinary Windows Security events (4688 and 4689). These events carry only a process id, which Windows
/// reuses, so each link is limited in time and checked against the recorded parent name. The result is probable, never certain.
/// </summary>
public sealed class SecurityProcesses(IEventStore store, string host)
{
    static readonly string[] Provider = [EventCatalog.Security];
    List<long>? _boots;

    public static bool IsCreation(EventDetail d) => d.Row.Id == 4688 && d.Row.Provider.Equals(EventCatalog.Security, StringComparison.OrdinalIgnoreCase);
    static string File(string path) => path[(path.LastIndexOfAny(['\\', '/']) + 1)..];

    List<long> Boots(CancellationToken c) => _boots ??= new CorrelationEngine(store).Boots(host, c);

    List<EventRow> Find(string field, string pid, int id, long? from, long? to, CancellationToken c) =>
        [.. CorrelationEngine.Collapse(store.FindByIdentifier(new([field], CorrelationEngine.NumberSpellings(pid)) { Computer = host, Providers = Provider, Ids = [id], StartTicks = from, EndTicks = to, Limit = 5000 }, c)).Select(r => r.Row).Where(r => r.Ticks is not null).OrderBy(r => r.Ticks).ThenBy(r => r.Key)];

    /// <summary>The creation record for the process that had this id at that moment, or null when none is recorded.</summary>
    /// <param name="name">Expected program path, when the event reports one. A different name means the id was reused.</param>
    public EventDetail? Creation(string pid, long at, string name, out string problem, CancellationToken c = default)
    {
        problem = "";
        if (CorrelationEngine.ParseNumber(pid) is not > 4) { problem = "The parent is the Windows kernel."; return null; }
        var made = Find("NewProcessId", pid, 4688, null, at + 1, c).LastOrDefault();
        if (made is null) { problem = "Its start was not recorded."; return null; }
        if (Boots(c).Any(b => b > made.Ticks && b <= at)) { problem = "The only recorded start was before a restart."; return null; }
        if (Find("ProcessId", pid, 4689, made.Ticks, at, c).Count > 0) { problem = "The recorded process with this id had already ended."; return null; }
        var d = store.Load(made.Key);
        if (name.Length > 1 && !File(d.Get("NewProcessName")).Equals(File(name), StringComparison.OrdinalIgnoreCase)) { problem = "The recorded process with this id has a different name, so the id was reused."; return null; }
        return d;
    }

    public long? End(EventDetail creation, CancellationToken c = default)
    {
        string pid = creation.Get("NewProcessId"); long start = creation.Row.Ticks!.Value;
        long?[] ends = [Find("ProcessId", pid, 4689, start, null, c).FirstOrDefault()?.Ticks, Find("NewProcessId", pid, 4688, start + 1, null, c).FirstOrDefault()?.Ticks, Boots(c).Where(b => b > start).Select(b => (long?)b).FirstOrDefault()];
        return ends.Min();
    }

    public EventRow? Exit(EventDetail creation, CancellationToken c = default)
    {
        string pid = creation.Get("NewProcessId"); long start = creation.Row.Ticks!.Value; long? end = End(creation, c);
        return end is null ? null : Find("ProcessId", pid, 4689, start, end + 1, c).FirstOrDefault();
    }

    public EventDetail? Parent(EventDetail creation, out string problem, CancellationToken c = default) => Creation(creation.Get("ProcessId"), creation.Row.Ticks!.Value, creation.Get("ParentProcessName"), out problem, c);

    public List<EventDetail> Children(EventDetail creation, CancellationToken c = default)
    {
        string name = File(creation.Get("NewProcessName")); long start = creation.Row.Ticks!.Value; long? end = End(creation, c);
        return [.. Find("ProcessId", creation.Get("NewProcessId"), 4688, start, end is null ? null : end + 1, c).Where(r => r.Key != creation.Row.Key).Select(r => store.Load(r.Key))
            .Where(d => d.Get("ParentProcessName") is var p && (p.Length < 2 || File(p).Equals(name, StringComparison.OrdinalIgnoreCase)))];
    }
}
