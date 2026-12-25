namespace EvTrace.Core;

/// <summary>What one computer's logs do not contain, so that silence is not read as "nothing happened".</summary>
public static class HostGaps
{
    static readonly string[] Sec = [EventCatalog.Security];

    public static IReadOnlyList<string> For(IEventStore store, string computer, IReadOnlyList<HostType> types, CancellationToken cancel = default)
    {
        var gaps = new List<string>(); string host = computer;
        bool Has(string p, params int[] ids) => types.Any(t => t.Provider.Equals(p, StringComparison.OrdinalIgnoreCase) && (ids.Length == 0 || ids.Contains(t.Id)));
        bool sysmon = Has(EventCatalog.Sysmon), sysStarts = Has(EventCatalog.Sysmon, 1), starts = Has(EventCatalog.Security, 4688);
        if (!sysmon) gaps.Add("Network connections, file changes and registry changes: there is no Sysmon log for this computer.");
        else
        {
            var silent = new[] { (3, "network connections"), (22, "DNS lookups"), (11, "file creation"), (13, "registry changes") }.Where(x => !Has(EventCatalog.Sysmon, x.Item1)).Select(x => x.Item2).ToList();
            if (silent.Count > 0) gaps.Add($"No {string.Join(", ", silent)} in the Sysmon log. They may not have happened, or Sysmon was not set to record them.");
        }
        if (!sysStarts && !starts) gaps.Add("Programs that ran: neither process auditing (4688) nor Sysmon recorded any.");
        else if (!sysStarts && store.FindByIdentifier(new([], []) { Ids = [4688], Computer = host, Providers = Sec, Limit = 40 }, cancel).All(r => store.Load(r.Key).Get("CommandLine").Length == 0)) gaps.Add("Command lines: process auditing is on, but it does not include them.");
        if (!Has(EventCatalog.Security, 4624)) gaps.Add("Logons: there are no successful-logon records (4624) for this computer.");
        if (!Has("Microsoft-Windows-PowerShell", 4104) && !Has("PowerShellCore", 4104)) gaps.Add("PowerShell scripts: there are no script records (4104) for this computer.");
        foreach (var t in types.Where(t => t.Provider.Equals("Microsoft-Windows-Eventlog", StringComparison.OrdinalIgnoreCase) && t.Id is 1102 or 104)) gaps.Add($"{(t.Id == 1102 ? "The Security log" : "An event log")} was cleared on this computer, last at {TimeText.Format(t.LastTicks)[..19]} UTC. Earlier events can only come from another copy of the log.");
        return gaps;
    }
}
