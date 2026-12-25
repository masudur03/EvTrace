namespace EvTrace.Core;

/// <summary>Provider-specific event names. These describe what a record is; they are not detection verdicts.</summary>
public static class EventCatalog
{
    public const string Sysmon = "Microsoft-Windows-Sysmon";
    public const string Security = "Microsoft-Windows-Security-Auditing";

    static readonly Dictionary<string, Dictionary<int, string>> Names = new(StringComparer.OrdinalIgnoreCase)
    {
        [Sysmon] = new()
        {
            [1] = "Process creation", [2] = "File creation time changed", [3] = "Network connection", [4] = "Sysmon service state changed",
            [5] = "Process terminated", [6] = "Driver loaded", [7] = "Image loaded", [8] = "CreateRemoteThread", [9] = "Raw access read",
            [10] = "Process access", [11] = "File creation", [12] = "Registry object activity", [13] = "Registry value set",
            [14] = "Registry key or value renamed", [15] = "File stream hash", [16] = "Sysmon configuration changed", [17] = "Pipe created",
            [18] = "Pipe connected", [19] = "WMI filter", [20] = "WMI consumer", [21] = "WMI binding", [22] = "DNS query",
            [23] = "File deleted (archived)", [24] = "Clipboard changed", [25] = "Process tampering", [26] = "File delete detected",
            [27] = "Executable file blocked", [28] = "File shredding blocked", [29] = "Executable file detected", [255] = "Sysmon error"
        },
        [Security] = new()
        {
            [4608] = "Windows starting up", [4624] = "Successful logon", [4625] = "Failed logon", [4634] = "Logoff", [4647] = "User-initiated logoff",
            [4648] = "Explicit credentials used", [4656] = "Handle requested", [4663] = "Object access attempted", [4672] = "Special privileges assigned",
            [4688] = "Process creation", [4689] = "Process exit", [4697] = "Service installed", [4698] = "Scheduled task created",
            [4699] = "Scheduled task deleted", [4702] = "Scheduled task updated", [4719] = "Audit policy changed", [4720] = "User account created",
            [4722] = "User account enabled", [4724] = "Password reset attempted", [4726] = "User account deleted", [4728] = "Global group member added",
            [4732] = "Local group member added", [4738] = "User account changed", [4756] = "Universal group member added",
            [4768] = "Kerberos TGT requested", [4769] = "Kerberos service ticket requested", [4771] = "Kerberos pre-authentication failed",
            [4776] = "NTLM credential validation", [4798] = "Local group membership enumerated", [4799] = "Local group enumerated",
            [5140] = "Network share accessed", [5142] = "Share added", [5145] = "Share access checked", [5156] = "Connection permitted"
        },
        ["Microsoft-Windows-PowerShell"] = new() { [4103] = "Module logging", [4104] = "Script block logging" },
        ["PowerShellCore"] = new() { [4103] = "Module logging", [4104] = "Script block logging" },
        ["Microsoft-Windows-Eventlog"] = new() { [104] = "Event log cleared", [1100] = "Event logging service shut down", [1102] = "Security audit log cleared" },
        ["Service Control Manager"] = new() { [7045] = "Service installed", [7036] = "Service state changed", [7040] = "Service start type changed" },
    };

    public static string Describe(string provider, int id) =>
        id < 0 ? "Unparsed record" : Names.TryGetValue(provider, out var map) && map.TryGetValue(id, out var name) ? name : $"Event {id}";

    static readonly Dictionary<string, string[]> Priority = new(StringComparer.OrdinalIgnoreCase)
    {
        [Sysmon + ":1"] = ["Image", "CommandLine", "ProcessId", "ProcessGuid", "ParentImage", "ParentCommandLine", "ParentProcessId", "ParentProcessGuid", "User", "LogonId", "LogonGuid", "IntegrityLevel", "Hashes", "CurrentDirectory", "OriginalFileName"],
        [Sysmon + ":3"] = ["Image", "DestinationHostname", "DestinationIp", "DestinationPort", "Protocol", "Initiated", "SourceIp", "SourcePort", "User", "ProcessId", "ProcessGuid"],
        [Sysmon + ":7"] = ["Image", "ImageLoaded", "ProcessId", "ProcessGuid", "Hashes", "Signed", "Signature", "SignatureStatus"],
        [Sysmon + ":8"] = ["SourceImage", "SourceProcessId", "SourceProcessGuid", "TargetImage", "TargetProcessId", "TargetProcessGuid", "StartAddress", "StartModule", "StartFunction"],
        [Sysmon + ":10"] = ["SourceImage", "SourceProcessId", "SourceProcessGuid", "TargetImage", "TargetProcessId", "TargetProcessGuid", "GrantedAccess", "CallTrace", "SourceUser", "TargetUser"],
        [Sysmon + ":11"] = ["Image", "TargetFilename", "ProcessId", "ProcessGuid", "CreationUtcTime", "User"],
        [Sysmon + ":13"] = ["TargetObject", "Details", "Image", "EventType", "ProcessId", "ProcessGuid", "User"],
        [Sysmon + ":22"] = ["Image", "QueryName", "QueryResults", "QueryStatus", "ProcessId", "ProcessGuid", "User"],
        [Security + ":4624"] = ["TargetUserName", "TargetDomainName", "LogonType", "IpAddress", "IpPort", "WorkstationName", "TargetLogonId", "LogonGuid", "LogonProcessName", "AuthenticationPackageName", "ProcessName", "ElevatedToken"],
        [Security + ":4625"] = ["TargetUserName", "TargetDomainName", "LogonType", "IpAddress", "IpPort", "Status", "SubStatus", "FailureReason", "ProcessName"],
        [Security + ":4634"] = ["TargetUserName", "TargetDomainName", "TargetLogonId", "LogonType"],
        [Security + ":4647"] = ["TargetUserName", "TargetDomainName", "TargetLogonId"],
        [Security + ":4648"] = ["SubjectUserName", "TargetUserName", "TargetDomainName", "TargetServerName", "ProcessName", "IpAddress", "SubjectLogonId"],
        [Security + ":4672"] = ["SubjectUserName", "SubjectDomainName", "SubjectLogonId", "PrivilegeList"],
        [Security + ":4697"] = ["ServiceName", "ServiceFileName", "ServiceStartType", "ServiceAccount", "SubjectUserName"],
        [Security + ":4698"] = ["TaskName", "SubjectUserName", "SubjectLogonId", "TaskContent"],
        [Security + ":4720"] = ["TargetUserName", "SubjectUserName", "SubjectLogonId"],
        [Security + ":4728"] = ["TargetUserName", "MemberName", "MemberSid", "SubjectUserName"],
        [Security + ":4732"] = ["TargetUserName", "MemberName", "MemberSid", "SubjectUserName"],
        [Security + ":4756"] = ["TargetUserName", "MemberName", "MemberSid", "SubjectUserName"],
        [Security + ":5140"] = ["ShareName", "SubjectUserName", "IpAddress", "SubjectLogonId"],
        [Security + ":5145"] = ["ShareName", "RelativeTargetName", "SubjectUserName", "IpAddress", "SubjectLogonId"],
        [Security + ":4688"] = ["NewProcessName", "CommandLine", "NewProcessId", "ParentProcessName", "ProcessId", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "TargetUserName", "TargetLogonId", "TokenElevationType"],
        ["Microsoft-Windows-PowerShell:4104"] = ["ScriptBlockText", "ScriptBlockId", "Path", "MessageNumber", "MessageTotal"],
        ["PowerShellCore:4104"] = ["ScriptBlockText", "ScriptBlockId", "Path", "MessageNumber", "MessageTotal"],
        ["Service Control Manager:7045"] = ["ServiceName", "ImagePath", "ServiceType", "StartType", "AccountName"],
    };

    /// <summary>Fields worth reading first. Falls back to event data, then to anything available.</summary>
    public static IReadOnlyList<EventField> PriorityFields(EventDetail ev)
    {
        var rows = new List<EventField>();
        if (Priority.TryGetValue($"{ev.Row.Provider}:{ev.Row.Id}", out var names))
            foreach (var n in names) rows.AddRange(ev.Fields.Where(f => string.Equals(f.Name, n, StringComparison.OrdinalIgnoreCase)));
        if (rows.Count == 0) rows.AddRange(ev.Fields.Where(f => !f.Name.StartsWith("System/", StringComparison.OrdinalIgnoreCase)).Take(20));
        if (rows.Count == 0) rows.AddRange(ev.Fields.Take(20));
        return rows;
    }

    /// <summary>
    /// One line of the record's own data, as "Name: value, Name: value". It adds no words of EvTrace's. Values are not changed, except that
    /// line breaks become spaces and a long line is cut, which "..." shows. The event window has every field in full.
    /// </summary>
    public static string LogData(EventDetail ev, int max = 420)
    {
        if (ev.ParseError is not null) return ev.Row.Preview;
        // IDs are long and seldom read by eye, so they come after the values that are.
        var first = PriorityFields(ev).OrderBy(f => f.Name.EndsWith("Guid", StringComparison.OrdinalIgnoreCase) || f.Name.EndsWith("ProcessId", StringComparison.OrdinalIgnoreCase)).ToList(); var seen = first.ToHashSet(ReferenceEqualityComparer.Instance); var b = new System.Text.StringBuilder();
        foreach (var f in first.Concat(ev.Fields.Where(f => !seen.Contains(f))))
        {
            if (f.Origin.Length > 0 || f.Value.Length == 0 || f.Value == "-" || f.Name.StartsWith("System/", StringComparison.OrdinalIgnoreCase)) continue;
            if (b.Length > 0) b.Append(", ");
            b.Append(f.Name).Append(": ").Append(f.Value.Length > max ? f.Value[..max] : f.Value);
            if (b.Length > max) return b.ToString(0, max).ReplaceLineEndings(" ") + "...";
        }
        return b.Length > 0 ? b.ToString().ReplaceLineEndings(" ") : ev.Row.Preview;
    }
}
