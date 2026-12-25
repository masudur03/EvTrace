namespace EvTrace.Core;

/// <summary>One plain sentence for an event, built only from values in the record.</summary>
public static class Describe
{
    static string File(string p) => p.Length == 0 ? "a program" : p[(p.LastIndexOfAny(['\\', '/']) + 1)..];
    static string Cut(string s, int n = 220) { s = s.ReplaceLineEndings(" ").Trim(); return s.Length > n ? s[..n] + "..." : s; }

    public static string LogonType(string t) => t switch { "2" => "at the keyboard", "3" => "over the network", "4" => "as a batch job", "5" => "as a service", "7" => "unlocking the screen", "8" => "over the network with a clear-text password", "9" => "with other credentials (runas /netonly)", "10" => "by Remote Desktop", "11" => "with cached credentials", _ => t.Length > 0 ? $"logon type {t}" : "" };

    public static string User(EventDetail d, string role)
    {
        string u = d.Get(role + "UserName"), dom = d.Get(role + "DomainName");
        return u.Length == 0 || u == "-" ? "" : dom.Length > 0 && dom != "-" ? $@"{dom}\{u}" : u;
    }
    static string Encoded(string c) => CommandDecoder.IsEncoded(c) ? " with an encoded command" : "";
    static string Or(string s, string other) => s.Length > 0 ? s : other;
    static string From(EventDetail d) => d.Get("IpAddress") is { Length: > 1 } ip && CorrelationEngine.NormalizeIp(ip) is { } n ? $" from {n}" : d.Get("WorkstationName") is { Length: > 1 } w ? $" from {w}" : "";

    public static string Event(EventDetail d)
    {
        string p = d.Row.Provider; int id = d.Row.Id;
        if (p.Equals(EventCatalog.Security, StringComparison.OrdinalIgnoreCase))
            switch (id)
            {
                case 4624: return $"{Or(User(d, "Target"), "An account")} logged on{From(d)} {LogonType(d.Get("LogonType"))}".TrimEnd();
                case 4625: return $"Failed logon for {Or(User(d, "Target"), "an account")}{From(d)}";
                case 4634 or 4647: return $"{Or(User(d, "Target"), "The user")} logged off";
                case 4648: return $"{Or(User(d, "Subject"), "A process")} used the password of {Or(User(d, "Target"), "another account")}" + (d.Get("TargetServerName") is { Length: > 1 } s && s != "localhost" ? $" to reach {s}" : "");
                case 4672: return $"{Or(User(d, "Subject"), "The session")} received administrator-level privileges";
                case 4688: return $"{File(d.Get("NewProcessName"))} started" + (d.Get("CommandLine") is { Length: > 0 } c ? Encoded(c) + ": " + Cut(c) : "");
                case 4689: return $"{File(d.Get("ProcessName"))} ended";
                case 4697: return $"Service installed: {d.Get("ServiceName")}, runs {Cut(d.Get("ServiceFileName"))}";
                case 4698: return $"Scheduled task created: {d.Get("TaskName")}";
                case 4699: return $"Scheduled task deleted: {d.Get("TaskName")}";
                case 4702: return $"Scheduled task changed: {d.Get("TaskName")}";
                case 4720: return $"User account created: {d.Get("TargetUserName")}";
                case 4726: return $"User account deleted: {d.Get("TargetUserName")}";
                case 4728 or 4732 or 4756: return $"{Or(d.Get("MemberName").Trim('-'), d.Get("MemberSid"))} was added to the group {d.Get("TargetUserName")}";
                case 5140 or 5145: return $"{Or(User(d, "Subject"), "A user")} opened the share {d.Get("ShareName")}" + (d.Get("RelativeTargetName") is { Length: > 0 } r ? $@"\{r}" : "") + (d.Get("IpAddress") is { Length: > 1 } ip ? $" from {ip}" : "");
                case 5156: return $"{File(d.Get("Application"))} was allowed to connect: {d.Get("SourceAddress")}:{d.Get("SourcePort")} to {d.Get("DestAddress")}:{d.Get("DestPort")}";
            }
        if (p.Equals(EventCatalog.Sysmon, StringComparison.OrdinalIgnoreCase))
        {
            string image = File(d.Get("Image"));
            switch (id)
            {
                case 1: return $"{image} started{Encoded(d.Get("CommandLine"))}: {Cut(Or(d.Get("CommandLine"), d.Get("Image")))}";
                case 2: return $"{image} changed the creation time of {d.Get("TargetFilename")}";
                case 3: return $"{image} {(d.Get("Initiated") == "false" ? "received a connection from" : "connected to")} {(d.Get("Initiated") == "false" ? d.Get("SourceIp") : Or(d.Get("DestinationHostname").Trim('-'), d.Get("DestinationIp")))} on port {d.Get("DestinationPort")}";
                case 5: return $"{image} ended";
                case 7: return $"{image} loaded {File(d.Get("ImageLoaded"))}";
                case 8: return $"{File(d.Get("SourceImage"))} started a thread inside {File(d.Get("TargetImage"))}";
                case 10: return $"{File(d.Get("SourceImage"))} opened {File(d.Get("TargetImage"))} with access {d.Get("GrantedAccess")}";
                case 11: return $"{image} created the file {d.Get("TargetFilename")}";
                case 12 or 14: return $"{image} changed the registry: {d.Get("EventType")} {d.Get("TargetObject")}";
                case 13: return $"{image} set {d.Get("TargetObject")} to {Cut(d.Get("Details"), 100)}";
                case 15: return $"{image} wrote a file stream: {d.Get("TargetFilename")}";
                case 17: return $"{image} created the pipe {d.Get("PipeName")}";
                case 18: return $"{image} connected to the pipe {d.Get("PipeName")}";
                case 22: return $"{image} looked up {d.Get("QueryName")}";
                case 23 or 26: return $"{image} deleted {d.Get("TargetFilename")}";
            }
        }
        if (id == 7045) return $"Service installed: {d.Get("ServiceName")}, runs {Cut(d.Get("ImagePath"))}";
        if (id == 4104) return $"PowerShell ran a script: {Cut(d.Get("ScriptBlockText"))}";
        if (p.Contains("Eventlog", StringComparison.OrdinalIgnoreCase) && id is 1102 or 104) return $"{(id == 1102 ? "The Security log" : "An event log")} was cleared";
        return d.Row.Description + (d.Row.Preview.Length > 0 ? ": " + Cut(d.Row.Preview, 140) : "");
    }
}
