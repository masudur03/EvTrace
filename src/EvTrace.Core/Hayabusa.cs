using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace EvTrace.Core;

public enum AlertLevel { Informational, Low, Medium, High, Critical }

/// <summary>One rule match, as Hayabusa reported it.</summary>
public sealed record Alert(string RecordId, int EventId, long? Ticks, string RuleId, string Title, AlertLevel Level, string Author = "");
/// <summary>A rule match connected to an event in the index.</summary>
public sealed record AlertHit(long Key, long? Ticks, string Computer, string RuleId, string Title, AlertLevel Level, string Author = "");
/// <param name="Unmatched">Alerts for which no event with the same file, record, event ID and time was found.</param>
public sealed record ScanInfo(string Sha256, string Version, string RulesDate, DateTime WhenUtc, long Alerts, long Unmatched);
public sealed record ScanFile(long EvidenceId, string Path, string Name, string Sha256, long Size);

/// <param name="ByFile">Results that name a log in this case.</param>
/// <param name="AnyFile">Results that do not name their log. Hayabusa leaves the name out unless it is asked for, so these are offered to every log.</param>
/// <param name="All">Results in the file.</param><param name="Missing">Logs that the results name but this case does not have.</param>
public sealed record ResultsOutcome(IReadOnlyDictionary<long, IReadOnlyList<Alert>> ByFile, IReadOnlyList<Alert> AnyFile, long All, IReadOnlyList<string> Missing);

/// <param name="Program">Empty when EvTrace does not know where Hayabusa is, so that the command has to be run from its folder.</param>
/// <param name="Folders">The folders with logs that it scans.</param><param name="Outputs">The results files that it makes, one for each folder.</param>
public sealed record HayabusaCommand(string Text, string Program, IReadOnlyList<string> Folders, IReadOnlyList<string> Outputs);

/// <summary>A results file that cannot be used, with the reason in words for the handler.</summary>
public sealed class HayabusaException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>
/// Hayabusa is a separate program that the handler downloads and runs. EvTrace writes the command to copy and reads the results file.
/// It never starts, unpacks, downloads or changes Hayabusa, and it never changes antivirus settings.
/// </summary>
public static class Hayabusa
{
    public const string DownloadPage = "https://github.com/Yamato-Security/hayabusa/releases/latest";
    const long MaxAlerts = 2_000_000; const int MaxObject = 8 << 20;
    const string Options = "-t jsonl -p super-verbose -m low -w -q -Q -K -N -O -C", Example = @".\hayabusa-4.5.2-win-x64.exe";
    /// <summary>For another computer, with folders to fill in.</summary>
    public const string OtherCommand = Example + @" dfir-timeline -d C:\Case\Logs -o C:\Case\Logs\results.jsonl " + Options;

    // ---- the command ----

    /// <summary>Finds the program by its name in an extracted folder, or in the newest Hayabusa folder inside a folder such as Downloads. Nothing is opened.</summary>
    public static string? FindProgram(string folder)
    {
        static bool Fits(string name) => Regex.IsMatch(name, @"^hayabusa[^/\\]*\.exe$", RegexOptions.IgnoreCase);
        static string? In(string f) => Directory.EnumerateFiles(f, "hayabusa*").Where(x => Fits(Path.GetFileName(x))).Order(StringComparer.OrdinalIgnoreCase).LastOrDefault();
        try
        {
            if (!Directory.Exists(folder)) return null; if (In(folder) is { } here) return here;
            foreach (var d in new DirectoryInfo(folder).EnumerateDirectories("hayabusa*").OrderByDescending(d => d.LastWriteTimeUtc).Take(20)) { if (In(d.FullName) is { } x) return x; foreach (var e in d.EnumerateDirectories("hayabusa*").Take(5)) if (In(e.FullName) is { } y) return y; }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { /* the handler can still choose it */ }
        return null;
    }
    /// <summary>An extracted Hayabusa folder, not a folder of logs that also holds one.</summary>
    public static bool LooksLikeFolder(string path) => Directory.Exists(path) && Path.GetFileName(path.TrimEnd('/', '\\')).StartsWith("hayabusa", StringComparison.OrdinalIgnoreCase) && FindProgram(path) is not null;
    public static bool LooksLikePackage(string path) => Path.GetExtension(path).Equals(".zip", StringComparison.OrdinalIgnoreCase) && Path.GetFileName(path).StartsWith("hayabusa", StringComparison.OrdinalIgnoreCase);

    // PowerShell reads nothing inside single quotes, but it also ends them at the curly ones.
    static string Quoted(string s) => "'" + Regex.Replace(s, "['\u2018\u2019\u201A\u201B]", "$0$0") + "'";

    /// <summary>Writes one line for each folder with logs. Hayabusa also looks in the folders below, so those are not listed again.</summary>
    /// <param name="logs">The logs in the case.</param><param name="program">Where Hayabusa is, if known.</param><param name="results">The folder for the results, and the start of their names.</param>
    public static HayabusaCommand Command(IEnumerable<string> logs, string? program, string results)
    {
        var all = logs.Select(f => f[..Math.Max(0, f.LastIndexOfAny(['\\', '/']))]).Where(d => d.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(d => d.Length).ToList(); var top = new List<string>();
        foreach (var d in all) if (!top.Any(t => d.StartsWith(t, StringComparison.OrdinalIgnoreCase) && d.Length > t.Length && d[t.Length] is '\\' or '/')) top.Add(d);
        top.Sort(StringComparer.OrdinalIgnoreCase); for (int i = 0; i < top.Count; i++) if (top[i].EndsWith(':')) top[i] += "\\";
        var outputs = top.Select((_, i) => results + (top.Count > 1 ? $"-{i + 1}" : "") + ".jsonl").ToList();
        // The live-response package finds its rules only when it runs from its own folder, so the command goes there first.
        bool known = program is { Length: > 0 }; string run = known ? "& " + Quoted(@".\" + Name(program!)) : Example, go = known && top.Count > 0 ? $"cd -LiteralPath {Quoted(program![..^(Name(program!).Length + 1)])}\r\n" : "";
        return new(go + string.Join("\r\n", top.Select((d, i) => $"{run} dfir-timeline -d {Quoted(d)} -o {Quoted(outputs[i])} {Options}")), program ?? "", top, outputs);
    }

    /// <summary>The size of a results file that Hayabusa has finished, or null. Hayabusa keeps the file open while it works.</summary>
    public static long? Finished(string path)
    {
        try { if (!File.Exists(path)) return null; using var f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.None); return f.Length; } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return null; }
    }

    /// <summary>Deletes what earlier versions left in the data folder: a copy of Hayabusa, copies of logs from a scan, and the setting.</summary>
    public static void CleanUp(string data)
    {
        try { foreach (var d in Directory.EnumerateDirectories(data, "hayabusa-scan-*")) Directory.Delete(d, true); string own = Path.Combine(data, "hayabusa"); if (Directory.Exists(own)) Directory.Delete(own, true); File.Delete(Path.Combine(data, "hayabusa.json")); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { /* tried again next time */ }
    }

    // ---- the results ----

    static bool Lines(string path) => Path.GetExtension(path).Equals(".jsonl", StringComparison.OrdinalIgnoreCase);

    /// <summary>The objects in a file. In .jsonl every line stands alone, so a damaged one does not affect the rest. In .json they are spread over
    /// many lines, one after another or in a list.</summary>
    static IEnumerable<string> Objects(string path)
    {
        if (Lines(path)) { foreach (var line in File.ReadLines(path)) if (line.Length > 1) yield return line; yield break; }
        using var r = new StreamReader(path); var buf = new char[1 << 16]; var one = new StringBuilder(); int n, depth = 0; bool text = false, escaped = false;
        while ((n = r.Read(buf)) > 0)
            for (int i = 0; i < n; i++)
            {
                char c = buf[i]; if (depth == 0) { if (c != '{') continue; one.Clear(); }
                one.Append(c); if (one.Length > MaxObject) throw new HayabusaException($"{Name(path)} is not a results file from Hayabusa.");
                if (escaped) escaped = false; else if (text) { if (c == '\\') escaped = true; else if (c == '"') text = false; } else if (c == '"') text = true; else if (c == '{') depth++; else if (c == '}' && --depth == 0) yield return one.ToString();
            }
    }

    static string Name(string path) => path[(path.LastIndexOfAny(['\\', '/']) + 1)..];

    /// <summary>True for a file that Hayabusa wrote, going by its first result. Other JSON files beside the logs are left alone.</summary>
    public static bool LooksLikeResults(string path)
    {
        try
        {
            if (!File.Exists(path) || !Lines(path) && !Path.GetExtension(path).Equals(".json", StringComparison.OrdinalIgnoreCase)) return false;
            if (Lines(path)) { using var r = new StreamReader(path); var buf = new char[1 << 20]; int n = r.ReadBlock(buf); if (n == buf.Length && !buf.Contains('\n')) return false; }
            return Objects(path).FirstOrDefault() is { } first && Parse(first) is not null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or HayabusaException) { return false; }
    }
    /// <summary>Results files among dropped files, and beside the logs in dropped folders.</summary>
    public static IReadOnlyList<string> FindResults(IEnumerable<string> paths)
    {
        var options = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint, MatchCasing = MatchCasing.CaseInsensitive };
        return [.. paths.SelectMany(p => Directory.Exists(p) ? Directory.EnumerateFiles(p, "*.json*", options).Take(500) : (IEnumerable<string>)[p]).Where(LooksLikeResults).Distinct(StringComparer.OrdinalIgnoreCase)];
    }

    /// <summary>Reads a results file. A result goes to the log with the same path, or else to every log of that name, or to all logs if it names none.
    /// Saving then keeps it only where the record number, event ID and time agree.</summary>
    public static ResultsOutcome ReadResults(string path, IReadOnlyList<ScanFile> files, CancellationToken cancel = default)
    {
        string kind = Path.GetExtension(path).ToLowerInvariant(); if (kind is ".csv") throw new HayabusaException($"{Name(path)} is a CSV file. Run Hayabusa again with -t jsonl to make a file that EvTrace can read.");
        if (kind is not (".json" or ".jsonl")) throw new HayabusaException($"{Name(path)} is not a results file. EvTrace reads the .json or .jsonl file that Hayabusa makes.");
        var found = new Dictionary<long, List<Alert>>(); var any = new List<Alert>(); var where = new Dictionary<string, List<long>>(StringComparer.OrdinalIgnoreCase); var other = new HashSet<string>(StringComparer.OrdinalIgnoreCase); long all = 0;
        var pool = new Dictionary<string, string>(); string P(string s) { if (pool.TryGetValue(s, out var x)) return x; return pool[s] = s; }
        try
        {
            if (new FileInfo(path).Length < 3) return new(new Dictionary<long, IReadOnlyList<Alert>>(), any, 0, []); // Hayabusa found nothing
            foreach (var text in Objects(path))
            {
                cancel.ThrowIfCancellationRequested();
                // The text comes from evidence, so one damaged result must not lose the rest.
                if (Parse(text) is not { } r) continue; if (++all > MaxAlerts) throw new HayabusaException($"{Name(path)} has more than {MaxAlerts:N0} results. Run Hayabusa with -m low, or on fewer logs at a time.");
                var a = r.Alert with { Title = P(r.Alert.Title), RuleId = P(r.Alert.RuleId), Author = P(r.Alert.Author) }; if (r.File.Length == 0) { any.Add(a); continue; }
                if (!where.TryGetValue(r.File, out var ids)) { ids = [.. files.Where(f => f.Path.Equals(r.File, StringComparison.OrdinalIgnoreCase)).Select(f => f.EvidenceId)]; if (ids.Count == 0) ids = [.. files.Where(f => f.Name.Equals(Name(r.File), StringComparison.OrdinalIgnoreCase)).Select(f => f.EvidenceId)]; where[r.File] = ids; if (ids.Count == 0) other.Add(Name(r.File)); }
                foreach (var id in ids) { if (!found.TryGetValue(id, out var l)) found[id] = l = []; l.Add(a); }
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { throw new HayabusaException($"{Name(path)} could not be read: {e.Message}", e); }
        if (all == 0) throw new HayabusaException($"{Name(path)} has no Hayabusa results in it.");
        return new(found.ToDictionary(x => x.Key, x => (IReadOnlyList<Alert>)x.Value), any, all, [.. other.Order()]);
    }

    public static (string File, Alert Alert)? Parse(string line)
    {
        try
        {
            using var d = JsonDocument.Parse(line); var r = d.RootElement; if (r.ValueKind != JsonValueKind.Object) return null;
            string S(string n) => r.TryGetProperty(n, out var v) ? v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : v.GetRawText() : "";
            string file = S("EvtxFile"), title = S("RuleTitle");
            if (title.Length == 0 || !int.TryParse(S("EventID"), NumberStyles.None, CultureInfo.InvariantCulture, out int eventId)) return null;
            long? ticks = DateTime.TryParse(S("Timestamp"), CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var t) ? t.Ticks : null;
            string author = S("RuleAuthor").Trim(); if (author.Length > 300) author = author[..300]; string rule = S("RuleID"); if (rule.Length is 0 or > 100) rule = title;
            return (file, new(S("RecordID"), eventId, ticks, rule, title.Length > 200 ? title[..200] : title, Level(S("Level")), author));
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException) { return null; }
    }
    // Hayabusa writes levels in full, or shortened when abbreviations are on. It also has "emergency", above critical.
    static AlertLevel Level(string s) => s.ToLowerInvariant() switch { "critical" or "crit" or "emergency" or "emer" => AlertLevel.Critical, "high" => AlertLevel.High, "medium" or "med" => AlertLevel.Medium, "low" => AlertLevel.Low, _ => AlertLevel.Informational };
}
