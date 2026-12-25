using System.Text.Json;
using System.Text.RegularExpressions;

namespace EvTrace.Core;

public sealed record CaseLog(string Name, string Sha256, long Size);

/// <summary>
/// The work on a case without the logs, for the next person. It holds findings, notes, dismissed leads and the hashes of the logs. The logs are sent
/// separately, because they are large and sensitive. When the same files are added, every finding connects to its events again.
/// </summary>
public sealed class CaseFile
{
    public const string Extension = ".evcase"; const int Format = 1; const long MaxBytes = 64L << 20;
    public int EvTraceCase { get; set; }
    public string Name { get; set; } = "";
    public string Author { get; set; } = "";
    public string Summary { get; set; } = "";
    public string NextSteps { get; set; } = "";
    public DateTime SavedUtc { get; set; }
    public List<Finding> Findings { get; set; } = [];
    public List<DismissedLead> Dismissed { get; set; } = [];
    public List<CaseLog> Logs { get; set; } = [];

    static readonly JsonSerializerOptions Options = new() { WriteIndented = true, IgnoreReadOnlyProperties = true, MaxDepth = 16, Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping };
    public static bool LooksLike(string path) => Path.GetExtension(path).Equals(Extension, StringComparison.OrdinalIgnoreCase);

    public void Save(string path) { EvTraceCase = Format; Exporter.File(path, Extension, s => JsonSerializer.Serialize(s, this, Options)); }

    /// <summary>Reads a file that somebody else made. It is only data: nothing in it is run, and paths in it are never opened.</summary>
    public static CaseFile Load(string path)
    {
        if (new FileInfo(path).Length > MaxBytes) throw new InvalidDataException("This case file is larger than 64 MB, so EvTrace did not open it.");
        CaseFile? c; try { using var s = File.OpenRead(path); c = JsonSerializer.Deserialize<CaseFile>(s, Options); } catch (JsonException) { throw new InvalidDataException("This is not an EvTrace case file, or it is damaged."); }
        if (c is null || c.EvTraceCase < 1) throw new InvalidDataException("This is not an EvTrace case file, or it is damaged."); if (c.EvTraceCase > Format) throw new InvalidDataException("This case file was made by a newer EvTrace. Update EvTrace to open it.");
        bool Hash(string? h) => h is not null && Regex.IsMatch(h, "^[0-9a-f]{64}$");
        if (c.Name is null || c.Author is null || c.Summary is null || c.NextSteps is null || c.Findings is null || c.Dismissed is null || c.Logs is null || c.Logs.Any(l => l is null || l.Name is null || !Hash(l.Sha256)) || c.Dismissed.Any(d => d?.Id is null || d.Title is null)
            || c.Findings.Any(f => f is null || string.IsNullOrWhiteSpace(f.Title) || !Enum.IsDefined(f.Status) || f.Note is null || f.Events is null || f.Affected is null || f.Affected.Any(a => a?.Kind is null || a.Value is null || !AffectedItems.Kinds.Contains(a.Kind))
                || f.Events.Any(e => e is null || !Hash(e.Sha256) || e.Ordinal < 0 || e.Ticks is < 0 or > 3155378975999999999 || e.RecordId is null || e.Provider is null || e.Computer is null || e.Channel is null || e.SourcePath is null || e.What is null))) throw new InvalidDataException("This case file has parts that are missing or not valid, so nothing was opened.");
        return c;
    }
}

public sealed record CaseInfo(string Folder, string Name, DateTime OpenedUtc, bool IsOpen)
{
    public string Title => Name.Length > 0 ? Name : "Untitled case";
}

/// <summary>Each case has its own folder and index, so that two investigations never mix. The first case stays where earlier versions kept it.</summary>
public static class CaseList
{
    sealed class Card { public string Name { get; set; } = ""; public DateTime Opened { get; set; } }
    static readonly string[] Files = ["index.db", "index.db-wal", "index.db-shm", "index.db-journal", "case.json"];
    static string Home(string root) => Path.Combine(root, "cases");

    public static IReadOnlyList<CaseInfo> All(string root, string open)
    {
        var dirs = new List<string>(); if (File.Exists(Path.Combine(root, "index.db"))) dirs.Add(root); if (Directory.Exists(Home(root))) dirs.AddRange(Directory.GetDirectories(Home(root)).Where(d => File.Exists(Path.Combine(d, "index.db"))));
        return [.. dirs.Select(d => { var c = Read(d); return new CaseInfo(d, c.Name, c.Opened, Same(d, open)); }).OrderByDescending(c => c.IsOpen).ThenByDescending(c => c.OpenedUtc)];
    }
    static bool Same(string a, string b) => a.Length > 0 && b.Length > 0 && string.Equals(Path.TrimEndingDirectorySeparator(Path.GetFullPath(a)), Path.TrimEndingDirectorySeparator(Path.GetFullPath(b)), StringComparison.OrdinalIgnoreCase);
    static Card Read(string dir) { try { return JsonSerializer.Deserialize<Card>(File.ReadAllText(Path.Combine(dir, "case.json"))) ?? new(); } catch (Exception e) when (e is IOException or JsonException or UnauthorizedAccessException) { return new(); } }
    /// <summary>Remembers the name and when the case was last open, so that the list does not have to open every index.</summary>
    public static void Note(string dir, string name) { try { File.WriteAllText(Path.Combine(dir, "case.json"), JsonSerializer.Serialize(new Card { Name = name, Opened = DateTime.UtcNow })); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { /* only a label */ } }
    public static string Create(string root) { string d; int n = 1; do d = Path.Combine(Home(root), $"{DateTime.UtcNow:yyyyMMdd-HHmmss}" + (n == 1 ? "" : "-" + n)); while (Directory.Exists(d) && n++ < 1000); Directory.CreateDirectory(d); return d; }
    /// <summary>The case that was open last.</summary>
    public static string Last(string root) => All(root, root).MaxBy(c => c.OpenedUtc)?.Folder ?? root;
    /// <summary>Deletes EvTrace's own files for one closed case. Log files are never touched.</summary>
    public static void Delete(string root, CaseInfo c)
    {
        if (c.IsOpen) throw new InvalidOperationException("Open another case first."); if (!All(root, "").Any(x => Same(x.Folder, c.Folder))) throw new InvalidOperationException("That case is not in EvTrace's data folder.");
        foreach (var f in Files) File.Delete(Path.Combine(c.Folder, f)); if (!Same(c.Folder, root) && !Directory.EnumerateFileSystemEntries(c.Folder).Any()) Directory.Delete(c.Folder);
    }
}
