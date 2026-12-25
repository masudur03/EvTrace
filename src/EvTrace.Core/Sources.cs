using System.Text;

namespace EvTrace.Core;

/// <summary>Reads raw records from one evidence file. Implementations never write to the file.</summary>
public interface IEventSource
{
    bool CanRead(string path);
    IEnumerable<RawEvent> Read(string path, CancellationToken cancel);
}

public static class EvidenceFiles
{
    /// <summary>Turns dropped files and folders into evidence files. Only .evtx is taken from folders, and links are not followed.</summary>
    public static IReadOnlyList<string> Expand(IEnumerable<string> paths)
    {
        var options = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint, MatchCasing = MatchCasing.CaseInsensitive };
        return [.. paths.SelectMany(p => Directory.Exists(p) ? Directory.EnumerateFiles(p, "*.evtx", options).Order(StringComparer.OrdinalIgnoreCase) : (IEnumerable<string>)[p]).Distinct(StringComparer.OrdinalIgnoreCase)];
    }
}

/// <summary>
/// Reads the XML that Event Viewer ("Save as XML") or "wevtutil qe /f:xml" writes. Each record's text is cut out
/// verbatim, so what is indexed is what the file contains.
/// </summary>
public sealed class XmlExportSource : IEventSource
{
    const int MaxRecordChars = 16 * 1024 * 1024;
    public bool CanRead(string path) => Path.GetExtension(path).Equals(".xml", StringComparison.OrdinalIgnoreCase);

    public IEnumerable<RawEvent> Read(string path, CancellationToken cancel)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 16, FileOptions.SequentialScan);
        using var reader = new StreamReader(stream, Encoding.UTF8, true);
        var buf = new StringBuilder();
        var chunk = new char[1 << 16];
        int start = -1, depth = 0, scan = 0;
        bool eof = false, any = false;
        while (true)
        {
            cancel.ThrowIfCancellationRequested();
            var text = buf.ToString();
            int pending = -1; // an opening tag whose '>' has not been read yet
            while (true)
            {
                int open = NextOpen(text, scan), close = text.IndexOf("</Event>", scan, StringComparison.Ordinal);
                if (start < 0)
                {
                    if (open < 0) break;
                    int end = TagEnd(text, open);
                    if (end < 0) { pending = open; break; }
                    if (text[end - 1] == '/') { any = true; yield return new(text[open..(end + 1)], null); scan = end + 1; continue; }
                    start = open; depth = 1; scan = end + 1; continue;
                }
                if (close < 0) break;
                if (open >= 0 && open < close)
                {
                    int end = TagEnd(text, open);
                    if (end < 0) { pending = open; break; }
                    if (text[end - 1] != '/') depth++;
                    scan = end + 1; continue;
                }
                scan = close + 8;
                if (--depth == 0) { any = true; yield return new(text[start..scan], null); start = -1; cancel.ThrowIfCancellationRequested(); }
            }
            // Keep unfinished text, plus a short tail in case a tag is split across two reads.
            int resume = pending >= 0 ? pending : Math.Max(scan, text.Length - 8);
            int keep = start >= 0 ? start : resume;
            buf.Clear().Append(text, keep, text.Length - keep);
            scan = resume - keep;
            if (start >= 0) start = 0;
            if (eof) break;
            if (buf.Length > MaxRecordChars) { yield return new(null, "A record is larger than 16 million characters; reading stopped."); yield break; }
            // Grow the read with the pending text so that one very large record is not rescanned per 64 KB.
            int want = Math.Max(1, buf.Length / chunk.Length);
            for (int i = 0; i < want; i++)
            {
                int n = reader.ReadBlock(chunk, 0, chunk.Length);
                buf.Append(chunk, 0, n);
                if (n < chunk.Length) { eof = true; break; }
            }
        }
        if (start >= 0) yield return new(buf.ToString(), "The file ends inside a record.");
        else if (!any) yield return new(null, "No <Event> records found in this XML file.");
    }

    static int NextOpen(string s, int from)
    {
        while (true)
        {
            int i = s.IndexOf("<Event", from, StringComparison.Ordinal);
            if (i < 0 || i + 6 >= s.Length) return i;
            char c = s[i + 6];
            if (c is '>' or '/' || char.IsWhiteSpace(c)) return i;
            from = i + 6;
        }
    }

    static int TagEnd(string s, int open)
    {
        char quote = '\0';
        for (int i = open + 6; i < s.Length; i++)
        {
            char c = s[i];
            if (quote != '\0') { if (c == quote) quote = '\0'; }
            else if (c is '"' or '\'') quote = c;
            else if (c == '>') return i;
        }
        return -1;
    }
}
