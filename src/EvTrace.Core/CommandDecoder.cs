using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;

namespace EvTrace.Core;

/// <summary>Turns encoded PowerShell back into readable text. It only converts characters; nothing is run.</summary>
public static class CommandDecoder
{
    const int MaxInput = 1_000_000, MaxOutput = 1_000_000, MaxDepth = 4;
    const RegexOptions Safe = RegexOptions.IgnoreCase | RegexOptions.NonBacktracking | RegexOptions.CultureInvariant;
    // PowerShell accepts any unambiguous start of -EncodedCommand, plus -ec.
    static readonly Regex Switch = new(@"[\s""'][-/\u2013\u2014](e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)[\s:]+[""']?(?<b>[A-Za-z0-9+/=]{16,})", Safe);
    static readonly Regex Literal = new(@"FromBase64String\s*\(\s*[""'](?<b>[A-Za-z0-9+/=\s]{16,})[""']", Safe);

    /// <summary>Each readable layer, outermost first. Empty when nothing is encoded.</summary>
    public static IReadOnlyList<string> Decode(string text)
    {
        var layers = new List<string>();
        for (int depth = 0; depth < MaxDepth; depth++)
        {
            if (text.Length > MaxInput || Next(text) is not { } plain) break;
            layers.Add(plain); text = " " + plain;
        }
        return layers;
    }

    public static bool IsEncoded(string text) => text.Length <= MaxInput && (Switch.IsMatch(text) || Literal.IsMatch(text)) && Decode(text).Count > 0;

    static string? Next(string text)
    {
        if (Switch.Match(text) is { Success: true } s && Bytes(s.Groups["b"].Value) is { } a && a.Length % 2 == 0 && Readable(Encoding.Unicode.GetString(a)) is { } cmd) return cmd;
        foreach (Match m in Literal.Matches(text))
        {
            if (Bytes(m.Groups["b"].Value) is not { } b) continue;
            if (Unpack(b) is { } u) b = u;
            if (Readable(Encoding.UTF8.GetString(b)) is { } utf8) return utf8;
            if (b.Length % 2 == 0 && Readable(Encoding.Unicode.GetString(b)) is { } utf16) return utf16;
        }
        return null;
    }

    static byte[]? Bytes(string s)
    {
        s = string.Concat(s.Where(c => !char.IsWhiteSpace(c))).TrimEnd('='); s = s.PadRight((s.Length + 3) / 4 * 4, '=');
        var buf = new byte[s.Length]; return Convert.TryFromBase64String(s, buf, out int n) ? buf[..n] : null;
    }

    static byte[]? Unpack(byte[] b)
    {
        bool gzip = b.Length > 2 && b[0] == 0x1f && b[1] == 0x8b;
        try
        {
            using Stream z = gzip ? new GZipStream(new MemoryStream(b), CompressionMode.Decompress) : new DeflateStream(new MemoryStream(b), CompressionMode.Decompress);
            var o = new byte[MaxOutput]; int n = z.ReadAtLeast(o, o.Length, false); return n > 0 ? o[..n] : null;
        }
        catch (InvalidDataException) { return null; }
    }

    /// <summary>Rejects results that are binary, so that random data is not shown as a command.</summary>
    static string? Readable(string s)
    {
        if (s.Length < 3) return null;
        int good = s.Count(c => c is >= ' ' and < (char)127 or '\r' or '\n' or '\t');
        return good >= s.Length * 0.9 ? s : null;
    }
}
