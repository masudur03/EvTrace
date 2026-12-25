using System.Globalization;
using System.Text;
using System.Xml;

namespace EvTrace.Core;

/// <summary>
/// Turns one Windows event XML record into fields. Evidence is untrusted: DTDs are prohibited, nothing is resolved,
/// and size and depth are bounded. A record that cannot be parsed is returned with <see cref="ParsedEvent.ParseError"/>
/// set rather than dropped, so hostile or damaged records stay visible.
/// </summary>
public static class EventXmlParser
{
    const int MaxDepth = 64;
    public const string ParseErrorField = "EvTrace/ParseError";
    public const string RawTextField = "EvTrace/RawText";

    static readonly XmlReaderSettings Settings = new()
    {
        DtdProcessing = DtdProcessing.Prohibit,
        XmlResolver = null,
        MaxCharactersInDocument = 16 * 1024 * 1024,
        // Real events can carry control characters as &#x1; and similar. Rejecting them would hide the record.
        CheckCharacters = false,
        IgnoreComments = true,
        IgnoreProcessingInstructions = true,
    };

    public static ParsedEvent Parse(string xml)
    {
        try { return ParseCore(xml); }
        catch (Exception ex) when (ex is XmlException or FormatException or InvalidOperationException)
        {
            return new ParsedEvent
            {
                Xml = xml,
                ParseError = ex.Message,
                Preview = "Unparsed record: " + ex.Message,
                Fields = [new(ParseErrorField, ex.Message), new(RawTextField, xml)]
            };
        }
    }

    /// <summary>Replaces characters that XML 1.0 forbids in raw form. Only the parser's copy changes; the original is kept.</summary>
    static string Parseable(string xml)
    {
        int i = 0;
        for (; i < xml.Length; i++)
        {
            char c = xml[i];
            if (XmlConvert.IsXmlChar(c)) continue;
            if (char.IsHighSurrogate(c) && i + 1 < xml.Length && char.IsLowSurrogate(xml[i + 1])) { i++; continue; }
            break;
        }
        if (i == xml.Length) return xml;
        var sb = new StringBuilder(xml.Length + 16);
        for (i = 0; i < xml.Length; i++)
        {
            char c = xml[i];
            if (XmlConvert.IsXmlChar(c)) sb.Append(c);
            else if (char.IsHighSurrogate(c) && i + 1 < xml.Length && char.IsLowSurrogate(xml[i + 1])) sb.Append(c).Append(xml[++i]);
            else sb.Append('\uFFFD');
        }
        return sb.ToString();
    }

    static ParsedEvent ParseCore(string xml)
    {
        using var r = XmlReader.Create(new StringReader(Parseable(xml)), Settings);
        r.MoveToContent();
        if (r.NodeType != XmlNodeType.Element || r.LocalName != "Event") throw new FormatException("Expected a Windows Event XML record.");
        var fields = new List<EventField>(32);
        var sys = new SystemValues();
        bool sawSystem = false;
        if (!r.IsEmptyElement)
        {
            r.Read();
            while (r.NodeType != XmlNodeType.EndElement)
            {
                if (r.NodeType != XmlNodeType.Element) { if (!r.Read()) break; continue; }
                switch (r.LocalName)
                {
                    case "System": sawSystem = true; ReadLeaves(r, "System", fields, sys, 0); break;
                    case "EventData": ReadEventData(r, fields); break;
                    // RenderingInfo holds the message text of forwarded events, so it is searchable evidence.
                    default: ReadLeaves(r, r.LocalName, fields, null, 0); break;
                }
            }
        }
        while (r.Read()) { } // reject trailing garbage
        if (!sawSystem) throw new FormatException("Missing System event metadata.");

        long? ticks = null;
        if (sys.Time.Length > 0)
        {
            if (DateTimeOffset.TryParse(sys.Time, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var t)) ticks = t.UtcTicks;
            else fields.Add(new("EvTrace/TimestampError", $"Unreadable timestamp: {sys.Time}"));
        }
        return new ParsedEvent
        {
            Xml = xml, Fields = fields, UtcTicks = ticks, RecordId = sys.Record, Provider = sys.Provider, Channel = sys.Channel, Computer = sys.Computer,
            EventId = int.TryParse(sys.Id, NumberStyles.Integer, CultureInfo.InvariantCulture, out int id) ? id : -1,
            Preview = MakePreview(fields)
        };
    }

    sealed class SystemValues { public string Id = "", Record = "", Provider = "", Channel = "", Computer = "", Time = ""; }

    static void ReadEventData(XmlReader r, List<EventField> fields)
    {
        AddAttributes(r, "EventData", fields, null);
        if (r.IsEmptyElement) { r.Read(); return; }
        r.Read();
        int index = 0;
        while (r.NodeType != XmlNodeType.EndElement)
        {
            if (r.NodeType != XmlNodeType.Element) { if (!r.Read()) return; continue; }
            if (r.LocalName == "Data")
            {
                string? name = r.GetAttribute("Name");
                if (string.IsNullOrEmpty(name)) name = $"EventData/Data[{index}]";
                string value = InnerText(r);
                fields.Add(new(name, value));
                if (name is "Hashes" or "Hash") SplitHashes(name, value, fields);
            }
            else ReadLeaves(r, "EventData/" + r.LocalName, fields, null, 0);
            index++;
        }
        r.Read();
    }

    /// <summary>
    /// Sysmon packs hashes into one value ("SHA1=..,SHA256=.."). Each part is also added as its own field
    /// (for example "Hashes/SHA256") so that one algorithm can be searched and correlated. The original field stays.
    /// </summary>
    static void SplitHashes(string name, string value, List<EventField> fields)
    {
        if (value.Length > 1024) return;
        foreach (var part in value.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
        {
            int eq = part.IndexOf('=');
            if (eq > 0 && part[..eq].ToUpperInvariant() is ("MD5" or "SHA1" or "SHA256" or "IMPHASH")) fields.Add(new($"{name}/{part[..eq].ToUpperInvariant()}", part[(eq + 1)..]));
        }
    }

    /// <summary>Text of the current element including nested elements; leaves the reader after its end tag.</summary>
    static string InnerText(XmlReader r)
    {
        if (r.IsEmptyElement) { r.Read(); return ""; }
        int depth = r.Depth;
        string? single = null; StringBuilder? many = null;
        while (r.Read() && r.Depth > depth)
        {
            if (r.NodeType is XmlNodeType.Text or XmlNodeType.CDATA or XmlNodeType.Whitespace or XmlNodeType.SignificantWhitespace)
            {
                if (single is null) single = r.Value;
                else (many ??= new StringBuilder(single)).Append(r.Value);
            }
        }
        r.Read();
        return many?.ToString() ?? single ?? "";
    }

    static void AddAttributes(XmlReader r, string prefix, List<EventField> fields, SystemValues? sys)
    {
        if (!r.HasAttributes) return;
        while (r.MoveToNextAttribute())
        {
            if (r.NamespaceURI == "http://www.w3.org/2000/xmlns/") continue;
            string name = $"{prefix}/@{r.LocalName}";
            fields.Add(new(name, r.Value));
            if (sys is null) continue;
            if (name == "System/Provider/@Name") sys.Provider = r.Value;
            else if (name == "System/TimeCreated/@SystemTime") sys.Time = r.Value;
        }
        r.MoveToElement();
    }

    static void ReadLeaves(XmlReader r, string prefix, List<EventField> fields, SystemValues? sys, int depth)
    {
        if (depth > MaxDepth) throw new FormatException("Event XML exceeds supported nesting depth.");
        int before = fields.Count;
        AddAttributes(r, prefix, fields, sys);
        bool hasAttribute = fields.Count > before, hasChild = false; string text = "";
        if (r.IsEmptyElement) r.Read();
        else
        {
            r.Read();
            while (r.NodeType != XmlNodeType.EndElement)
            {
                if (r.NodeType == XmlNodeType.Element) { hasChild = true; ReadLeaves(r, $"{prefix}/{r.LocalName}", fields, sys, depth + 1); }
                else
                {
                    if (r.NodeType is XmlNodeType.Text or XmlNodeType.CDATA or XmlNodeType.Whitespace or XmlNodeType.SignificantWhitespace) text += r.Value;
                    if (!r.Read()) return;
                }
            }
            r.Read();
        }
        if (!hasChild && !hasAttribute || !string.IsNullOrWhiteSpace(text)) fields.Add(new(prefix, text));
        if (sys is null) return;
        switch (prefix)
        {
            case "System/EventID": sys.Id = text; break;
            case "System/EventRecordID": sys.Record = text; break;
            case "System/Channel": sys.Channel = text; break;
            case "System/Computer": sys.Computer = text; break;
        }
    }

    static string MakePreview(List<EventField> fields)
    {
        foreach (var f in fields)
        {
            if (f.Name is not ("CommandLine" or "Image" or "SourceImage" or "NewProcessName" or "TargetUserName" or "ScriptBlockText" or "ServiceName" or "QueryName")) continue;
            var s = f.Value;
            // The Image field precedes CommandLine in Sysmon records; prefer the command line when there is one.
            if (f.Name is "Image" && fields.Find(x => x.Name == "CommandLine")?.Value is { Length: > 0 } cmd) s = cmd;
            return Cut(s);
        }
        // Nothing well known: show the first few values so that the row still says something.
        return Cut(string.Join("  |  ", fields.Where(f => f.Value.Length > 0 && !f.Name.StartsWith("System/", StringComparison.Ordinal)).Take(3).Select(f => f.Value)));
    }

    static string Cut(string s) => s.Length > 180 ? s[..180] + "..." : s;
}
