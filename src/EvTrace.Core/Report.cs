using System.Globalization;
using System.IO.Compression;
using System.Net;
using System.Text;
using System.Xml;

namespace EvTrace.Core;

/// <summary>One part of a document. The preview, the web page and the Word file are all drawn from the same parts, so they always say the same.</summary>
public abstract record Block;
public sealed record Heading(int Level, string Text) : Block;
public sealed record Para(string Text, bool Quiet = false) : Block;
public sealed record Bullets(IReadOnlyList<string> Items) : Block;
/// <param name="Widths">Column widths in percent.</param>
public sealed record TableBlock(IReadOnlyList<string> Head, IReadOnlyList<IReadOnlyList<string>> Rows, IReadOnlyList<int> Widths) : Block;

public sealed record ReportInput
{
    public string Case { get; init; } = "";
    public string Author { get; init; } = "";
    /// <summary>Written by the handler.</summary>
    public string Summary { get; init; } = "";
    /// <summary>Written by the handler.</summary>
    public string NextSteps { get; init; } = "";
    public IReadOnlyList<Finding> Findings { get; init; } = [];
    public IReadOnlyList<EvidenceItem> Evidence { get; init; } = [];
    public IReadOnlyList<(string Computer, IReadOnlyList<string> Gaps)> Gaps { get; init; } = [];
    /// <summary>Strong leads that are neither in findings nor dismissed.</summary>
    public IReadOnlyList<Lead> OpenLeads { get; init; } = [];
    public IReadOnlyList<ScanInfo> Scans { get; init; } = [];
    public string Version { get; init; } = "";
    public DateTime NowUtc { get; init; }
    public bool RuledOut { get; init; } = true;
    public bool Timeline { get; init; } = true;
    public bool Details { get; init; } = true;
}

/// <summary>Builds the report and the shift handover. Conclusions come from the handler; EvTrace only arranges them. Times are always UTC.</summary>
public static class Report
{
    /// <summary>Most rows for one finding. The rest are counted, never dropped in silence.</summary>
    public const int MaxRows = 12;
    static string Utc(long? t, string f = "yyyy-MM-dd HH:mm:ss") => t is long x ? new DateTime(x, DateTimeKind.Utc).ToString(f, CultureInfo.InvariantCulture) : "Time unknown";
    static string N(long n, string one, string? many = null) => $"{n:N0} {(n == 1 ? one : many ?? one + "s")}";
    static IReadOnlyList<Finding> Of(ReportInput r, FindingStatus s) => [.. r.Findings.Where(f => f.Status == s).OrderBy(f => f.Ticks ?? long.MaxValue)];
    /// <summary>The handler's own text. Lines that start with a dash become a list, and so does every line when <paramref name="list"/> is set.</summary>
    static IEnumerable<Block> Text(string s, string none, bool list = false)
    {
        if (string.IsNullOrWhiteSpace(s)) return [new Para(none, true)]; var b = new List<Block>(); var items = new List<string>(); void End() { if (items.Count > 0) { b.Add(new Bullets([.. items])); items.Clear(); } }
        foreach (var l in s.ReplaceLineEndings("\n").Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)) if (list || l.StartsWith("- ")) items.Add(l.StartsWith("- ") ? l[2..] : l); else { End(); b.Add(new Para(l)); }
        End(); return b;
    }

    /// <summary>Plain facts to start a summary from. The handler edits it.</summary>
    public static string Draft(ReportInput r)
    {
        var sure = Of(r, FindingStatus.Confirmed); var open = Of(r, FindingStatus.Suspected); if (sure.Count + open.Count == 0) return "";
        var b = new StringBuilder(); var ev = sure.SelectMany(f => f.Events).Where(e => e.Ticks is not null).ToList();
        if (sure.Count > 0)
        {
            string where = string.Join(", ", ev.Select(e => e.Computer).Where(c => c.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).Take(6));
            b.Append(ev.Count == 0 ? "The following is confirmed:" : $"The following is confirmed on {where}, between {Utc(ev.Min(e => e.Ticks))} and {Utc(ev.Max(e => e.Ticks))} UTC:"); foreach (var f in sure) b.Append($"\n- {f.Title}"); b.Append('\n');
        }
        if (open.Count > 0) { b.Append(sure.Count > 0 ? "Still suspected, and not confirmed:" : "Nothing is confirmed yet. Suspected:"); foreach (var f in open) b.Append($"\n- {f.Title}"); }
        return b.ToString().TrimEnd();
    }

    static List<Block> Top(ReportInput r, string kind)
    {
        string by = r.Author.Trim().Length > 0 ? $"Prepared by {r.Author.Trim()}, " : ""; return [new Heading(0, r.Case.Length > 0 ? r.Case : "Untitled case"), new Para($"{kind}. {by}{Utc(r.NowUtc.Ticks, "yyyy-MM-dd HH:mm")} UTC. All times are UTC.", true)];
    }
    /// <summary>One table row: an event, a run of the same event, or a count of what was left out (First is null).</summary>
    sealed record Fold(FindingEvent? First, int Count, long? Last);
    /// <summary>Joins repeats, such as twenty failed logons in a row. When there are still too many rows, it keeps the first ones and the last one.</summary>
    static IReadOnlyList<Fold> Folded(Finding finding)
    {
        var l = new List<Fold>(); foreach (var e in finding.Records.OrderBy(e => e.Ticks ?? long.MaxValue)) if (l.Count > 0 && l[^1].First is { } f && (f.What, f.Computer, f.EventId, f.Sha256) == (e.What, e.Computer, e.EventId, e.Sha256)) l[^1] = l[^1] with { Count = l[^1].Count + 1, Last = e.Ticks }; else l.Add(new(e, 1, e.Ticks));
        return l.Count <= MaxRows ? l : [.. l.Take(MaxRows - 2), new(null, l.Skip(MaxRows - 2).Take(l.Count - MaxRows + 1).Sum(x => x.Count), l[^2].Last), l[^1]];
    }
    static string What(Fold f) => f.First is null ? $"{N(f.Count, "more event")} in this finding, not listed here" : f.First.What + (f.Count > 1 ? $" ({f.Count:N0} times, until {Utc(f.Last)})" : "");
    static TableBlock Events(Finding x) => new(["Time", "Computer", "Event", "What it shows", "Source"], [.. Folded(x).Select(f => (IReadOnlyList<string>)(f.First is not { } e ? ["", "", "", What(f), ""] : [Utc(e.Ticks), e.Computer, $"{e.EventId} {EventCatalog.Describe(e.Provider, e.EventId)}", What(f), $"{e.Channel}, record {e.RecordId}{(f.Count > 1 ? $" and {f.Count - 1:N0} more" : "")}, file {Short(e.Sha256)}{Copies(x, e)}"]))], [15, 15, 16, 34, 20]);
    static string Copies(Finding x, FindingEvent e) { var same = FindingEvent.Same(e); var l = x.Events.Where(o => o.Sha256 != e.Sha256 && FindingEvent.Same(o).Equals(same)).Select(o => Short(o.Sha256)).Distinct().ToList(); return l.Count == 0 ? "" : $", also in {string.Join(" and ", l)}"; }
    static string Short(string sha) => sha.Length > 8 ? sha[..8] : sha;
    static IEnumerable<Block> Named(ReportInput r)
    {
        var items = CaseSummary.InScope(r.Findings); if (items.Count == 0) yield break;
        yield return new Heading(1, "Named in confirmed and suspected findings"); yield return new Para("Appearing here does not mean that an item is malicious. Check each one before you act on it.", true);
        yield return new TableBlock(["Kind", "Items"], [.. AffectedItems.Kinds.Where(k => items.Any(i => i.Kind == k)).Select(k => (IReadOnlyList<string>)[k, string.Join("\n", items.Where(i => i.Kind == k).Select(i => i.Value))])], [16, 84]);
    }
    static IEnumerable<Block> Blind(ReportInput r)
    {
        yield return new Heading(1, "What the logs cannot show"); if (r.Gaps.Count == 0) { yield return new Para(CaseSummary.InScope(r.Findings).Any(i => i.Kind == "Computers") ? "No missing log types were found for the computers in the findings. This does not show that the logs are complete." : "This was not checked, because no confirmed or suspected finding names a computer yet."); yield break; }
        foreach (var (c, g) in r.Gaps) { yield return new Heading(2, c); yield return new Bullets(g); }
    }
    static IEnumerable<Block> Files(ReportInput r)
    {
        yield return new Heading(1, "Log files"); if (r.Evidence.Count == 0) { yield return new Para("No log files are loaded in this case."); yield break; }
        yield return new TableBlock(["File", "Events", "First event", "Last event", "SHA-256"], [.. r.Evidence.Select(e => (IReadOnlyList<string>)[e.Name, e.Events.ToString("N0", CultureInfo.InvariantCulture), Utc(e.FirstTicks), Utc(e.LastTicks), e.Sha256])], [24, 9, 15, 15, 37]);
    }

    public static IReadOnlyList<Block> Full(ReportInput r)
    {
        var b = Top(r, "Incident report"); var sure = Of(r, FindingStatus.Confirmed); var open = Of(r, FindingStatus.Suspected); var no = Of(r, FindingStatus.RuledOut);
        b.Add(new Heading(1, "Summary")); b.AddRange(Text(r.Summary, "No summary has been written.")); b.Add(new Para($"{N(sure.Count, "confirmed finding")}, {N(open.Count, "suspected finding")}, {N(no.Count, "thing", "things")} ruled out.", true));
        b.Add(new Heading(1, "Next steps")); b.AddRange(Text(r.NextSteps, "No next steps have been written.", true));
        if (r.Timeline && sure.Count + open.Count > 0)
        {
            var rows = new List<(long? At, IReadOnlyList<string> Cells)>();
            foreach (var f in sure.Concat(open)) foreach (var x in Folded(f)) rows.Add((x.First?.Ticks ?? x.Last, [x.First is null ? "" : Utc(x.First.Ticks), x.First?.Computer ?? "", What(x), $"{f.Title} ({f.StatusText.ToLowerInvariant()})"]));
            b.Add(new Heading(1, "Timeline")); b.Add(new TableBlock(["Time", "Computer", "What happened", "Finding"], [.. rows.OrderBy(x => x.At ?? long.MaxValue).Select(x => x.Cells)], [16, 17, 41, 26]));
        }
        void Section(string title, IReadOnlyList<Finding> list, string none)
        {
            b.Add(new Heading(1, title)); if (list.Count == 0) { b.Add(new Para(none, true)); return; }
            foreach (var f in list) { b.Add(new Heading(2, f.Title)); if (f.Note.Length > 0) b.AddRange(Text(f.Note, "")); if (f.Events.Count == 0) b.Add(new Para("No events are linked to this finding.", true)); else if (r.Details) b.Add(Events(f)); else b.Add(new Para($"Based on {N(f.Records.Count, "event")}, first at {Utc(f.Ticks)}.", true)); }
        }
        Section("Confirmed", sure, "Nothing is confirmed."); Section("Suspected, not confirmed", open, "Nothing is open."); if (r.RuledOut) Section("Checked and ruled out", no, "Nothing was ruled out.");
        b.AddRange(Named(r)); b.AddRange(Blind(r)); b.AddRange(Files(r));
        b.Add(new Heading(1, "How this was made")); var how = new List<string> { $"EvTrace {r.Version} opened the log files read-only and did not change them. The SHA-256 values above identify the exact files.", "The person who worked the case set every status. EvTrace does not decide that something is confirmed.", "EvTrace wrote the sentences under What happened and What it shows, from values in each record. The original records are in the log files." };
        if (r.Scans.Count > 0) how.Add($"Results from Hayabusa, a separate detection tool, were added for {N(r.Scans.Count, "file")}. Rule names in notes are under the Detection Rule License 1.1."); b.Add(new Bullets(how)); return b;
    }

    /// <summary>What the next person needs, on about one page.</summary>
    public static IReadOnlyList<Block> Handover(ReportInput r)
    {
        var b = Top(r, "Shift handover"); b.Add(new Heading(1, "Where things stand")); b.AddRange(Text(r.Summary, "No summary has been written.")); b.Add(new Heading(1, "Do next")); b.AddRange(Text(r.NextSteps, "No next steps have been written.", true));
        void Section(string title, FindingStatus s, string none) { b.Add(new Heading(1, title)); var l = Of(r, s); if (l.Count == 0) b.Add(new Para(none, true)); else b.Add(new Bullets([.. l.Select(f => $"{Utc(f.Ticks)}  {f.Title}" + (f.Events.Select(e => e.Computer).Where(c => c.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).Take(3).ToList() is { Count: > 0 } c ? $" ({string.Join(", ", c)})" : "") + (f.Note.Length > 0 ? "\n" + f.Note.ReplaceLineEndings("\n") : ""))])); }
        Section("Confirmed", FindingStatus.Confirmed, "Nothing is confirmed yet."); Section("Still open", FindingStatus.Suspected, "Nothing is open."); if (r.RuledOut) Section("Ruled out, no need to repeat", FindingStatus.RuledOut, "Nothing was ruled out.");
        b.Add(new Heading(1, "Leads that are not in findings yet")); if (r.OpenLeads.Count == 0) b.Add(new Para("None. That does not mean the computers are safe.", true)); else { b.Add(new Bullets([.. r.OpenLeads.Take(15).Select(l => $"{l.Title}. {l.Summary}")])); if (r.OpenLeads.Count > 15) b.Add(new Para($"And {r.OpenLeads.Count - 15:N0} more on the Leads page.", true)); }
        b.AddRange(Blind(r)); if (r.Details) b.AddRange(Files(r)); return b;
    }

    // ---- plain text, web page and Word ----

    /// <summary>
    /// Log text can hold characters that hide or reorder what is shown. They are written out as codes, so that a report cannot be made to read differently from the log.
    /// </summary>
    public static string Clean(string s)
    {
        StringBuilder? b = null;
        for (int i = 0; i < s.Length; i++)
        {
            char c = s[i]; bool pair = char.IsHighSurrogate(c) && i + 1 < s.Length && char.IsLowSurrogate(s[i + 1]);
            bool bad = c is not '\n' and not '\t' && (char.IsControl(c) || c is '\uFFFE' or '\uFFFF' || (!pair && char.IsSurrogate(c)) || char.GetUnicodeCategory(c) == UnicodeCategory.Format);
            if (bad) { b ??= new(s, 0, i, s.Length + 16); if (c != '\r') b.Append($"[U+{(int)c:X4}]"); }
            else { b?.Append(c); if (pair) { i++; b?.Append(s[i]); } }
        }
        return b?.ToString() ?? s;
    }

    public static string ToText(IReadOnlyList<Block> blocks)
    {
        var b = new StringBuilder(); void Line(string s = "") => b.Append(Clean(s).Replace("\n", "\r\n")).Append("\r\n");
        foreach (var x in blocks) switch (x)
        {
            case Heading { Level: 0 } h: Line(h.Text); break; case Heading { Level: 1 } h: Line(); Line(h.Text.ToUpperInvariant()); break; case Heading h: Line(h.Text); break;
            case Para p: Line(p.Text); break; case Bullets l: foreach (var i in l.Items) Line("- " + i.Replace("\n", "\n  ")); break;
            case TableBlock g: foreach (var r in g.Rows) Line("- " + string.Join(" | ", r.Where(c => c.Length > 0).Select(c => c.Replace("\n", ", ")))); break;
        }
        return b.ToString();
    }

    /// <summary>One file with no scripts, links or outside parts. It opens in any browser and prints to PDF.</summary>
    public static string ToHtml(IReadOnlyList<Block> blocks)
    {
        static string H(string s) => WebUtility.HtmlEncode(Clean(s)).Replace("\n", "<br>"); var b = new StringBuilder("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\"><meta name=\"viewport\" content=\"width=device-width\"><title>");
        b.Append(H(blocks.OfType<Heading>().FirstOrDefault()?.Text ?? "Report")).Append("</title><style>body{font:15px/1.5 'Segoe UI',system-ui,sans-serif;color:#1b1f2a;background:#fff;max-width:1020px;margin:36px auto;padding:0 28px}h1{font-size:28px;margin:0 0 2px;line-height:1.25}h2{font-size:19px;margin:30px 0 8px;padding-bottom:5px;border-bottom:2px solid #d9dfef}h3{font-size:16px;margin:20px 0 6px}p{margin:0 0 8px}.q{color:#5b6377}ul{margin:0 0 10px;padding-left:22px}li{margin-bottom:5px}table{border-collapse:collapse;width:100%;table-layout:fixed;margin:6px 0 14px;font-size:13px}th{text-align:left;background:#eef1f8;font-weight:600}th,td{border:1px solid #d5dae6;padding:6px 8px;vertical-align:top;overflow-wrap:anywhere}thead{display:table-header-group}tr{break-inside:avoid}h2,h3{break-after:avoid}@media print{body{margin:0;max-width:none;font-size:11pt}table{font-size:9pt}}</style></head><body>\n");
        foreach (var x in blocks) switch (x)
        {
            case Heading h: b.Append($"<h{h.Level + 1}>{H(h.Text)}</h{h.Level + 1}>\n"); break; case Para p: b.Append(p.Quiet ? "<p class=\"q\">" : "<p>").Append(H(p.Text)).Append("</p>\n"); break;
            case Bullets l: b.Append("<ul>"); foreach (var i in l.Items) b.Append("<li>").Append(H(i)).Append("</li>"); b.Append("</ul>\n"); break;
            case TableBlock g: b.Append("<table><colgroup>"); foreach (int w in g.Widths) b.Append($"<col style=\"width:{w}%\">"); b.Append("</colgroup><thead><tr>"); foreach (var h in g.Head) b.Append("<th>").Append(H(h)).Append("</th>"); b.Append("</tr></thead><tbody>"); foreach (var r in g.Rows) { b.Append("<tr>"); foreach (var c in r) b.Append("<td>").Append(H(c)).Append("</td>"); b.Append("</tr>"); } b.Append("</tbody></table>\n"); break;
        }
        return b.Append("</body></html>\n").ToString();
    }

    const string W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
    const int PageWidth = 10206; // twips between the margins of an A4 page
    /// <summary>A plain Word document that can be edited. It holds no macros, links or outside parts.</summary>
    public static void ToWord(Stream to, IReadOnlyList<Block> blocks)
    {
        using var zip = new ZipArchive(to, ZipArchiveMode.Create, true);
        void Part(string name, string text) { using var w = new StreamWriter(zip.CreateEntry(name).Open(), new UTF8Encoding(false)); w.Write("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>" + text); }
        Part("[Content_Types].xml", "<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/><Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/><Override PartName=\"/word/styles.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml\"/><Override PartName=\"/word/numbering.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.numbering+xml\"/></Types>");
        Part("_rels/.rels", "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/></Relationships>");
        Part("word/_rels/document.xml.rels", "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles\" Target=\"styles.xml\"/><Relationship Id=\"rId2\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/numbering\" Target=\"numbering.xml\"/></Relationships>");
        static string Style(string id, string name, int size, int before, int after, string extra, string run = "") => $"<w:style w:type=\"paragraph\" w:styleId=\"{id}\"><w:name w:val=\"{name}\"/><w:basedOn w:val=\"Normal\"/><w:next w:val=\"Normal\"/><w:qFormat/><w:pPr>{(extra.StartsWith("<w:keepNext") ? "<w:keepNext/>" : "")}<w:spacing w:before=\"{before}\" w:after=\"{after}\"/>{extra.Replace("<w:keepNext/>", "")}</w:pPr><w:rPr>{run}<w:sz w:val=\"{size}\"/></w:rPr></w:style>";
        Part("word/styles.xml", $"<w:styles xmlns:w=\"{W}\"><w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii=\"Calibri\" w:hAnsi=\"Calibri\" w:cs=\"Calibri\"/><w:sz w:val=\"22\"/><w:lang w:val=\"en-US\"/></w:rPr></w:rPrDefault><w:pPrDefault><w:pPr><w:spacing w:after=\"110\" w:line=\"264\" w:lineRule=\"auto\"/></w:pPr></w:pPrDefault></w:docDefaults><w:style w:type=\"paragraph\" w:default=\"1\" w:styleId=\"Normal\"><w:name w:val=\"Normal\"/><w:qFormat/></w:style>"
            + Style("Title", "Title", 44, 0, 40, "", "<w:b/>") + Style("Heading1", "heading 1", 30, 340, 100, "<w:keepNext/><w:outlineLvl w:val=\"0\"/>", "<w:b/><w:color w:val=\"27407F\"/>") + Style("Heading2", "heading 2", 24, 220, 60, "<w:keepNext/><w:outlineLvl w:val=\"1\"/>", "<w:b/>") + Style("Quiet", "Quiet", 20, 0, 110, "", "<w:color w:val=\"5B6377\"/>") + Style("Cell", "Table text", 17, 20, 20, "") + "</w:styles>");
        Part("word/numbering.xml", $"<w:numbering xmlns:w=\"{W}\"><w:abstractNum w:abstractNumId=\"0\"><w:multiLevelType w:val=\"singleLevel\"/><w:lvl w:ilvl=\"0\"><w:start w:val=\"1\"/><w:numFmt w:val=\"bullet\"/><w:lvlText w:val=\"\u2022\"/><w:lvlJc w:val=\"left\"/><w:pPr><w:ind w:left=\"400\" w:hanging=\"260\"/></w:pPr></w:lvl></w:abstractNum><w:num w:numId=\"1\"><w:abstractNumId w:val=\"0\"/></w:num></w:numbering>");
        using var x = XmlWriter.Create(zip.CreateEntry("word/document.xml").Open(), new() { Encoding = new UTF8Encoding(false), CloseOutput = true });
        void Open(string n, params (string, string)[] a) { x.WriteStartElement("w", n, W); foreach (var (k, v) in a) x.WriteAttributeString("w", k, W, v); }
        void Tag(string n, params (string, string)[] a) { Open(n, a); x.WriteEndElement(); }
        void P(string text, string style, bool bold = false, bool bullet = false)
        {
            Open("p"); Open("pPr"); if (style.Length > 0) Tag("pStyle", ("val", style)); if (bullet) { Open("numPr"); Tag("ilvl", ("val", "0")); Tag("numId", ("val", "1")); x.WriteEndElement(); } x.WriteEndElement();
            bool first = true; foreach (var line in Clean(text).Split('\n')) { Open("r"); if (bold) { Open("rPr"); Tag("b"); x.WriteEndElement(); } if (!first) Tag("br"); first = false; Open("t"); x.WriteAttributeString("xml", "space", null, "preserve"); x.WriteString(line); x.WriteEndElement(); x.WriteEndElement(); }
            x.WriteEndElement();
        }
        void Cell(string text, int width, bool head) { Open("tc"); Open("tcPr"); Tag("tcW", ("w", width.ToString()), ("type", "dxa")); if (head) Tag("shd", ("val", "clear"), ("color", "auto"), ("fill", "EEF1F8")); x.WriteEndElement(); P(text, "Cell", head); x.WriteEndElement(); }
        x.WriteStartDocument(true); Open("document"); Open("body");
        foreach (var k in blocks) switch (k)
        {
            case Heading h: P(h.Text, h.Level == 0 ? "Title" : "Heading" + h.Level); break; case Para p: P(p.Text, p.Quiet ? "Quiet" : ""); break; case Bullets l: foreach (var i in l.Items) P(i, "", false, true); break;
            case TableBlock g:
                int[] w = [.. g.Widths.Select(v => PageWidth * v / 100)]; Open("tbl"); Open("tblPr"); Tag("tblW", ("w", w.Sum().ToString()), ("type", "dxa")); Open("tblBorders"); foreach (var s in new[] { "top", "left", "bottom", "right", "insideH", "insideV" }) Tag(s, ("val", "single"), ("sz", "4"), ("space", "0"), ("color", "D5DAE6")); x.WriteEndElement(); Tag("tblLayout", ("type", "fixed")); x.WriteEndElement();
                Open("tblGrid"); foreach (int v in w) Tag("gridCol", ("w", v.ToString())); x.WriteEndElement(); Open("tr"); Open("trPr"); Tag("cantSplit"); Tag("tblHeader"); x.WriteEndElement(); for (int i = 0; i < w.Length; i++) Cell(g.Head[i], w[i], true); x.WriteEndElement();
                foreach (var r in g.Rows) { Open("tr"); Open("trPr"); Tag("cantSplit"); x.WriteEndElement(); for (int i = 0; i < w.Length; i++) Cell(r[i], w[i], false); x.WriteEndElement(); } x.WriteEndElement(); P("", ""); break;
        }
        Open("sectPr"); Tag("pgSz", ("w", "11906"), ("h", "16838")); Tag("pgMar", ("top", "1000"), ("right", "850"), ("bottom", "1000"), ("left", "850"), ("header", "500"), ("footer", "500"), ("gutter", "0")); x.WriteEndElement(); x.WriteEndElement(); x.WriteEndElement(); x.WriteEndDocument();
    }
}
