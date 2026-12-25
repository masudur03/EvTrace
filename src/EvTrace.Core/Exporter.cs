using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace EvTrace.Core;

/// <summary>Writes exports. An existing file is never replaced, and a failed export does not leave a partial file.</summary>
public static class Exporter
{
    /// <summary>Stops spreadsheet programs from running evidence text as a formula.</summary>
    public static string SafeCell(string value)
    {
        foreach (char c in value)
        {
            if (c is '\t' or '\r' or '\n') return "'" + value;
            if (char.IsWhiteSpace(c) || char.IsControl(c) || char.GetUnicodeCategory(c) == System.Globalization.UnicodeCategory.Format) continue;
            return c is '=' or '+' or '-' or '@' or '\uFF1D' or '\uFF0B' or '\uFF0D' or '\uFF20' ? "'" + value : value;
        }
        return value;
    }

    static string Quote(string v) => "\"" + v.Replace("\"", "\"\"") + "\"";

    internal static void File(string path, string extension, Action<Stream> write) => Create(path, extension, write);
    public static void Html(string path, IReadOnlyList<Block> blocks) => Create(path, ".html", s => { using var w = new StreamWriter(s, new UTF8Encoding(false)); w.Write(Report.ToHtml(blocks)); });
    public static void Word(string path, IReadOnlyList<Block> blocks) => Create(path, ".docx", s => Report.ToWord(s, blocks));

    static void Create(string path, string extension, Action<FileStream> write)
    {
        if (!Path.GetExtension(path).Equals(extension, StringComparison.OrdinalIgnoreCase)) throw new ArgumentException($"Use a file name that ends in {extension}.");
        FileStream stream;
        try { stream = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None); }
        catch (IOException) when (System.IO.File.Exists(path)) { throw new IOException("That file already exists. EvTrace does not replace files; choose a new name."); }
        try { using (stream) write(stream); }
        catch { System.IO.File.Delete(path); throw; }
    }

    /// <param name="columns">Extra columns: header text and the key into <see cref="EventRow.Extra"/>.</param>
    public static void Csv(string path, IReadOnlyList<EventRow> rows, IReadOnlyList<(string Header, string Key)> columns, CancellationToken cancel = default) => Create(path, ".csv", stream =>
    {
        using var w = new StreamWriter(stream, new UTF8Encoding(true));
        void Line(IEnumerable<string> cells) => w.Write(string.Join(',', cells.Select(c => Quote(SafeCell(c)))) + "\r\n");
        Line(["Utc", "Id", "RecordId", "Computer", "Provider", "Description", "Channel", "SourcePath", "Preview", "EvTraceSentence", .. columns.Select(c => "Field: " + c.Header)]);
        foreach (var r in rows)
        {
            cancel.ThrowIfCancellationRequested();
            Line([r.Utc, r.Id.ToString(System.Globalization.CultureInfo.InvariantCulture), r.RecordId, r.Computer, r.Provider, r.Description, r.Channel, r.SourcePath, r.Preview, r.What, .. columns.Select(c => r.Extra.GetValueOrDefault(c.Key, ""))]);
        }
    });

    static readonly JsonWriterOptions Json = new() { Indented = true, Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    public static void EventsJson(string path, IReadOnlyList<EventRow> rows, Func<long, EventDetail> load, CancellationToken cancel = default) => Create(path, ".json", stream =>
    {
        using var w = new Utf8JsonWriter(stream, Json);
        w.WriteStartArray();
        foreach (var r in rows)
        {
            cancel.ThrowIfCancellationRequested();
            var d = load(r.Key);
            w.WriteStartObject();
            if (r.Ticks is long t) w.WriteString("TimeUtc", new DateTime(t, DateTimeKind.Utc).ToString("O")); else w.WriteNull("TimeUtc");
            w.WriteNumber("Id", r.Id); w.WriteString("Description", r.Description); w.WriteString("RecordId", r.RecordId); w.WriteString("Computer", r.Computer);
            w.WriteString("Provider", r.Provider); w.WriteString("Channel", r.Channel); w.WriteString("Source", r.Source); w.WriteString("SourcePath", r.SourcePath); w.WriteString("Preview", r.Preview);
            w.WriteString("EvTraceSentence", Describe.Event(d));
            if (d.ParseError is not null) w.WriteString("ParseError", d.ParseError);
            w.WriteStartArray("Fields");
            foreach (var f in d.Fields) { w.WriteStartObject(); w.WriteString("Name", f.Name); w.WriteString("Value", f.Value); w.WriteEndObject(); }
            w.WriteEndArray();
            w.WriteString("Xml", d.Xml);
            w.WriteEndObject();
            if (w.BytesPending > 1 << 20) w.Flush();
        }
        w.WriteEndArray();
    });

    public static void Text(string path, string text) => Create(path, ".txt", stream => { using var w = new StreamWriter(stream, new UTF8Encoding(true)); w.Write(text); });

    public static void BookmarksJson(string path, IReadOnlyList<Bookmark> items) => Create(path, ".json", stream =>
    {
        using var w = new Utf8JsonWriter(stream, Json);
        w.WriteStartArray();
        foreach (var b in items)
        {
            w.WriteStartObject();
            if (b.Ticks is long t) w.WriteString("TimeUtc", new DateTime(t, DateTimeKind.Utc).ToString("O")); else w.WriteNull("TimeUtc");
            w.WriteNumber("Id", b.EventId); w.WriteString("Description", b.Description); w.WriteString("RecordId", b.RecordId); w.WriteString("Provider", b.Provider);
            w.WriteString("Computer", b.Computer); w.WriteString("Channel", b.Channel); w.WriteString("SourcePath", b.SourcePath); w.WriteString("EvidenceSha256", b.Sha256); w.WriteString("Note", b.Note);
            w.WriteEndObject();
        }
        w.WriteEndArray();
    });
}
