using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Media;
using System.Windows.Threading;
using EvTrace.Core;
using Block = EvTrace.Core.Block;

namespace EvTrace.App;

/// <summary>Writes the report or the handover. The preview is drawn from the same parts as the saved file.</summary>
public partial class ReportWindow : Window
{
    readonly MainWindow _main; readonly DispatcherTimer _wait = new() { Interval = TimeSpan.FromMilliseconds(350) }; readonly bool _ready;
    public IReadOnlyList<Block> Blocks { get; private set; } = [];
    bool Handover => HandoverChoice.IsChecked == true;

    public ReportWindow(MainWindow main)
    {
        _main = main; InitializeComponent(); App.DarkTitle(this); ScreenFit.Attach(this); AuthorBox.Text = main.Author; SummaryBox.Text = main.Vm.Store.CaseText("summary"); NextBox.Text = main.Vm.Store.CaseText("next");
        _wait.Tick += (_, _) => { _wait.Stop(); Keep(); Draw(); }; _ready = true; Kind_Checked(this, new()); KeyDown += (_, e) => { if (e.Key == System.Windows.Input.Key.Escape) { e.Handled = true; Close(); } }; Closing += (_, _) => { _wait.Stop(); Keep(); };
    }

    void Kind_Checked(object s, RoutedEventArgs e) { if (!_ready) return; SummaryLabel.Content = Handover ? "Where things stand" : "Summary, in your words"; HandoverButtons.Visibility = Handover ? Visibility.Visible : Visibility.Collapsed; TimelineBox.Visibility = Handover ? Visibility.Collapsed : Visibility.Visible; DetailsBox.Content = Handover ? "List of log files" : "Every finding's events and their sources"; Said.Text = ""; Draw(); }
    void Text_Changed(object s, TextChangedEventArgs e) { if (!_ready) return; Said.Text = ""; _wait.Stop(); _wait.Start(); }
    void Option_Click(object s, RoutedEventArgs e) => Draw();
    void Draft_Click(object s, RoutedEventArgs e) { string d = Report.Draft(Input()); if (d.Length == 0) { Said.Text = "There are no confirmed or suspected findings yet."; return; } SummaryBox.Text = (SummaryBox.Text.Trim() + "\r\n" + d.ReplaceLineEndings("\r\n")).Trim(); SummaryBox.Focus(); SummaryBox.CaretIndex = SummaryBox.Text.Length; }

    void Keep() { _main.Author = AuthorBox.Text.Trim(); try { var st = _main.Vm.Store; if (st.CaseText("summary") != SummaryBox.Text) st.SetCaseText("summary", SummaryBox.Text); if (st.CaseText("next") != NextBox.Text) st.SetCaseText("next", NextBox.Text); } catch (Data.SqliteException e) { _main.Vm.Alert(e.Message); } }
    ReportInput Input() => _main.Vm.ReportInput() with { Author = AuthorBox.Text, Summary = SummaryBox.Text, NextSteps = NextBox.Text, Timeline = TimelineBox.IsChecked == true, Details = DetailsBox.IsChecked == true, RuledOut = RuledOutBox.IsChecked == true };
    IReadOnlyList<Block> Build() => Blocks = Handover ? Report.Handover(Input()) : Report.Full(Input());
    void Draw() => Preview.Document = Paper(Build());

    /// <summary>Saves under a new name, or says why it could not.</summary>
    public bool Save(string? path) { if (path is null) return false; Keep(); if (!_main.Vm.TrySave(path, () => { if (CaseFile.LooksLike(path)) _main.Vm.MakeCaseFile(AuthorBox.Text.Trim()).Save(path); else if (path.EndsWith(".docx", StringComparison.OrdinalIgnoreCase)) Exporter.Word(path, Build()); else Exporter.Html(path, Build()); })) return false; Said.Text = "Saved: " + path; return true; }
    string FileFor(string kind) => Handover ? "EvTrace-handover" : "EvTrace-" + kind;
    void Word_Click(object s, RoutedEventArgs e) => Save(_main.Ask("docx", FileFor("report"), this));
    void Web_Click(object s, RoutedEventArgs e) => Save(_main.Ask("html", FileFor("report"), this));
    void Case_Click(object s, RoutedEventArgs e) => Save(_main.Ask("evcase", "EvTrace-case", this));
    void Copy_Click(object s, RoutedEventArgs e) { _main.Copy(Report.ToText(Build()), "Handover copied."); Said.Text = "Copied. Read it before you send it."; }

    static readonly Brush Quiet = new SolidColorBrush(Color.FromRgb(0x5B, 0x63, 0x77)), Line = new SolidColorBrush(Color.FromRgb(0xD5, 0xDA, 0xE6)), Shade = new SolidColorBrush(Color.FromRgb(0xEE, 0xF1, 0xF8));
    static FlowDocument Paper(IReadOnlyList<Block> blocks)
    {
        var d = new FlowDocument { FontFamily = new("Segoe UI"), FontSize = 13, PagePadding = new(30, 24, 30, 30), ColumnWidth = double.PositiveInfinity, TextAlignment = TextAlignment.Left, Foreground = new SolidColorBrush(Color.FromRgb(0x1B, 0x1F, 0x2A)) };
        static Paragraph P(string t, double size, Thickness m) { var p = new Paragraph { FontSize = size, Margin = m }; bool first = true; foreach (var l in Report.Clean(t).Split('\n')) { if (!first) p.Inlines.Add(new LineBreak()); first = false; p.Inlines.Add(new Run(l)); } return p; }
        foreach (var b in blocks) switch (b)
        {
            case Heading h: { var p = P(h.Text, h.Level switch { 0 => 23, 1 => 17, _ => 14 }, h.Level switch { 0 => new(0), 1 => new(0, 20, 0, 6), _ => new(0, 12, 0, 4) }); p.FontWeight = FontWeights.SemiBold; if (h.Level == 1) { p.BorderBrush = Line; p.BorderThickness = new(0, 0, 0, 1); p.Padding = new(0, 0, 0, 3); } d.Blocks.Add(p); break; }
            case Para x: { var p = P(x.Text, x.Quiet ? 12 : 13, new(0, 0, 0, 6)); if (x.Quiet) p.Foreground = Quiet; d.Blocks.Add(p); break; }
            case Bullets l: { var list = new List { Margin = new(0, 0, 0, 8), Padding = new(18, 0, 0, 0) }; foreach (var i in l.Items) list.ListItems.Add(new(P(i, 13, new(0, 0, 0, 4)))); d.Blocks.Add(list); break; }
            case TableBlock t:
            {
                var table = new Table { CellSpacing = 0, Margin = new(0, 4, 0, 10), BorderBrush = Line, BorderThickness = new(1, 1, 0, 0) }; foreach (int w in t.Widths) table.Columns.Add(new() { Width = new(w, GridUnitType.Star) }); var g = new TableRowGroup(); table.RowGroups.Add(g);
                void Row(IReadOnlyList<string> cells, bool head) { var r = new TableRow(); foreach (var c in cells) { var p = P(c, 11, new(0)); if (head) p.FontWeight = FontWeights.SemiBold; r.Cells.Add(new(p) { Padding = new(6, 4, 6, 4), BorderBrush = Line, BorderThickness = new(0, 0, 1, 1), Background = head ? Shade : null }); } g.Rows.Add(r); }
                Row(t.Head, true); foreach (var r in t.Rows) Row(r, false); d.Blocks.Add(table); break;
            }
        }
        return d;
    }
}
