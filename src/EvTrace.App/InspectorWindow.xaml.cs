using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using EvTrace.Core;

namespace EvTrace.App;

/// <summary>An independent view of one event. It keeps its own record when the main search changes.</summary>
public partial class InspectorWindow : Window
{
    readonly MainWindow _main; readonly EventDetail _event; EventField? _field; CancellationTokenSource? _search;

    public InspectorWindow(MainWindow main, EventDetail ev)
    {
        _main = main; _event = ev; InitializeComponent(); App.DarkTitle(this); ScreenFit.Attach(this);
        var r = ev.Row;
        Title = $"{r.Id} {r.Description} - EvTrace"; Heading.Inlines.Add(new System.Windows.Documents.Run(r.Id + "  ") { Foreground = (System.Windows.Media.Brush)FindResource("Crimson") }); Heading.Inlines.Add(new System.Windows.Documents.Run(r.Description));
        var about = new List<KeyValuePair<string, string>> { new("Time (UTC)", r.Utc), new("Computer", r.Computer), new("Provider", r.Provider), new("Record", r.RecordId) }; if (!TimeText.IsUtc) about.Insert(1, new("Local, " + TimeText.ZoneName(r.Ticks), r.Time)); Meta.ItemsSource = about; Sentence.Text = "EvTrace note, not part of the log: " + Describe.Event(ev); ShowNote(); main.Vm.PropertyChanged += Vm_Changed;
        var layers = new[] { "CommandLine", "ScriptBlockText", "ImagePath", "ServiceFileName", "ParentCommandLine" }.SelectMany(n => CommandDecoder.Decode(" " + ev.Get(n))).Distinct().ToList();
        if (layers.Count > 0) { Decoded.Text = string.Join("\r\n\r\nInside that:\r\n", layers); DecodedPanel.Visibility = Visibility.Visible; }
        SourceText.Text = r.SourcePath;
        if (ev.ParseError is not null) { Problem.Text = "This record is damaged and is shown as raw text: " + ev.ParseError; Problem.Visibility = Visibility.Visible; }
        _ordered = Order(ev); AllGrid.ItemsSource = _ordered; XmlBox.Text = ev.Xml; PivotList.ItemsSource = CorrelationEngine.Pivots(ev);
        if (AllGrid.Items.Count > 0) AllGrid.SelectedIndex = 0;
        Closed += (_, _) => { _search?.Cancel(); main.Vm.PropertyChanged -= Vm_Changed; };
    }

    void Vm_Changed(object? s, System.ComponentModel.PropertyChangedEventArgs e) { if (e.PropertyName == nameof(MainViewModel.ShowNotes)) ShowNote(); }
    void ShowNote() { bool on = _main.Vm.ShowNotes; Sentence.Visibility = on ? Visibility.Visible : Visibility.Collapsed; NoteButton.Content = on ? "Hide EvTrace note" : "Show EvTrace note"; }
    void Note_Click(object s, RoutedEventArgs e) => _main.Vm.ShowNotes = !_main.Vm.ShowNotes;
    readonly IReadOnlyList<EventField> _ordered; Clue? _clue;
    /// <summary>The most useful fields first, then the rest of the event, then System metadata. Every field appears.</summary>
    static IReadOnlyList<EventField> Order(EventDetail ev) { var first = EventCatalog.PriorityFields(ev).ToHashSet(ReferenceEqualityComparer.Instance); return [.. EventCatalog.PriorityFields(ev), .. ev.Fields.Where(f => !first.Contains(f)).OrderBy(f => f.Name.StartsWith("System/", StringComparison.OrdinalIgnoreCase))]; }

    void Field_Selected(object s, SelectionChangedEventArgs e)
    {
        e.Handled = true; if (((DataGrid)s).SelectedItem is not EventField f) return;
        _field = f; ValueBox.Text = f.Value; _clue = CorrelationEngine.ClueFor(_event, f);
        EverythingButton.IsEnabled = _clue is not null; EverythingButton.Content = new TextBlock { Text = _clue is null ? "Show everything about this" : $"Show everything about {_clue.Label}", TextTrimming = TextTrimming.CharacterEllipsis };
    }
    async void Everything_Click(object s, RoutedEventArgs e) { if (_clue is { } c) { _main.Activate(); await _main.Vm.ShowEverythingAsync(c); } }
    async void Finding_Click(object s, RoutedEventArgs e) { _main.Activate(); await _main.AddFinding([_event.Row.Key], Describe.Event(_event)); }
    void Filter_Changed(object s, TextChangedEventArgs e) { string t = FilterBox.Text; AllGrid.ItemsSource = _ordered.Where(f => f.Name.Contains(t, StringComparison.OrdinalIgnoreCase) || f.Value.Contains(t, StringComparison.OrdinalIgnoreCase)).ToList(); }
    void CopyValue_Click(object s, RoutedEventArgs e) { if (_field is { } f) _main.Copy(f.Value, "Value copied."); }
    void CopyXml_Click(object s, RoutedEventArgs e) => _main.Copy(_event.Xml, "Original XML copied.");

    async void Pivot_Selected(object s, SelectionChangedEventArgs e)
    {
        e.Handled = true;
        if (PivotList.SelectedItem is not Pivot p) return;
        _search?.Cancel(); using var c = new CancellationTokenSource(); _search = c;
        RelatedNotes.Text = "Searching all indexed evidence..."; RelatedGrid.ItemsSource = null;
        try
        {
            var r = await Task.Run(() => new CorrelationEngine(_main.Vm.Store).Correlate(_event, p, c.Token), c.Token);
            if (_search != c) return;
            RelatedGrid.ItemsSource = r.Events;
            RelatedNotes.Text = (r.Events.Count == 0 ? "No other indexed event shares this identifier" : $"{r.Events.Count} {(r.Events.Count == 1 ? "event" : "events")}, {r.Strength.ToString().ToLowerInvariant()} link") + $". Scope: {r.Scope}.\n" + string.Join("\n", r.Notes);
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) when (ex is Data.SqliteException or KeyNotFoundException or ObjectDisposedException) { RelatedNotes.Text = "Could not search: " + ex.Message; }
        finally { if (_search == c) _search = null; }
    }

    void Related_DoubleClick(object s, MouseButtonEventArgs e) { if (e.OriginalSource is FrameworkElement { DataContext: CorrelatedEvent r }) _main.OpenInspector(r.Row.Key); }
    async void Trace_Click(object s, RoutedEventArgs e) { if (await _main.TraceStory(_event.Row.Key, "Tree")) _main.Activate(); }
    async void Story_Click(object s, RoutedEventArgs e) { if (await _main.TraceStory(_event.Row.Key)) _main.Activate(); }
    void Close_Click(object s, RoutedEventArgs e) => Close();
}
