using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using EvTrace.Core;
using Microsoft.Win32;

namespace EvTrace.App;

public sealed class BarHeight : IValueConverter
{
    public static BarHeight Instance { get; } = new();
    public object Convert(object v, Type t, object p, CultureInfo c) => v is TimeBucket b ? b.Count == 0 ? 0.0 : Math.Max(2, 0.45 * b.Percent) : 0.0;
    public object ConvertBack(object v, Type t, object p, CultureInfo c) => throw new NotSupportedException();
}

public partial class MainWindow : Window
{
    static readonly string[] Pages = ["Evidence", "Leads", "Explorer", "Trace", "Findings", "Analysis", "Settings"];
    const int MaxInspectors = 8;
    readonly string _settingsFile; readonly AppSettings _settings; readonly List<InspectorWindow> _inspectors = [];
    bool _closing; public Heartbeat Pulse { get; }
    public MainViewModel Vm { get; }

    public MainWindow(MainViewModel vm, string settingsFile)
    {
        Vm = vm; _settingsFile = settingsFile; _settings = AppSettings.Load(settingsFile);
        InitializeComponent(); App.DarkTitle(this); DataContext = vm; var look = new System.Windows.Threading.DispatcherTimer { Interval = TimeSpan.FromSeconds(2) }; look.Tick += async (_, _) => await Vm.LookAsync(); look.Start(); Closed += (_, _) => look.Stop(); vm.HayaFolder = _settings.HayabusaFolder;
        vm.Alert = m => MessageBox.Show(this, m, "EvTrace", MessageBoxButton.OK, MessageBoxImage.Warning);
        vm.Navigate = Go; vm.OpenCaseFile = OpenShared;
        vm.ZoneChanged = ZoneChanged;
        Width = Math.Max(MinWidth, _settings.Width); Height = Math.Max(MinHeight, _settings.Height); if (_settings.Maximized) WindowState = WindowState.Maximized;
        ScreenFit.Attach(this, new(1300, 720)); Pulse = new(Dispatcher, m => vm.Note(m), vm.Folder); Closed += (_, _) => Pulse.Dispose();
        DensityBox.SelectedIndex = _settings.Compact ? 1 : 0;
        foreach (var c in EventGrid.Columns) if (_settings.HiddenColumns.Contains(ColumnName(c))) c.Visibility = Visibility.Collapsed;
        ShowFields(_settings.ShowFields); ShowFilters(_settings.Filters); vm.ShowChart = _settings.Chart; vm.ShowNotes = _settings.Notes; ShowNotes(); vm.UseLocal = _settings.Local; ZoneChanged();
        vm.PropertyChanged += (_, a) => { if (a.PropertyName is nameof(vm.Status) or nameof(vm.Busy)) ShowToast(); else if (a.PropertyName == nameof(vm.ShowNotes)) ShowNotes(); };
        _toastDelay.Tick += (_, _) => { _toastDelay.Stop(); if (Vm.Busy && Vm.Status.Length > 0) Toast.Visibility = Visibility.Visible; };
        _toastHide.Tick += (_, _) => { if (Toast.IsMouseOver) return; _toastHide.Stop(); Toast.Visibility = Visibility.Collapsed; };
        PageEvidence.SizeChanged += (_, _) => FitEvidence(); Resources["LeadTags"] = 400.0; LeadList.SizeChanged += (_, _) => Resources["LeadTags"] = LeadList.ActualWidth < 640 ? 130.0 : 400.0; MissingLogs.SizeChanged += (_, _) => FitEvidence(); MissingLogs.IsVisibleChanged += (_, _) => FitEvidence(); vm.Evidence.CollectionChanged += (_, _) => FitEvidence(); FitEvidence();
        vm.LoadSaved(); Go("Evidence");
        Loaded += async (_, _) => { if (vm.Evidence.Count > 0 && vm.Idle) await vm.SearchAsync(false); };
    }

    // ---- messages ----
    readonly DispatcherTimer _toastDelay = new() { Interval = TimeSpan.FromMilliseconds(400) }, _toastHide = new() { Interval = TimeSpan.FromSeconds(8) };
    /// <summary>A message appears only when there is one. Quick work never shows a progress bar, so the page does not flicker.</summary>
    void ShowToast()
    {
        _toastHide.Stop();
        if (Vm.Busy) { if (Toast.Visibility != Visibility.Visible && !_toastDelay.IsEnabled) _toastDelay.Start(); return; }
        _toastDelay.Stop(); Toast.Visibility = Vm.Status.Length > 0 ? Visibility.Visible : Visibility.Collapsed; if (Vm.Status.Length > 0) _toastHide.Start();
    }

    // ---- navigation and layout ----
    void FitEvidence()
    {
        bool any = Vm.Evidence.Count > 0; EvidenceGrid.Visibility = any ? Visibility.Visible : Visibility.Collapsed; DropTitle.Text = any ? "Drop more logs here" : "Drop event logs here"; DropZone.MaxHeight = any ? 240 : double.PositiveInfinity; DropZone.VerticalAlignment = any ? VerticalAlignment.Top : VerticalAlignment.Stretch; DropZone.Height = any ? 104 : double.NaN;
        EvidenceGrid.MaxHeight = Math.Max(90, PageEvidence.ActualHeight - 104 - 78 - (MissingLogs.IsVisible ? MissingLogs.ActualHeight + 12 : 0));
    }
    void ShowNotes() { NoteColumn.Visibility = Vm.ShowNotes ? Visibility.Visible : Visibility.Collapsed; _settings.Notes = Vm.ShowNotes; }
    void Notes_Click(object s, RoutedEventArgs e) => Vm.ShowNotes = !Vm.ShowNotes;
    void ChartToggle_Click(object s, RoutedEventArgs e) { Vm.ShowChart = !Vm.ShowChart; _settings.Chart = Vm.ShowChart; }
    void Go(string page)
    {
        if (page == "Values") { AnalysisTabs.SelectedIndex = 1; page = "Analysis"; }
        if (page is "Trace" or "Tree") { TraceTabs.SelectedIndex = page == "Tree" ? 1 : 0; page = "Trace"; }
        ((RadioButton)FindName("Nav" + page)).IsChecked = true;
    }
    void Nav_Checked(object s, RoutedEventArgs e) { if (!Vm.Busy && Toast is not null) { _toastHide.Stop(); Toast.Visibility = Visibility.Collapsed; } string page = ((FrameworkElement)s).Name[3..]; foreach (var p in Pages) if (FindName("Page" + p) is FrameworkElement f) f.Visibility = p == page ? Visibility.Visible : Visibility.Collapsed; if (SearchPanel is not null) SearchPanel.Visibility = page == "Explorer" ? Visibility.Collapsed : Visibility.Visible; }
    /// <summary>Explorer has its own, larger search box, so the one at the top steps aside there.</summary>
    TextBox SearchBox => On("Explorer") ? ExplorerBox : KeywordBox;
    bool On(string page) => ((FrameworkElement)FindName("Page" + page)).Visibility == Visibility.Visible;
    void ShowFields(bool on) { FieldsPanel.Visibility = on ? Visibility.Visible : Visibility.Collapsed; FieldsColumn.Width = new GridLength(on ? 240 : 0); ToggleFields.Content = on ? "Hide fields" : "Fields"; _settings.ShowFields = on; }
    void Fields_Click(object s, RoutedEventArgs e) => ShowFields(FieldsPanel.Visibility != Visibility.Visible);
    static string ColumnName(DataGridColumn c) => c.Header is string h ? h.StartsWith("Time", StringComparison.Ordinal) ? "Time" : h : c.Header is TextBlock t ? t.Text : "";
    void ZoneChanged() { EventGrid.Columns.First(c => ColumnName(c) == "Time").Header = $"Time ({Vm.ZoneText})"; EventGrid.Items.Refresh(); foreach (var g in new[] { RelatedGrid }) g.Items.Refresh(); _settings.Local = Vm.UseLocal; }

    static void OpenMenu(Button b, IEnumerable<Control> items) { var m = new ContextMenu { PlacementTarget = b, Placement = System.Windows.Controls.Primitives.PlacementMode.Bottom }; foreach (var i in items) m.Items.Add(i); m.IsOpen = true; }
    static MenuItem Item(string text, Action act, bool check = false, bool enabled = true) { var i = new MenuItem { Header = new TextBlock { Text = text }, IsChecked = check, IsEnabled = enabled }; i.Click += (_, _) => act(); return i; }
    void Columns_Click(object s, RoutedEventArgs e)
    {
        var items = EventGrid.Columns.Where(c => ColumnName(c) is { Length: > 0 } and not "Time").Select(c => Item(ColumnName(c), () => { bool show = c.Visibility != Visibility.Visible; if (c == NoteColumn) { Vm.ShowNotes = show; return; } c.Visibility = show ? Visibility.Visible : Visibility.Collapsed; if (!IsCustom(c)) { _settings.HiddenColumns.Remove(ColumnName(c)); if (!show) _settings.HiddenColumns.Add(ColumnName(c)); } }, c.Visibility == Visibility.Visible)).ToList();
        if (Vm.Columns.Count > 0) items.Add(Item("Remove added columns", ResetColumns)); OpenMenu(ColumnsButton, items);
    }
    void ExportMenu_Click(object s, RoutedEventArgs e) => OpenMenu(ExportButton, [Item("Listed events as CSV", async () => await Export("csv")), Item("Listed events as JSON, with original XML", async () => await Export("json"))]);
    void Density_Changed(object s, SelectionChangedEventArgs e) { _settings.Compact = DensityBox.SelectedIndex == 1; Application.Current.Resources["RowHeight"] = _settings.Compact ? 23.0 : 29.0; Application.Current.Resources["RowWrap"] = _settings.Compact ? TextWrapping.NoWrap : TextWrapping.Wrap; EventGrid.MinRowHeight = _settings.Compact ? 23 : 29; EventGrid.RowHeight = _settings.Compact ? 23 : double.NaN; }
    void Filters_Click(object s, RoutedEventArgs e) => ShowFilters(FilterPanel.Visibility != Visibility.Visible);
    void ShowFilters(bool on) { FilterPanel.Visibility = on ? Visibility.Visible : Visibility.Collapsed; ToggleFilters.Content = on ? "Hide filters" : "Filters"; _settings.Filters = on; }

    async void Window_KeyDown(object s, KeyEventArgs e)
    {
        if (e.Key == Key.Escape && Vm.Busy) { e.Handled = true; Vm.Cancel(); return; }
        if (e.Key == Key.F1) { e.Handled = true; OpenGuide(); return; }
        if (Keyboard.Modifiers != ModifierKeys.Control) return;
        switch (e.Key)
        {
            case Key.O: e.Handled = true; await AddFiles(); break;
            case Key.F: e.Handled = true; await Dispatcher.InvokeAsync(() => { SearchBox.Focus(); SearchBox.SelectAll(); }, System.Windows.Threading.DispatcherPriority.Input); break;
            case Key.R: e.Handled = true; if (Vm.Idle) { Vm.ResetFilters(); await Vm.SearchAsync(); } break;
            case Key.T: e.Handled = true; if (On("Leads")) { if (Vm.SelectedLead is { } l) await TraceStory(l.Lead.TraceFrom); } else if (On("Trace")) { if (TraceKey() is { } k) await TraceStory(k, TracePage); } else if (On("Explorer") && Vm.Selected is { } r) await TraceStory(r.Key); break;
            case Key.D: e.Handled = true; await AddFinding(); break;
            case Key.E: e.Handled = true; await Export("csv"); break;
        }
    }

    void Window_Closing(object? s, CancelEventArgs e)
    {
        if (Vm.Busy)
        {
            // Let the running transaction roll back cleanly, then close.
            e.Cancel = true; if (_closing) return; _closing = true; Vm.Cancel();
            PropertyChangedEventHandler? done = null;
            done = (_, a) => { if (a.PropertyName == nameof(Vm.Busy) && !Vm.Busy) { Vm.PropertyChanged -= done; Dispatcher.BeginInvoke(Close); } };
            Vm.PropertyChanged += done; return;
        }
        Vm.CaseName = CaseBox.Text; if (!_left) SaveLayout(); foreach (var w in _inspectors.ToList()) w.Close(); Vm.Close();
    }

    bool _left;
    /// <summary>Once another case has taken over, this window must not write its older settings.</summary>
    public void SaveLayout() { _settings.HayabusaFolder = Vm.HayaFolder; _settings.Maximized = WindowState == WindowState.Maximized; var b = RestoreBounds; if (!b.IsEmpty) { _settings.Width = b.Width; _settings.Height = b.Height; } _settings.Save(_settingsFile); }
    public string Author { get => _settings.Author; set => _settings.Author = value; }

    // ---- cases ----
    static App Program => (App)Application.Current;
    MainWindow? Leave(string? folder) { Vm.CaseName = CaseBox.Text; _left = true; var w = Program.Switch(this, folder); if (w is null) _left = false; return w; }
    void Cases_Click(object s, RoutedEventArgs e)
    {
        Vm.CaseName = CaseBox.Text; var items = Program.Cases(Vm.Folder).Take(15).Select(c => Item(c.Title + (c.IsOpen || c.OpenedUtc.Year < 2000 ? "" : $", last open {c.OpenedUtc.ToLocalTime():yyyy-MM-dd HH:mm}"), () => { if (!c.IsOpen) Leave(c.Folder); }, c.IsOpen)).Cast<Control>().ToList();
        items.Add(new Separator { Style = (Style)FindResource("MenuLine") }); items.Add(Item("New case", () => { if (Vm.IsEmpty) Vm.Say("This case is still empty. Add logs, or give it a name."); else Leave(null); })); items.Add(Item("Open a colleague's case file", () => { var d = new OpenFileDialog { Filter = "EvTrace case file (*.evcase)|*.evcase" }; if (d.ShowDialog(this) == true) OpenShared(d.FileName); }));
        items.Add(Item("Delete this case", () => { if (MessageBox.Show(this, $"Delete {(Vm.CaseName.Length > 0 ? Vm.CaseName : "this case")} from EvTrace?\n\nIts findings, notes and indexed events are removed for good. The original log files are not touched.", "EvTrace", MessageBoxButton.OKCancel, MessageBoxImage.Warning, MessageBoxResult.Cancel) == MessageBoxResult.OK) { _left = true; Program.DeleteCase(this); if (IsVisible) _left = false; } }, enabled: !Vm.IsEmpty));
        OpenMenu(CasesButton, items);
    }
    async void OpenShared(string path)
    {
        try { var c = CaseFile.Load(path); var w = Vm.IsEmpty ? this : Leave(null); if (w is null) return; string said = await w.Vm.FillFromAsync(c); w.CaseBox.Text = w.Vm.CaseName; w.Vm.Say(said); }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or Data.SqliteException) { Vm.Alert(ex.Message); }
    }
    static string? Beside(params string[] parts) => new[] { AppContext.BaseDirectory, Path.Combine(AppContext.BaseDirectory, "..") }.Select(d => Path.GetFullPath(Path.Combine([d, .. parts]))).FirstOrDefault(p => File.Exists(p) || Directory.Exists(p));
    async void Sample_Click(object s, RoutedEventArgs e) { if (Beside("samples") is not { } dir) { Vm.Say("The samples folder is not beside EvTrace. Extract the whole ZIP again."); return; } var w = Vm.IsEmpty ? this : Leave(null); if (w is null) return; w.Vm.CaseName = "Sample case"; await w.Vm.ImportAsync(Directory.GetFiles(dir, "demo-*.xml")); w.Go("Leads"); }
    void Guide_Click(object s, RoutedEventArgs e) => OpenGuide();
    void OpenGuide() { if (Beside("docs", "User-Guide.html") is not { } g) { Vm.Say("The guide is not beside EvTrace. Look for docs in the folder that you extracted."); return; } try { System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(g) { UseShellExecute = true })?.Dispose(); } catch (Exception ex) when (ex is Win32Exception or InvalidOperationException) { Vm.Say("The guide could not be opened. It is here: " + g); } }

    // ---- evidence ----
    void Window_DragOver(object s, DragEventArgs e) { e.Effects = Vm.Idle && e.Data.GetDataPresent(DataFormats.FileDrop) ? DragDropEffects.Copy : DragDropEffects.None; e.Handled = true; }
    async void Window_Drop(object s, DragEventArgs e) { e.Handled = true; if (Vm.Idle && e.Data.GetData(DataFormats.FileDrop) is string[] files) await Vm.ImportAsync(files); }
    async Task AddFiles() { if (Vm.Busy) return; var d = new OpenFileDialog { Filter = "Event evidence (*.evtx;*.xml)|*.evtx;*.xml|Windows event logs (*.evtx)|*.evtx|Event Viewer XML (*.xml)|*.xml", Multiselect = true }; if (d.ShowDialog(this) == true) await Vm.ImportAsync(d.FileNames); }
    async void Add_Click(object s, RoutedEventArgs e) => await AddFiles();
    async void AddFolder_Click(object s, RoutedEventArgs e) { var d = new OpenFolderDialog { Title = "Add every EVTX file in a folder", Multiselect = true }; if (d.ShowDialog(this) == true) await Vm.ImportAsync(d.FolderNames); }
    async void Verify_Click(object s, RoutedEventArgs e) { if (EvidenceGrid.SelectedItem is EvidenceItem i) await Vm.VerifyAsync(i); else Vm.Say("Select a file first."); }
    async void ShowFile_Click(object s, RoutedEventArgs e) { if (EvidenceGrid.SelectedItem is EvidenceItem i) await Vm.ShowFileAsync(i); else Vm.Say("Select a file first."); }
    async void Evidence_DoubleClick(object s, MouseButtonEventArgs e) { if (Clicked<EvidenceItem>(e) is { } i) { e.Handled = true; await Vm.ShowFileAsync(i); } }
    void CopyHash_Click(object s, RoutedEventArgs e) { if (EvidenceGrid.SelectedItem is EvidenceItem i) Copy(i.Sha256, "SHA-256 copied."); else Vm.Say("Select a file first."); }
    async void Remove_Click(object s, RoutedEventArgs e)
    {
        if (EvidenceGrid.SelectedItem is not EvidenceItem i) { Vm.Say("Select a file first."); return; }
        if (MessageBox.Show(this, $"Remove {i.Name} and its {i.Events:N0} events from the local index?\n\nThe original file is not touched. Findings are kept and open again if you import the same file.", "EvTrace", MessageBoxButton.OKCancel, MessageBoxImage.Question) == MessageBoxResult.OK) { foreach (var w in _inspectors.ToList()) w.Close(); await Vm.RemoveEvidenceAsync(i); }
    }

    // ---- search ----
    async void Search_Click(object s, RoutedEventArgs e) { Go("Explorer"); await Vm.WhenIdleAsync(); await Vm.SearchAsync(); }
    void Case_KeyDown(object s, KeyEventArgs e) { if (e.Key == Key.Enter) { e.Handled = true; Vm.CaseName = CaseBox.Text; Keyboard.ClearFocus(); } }
    object? _picked;
    void Pick_Opened(object? s, EventArgs e) => _picked = ((ComboBox)s!).SelectedItem;
    /// <summary>Choosing a computer or a file in the list searches at once.</summary>
    async void Pick_Closed(object? s, EventArgs e) { if (!Equals(_picked, ((ComboBox)s!).SelectedItem)) { await Vm.WhenIdleAsync(); await Vm.SearchAsync(false); } }
    async void Clear_Click(object s, RoutedEventArgs e) { await Vm.WhenIdleAsync(); Vm.ResetFilters(); await Vm.SearchAsync(); }
    async void Enter_KeyDown(object s, KeyEventArgs e) { if (e.Key != Key.Enter) return; e.Handled = true; var box = Keyboard.FocusedElement; Go("Explorer"); await Vm.WhenIdleAsync(); await Vm.SearchAsync(); (box == KeywordBox ? ExplorerBox : box)?.Focus(); }
    async void Chip_Click(object s, RoutedEventArgs e) => await Vm.RemoveChipAsync((string)((FrameworkElement)s).Tag);
    void Preset_Changed(object s, SelectionChangedEventArgs e) { if (PresetBox.SelectedItem is Preset { Ids.Length: > 0 } p) { Vm.Ids = p.Ids; Vm.Provider = ""; PresetBox.SelectedIndex = 0; Vm.Say("ID set chosen. Other providers can use the same numbers, so check the Provider column. Press Search."); } }

    // ---- fields and columns ----
    void Values_DoubleClick(object s, MouseButtonEventArgs e) => Values_Click(s, e);
    async void Values_Click(object s, RoutedEventArgs e) { if (e is MouseButtonEventArgs m && Clicked<FieldStat>(m) is null) return; if (FieldGrid.SelectedItem is FieldStat f) await Vm.ShowValuesAsync(f.Name); else Vm.Say("Select a field first."); }
    void UseField_Click(object s, RoutedEventArgs e) { if (FieldGrid.SelectedItem is not FieldStat f) { Vm.Say("Select a field first."); return; } Vm.Field = f.Name; if (Vm.Mode == 2) Vm.Mode = 0; SearchBox.Focus(); SearchBox.SelectAll(); }
    async void AddColumn_Click(object s, RoutedEventArgs e) { if (FieldGrid.SelectedItem is FieldStat f) await AddColumn(f.Name); else Vm.Say("Select a field first."); }
    async Task AddColumn(string field)
    {
        if (await Vm.AddColumnAsync(field) is not { } c) return;
        // The binding path uses a generated key. Field names come from evidence and are only shown as text.
        EventGrid.Columns.Insert(Math.Min(5 + Vm.Columns.Count - 1, EventGrid.Columns.Count), new DataGridTextColumn { Header = new TextBlock { Text = c.Field }, Binding = new Binding($"Extra[{c.Key}]"), Width = 180, ElementStyle = (Style)FindResource("MonoCell") });
    }
    static bool IsCustom(DataGridColumn c) => (c as DataGridTextColumn)?.Binding is Binding b && b.Path.Path.StartsWith("Extra[", StringComparison.Ordinal);
    void ResetColumns() { foreach (var c in EventGrid.Columns.Where(IsCustom).ToList()) EventGrid.Columns.Remove(c); Vm.Columns.Clear(); }

    // ---- event menu ----
    void Event_MenuOpening(object s, ContextMenuEventArgs e)
    {
        EventMenu.Items.Clear(); if (Vm.Selected is not { } r) { e.Handled = true; return; }
        EventMenu.Items.Add(Item("Trace: what led to this?", async () => await TraceStory(r.Key), enabled: Vm.Idle)); EventMenu.Items.Add(Item(EventGrid.SelectedItems.Count > 1 ? $"Add {EventGrid.SelectedItems.Count:N0} events to findings" : "Add to findings", async () => await AddFinding(), enabled: Vm.Idle)); EventMenu.Items.Add(Item("Open original event", () => OpenInspector(r.Key))); EventMenu.Items.Add(new Separator { Style = (Style)FindResource("MenuLine") });
        try
        {
            var d = Vm.Store.Load(r.Key);
            foreach (var c in CorrelationEngine.Clues(d).Take(8)) EventMenu.Items.Add(Item($"Show everything about {(c.Label.Length > 60 ? c.Label[..60] + "..." : c.Label)}", async () => await Vm.ShowEverythingAsync(c), enabled: Vm.Idle));
            EventMenu.Items.Add(new Separator { Style = (Style)FindResource("MenuLine") }); EventMenu.Items.Add(Item("Process tree", async () => await TraceStory(r.Key, "Tree"), enabled: Vm.Idle)); EventMenu.Items.Add(Item("Copy original XML", () => Copy(d.Xml, "Original XML copied.")));
        }
        catch (Exception ex) when (ex is KeyNotFoundException or Data.SqliteException or InvalidDataException) { Vm.Say(ex.Message); }
    }

    // ---- chart ----
    double _from = -1;
    int Bucket(double x) => Math.Clamp((int)(x / Math.Max(1, Chart.ActualWidth) * Vm.Buckets.Count), 0, Math.Max(0, Vm.Buckets.Count - 1));
    void Chart_Down(object s, MouseButtonEventArgs e) { if (Vm.Busy || Vm.Buckets.Count == 0) return; _from = e.GetPosition(Chart).X; Chart.CaptureMouse(); Chart_Move(s, e); }
    void Chart_Move(object s, MouseEventArgs e)
    {
        if (Vm.Buckets.Count == 0) return; double x = e.GetPosition(Chart).X;
        if (_from < 0) { var h = Vm.Buckets[Bucket(x)]; Chart.ToolTip = $"{h.Label}, {h.Count:N0} events"; return; }
        int a = Bucket(Math.Min(_from, x)), b = Bucket(Math.Max(_from, x)); double w = Chart.ActualWidth / Vm.Buckets.Count; Band.Margin = new Thickness(a * w, 0, 0, 0); Band.Width = (b - a + 1) * w; Band.Visibility = Visibility.Visible;
    }
    async void Chart_Up(object s, MouseButtonEventArgs e) { if (_from < 0) return; double x = e.GetPosition(Chart).X, f = _from; _from = -1; Chart.ReleaseMouseCapture(); Band.Visibility = Visibility.Collapsed; await Vm.PivotTimeAsync(Vm.Buckets[Bucket(Math.Min(f, x))], Vm.Buckets[Bucket(Math.Max(f, x))]); }

    // ---- findings ----
    async void AddFinding_Click(object s, RoutedEventArgs e) => await AddFinding();
    async Task AddFinding()
    {
        if (On("Trace") && TraceTabs.SelectedIndex == 0 && Vm.HasStory)
        {
            // A folded line stands for all the events inside it.
            var steps = StoryList.SelectedItems.OfType<StoryLine>().Where(l => l.Step is not null).Select(l => l.Step!).ToList(); if (steps.Count == 0) steps = [Vm.Story.First(l => l.Step?.IsSelected == true).Step!];
            await AddFinding([.. steps.SelectMany(x => x.Folded.Count > 0 ? x.Folded : [x]).Select(x => x.Row.Key).Distinct()], steps[0].Text);
        }
        else if (On("Trace") && Vm.HasStory) { if (TraceKey() is { } k) await AddFinding([k], Describe.Event(Vm.Store.Load(k))); }
        else if (On("Leads") && Vm.SelectedLead is { } l) await AddLead(l.Lead);
        else if (On("Explorer") && EventGrid.SelectedItems.Count > 0) await AddFinding([.. EventGrid.SelectedItems.OfType<EventRow>().Select(r => r.Key)], EventGrid.SelectedItems.OfType<EventRow>().OrderBy(r => r.Ticks).First().What);
        else Vm.Say("Select events in Explorer, or lines in Trace, first.");
    }
    public async Task AddFinding(IReadOnlyCollection<long> events, string suggestion, string note = "")
    {
        if (Vm.Busy) return; var w = new FindingWindow(null, events.Count, suggestion, Vm.Findings, note) { Owner = this };
        if (w.ShowDialog() == true) await Vm.SaveFindingAsync(w.TargetId, w.FindingTitle, w.Status, w.FindingNote, events);
    }
    async void EditFinding_Click(object s, RoutedEventArgs e)
    {
        if (Vm.Busy || Vm.SelectedFinding is not { } f) return; var w = new FindingWindow(f, f.Records.Count, "", []) { Owner = this };
        if (w.ShowDialog() != true) return; if (w.Remove) await Vm.RemoveFindingAsync(f); else await Vm.SaveFindingAsync(f.Id, w.FindingTitle, w.Status, w.FindingNote, []);
    }
    async void FindingStatus_Click(object s, RoutedEventArgs e) { if (Vm.SelectedFinding is { } f && Enum.TryParse<FindingStatus>((string)((FrameworkElement)s).Tag, out var st) && st != f.Status && !Vm.Busy) await Vm.SaveFindingAsync(f.Id, f.Title, st, f.Note, []); }
    void Finding_Selected(object s, SelectionChangedEventArgs e) { e.Handled = true; if (FindingList.IsKeyboardFocusWithin && Vm.HasSelectedFinding) FindingTabs.SelectedIndex = 0; }
    void Finding_DoubleClick(object s, MouseButtonEventArgs e) { if (e.OriginalSource is FrameworkElement { DataContext: Finding }) EditFinding_Click(s, e); }
    void FindingList_Wheel(object s, MouseWheelEventArgs e) { e.Handled = true; FindingScroll.ScrollToVerticalOffset(FindingScroll.VerticalOffset - e.Delta / 2.0); }
    void FindingEvent_Click(object s, RoutedEventArgs e) { if (((FrameworkElement)s).DataContext is FindingEvent x) { if (Vm.Store.Resolve(x) is long key) OpenInspector(key); else Vm.Alert("The file this event came from is not indexed. Import the same file again to open it."); } }
    async void Scope_Click(object s, RoutedEventArgs e) { if (((FrameworkElement)s).DataContext is Affected a) await Vm.ShowEverythingAsync(CorrelationEngine.ClueFor(a)); }
    void CopyScope_Click(object s, RoutedEventArgs e) { if (((FrameworkElement)s).DataContext is AffectedGroup g) Copy(g.CopyText, $"{g.Kind} copied."); }
    void CopySummary_Click(object s, RoutedEventArgs e) => Copy(Vm.RefreshSummary(), "Summary copied. Read it before you send it.");
    void Report_Click(object s, RoutedEventArgs e) { if (!Vm.AllIdle) { Vm.Say("Wait until the current work is done, or cancel it."); return; } new ReportWindow(this) { Owner = this }.ShowDialog(); }
    void SaveSummary_Click(object s, RoutedEventArgs e) { if (Ask("txt", "EvTrace-summary") is { } f) Vm.SaveSummary(f); }

    // ---- Hayabusa ----
    void HayaOpen_Click(object s, RoutedEventArgs e) => Vm.OpenHaya();
    void HayaClose_Click(object s, RoutedEventArgs e) => Vm.CloseHaya();
    void HayaCancel_Click(object s, RoutedEventArgs e) => Vm.CancelHaya();
    async void HayaRemove_Click(object s, RoutedEventArgs e) { if (MessageBox.Show(this, "Remove all Hayabusa results from this case?\n\nSaved findings and your results files are kept.", "EvTrace", MessageBoxButton.OKCancel, MessageBoxImage.Question) == MessageBoxResult.OK) await Vm.RemoveHayabusaAsync(); }
    void HayaPage_Click(object s, RoutedEventArgs e) { try { System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(Hayabusa.DownloadPage) { UseShellExecute = true })?.Dispose(); } catch (Exception ex) when (ex is Win32Exception or InvalidOperationException) { Copy(Hayabusa.DownloadPage, "No browser opened, so the address was copied instead."); } }
    void HayaCopyPage_Click(object s, RoutedEventArgs e) => Copy(Hayabusa.DownloadPage, "Address copied.");
    void HayaChoose_Click(object s, RoutedEventArgs e) { var d = new OpenFolderDialog { Title = "Choose the extracted Hayabusa folder" }; if (d.ShowDialog(this) == true) Vm.ChooseHaya(d.FolderName); }
    void HayaCopy_Click(object s, RoutedEventArgs e) { Copy(Vm.HayaCommand, "Command copied. Paste it into PowerShell."); Vm.CommandCopied(); }
    void HayaCopyOther_Click(object s, RoutedEventArgs e) => Copy(MainViewModel.OtherCommand, "Command copied. Change the program name and the folders before you run it.");
    void HayaCopyHash_Click(object s, RoutedEventArgs e) => Copy("Get-FileHash \"$HOME\\Downloads\\hayabusa-*.zip\" | Format-List", "Command copied. Paste it into PowerShell and compare the result with the download page.");
    void HayaMessage_Click(object s, RoutedEventArgs e) => Copy(MainViewModel.TeamMessage, "Message copied. Read it before you send it.");
    async void HayaResults_Click(object s, RoutedEventArgs e) { var d = new OpenFileDialog { Title = "Choose the results file from Hayabusa", Filter = "Hayabusa results (*.json, *.jsonl)|*.json;*.jsonl|All files|*.*", Multiselect = true }; if (d.ShowDialog(this) == true) await Vm.AddResultsAsync(d.FileNames); }

    // ---- leads ----
    async void LeadCheck_Click(object s, RoutedEventArgs e) => await Vm.FindLeadsAsync();
    void LeadCancel_Click(object s, RoutedEventArgs e) => Vm.CancelLeads();
    void LeadWeaker_Click(object s, RoutedEventArgs e) => Vm.ShowWeaker = !Vm.ShowWeaker;
    async void LeadTrace_Click(object s, RoutedEventArgs e) { if (Vm.SelectedLead is { } l) await TraceStory(l.Lead.TraceFrom); }
    void LeadOpen_Click(object s, RoutedEventArgs e) { if (Vm.SelectedLead is { } l) OpenInspector(l.Lead.Main); }
    async void LeadEvents_Click(object s, RoutedEventArgs e) { if (Vm.SelectedLead is { } l) await Vm.ShowLeadEventsAsync(l.Lead); }
    async void LeadFinding_Click(object s, RoutedEventArgs e) { if (Vm.SelectedLead is { } l) await AddLead(l.Lead); }
    void LeadDismiss_Click(object s, RoutedEventArgs e) { if (Vm.SelectedLead is { } l) Vm.Dismiss(l.Lead); }
    void LeadRestore_Click(object s, RoutedEventArgs e) { if (((FrameworkElement)s).DataContext is DismissedLead d) Vm.Restore(d); }
    void Gaps_Click(object s, RoutedEventArgs e) => Vm.GapsOpen = !Vm.GapsOpen;
    void Near_Click(object s, RoutedEventArgs e) { if (((FrameworkElement)s).DataContext is NearEvent x) OpenInspector(x.Key); }
    void LeadEvent_Click(object s, RoutedEventArgs e) { if (((FrameworkElement)s).DataContext is LeadEvent x) OpenInspector(x.Key); }
    void Lead_DoubleClick(object s, MouseButtonEventArgs e) { if (e.OriginalSource is FrameworkElement { DataContext: LeadLine l }) OpenInspector(l.Lead.Main); }
    // The list sits inside a page that scrolls as a whole.
    void LeadList_Wheel(object s, MouseWheelEventArgs e) { e.Handled = true; LeadScroll.ScrollToVerticalOffset(LeadScroll.VerticalOffset - e.Delta / 2.0); }
    Task AddLead(Lead l) => AddFinding(l.Events, l.Title, l.RulesNote);

    // ---- events ----
    static T? Clicked<T>(RoutedEventArgs e) where T : class
    {
        for (var d = e.OriginalSource as DependencyObject; d is not null; d = d is Visual ? VisualTreeHelper.GetParent(d) : LogicalTreeHelper.GetParent(d))
            if (d is DataGridRow or TreeViewItem) return ((FrameworkElement)d).DataContext as T;
        return null;
    }
    void Grid_RightClick(object s, MouseButtonEventArgs e) { if (Clicked<object>(e) is { } item) ((DataGrid)s).SelectedItem = item; }
    void Event_DoubleClick(object s, MouseButtonEventArgs e) { if (Clicked<EventRow>(e) is { } r) OpenInspector(r.Key); }
    void Event_KeyDown(object s, KeyEventArgs e) { if (e.Key == Key.Enter && Vm.Selected is { } r) { e.Handled = true; OpenInspector(r.Key); } }
    void Open_Click(object s, RoutedEventArgs e) { if (Vm.Selected is { } r) OpenInspector(r.Key); }
    // ---- trace ----
    async void Story_Click(object s, RoutedEventArgs e) { if (Vm.Selected is { } r) await TraceStory(r.Key); else Vm.Say("Select an event first."); }
    public async Task<bool> TraceStory(long key, string page = "Trace") { if (!await Vm.StoryAsync(key, false, page)) return false; CentreStory(); return true; }
    ProcessTrace? _topped;
    /// <summary>Waits until WPF is done, because it scrolls to the selected program by itself and hides the ones above.</summary>
    void TreeTopLater() => Dispatcher.BeginInvoke(ShowTreeTop, System.Windows.Threading.DispatcherPriority.ContextIdle);
    void TraceTab_Changed(object s, SelectionChangedEventArgs e) { if (e.OriginalSource == TraceTabs) TreeTopLater(); }
    static ScrollViewer? Scroller(DependencyObject d)
    {
        for (int i = 0; i < VisualTreeHelper.GetChildrenCount(d); i++) { var c = VisualTreeHelper.GetChild(d, i); if ((c as ScrollViewer ?? Scroller(c)) is { } s) return s; }
        return null;
    }
    /// <summary>A new tree starts at its first program, and moves down only if the traced program would be out of sight.</summary>
    void ShowTreeTop()
    {
        if (Vm.Trace is null || Vm.Trace == _topped || TracePage != "Tree" || !ProcessTree.IsVisible) return; _topped = Vm.Trace;
        ProcessTree.UpdateLayout(); if (Scroller(ProcessTree) is not { } scroll) return; scroll.ScrollToTop(); scroll.ScrollToLeftEnd(); ProcessTree.UpdateLayout();
        ItemsControl? at = ProcessTree; var node = Vm.TraceRoots[0];
        while (at is not null) { at = at.ItemContainerGenerator.ContainerFromItem(node) as ItemsControl; if (node.IsSelected) break; if (node.Children.FirstOrDefault(c => ProcessTracer.Selected(c) is not null) is not { } next) return; node = next; }
        if (at is not null && at.TransformToAncestor(scroll).Transform(new Point()).Y > scroll.ViewportHeight - 60) scroll.ScrollToVerticalOffset(at.TransformToAncestor(scroll).Transform(new Point()).Y - scroll.ViewportHeight / 2);
    }
    void CentreStory()
    {
        TreeTopLater();
        if (Vm.Story.FirstOrDefault(l => l.Step?.IsSelected == true) is not { } me) return;
        // Show a few lines of context after the selected event as well.
        int i = Vm.Story.IndexOf(me); StoryList.UpdateLayout(); StoryList.ScrollIntoView(Vm.Story[Math.Min(i + 4, Vm.Story.Count - 1)]); StoryList.UpdateLayout(); StoryList.ScrollIntoView(me);
    }
    string TracePage => TraceTabs.SelectedIndex == 1 ? "Tree" : "Trace";
    /// <summary>The event that the buttons at the top act on: the selected line of the story, or the selected program of the tree.</summary>
    long? TraceKey()
    {
        if (TracePage == "Tree")
        {
            if (ProcessTree.SelectedItem is ProcessNode n) { long? key = n.Event?.Key ?? (n.IsSelected ? Vm.StoryEvent : null); if (key is null) Vm.Say("The start of this program was not recorded, so there is no event to use."); return key; }
            Vm.Say(Vm.HasTree ? "Select a program first." : "There is no program to select."); return null;
        }
        if (StoryList.SelectedItem is StoryLine { Step: { } x }) return x.Row.Key; Vm.Say("Select a line first."); return null;
    }
    void StoryToggle_Click(object s, RoutedEventArgs e) { e.Handled = true; if (((FrameworkElement)s).DataContext is StoryLine l) Vm.Toggle(l); }
    void StoryOpen_Click(object s, RoutedEventArgs e) { if (TraceKey() is { } k) OpenInspector(k); }
    async void StoryNext_Click(object s, RoutedEventArgs e) { if (TraceKey() is { } k) await TraceStory(k, TracePage); }
    async void StoryBack_Click(object s, RoutedEventArgs e) { await Vm.BackAsync(TracePage); CentreStory(); }
    void Story_DoubleClick(object s, MouseButtonEventArgs e) { if (e.OriginalSource is FrameworkElement { DataContext: StoryLine { Step: { } x } }) OpenInspector(x.Row.Key); }

    void Related_DoubleClick(object s, MouseButtonEventArgs e) { if (Clicked<CorrelatedEvent>(e) is { } r) OpenInspector(r.Row.Key); }
    void Tree_DoubleClick(object s, MouseButtonEventArgs e) { if (Clicked<ProcessNode>(e) is { } n) { e.Handled = true; if (n.Event is { } r) OpenInspector(r.Key); else Vm.Say("The start of this program was not recorded, so there is no event to open."); } }

    public void OpenInspector(long key)
    {
        if (_inspectors.Count >= MaxInspectors) { Vm.Alert($"{MaxInspectors} inspectors are open. Close one first."); return; }
        try { var w = new InspectorWindow(this, Vm.Store.Load(key)); w.Closed += (_, _) => _inspectors.Remove(w); _inspectors.Add(w); w.Show(); }
        catch (Exception ex) when (ex is KeyNotFoundException or Data.SqliteException or InvalidDataException) { Vm.Alert(ex.Message); }
    }
    public void Copy(string text, string said) { try { Clipboard.SetText(text.Length == 0 ? " " : text); Vm.Say(said); } catch (System.Runtime.InteropServices.ExternalException) { Vm.Say("The clipboard is in use by another program. Try again."); } }

    // ---- other workspaces ----
    async void Type_DoubleClick(object s, MouseButtonEventArgs e) { if (Clicked<TypeStat>(e) is { } t) await Vm.PivotTypeAsync(t); }
    async void History_DoubleClick(object s, MouseButtonEventArgs e) { if (Clicked<HistoryEntry>(e) is { } h) await Vm.RestoreAsync(h); }
    async void Value_DoubleClick(object s, MouseButtonEventArgs e) { if (Clicked<ValueStat>(e) is { } v) await Vm.PivotAsync(Vm.ValueField, v.Value, false, true); }
    async void Value_Click(object s, RoutedEventArgs e) { if (ValueGrid.SelectedItem is not ValueStat v) { Vm.Say("Select a value first."); return; } if ((string)((FrameworkElement)s).Tag is var t && t == "copy") Copy(v.Value, "Value copied."); else await Vm.PivotAsync(Vm.ValueField, v.Value, t == "exclude", true); }
    async Task Export(string kind) { if (Vm.CanExport && Ask(kind, "EvTrace-results") is { } f) await Vm.ExportAsync(f); }
    // EvTrace never replaces files, so the dialog must not offer to.
    public string? Ask(string kind, string name, Window? over = null) { var d = new SaveFileDialog { Filter = kind switch { "txt" => "Text (*.txt)|*.txt", "csv" => "CSV spreadsheet (*.csv)|*.csv", "docx" => "Word document (*.docx)|*.docx", "html" => "Web page (*.html)|*.html", "evcase" => "EvTrace case file (*.evcase)|*.evcase", _ => "JSON data (*.json)|*.json" }, DefaultExt = "." + kind, AddExtension = true, OverwritePrompt = false, FileName = $"{name}-{DateTime.UtcNow:yyyyMMdd-HHmmss}.{kind}" }; return d.ShowDialog(over ?? this) == true ? d.FileName : null; }
    void Cancel_Click(object s, RoutedEventArgs e) => Vm.Cancel();
}
