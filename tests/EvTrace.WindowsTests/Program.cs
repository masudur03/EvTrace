using System.Diagnostics;
using System.IO;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using EvTrace.App;
using EvTrace.Core;
using EvTrace.Data;
using EvTrace.Windows;

// Windows-only checks: the real windows, and EVTX reading compared with Windows' own wevtutil.
// Usage: EvTrace.WindowsTests [file.evtx ...] [Hayabusa results file]
internal static class Program
{
    static int _pass, _fail;
    static void Check(bool ok, string name) { if (ok) _pass++; else _fail++; Console.WriteLine($"{(ok ? "PASS" : "FAIL")}  {name}"); }

    [STAThread]
    static int Main(string[] args)
    {
        string dir = Directory.CreateTempSubdirectory("evtrace-wintest-").FullName;
        try
        {
            Gui(dir);
            string? haya = args.FirstOrDefault(Hayabusa.LooksLikeResults); args = [.. args.Where(a => a != haya)];
            if (args.Length == 0) Console.WriteLine("SKIP  EVTX reading: pass one or more .evtx files to test it.");
            foreach (var f in args) try { Evtx(f, dir); } catch (Exception e) { Check(false, $"{Path.GetFileName(f)}: {e.Message}"); }
            if (haya is not null) try { Results(haya, args, dir); } catch (Exception e) { Check(false, $"Hayabusa: {e.Message}"); }
        }
        catch (Exception e) { Check(false, e.ToString()); }
        finally { try { Directory.Delete(dir, true); } catch (IOException) { } }
        Console.WriteLine($"\n{_pass} passed, {_fail} failed.");
        return _fail == 0 ? 0 : 1;
    }

    static string Ev(int id, int rec, string guid, string parent, string image) => $"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>{id}</EventID><TimeCreated SystemTime='2026-12-23T10:00:{rec:00}.1234567Z'/><EventRecordID>{rec}</EventRecordID><Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>LAB</Computer></System><EventData><Data Name='ProcessGuid'>{{{guid}}}</Data><Data Name='ParentProcessGuid'>{{{parent}}}</Data><Data Name='Image'>{image}</Data></EventData></Event>";

    static void Gui(string dir)
    {
        string g1 = "11111111-1111-1111-1111-111111111111", g2 = "22222222-2222-2222-2222-222222222222", xml = Path.Combine(dir, "sample.xml");
        File.WriteAllText(xml, "<Events>" + Ev(1, 1, g1, g2, "parent.exe") + Ev(1, 2, g2.Replace('2', '3'), g1, "child.exe") + Ev(3, 3, g1, g2, "parent.exe") + "</Events>");
        var app = new App(); app.InitializeComponent();
        using var store = new EventStore(Path.Combine(dir, "index.db"));
        Exception? failure = null;
        app.DispatcherUnhandledException += (_, e) => { failure = e.Exception; e.Handled = true; };
        app.Dispatcher.BeginInvoke(async () =>
        {
            try
            {
                var w = new MainWindow(new MainViewModel(store), Path.Combine(dir, "settings.json")); app.MainWindow = w; string? alert = null; w.Vm.Alert = m => alert = m; w.Show();
                T Find<T>(string n) where T : class => w.FindName(n) as T ?? throw new InvalidOperationException("Missing " + n);
                Check(Find<FrameworkElement>("PageEvidence").IsVisible, "GUI: starts on Evidence");
                await w.Vm.ImportAsync([xml]); await Idle();
                Check(w.Vm.Rows.Count == 3 && Find<FrameworkElement>("PageExplorer").IsVisible && Find<DataGrid>("EventGrid").Items.Count == 3, "GUI: import lists events in Explorer");
                w.Vm.Ids = "1"; await w.Vm.SearchAsync(); Check(w.Vm.Rows.Count == 2 && w.Vm.Chips.Count == 1, "GUI: ID filter and chip");
                await w.Vm.RemoveChipAsync("Ids"); Check(w.Vm.Rows.Count == 3 && w.Vm.Chips.Count == 0, "GUI: removing a chip searches again");
                int moved = 0; w.Vm.Chips.CollectionChanged += (_, _) => moved++; foreach (var x in new[] { "4", "46", "462", "4624", "" }) w.Vm.Ids = x; await Idle(); Check(moved == 0, "GUI: typing an ID does not move the page"); await w.Vm.SearchAsync(); await w.Vm.SearchAsync(); Check(moved == 0 && w.Vm.Rows.Count == 3, "GUI: an empty search changes no tags"); for (int i = 0; i < 100 && w.Vm.History.Count < 3; i++) await Task.Delay(20); Check(w.Vm.History.Count >= 3 && w.Vm.History.Any(h => h.Ids == "1"), "GUI: searches are remembered in the background");
                await Idle(); var told = System.Windows.Automation.Peers.UIElementAutomationPeer.CreatePeerForElement(Find<DataGrid>("EventGrid")).GetChildren() ?? [];
                Check(told.Count == 3 && told.All(l => (l.GetChildren()?.Count ?? 0) == 0) && told.Count(l => l.GetName().Contains("child.exe")) == 1, "GUI: other programs get one line for each row on screen, not every cell" + (told.Count == 3 ? "" : $". Got {told.Count}: ") + (told.Count(l => l.GetName().Contains("child.exe")) == 1 ? "" : string.Join(" | ", told.Select(l => l.GetName())))); Check(typeof(MainWindow).GetFields(System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance).Concat(typeof(InspectorWindow).GetFields(System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)).Where(f => typeof(DataGrid).IsAssignableFrom(f.FieldType)).All(f => f.FieldType == typeof(QuickTable)), "GUI: every table is a quick one");
                // A busy computer can already be late when the test starts, and then the earlier work is named. Such a try does not count.
                bool noticed = false; string seen = "";
                for (int go = 0; go < 4 && !noticed; go++)
                {
                    var froze = new List<string>(); using (var beat = new Heartbeat(w.Dispatcher, froze.Add, dir)) { await Task.Delay(1500); await Idle(); await Task.Delay(300); Heartbeat.Step = "a test"; Thread.Sleep(3500); Heartbeat.Step = ""; await Task.Delay(800); }
                    string kept = Heartbeat.LastFreeze(dir), again = Heartbeat.LastFreeze(dir); noticed = froze.Exists(m => m.StartsWith("The window did not respond for ") && m.Contains("during: a test")) && kept.Contains("a test") && again == ""; seen += $" Noted: [{string.Join(" | ", froze)}] kept: [{kept}] again: [{again}]";
                }
                Check(noticed, "GUI: a freeze is noticed, named and written down once" + (noticed ? "" : "." + seen));
                w.Vm.Ids = "abc"; await w.Vm.SearchAsync(); Check(alert is not null && w.Vm.Rows.Count == 3, "GUI: bad input is explained and results stay"); w.Vm.ResetFilters();
                await w.Vm.PivotAsync("Image", "CHILD.EXE", false, false); await Idle(); Check(w.Vm.Rows.Count == 1, "GUI: exact-value pivot");
                Check(await w.Vm.AddColumnAsync("Image") is { } c && w.Vm.Rows[0].Extra[c.Key] == "child.exe", "GUI: added column has values");
                await w.Vm.ShowValuesAsync("Image"); Check(w.Vm.Values.Count == 1 && Find<FrameworkElement>("PageAnalysis").IsVisible, "GUI: field values");
                await Task.Delay(200); await Idle(); Check(w.Vm.Detail is not null, "GUI: preview loads");
                Check(w.Vm.NoTree && w.Vm.TreeTitle == "Nothing traced yet", "GUI: an empty tree says what to do"); Check(await w.TraceStory(w.Vm.Detail!.Row.Key, "Tree") && Find<TabItem>("TreeTab").IsSelected && w.Vm.TraceRoots.Count == 1 && w.Vm.Trace!.Related.Count == 1, "GUI: process trace uses all evidence, not the filtered results"); await Idle();
                var kid = w.Vm.Rows[0]; Check(await w.TraceStory(kid.Key) && Find<FrameworkElement>("PageTrace").IsVisible && w.Vm.Story.Any(l => l.Step?.Text.StartsWith("parent.exe started") == true) && w.Vm.StoryMissing.Count > 0, "GUI: Trace shows the parent and what was not recorded"); await Idle();
                await w.TraceStory(w.Vm.Story.First(l => l.Step?.Text.StartsWith("parent.exe started") == true).Step!.Row.Key); Check(w.Vm.CanGoBack && w.Vm.Story.Any(l => l.Step?.Text.StartsWith("child.exe started") == true), "GUI: Trace from a line follows the trail"); await w.Vm.BackAsync(); Check(!w.Vm.CanGoBack && w.Vm.Story.Any(l => l.Step is { IsSelected: true } x && x.Row.Key == kid.Key), "GUI: Trace goes back");
                string Marked() => ProcessTracer.Selected(w.Vm.TraceRoots[0])!.Program; long mother = w.Vm.Story.First(l => l.Step?.Text.StartsWith("parent.exe started") == true).Step!.Row.Key;
                Check(Marked() == "child.exe" && w.Vm.Trace!.Root.Children[0].Program == "parent.exe", "GUI: the tree is for the traced event"); Find<TabControl>("TraceTabs").SelectedIndex = 1; await w.TraceStory(mother); Check(Marked() == "parent.exe" && w.Vm.Trace!.Root.Children[0].IsSelected, "GUI: a new trace replaces the tree of the one before"); Find<TabControl>("TraceTabs").SelectedIndex = 1; await Idle();
                Check(Find<TreeView>("ProcessTree").SelectedItem is ProcessNode { Program: "parent.exe" }, "GUI: the traced program is selected in the tree"); await w.Vm.BackAsync("Tree"); Check(Marked() == "child.exe" && Find<TabItem>("TreeTab").IsSelected, "GUI: Back keeps the tree open, for the earlier event"); await Idle();
                Check(await w.Vm.SaveFindingAsync(0, "Child started", FindingStatus.Confirmed, "note", [kid.Key]) && w.Vm.Findings.Single().Events.Count == 1 && w.Vm.InScope.Any(g => g.Kind == "Computers") && w.Vm.Unknowns.Count == 1, "GUI: finding saved with affected items and blind spots");
                Check(w.Vm.Rows.First(r => r.Key == kid.Key).Flag == FindingStatus.Confirmed, "GUI: the event is flagged in the list"); w.Vm.CaseName = "Case 7"; Check(w.Vm.Summary().StartsWith("Case 7") && w.Vm.Summary().Contains("Child started") && store.CaseName == "Case 7", "GUI: summary text"); Check(w.Vm.SummaryText.Contains("Case 7") && w.Vm.SummaryText.Contains("Child started") && Find<TextBox>("SummaryBox").Text == w.Vm.SummaryText, "GUI: the summary preview is the text that is copied");
                var dialog = new FindingWindow(w.Vm.Findings[0], 1, "", []) { Owner = w }; dialog.Show(); await Idle(); Check(dialog.Status == FindingStatus.Confirmed && dialog.FindingNote == "note", "GUI: finding dialog shows what was saved"); dialog.Close();
                await w.Vm.ShowEverythingAsync(CorrelationEngine.ClueFor(new Affected("Files", @"C:\x\PARENT.exe"))); await Idle(); Check(w.Vm.Rows.Count == 2 && w.Vm.Chips.Any(c => c.Key == "Clue"), "GUI: show everything about a file"); Check(w.Vm.Rows[0].What.StartsWith("parent.exe"), "GUI: sentence column"); var note = Find<DataGridColumn>("NoteColumn"); Check(note.Visibility != Visibility.Visible && w.Vm.Rows[0].Data.StartsWith("Image: parent.exe") && !w.Vm.StripText.Contains("started"), "GUI: the log comes first and EvTrace notes are off"); w.Vm.ShowNotes = true; await Idle(); Check(note.Visibility == Visibility.Visible && Find<DataGrid>("EventGrid").Columns.MaxBy(c => c.DisplayIndex) == note && Find<DataGrid>("EventGrid").Columns.First(c => c.Header as string == "Log data, as recorded").ActualWidth > note.ActualWidth, "GUI: notes are the last and narrower column"); w.Vm.ShowNotes = false;
                w.Vm.UseLocal = true; await Idle(); Check(w.Vm.Rows[0].Time == TimeZoneInfo.ConvertTimeFromUtc(new DateTime(w.Vm.Rows[0].Ticks!.Value, DateTimeKind.Utc), TimeZoneInfo.Local).ToString("yyyy-MM-dd HH:mm:ss.fff", System.Globalization.CultureInfo.InvariantCulture), "GUI: local time"); w.Vm.UseLocal = false; await w.Vm.RemoveChipAsync("Clue");
                string logons = Path.Combine(dir, "logons.xml"); string L(int id, int s) => $"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>{id}</EventID><TimeCreated SystemTime='2026-12-23T11:00:{s:00}Z'/><EventRecordID>{900 + s}</EventRecordID><Channel>Security</Channel><Computer>LAB</Computer></System><EventData><Data Name='TargetUserName'>bob</Data><Data Name='TargetDomainName'>D</Data><Data Name='IpAddress'>10.0.0.5</Data><Data Name='LogonType'>3</Data></EventData></Event>";
                File.WriteAllText(logons, "<Events>" + string.Concat(Enumerable.Range(0, 9).Select(i => L(4625, i))) + L(4624, 20) + "</Events>"); await w.Vm.ImportAsync([logons]); async Task Leads() { for (int i = 0; i < 200 && w.Vm.LeadsBusy; i++) await Task.Delay(25); await Idle(); }
                await Leads(); Check(w.Vm.Leads.Count == 1 && w.Vm.LeadBadge == "1" && w.Vm.LeadGaps.Count > 0, "GUI: leads are found after an import"); w.Vm.SelectedLead = w.Vm.Leads[0]; var lead = w.Vm.Leads[0].Lead; for (int i = 0; i < 100 && w.Vm.LeadEvents.Count == 0; i++) await Task.Delay(20); Check(w.Vm.LeadEvents.Count == 5 && w.Vm.LeadEvents[^1].What.Contains("logged on"), "GUI: a lead lists the events behind it"); for (int i = 0; i < 100 && w.Vm.Near.Count == 0; i++) await Task.Delay(20); Check(w.Vm.Near.Count(n => n.IsLead) == 1 && w.Vm.Near.Count is > 1 and <= 7, "GUI: a lead shows what happened around it");
                await w.Vm.ShowLeadEventsAsync(lead); Check(w.Vm.Rows.Count == 10 && w.Vm.Chips.Any(c => c.Key == "Keys") && Find<FrameworkElement>("PageExplorer").IsVisible, "GUI: a lead's events open in Explorer"); await w.Vm.RemoveChipAsync("Keys"); Check(w.Vm.Rows.Count == 13, "GUI: the lead chip can be removed");
                var second = w.Vm.Evidence.First(x => x.Name == "logons.xml"); await w.Vm.ShowFileAsync(second); Check(w.Vm.Rows.Count == 10 && w.Vm.Rows.All(r => r.EvidenceId == second.Id) && w.Vm.Files.Count == 3 && Find<ComboBox>("FileBox").SelectedItem is FileChoice { Name: "logons.xml" } && w.Vm.Chips.Single().Text.StartsWith("File: logons.xml") && w.Vm.Leads.Count == 1, "GUI: Explorer shows one file, and leads keep all"); await w.Vm.RemoveChipAsync("File"); Check(w.Vm.Rows.Count == 13 && w.Vm.File.Id == 0, "GUI: removing the file chip shows all files again"); string Shown() => (Find<ComboBox>("FileBox").SelectedItem as FileChoice)?.Name ?? "nothing"; Check(Shown() == "All files", "GUI: the file box says All files"); string more = Path.Combine(dir, "a-more.xml"); File.WriteAllText(more, "<Events>" + L(4624, 40) + "</Events>"); await w.Vm.ImportAsync([more]); await Leads(); var extra = w.Vm.Evidence.First(x => x.Name == "a-more.xml"); Check(Shown() == "All files" && string.Join(",", w.Vm.Files.Select(f => f.Name)) == "All files,a-more.xml,logons.xml,sample.xml", "GUI: a new file joins the list and the box keeps its choice"); await w.Vm.ShowFileAsync(extra); await w.Vm.RemoveEvidenceAsync(extra); await Leads(); Check(Shown() == "All files" && w.Vm.Files.Count == 3 && w.Vm.Rows.Count == 13, "GUI: removing the chosen file goes back to all files"); lead = w.Vm.Leads[0].Lead;
                var area = new ScreenFit.Box { Left = -1280, Top = 0, Right = 0, Bottom = 680 }; var put = ScreenFit.Place(new() { Left = -1400, Top = -50, Right = 200, Bottom = 900 }, area); Check(put.Left == -1280 && put.Top == 0 && put.Width == 1280 && put.Height == 680, "GUI: a window too large for a second screen fills it"); put = ScreenFit.Place(new() { Left = -300, Top = 600, Right = 100, Bottom = 800 }, area); Check(put.Left == -400 && put.Top == 480 && put.Width == 400 && put.Height == 200, "GUI: a window partly outside moves back in at its own size"); Check(ScreenFit.Shrink(1300, 700, 900, 560) == 1 && Math.Abs(ScreenFit.Shrink(900, 504, 900, 560) - 0.9) < 0.001, "GUI: contents shrink only when there is too little room");
                var big = new InspectorWindow(w, w.Vm.Store.Load(kid.Key)) { Width = 9000, Height = 7000 }; big.Show(); await Idle(); await Task.Delay(200); var wa = SystemParameters.WorkArea; Check(big.ActualWidth <= wa.Width + 1 && big.ActualHeight <= wa.Height + 1 && big.Left >= wa.Left - 1 && big.Top >= wa.Top - 1, $"GUI: an event window that is too large is brought inside the screen"); big.Close();
                w.Vm.Dismiss(lead); Check(w.Vm.Leads.Count == 0 && w.Vm.HasDismissed && w.Vm.LeadBadge == "", "GUI: dismiss"); await w.Vm.FindLeadsAsync(); Check(w.Vm.Leads.Count == 0 && w.Vm.DismissedLeads.Count == 1, "GUI: still dismissed after checking again"); w.Vm.Restore(w.Vm.DismissedLeads[0]); Check(w.Vm.Leads.Count == 1 && !w.Vm.HasDismissed, "GUI: bring back");
                await w.Vm.SaveFindingAsync(0, lead.Title, FindingStatus.Suspected, "", [.. lead.Events]); Check(w.Vm.Leads[0].InFindings, "GUI: a lead shows that it is in findings"); Check(await w.TraceStory(lead.Main) && w.Vm.Story.Any(l => l.Step?.Folded.Count == 9), "GUI: trace from a lead"); Check(w.Vm.NoTree && w.Vm.TreeTitle == "No process tree for this event" && w.Vm.TreeReason.Contains("does not say which program"), "GUI: a logon says that it has no tree"); var check = w.Vm.FindLeadsAsync(); w.Vm.CancelLeads(); await check; await w.Vm.FindLeadsAsync(); Check(w.Vm.Leads.Count == 1, "GUI: cancel and check again");
                Check(w.Vm.ShowLeads && !w.Vm.ShowToolLine, "GUI: Hayabusa is optional"); w.Vm.OpenHaya(); await Idle(); Check(w.Vm.ShowHaya && !w.Vm.ShowLeads && Find<FrameworkElement>("HayaGuide").IsVisible && w.Vm.NoCommand && MainViewModel.OtherCommand.Contains("dfir-timeline"), "GUI: the Hayabusa page explains the steps");
                string wrong = Path.Combine(dir, "hayabusa-1.0-win-x64.zip"); File.WriteAllText(wrong, "x"); await w.Vm.ImportAsync([wrong]); Check(w.Vm.ShowHaya && w.Vm.HayaProblem.Contains("Extract All"), "GUI: a ZIP that is not extracted is explained on the page");
                string hf = Path.Combine(dir, "hayabusa-9.1.0"); Directory.CreateDirectory(hf); File.WriteAllText(Path.Combine(hf, "hayabusa-9.1.0-win-x64.exe"), "not a program"); await w.Vm.ImportAsync([hf]); Check(w.Vm.HayaFolder == hf && !w.Vm.HasHayaProblem && Directory.GetFiles(hf).Length == 1, "GUI: an extracted folder only completes the command"); Check(!w.Vm.ChooseHaya(dir + "x") && w.Vm.HasHayaProblem, "GUI: a wrong folder is explained");
                string junk = Path.Combine(dir, "junk.json"); File.WriteAllText(junk, "{\"a\":1}"); await w.Vm.AddResultsAsync([junk]); Check(w.Vm.ShowHaya && w.Vm.HayaProblem.Contains("no Hayabusa results"), "GUI: a wrong results file is explained on the page");
                var ev0 = w.Vm.Evidence[0]; var row0 = w.Vm.Store.Rows([.. Enumerable.Range(1, 50).Select(k => (long)k)]).First(x => x.EvidenceId == ev0.Id); string res = Path.Combine(dir, "results.jsonl"); File.WriteAllText(res, $"{{\"Timestamp\":\"{row0.Utc.Replace(' ', 'T')}Z\",\"RuleTitle\":\"Test rule\",\"Level\":\"high\",\"EventID\":{row0.Id},\"RecordID\":{row0.RecordId},\"RuleAuthor\":\"Ann\",\"RuleID\":\"r1\",\"EvtxFile\":\"X:\\\\other\\\\{ev0.Name}\"}}\n");
                await w.Vm.ImportAsync([res]); await Idle(); Check(w.Vm.ShowLeads && w.Vm.HasSources && w.Vm.CardText.Contains("1 match"), "GUI: dropped results become leads"); await w.Vm.RemoveHayabusaAsync(); await Idle(); Check(!w.Vm.HasSources && !w.Vm.ShowToolLine && Directory.Exists(hf) && File.Exists(res), "GUI: removing the results keeps the files");
                w.Vm.OpenHaya(); w.Vm.CloseHaya(); Check(w.Vm.ShowLeads && w.Vm.Leads.Count == 1, "GUI: skipping it keeps the leads");
                var report = new ReportWindow(w) { Owner = w }; report.Show(); await Idle(); ((TextBox)report.FindName("SummaryBox")).Text = "My words"; ((TextBox)report.FindName("AuthorBox")).Text = "Ana"; string docx = Path.Combine(dir, "r.docx"), page = Path.Combine(dir, "r.html"), shared = Path.Combine(dir, "c.evcase");
                Check(report.Save(docx) && report.Save(page) && new FileInfo(docx).Length > 1000 && File.ReadAllText(page).Contains("My words") && File.ReadAllText(page).Contains("Child started"), "GUI: report saved as Word and as a web page"); ((RadioButton)report.FindName("HandoverChoice")).IsChecked = true; await Idle(); Check(report.Blocks.OfType<Heading>().Any(h => h.Text == "Do next") && report.Save(shared), "GUI: handover and case file"); alert = null; Check(!report.Save(page) && alert is not null, "GUI: a report never replaces a file"); report.Close(); Check(store.CaseText("summary") == "My words" && w.Author == "Ana", "GUI: the summary is kept");
                string dir2 = Directory.CreateDirectory(Path.Combine(dir, "second")).FullName; using (var store2 = new EventStore(Path.Combine(dir2, "index.db"))) { var w2 = new MainWindow(new MainViewModel(store2), Path.Combine(dir2, "settings.json")); w2.Show(); Check(w2.Vm.IsEmpty && w2.Vm.NoEvidence, "GUI: a new case is empty"); await w2.Vm.FillFromAsync(CaseFile.Load(shared)); Check(w2.Vm.CaseName == "Case 7" && w2.Vm.Findings.Count == w.Vm.Findings.Count && w2.Vm.MissingLogs.Count == 2, "GUI: a colleague's case file opens and names the missing logs"); await w2.Vm.ImportAsync([xml, logons]); await Idle(); Check(!w2.Vm.HasMissingLogs && w2.Vm.Rows.Any(r => r.Flag == FindingStatus.Confirmed), "GUI: its findings connect to the same logs"); app.MainWindow = w; w2.Close(); await Idle(); }
                ((RadioButton)w.FindName("NavFindings")).IsChecked = true; w.Vm.SelectedFinding = w.Vm.Findings.Last(); await Idle(); long chosen = w.Vm.SelectedFinding!.Id; var wasStatus = w.Vm.SelectedFinding.Status;
                var ruled = All<RadioButton>(Find<FrameworkElement>("PageFindings")).First(r => (string?)r.Tag == "RuledOut"); ruled.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent)); for (int i = 0; i < 40 && (w.Vm.Busy || w.Vm.SelectedFinding?.Status != FindingStatus.RuledOut); i++) await Task.Delay(50); await Idle();
                Check(w.Vm.SelectedFinding is { Status: FindingStatus.RuledOut } sf && sf.Id == chosen && ruled.IsChecked == true, "GUI: one click changes a finding's status and keeps it selected"); await w.Vm.SaveFindingAsync(chosen, w.Vm.SelectedFinding!.Title, wasStatus, w.Vm.SelectedFinding.Note, []); await Idle();
                Check(All<RadioButton>(Find<FrameworkElement>("PageFindings")).Single(r => r.GroupName == "FindingStatus" && r.IsChecked == true).Tag is string shown && shown == wasStatus.ToString(), "GUI: the status buttons follow the finding");
                ((RadioButton)w.FindName("NavExplorer")).IsChecked = true; await Idle(); Check(!Find<FrameworkElement>("SearchPanel").IsVisible && Find<FrameworkElement>("ExplorerBox").IsVisible && Find<FrameworkElement>("FilterPanel").IsVisible, "GUI: Explorer shows its own search box and filters");
                Find<Button>("ToggleFilters").RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent)); await Idle(); Check(!Find<FrameworkElement>("FilterPanel").IsVisible && Find<FrameworkElement>("ExplorerBox").IsVisible, "GUI: filters can be hidden, the search box stays"); Find<Button>("ToggleFilters").RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));
                Find<TextBox>("ExplorerBox").Text = "child.exe"; w.Vm.ResetFilters(); await Idle(); Check(Find<TextBox>("ExplorerBox").Text == "" && Find<TextBox>("KeywordBox").Text == "", "GUI: both search boxes show the same search"); await w.Vm.SearchAsync();
                w.OpenInspector(kid.Key); w.OpenInspector(kid.Key); await Idle(); var inspectors = app.Windows.OfType<InspectorWindow>().ToList(); Check(inspectors.Count == 2, "GUI: two independent inspectors open");
                var said = (TextBlock)inspectors[0].FindName("Sentence"); Check(!said.IsVisible, "GUI: the event window opens on the original fields alone"); w.Vm.ShowNotes = true; Check(inspectors.All(i => ((TextBlock)i.FindName("Sentence")).Visibility == Visibility.Visible), "GUI: one switch shows notes everywhere"); w.Vm.ShowNotes = false; var list = (ListBox)inspectors[0].FindName("PivotList"); list.SelectedIndex = list.Items.Cast<Pivot>().ToList().FindIndex(p => p.Field == "ParentProcessGuid"); for (int i = 0; i < 50 && ((DataGrid)inspectors[0].FindName("RelatedGrid")).Items.Count == 0; i++) await Task.Delay(50);
                Check(((DataGrid)inspectors[0].FindName("RelatedGrid")).Items.Count == 2, "GUI: inspector finds related events outside the results");
                foreach (var p in new[] { "Evidence", "Leads", "Explorer", "Trace", "Findings", "Analysis", "Settings" }) { ((RadioButton)w.FindName("Nav" + p)).IsChecked = true; await Idle(); Check(Find<FrameworkElement>("Page" + p).IsVisible, "GUI: page " + p); }
                w.Close(); await Idle(); Check(app.Windows.OfType<InspectorWindow>().All(i => !i.IsVisible), "GUI: closing the main window closes inspectors");
            }
            catch (Exception e) { failure = e; }
            finally { app.Dispatcher.InvokeShutdown(); }
        });
        Dispatcher.Run();
        Check(failure is null, "GUI: no unhandled errors" + (failure is null ? "" : "\n" + failure));
    }
    static IEnumerable<T> All<T>(DependencyObject o) where T : DependencyObject { for (int i = 0; i < System.Windows.Media.VisualTreeHelper.GetChildrenCount(o); i++) { var c = System.Windows.Media.VisualTreeHelper.GetChild(o, i); if (c is T t) yield return t; foreach (var x in All<T>(c)) yield return x; } }
    static Task Idle() => Dispatcher.CurrentDispatcher.InvokeAsync(() => { }, DispatcherPriority.ApplicationIdle).Task;

    /// <summary>A real results file and the logs it was made from. Every result must match an event.</summary>
    static void Results(string file, string[] files, string dir)
    {
        if (files.Length == 0) { Console.WriteLine("SKIP  Hayabusa results: pass the .evtx files that they were made from, too."); return; }
        using var store = new EventStore(Path.Combine(dir, "haya.db")); foreach (var f in files) store.Import(f, new EvtxSource(), null, default); var r = Hayabusa.ReadResults(file, [.. store.Evidence().Select(e => new ScanFile(e.Id, e.Path, e.Name, e.Sha256, e.Size))]);
        long kept = 0; foreach (var e in store.Evidence()) { IReadOnlyList<Alert> a = [.. r.ByFile.GetValueOrDefault(e.Id, []), .. r.AnyFile]; if (a.Count > 0) kept += a.Count - store.SaveScan(e.Id, "test", "", a, default, true); }
        Console.WriteLine($"      {r.All:N0} results, {new LeadEngine(store).Run().Leads.Count:N0} leads"); Check(kept >= r.All, $"Hayabusa: every result matched an event ({Math.Max(0, r.All - kept):N0} did not)");
    }

    static void Evtx(string file, string dir)
    {
        file = Path.GetFullPath(file); string name = Path.GetFileName(file), before = EventStore.HashFile(file, null, default);
        using var store = new EventStore(Path.Combine(dir, Guid.NewGuid().ToString("N") + ".db"));
        var clock = Stopwatch.StartNew(); var item = store.Import(file, new EvtxSource(), null, default).Item!;
        Console.WriteLine($"      {name}: {item.Events:N0} events in {clock.Elapsed.TotalSeconds:0.0} s, {item.StatusText}, peak memory {Process.GetCurrentProcess().PeakWorkingSet64 >> 20} MB");
        Check(item.ReadErrors == 0 && item.ParseErrors == 0, $"{name}: every record was read and parsed");
        var ids = new HashSet<string>(); using (var p = Process.Start(new ProcessStartInfo("wevtutil.exe") { ArgumentList = { "qe", file, "/lf:true", "/f:xml" }, RedirectStandardOutput = true, UseShellExecute = false })!)
        { long n = 0; while (p.StandardOutput.ReadLine() is { } line) foreach (Match m in Regex.Matches(line, @"<EventRecordID>(\d+)</EventRecordID>")) { n++; ids.Add(m.Groups[1].Value); } p.WaitForExit(); Check(p.ExitCode == 0 && n == item.Events, $"{name}: event count equals wevtutil ({n:N0})"); }
        using var s = store.Search(new() { Limit = int.MaxValue }); Check(ids.SetEquals(s.Rows.Select(r => r.RecordId)), $"{name}: record ids equal wevtutil");
        if (s.Rows.Count > 0) { int id = s.Rows[0].Id; using var q = store.Search(new() { Ids = [id], Limit = int.MaxValue }); Check(q.Total == s.Rows.Count(r => r.Id == id) && q.Rows.All(r => r.Id == id), $"{name}: ID filter"); }
        Check(EventStore.HashFile(file, null, default) == before, $"{name}: evidence file unchanged (SHA-256)");
    }
}
