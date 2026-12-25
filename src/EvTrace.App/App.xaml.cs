using System.IO;
using EvTrace.Core;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Windows;
using System.Windows.Interop;
using EvTrace.Data;

namespace EvTrace.App;

public sealed class AppSettings
{
    public double Width { get; set; } = 1530;
    public double Height { get; set; } = 900;
    public bool Maximized { get; set; }
    public bool Compact { get; set; }
    public bool ShowFields { get; set; }
    public bool Local { get; set; }
    public bool Notes { get; set; }
    public bool Chart { get; set; }
    public bool Filters { get; set; } = true;
    public string Author { get; set; } = "";
    public string HayabusaFolder { get; set; } = "";
    public List<string> HiddenColumns { get; set; } = ["Provider", "Source file"];

    public static AppSettings Load(string file) { try { return JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(file)) ?? new(); } catch (Exception e) when (e is IOException or JsonException or UnauthorizedAccessException) { return new(); } }
    public void Save(string file) { try { File.WriteAllText(file, JsonSerializer.Serialize(this)); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { /* layout is a convenience */ } }
}

public partial class App : Application
{
    FileStream? _instance; EventStore? _store;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        DispatcherUnhandledException += (_, a) => { a.Handled = true; MessageBox.Show("Something went wrong. Your evidence files are not affected.\n\n" + a.Exception.Message, "EvTrace", MessageBoxButton.OK, MessageBoxImage.Error); };
        try
        {
            var args = e.Args.ToList(); string? dir = null;
            int i = args.IndexOf("--data");
            if (i >= 0 && i + 1 < args.Count) { dir = args[i + 1]; args.RemoveRange(i, 2); }
            // Beside the program, or beside EvTrace.exe when the rest is in its app folder.
            dir ??= new[] { AppContext.BaseDirectory, Path.Combine(AppContext.BaseDirectory, "..") }.Select(p => Path.GetFullPath(Path.Combine(p, "EvTraceData"))).FirstOrDefault(Directory.Exists) ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "EvTrace");
            Directory.CreateDirectory(dir);
            // Two copies writing to one index would confuse each other, so the second one stops here.
            try { _instance = new FileStream(Path.Combine(dir, "evtrace.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None); }
            catch (IOException) { MessageBox.Show("EvTrace is already open with this data folder.", "EvTrace"); Shutdown(1); return; }
            _root = Path.GetFullPath(dir); var window = Show(CaseList.Last(_root), null);
            if (args.Count > 0) _ = window.Vm.ImportAsync(args);
        }
        catch (Exception ex)
        {
            MessageBox.Show("EvTrace could not start.\n\n" + ex.Message, "EvTrace", MessageBoxButton.OK, MessageBoxImage.Error);
            Shutdown(1);
        }
    }

    string _root = "";
    MainWindow Show(string folder, MainWindow? old)
    {
        var store = new EventStore(Path.Combine(folder, "index.db")); MainWindow w;
        try { w = new MainWindow(new MainViewModel(store, _root), Path.Combine(_root, "settings.json")); if (old is not null) { w.WindowStartupLocation = WindowStartupLocation.Manual; w.Left = old.RestoreBounds.Left; w.Top = old.RestoreBounds.Top; } } catch { store.Dispose(); throw; }
        MainWindow = w; w.Show(); _store = store; return w;
    }
    public IReadOnlyList<CaseInfo> Cases(string open) => _root.Length == 0 ? [] : CaseList.All(_root, open);
    /// <summary>Opens another case in a fresh window, then closes the old one. If the new case cannot be opened, the old one stays.</summary>
    public MainWindow? Switch(MainWindow from, string? folder)
    {
        if (!from.Vm.AllIdle) { from.Vm.Say("Wait until the current work is done, or cancel it."); return null; }
        from.SaveLayout(); var before = _store; CaseInfo? unused = from.Vm.IsEmpty ? new(from.Vm.Folder, "", default, false) : null;
        try { var w = Show(folder ?? CaseList.Create(_root), from); from.Close(); before?.Dispose(); if (unused is not null) try { CaseList.Delete(_root, unused); } catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidOperationException) { /* an empty case is only clutter */ } return w; }
        catch (Exception e) when (e is SqliteException or IOException or UnauthorizedAccessException or InvalidDataException) { MainWindow = from; from.Vm.Alert("That case could not be opened.\n\n" + e.Message); return null; }
    }
    public void DeleteCase(MainWindow open)
    {
        var all = Cases(open.Vm.Folder); var me = all.First(c => c.IsOpen); var w = Switch(open, all.FirstOrDefault(c => !c.IsOpen)?.Folder); if (w is null) return;
        try { CaseList.Delete(_root, me with { IsOpen = false }); w.Vm.Say($"Deleted {me.Title}. The log files were not touched."); } catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidOperationException) { w.Vm.Alert(e.Message); }
    }

    protected override void OnExit(ExitEventArgs e) { _store?.Dispose(); _instance?.Dispose(); base.OnExit(e); }

    [DllImport("dwmapi.dll")] static extern int DwmSetWindowAttribute(nint window, int attribute, ref int value, int size);
    /// <summary>Asks Windows for a dark title bar. Older builds ignore the request.</summary>
    public static void DarkTitle(Window w) => w.SourceInitialized += (_, _) => { int on = 1; try { _ = DwmSetWindowAttribute(new WindowInteropHelper(w).Handle, 20, ref on, 4); } catch (DllNotFoundException) { } };
}
