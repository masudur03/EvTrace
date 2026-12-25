using System.Diagnostics;
using System.IO;
using System.Windows.Threading;

namespace EvTrace.App;

/// <summary>
/// Notices when the window stops responding, and notes for how long and during what. Settings, Diagnostics shows it.
/// A long freeze is also written to a small file in the case folder, in case EvTrace has to be ended. Nothing leaves this computer.
/// </summary>
public sealed class Heartbeat : IDisposable
{
    const string FileName = "last-freeze.txt"; const int Report = 700, Write = 3000, Asleep = 600_000;
    readonly Timer _timer; readonly Dispatcher _window; readonly Action<string> _note; readonly string _folder;
    long _sent; int _waiting; volatile string _during = ""; TimeSpan _worked; bool _written, _stopped;
    /// <summary>What the window is doing now. The step at the start of a freeze is the one that is reported.</summary>
    public static string Step { get => _step; set => _step = value; }
    static volatile string _step = "";
    public long Longest { get; private set; }

    public Heartbeat(Dispatcher window, Action<string> note, string folder) { _window = window; _note = note; _folder = folder; _timer = new(_ => Beat(), null, 1000, 100); }

    void Beat()
    {
        if (Interlocked.CompareExchange(ref _waiting, 1, 0) != 0)
        {
            double late = Stopwatch.GetElapsedTime(Interlocked.Read(ref _sent)).TotalMilliseconds;
            if (late > 200 && _during.Length == 0) _during = Step.Length > 0 ? Step : "drawing the page";
            if (late > Write && !_written && !_stopped) { _written = true; try { File.WriteAllText(Path.Combine(_folder, FileName), $"{DateTime.UtcNow:yyyy-MM-dd HH:mm:ss} UTC, {Text((long)late)}"); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { /* a note is not worth an error */ } }
            return;
        }
        Interlocked.Exchange(ref _sent, Stopwatch.GetTimestamp()); _during = ""; _worked = Environment.CpuUsage.TotalTime; _written = false;
        _window.BeginInvoke(DispatcherPriority.Input, () =>
        {
            long ms = (long)Stopwatch.GetElapsedTime(Interlocked.Read(ref _sent)).TotalMilliseconds; if (ms > Asleep) ms = 0; if (ms > Longest) Longest = ms;
            if (ms >= Report && !_stopped) _note(Text(ms));
            Volatile.Write(ref _waiting, 0);
        });
    }
    /// <summary>Little processor time means that EvTrace waited for something, such as the disk. A lot means that it was calculating or drawing.</summary>
    string Text(long ms) => $"The window did not respond for {ms / 1000.0:0.0} s, during: {(_during.Length > 0 ? _during : "drawing the page")}. Processor time used: {(Environment.CpuUsage.TotalTime - _worked).TotalSeconds:0.0} s";

    /// <summary>The freeze that an earlier session wrote down, once.</summary>
    public static string LastFreeze(string folder)
    {
        string file = Path.Combine(folder, FileName);
        try { if (!File.Exists(file)) return ""; string s = File.ReadAllText(file); File.Delete(file); return s.Length is 0 or > 500 ? "" : "Earlier session, " + s; } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return ""; }
    }
    public void Dispose() { _stopped = true; _timer.Dispose(); }
}
