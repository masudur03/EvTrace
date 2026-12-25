using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Threading;

namespace EvTrace.App;

/// <summary>
/// Keeps a window inside the screen that it is on. It asks Windows for the free area of that very screen, in real pixels, each time.
/// WPF's own SystemParameters.WorkArea describes only the main screen, and can use a scale from before it was changed.
/// </summary>
public sealed class ScreenFit
{
    [StructLayout(LayoutKind.Sequential)] public struct Box { public int Left, Top, Right, Bottom; public readonly int Width => Right - Left; public readonly int Height => Bottom - Top; }
    [StructLayout(LayoutKind.Sequential)] struct MonitorInfo { public int Size; public Box All, Work; public int Flags; }
    [DllImport("user32.dll")] static extern nint MonitorFromWindow(nint window, int flags);
    [DllImport("user32.dll", EntryPoint = "GetMonitorInfoW")] static extern bool GetMonitorInfo(nint monitor, ref MonitorInfo info);
    [DllImport("user32.dll")] static extern bool GetWindowRect(nint window, out Box box);
    [DllImport("user32.dll")] static extern bool SetWindowPos(nint window, nint after, int x, int y, int width, int height, uint flags);

    const int DisplayChange = 0x7E, SettingChange = 0x1A, MoveEnd = 0x232, DpiChanged = 0x2E0;
    readonly Window _window; readonly double _minWidth, _minHeight; readonly bool _grows; readonly Size _roomy; bool _first = true, _waiting; nint _monitor;

    /// <param name="roomy">On a screen with less room than this, the window starts maximized. Leave it out for small windows.</param>
    public static ScreenFit Attach(Window window, Size roomy = default) => new(window, roomy);

    ScreenFit(Window window, Size roomy)
    {
        _window = window; _roomy = roomy; _grows = window.SizeToContent != SizeToContent.Manual;
        _minWidth = _grows ? window.Width : window.MinWidth; _minHeight = window.MinHeight;
        window.SourceInitialized += (_, _) => { (PresentationSource.FromVisual(window) as HwndSource)?.AddHook(Hook); Fit(); };
        window.ContentRendered += (_, _) => Fit();
    }

    nint Hook(nint window, int message, nint w, nint l, ref bool handled)
    {
        // Moving a window partly off its own screen is the user's choice. Moving it to another screen is a new fit.
        if (message is DisplayChange or SettingChange or DpiChanged || message == MoveEnd && MonitorFromWindow(window, 2) != _monitor) Later();
        return 0;
    }
    void Later() { if (_waiting) return; _waiting = true; _window.Dispatcher.BeginInvoke(() => { _waiting = false; Fit(); }, DispatcherPriority.Background); }

    /// <summary>Where a window should go: no larger than the free area, and all of it inside.</summary>
    public static Box Place(Box window, Box area)
    {
        int w = Math.Min(window.Width, area.Width), h = Math.Min(window.Height, area.Height);
        int x = Math.Clamp(window.Left, area.Left, area.Right - w), y = Math.Clamp(window.Top, area.Top, area.Bottom - h);
        return new() { Left = x, Top = y, Right = x + w, Bottom = y + h };
    }

    /// <summary>How much to shrink the contents so that the smallest usable window still fits. Never larger than 1, never unreadable.</summary>
    public static double Shrink(double room, double roomHigh, double needs, double needsHigh) => Math.Clamp(Math.Min(needs > 0 ? room / needs : 1, needsHigh > 0 ? roomHigh / needsHigh : 1), 0.5, 1);

    void Fit()
    {
        if (PresentationSource.FromVisual(_window) is not HwndSource { CompositionTarget: { } target } source || _window.WindowState == WindowState.Minimized) return;
        var info = new MonitorInfo { Size = Marshal.SizeOf<MonitorInfo>() }; _monitor = MonitorFromWindow(source.Handle, 2);
        if (!GetMonitorInfo(_monitor, ref info) || info.Work.Width <= 0 || info.Work.Height <= 0) return;
        double scale = target.TransformToDevice.M11; if (scale <= 0) scale = 1; double wide = info.Work.Width / scale, high = info.Work.Height / scale;

        double shrink = Shrink(wide, high, _minWidth, _grows ? _window.ActualHeight / Current : _minHeight);
        if (Math.Abs(shrink - Current) > 0.005 && _window.Content is FrameworkElement content) { content.LayoutTransform = shrink < 1 ? new ScaleTransform(shrink, shrink) : Transform.Identity; if (_grows) _window.Width = _minWidth * shrink; }
        if (!_grows) { _window.MinWidth = Math.Min(_minWidth, wide); _window.MinHeight = Math.Min(_minHeight, high); }

        if (_first && (wide < _roomy.Width || high < _roomy.Height)) _window.WindowState = WindowState.Maximized;
        _first = false;
        if (_window.WindowState != WindowState.Normal || !GetWindowRect(source.Handle, out var now)) return;
        var to = Place(now, info.Work);
        if (to.Left != now.Left || to.Top != now.Top || to.Right != now.Right || to.Bottom != now.Bottom) SetWindowPos(source.Handle, 0, to.Left, to.Top, to.Width, to.Height, 0x4 | 0x10);
    }
    double Current => (_window.Content as FrameworkElement)?.LayoutTransform is ScaleTransform s ? s.ScaleX : 1;
}
