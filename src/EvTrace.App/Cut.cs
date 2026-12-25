using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;

namespace EvTrace.App;

/// <summary>A border with corners cut off at 45 degrees. WPF's own Border can only round them.</summary>
public sealed class Cut : Decorator
{
    static DependencyProperty Make<T>(string name, T start, FrameworkPropertyMetadataOptions o) => DependencyProperty.Register(name, typeof(T), typeof(Cut), new FrameworkPropertyMetadata(start, o));
    public static readonly DependencyProperty BackgroundProperty = Make<Brush?>(nameof(Background), null, FrameworkPropertyMetadataOptions.AffectsRender);
    public static readonly DependencyProperty BorderBrushProperty = Make<Brush?>(nameof(BorderBrush), null, FrameworkPropertyMetadataOptions.AffectsRender);
    public static readonly DependencyProperty EdgeProperty = Make(nameof(Edge), 1.0, FrameworkPropertyMetadataOptions.AffectsRender | FrameworkPropertyMetadataOptions.AffectsMeasure);
    public static readonly DependencyProperty PaddingProperty = Make(nameof(Padding), new Thickness(), FrameworkPropertyMetadataOptions.AffectsMeasure);
    public static readonly DependencyProperty CornersProperty = Make(nameof(Corners), new CornerRadius(0, 8, 0, 8), FrameworkPropertyMetadataOptions.AffectsRender);
    public Brush? Background { get => (Brush?)GetValue(BackgroundProperty); set => SetValue(BackgroundProperty, value); }
    public Brush? BorderBrush { get => (Brush?)GetValue(BorderBrushProperty); set => SetValue(BorderBrushProperty, value); }
    public double Edge { get => (double)GetValue(EdgeProperty); set => SetValue(EdgeProperty, value); }
    public Thickness Padding { get => (Thickness)GetValue(PaddingProperty); set => SetValue(PaddingProperty, value); }
    /// <summary>How much to cut from each corner: top left, top right, bottom right, bottom left.</summary>
    public CornerRadius Corners { get => (CornerRadius)GetValue(CornersProperty); set => SetValue(CornersProperty, value); }

    double Across => Padding.Left + Padding.Right + 2 * Edge;
    double Down => Padding.Top + Padding.Bottom + 2 * Edge;
    protected override Size MeasureOverride(Size room)
    {
        if (Child is null) return new(Across, Down); Child.Measure(new(Math.Max(0, room.Width - Across), Math.Max(0, room.Height - Down)));
        return new(Child.DesiredSize.Width + Across, Child.DesiredSize.Height + Down);
    }
    protected override Size ArrangeOverride(Size size) { Child?.Arrange(new(Padding.Left + Edge, Padding.Top + Edge, Math.Max(0, size.Width - Across), Math.Max(0, size.Height - Down))); return size; }
    protected override void OnRender(DrawingContext dc)
    {
        double h = Edge / 2, l = h, t = h, r = ActualWidth - h, b = ActualHeight - h; if (r <= l || b <= t) return;
        double most = Math.Min(r - l, b - t) / 2; double C(double v) => Math.Min(v, most); double a = C(Corners.TopLeft), c = C(Corners.TopRight), d = C(Corners.BottomRight), e = C(Corners.BottomLeft);
        var g = new StreamGeometry();
        using (var x = g.Open()) { x.BeginFigure(new(l + a, t), true, true); x.PolyLineTo([new(r - c, t), new(r, t + c), new(r, b - d), new(r - d, b), new(l + e, b), new(l, b - e), new(l, t + a)], true, false); }
        g.Freeze(); dc.DrawGeometry(Background, BorderBrush is null || Edge <= 0 ? null : new Pen(BorderBrush, Edge), g);
    }
}

/// <summary>True when the bound value has the name given as the parameter.</summary>
public sealed class Same : IValueConverter
{
    public static Same Instance { get; } = new();
    public object Convert(object? v, Type t, object p, CultureInfo c) => v?.ToString() == (string)p;
    public object ConvertBack(object v, Type t, object p, CultureInfo c) => Binding.DoNothing;
}
