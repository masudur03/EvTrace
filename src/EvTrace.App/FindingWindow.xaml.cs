using System.Windows;
using System.Windows.Controls;
using EvTrace.Core;

namespace EvTrace.App;

/// <summary>Records the handler's judgement about one or more events.</summary>
public partial class FindingWindow : Window
{
    readonly Finding? _edit;
    public long TargetId { get; private set; }
    public string FindingTitle => TitleBox.Text;
    public string FindingNote => NoteBox.Text;
    public FindingStatus Status => Confirmed.IsChecked == true ? FindingStatus.Confirmed : RuledOut.IsChecked == true ? FindingStatus.RuledOut : FindingStatus.Suspected;
    public bool Remove { get; private set; }

    /// <param name="edit">The finding to change, or null when adding events.</param>
    public FindingWindow(Finding? edit, int events, string suggestion, IReadOnlyList<Finding> existing, string note = "")
    {
        InitializeComponent(); App.DarkTitle(this); ScreenFit.Attach(this); _edit = edit;
        Heading.Text = edit is not null ? "Edit finding" : events == 1 ? "Add event to findings" : $"Add {events:N0} events to findings";
        DeleteButton.Visibility = edit is null ? Visibility.Collapsed : Visibility.Visible;
        TargetPanel.Visibility = edit is null && existing.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        TargetBox.ItemsSource = new List<Finding> { new() { Title = "A new finding" } }.Concat(existing).ToList(); TargetBox.SelectedIndex = 0;
        if (edit is not null) Fill(edit); else NoteBox.Text = note.Replace("\n", "\r\n"); if (edit is null) TitleBox.Text = suggestion.Length > 300 ? suggestion[..300] : suggestion;
        Loaded += (_, _) => { TitleBox.Focus(); TitleBox.SelectAll(); };
    }
    void Fill(Finding f) { TargetId = f.Id; TitleBox.Text = f.Title; NoteBox.Text = f.Note; (f.Status switch { FindingStatus.Confirmed => Confirmed, FindingStatus.RuledOut => RuledOut, _ => Suspected }).IsChecked = true; }
    void Target_Changed(object s, SelectionChangedEventArgs e) { if (_edit is null && TargetBox.SelectedItem is Finding { Id: > 0 } f) Fill(f); else if (_edit is null) TargetId = 0; }
    void Save_Click(object s, RoutedEventArgs e) { if (string.IsNullOrWhiteSpace(TitleBox.Text)) { TitleBox.Focus(); return; } DialogResult = true; }
    void Delete_Click(object s, RoutedEventArgs e) { if (MessageBox.Show(this, "Remove this finding? The events stay in the evidence.", "EvTrace", MessageBoxButton.OKCancel, MessageBoxImage.Question) != MessageBoxResult.OK) return; Remove = true; DialogResult = true; }
}
