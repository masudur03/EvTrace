using System.Runtime.CompilerServices;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Automation.Peers;
using System.Windows.Controls;

namespace EvTrace.App;

/// <summary>
/// A table that stays quick when another program listens to the window, as text input tools, password managers and screen readers do.
/// WPF's own table describes every row to them, also the ones that are not on screen, and reports each changed cell on its own while the window waits.
/// With a few hundred events, one search could freeze the window for many seconds. This one describes each row on screen as a single line.
/// </summary>
public sealed class QuickTable : DataGrid
{
    /// <summary>For tests: describe the table as WPF does.</summary>
    public static bool Original;
    readonly ConditionalWeakTable<DataGridRow, Line> _lines = [];

    public QuickTable() => SetResourceReference(StyleProperty, typeof(DataGrid));
    protected override AutomationPeer OnCreateAutomationPeer() => Original ? base.OnCreateAutomationPeer() : new Peer(this);

    sealed class Peer(QuickTable table) : FrameworkElementAutomationPeer(table)
    {
        protected override AutomationControlType GetAutomationControlTypeCore() => AutomationControlType.List;
        protected override string GetClassNameCore() => nameof(QuickTable);
        protected override List<AutomationPeer> GetChildrenCore()
        {
            var lines = new List<AutomationPeer>(); int next = 0;
            // Rows are made in order, and only for the part of the list that is on screen.
            for (var at = table.ItemContainerGenerator; next < table.Items.Count; next++)
                if (at.ContainerFromIndex(next) is DataGridRow { IsVisible: true } row) lines.Add(table._lines.GetValue(row, r => new Line(r, table))); else if (lines.Count > 0) break;
            return lines;
        }
    }

    sealed class Line(DataGridRow row, QuickTable table) : FrameworkElementAutomationPeer(row)
    {
        protected override AutomationControlType GetAutomationControlTypeCore() => AutomationControlType.ListItem;
        protected override string GetClassNameCore() => nameof(DataGridRow);
        protected override string GetNameCore() => string.Join(", ", table.Columns.Where(c => c.Visibility == Visibility.Visible).OrderBy(c => c.DisplayIndex).Select(c => (c.GetCellContent(row) as TextBlock)?.Text).Where(t => !string.IsNullOrEmpty(t)));
        protected override List<AutomationPeer>? GetChildrenCore() => null;
    }
}
