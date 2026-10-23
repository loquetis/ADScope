using System.Windows;
using System.Windows.Input;
using ADScope.Core.Models;

namespace ADScope.Dialogs;

public partial class PickerWindow : Window
{
    private readonly Func<string, IReadOnlyList<DirectoryObject>> _search;

    public PickerWindow(string prompt, Func<string, IReadOnlyList<DirectoryObject>> search)
    {
        InitializeComponent();
        PromptText.Text = prompt;
        _search = search;
    }

    public DirectoryObject? Selected { get; private set; }

    private void Search_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var hits = _search(QueryBox.Text.Trim());
            Results.ItemsSource = hits.Select(h => new Row(h)).ToList();
        }
        catch (Exception ex)
        {
            MessageWindow.ShowAlert(this, "Search failed", ex.Message);
        }
    }

    private void QueryBox_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
            Search_Click(sender, e);
    }

    private void Select_Click(object sender, RoutedEventArgs e)
    {
        if (Results.SelectedItem is not Row row)
            return;
        Selected = row.Source;
        DialogResult = true;
    }

    private sealed class Row
    {
        public Row(DirectoryObject source) => Source = source;
        public DirectoryObject Source { get; }
        public override string ToString() => $"{Source.KindLabel}  {Source.Name}  {Source.SamAccountName}  {Source.ParentDn}";
    }
}
