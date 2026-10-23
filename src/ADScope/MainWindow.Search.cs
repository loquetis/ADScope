using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using ADScope.Core.Export;
using ADScope.Core.Ldap;
using ADScope.Core.Models;
using ADScope.Models;
using Microsoft.Win32;

namespace ADScope;

public partial class MainWindow
{
    private void SearchBox_TextChanged(object sender, TextChangedEventArgs e) =>
        SearchWatermark.Visibility = string.IsNullOrEmpty(SearchBox.Text) ? Visibility.Visible : Visibility.Collapsed;

    private async void SearchBox_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
            await RunSearchAsync();
        else if (e.Key == Key.Escape)
            _workCts?.Cancel();
    }

    private async void Search_Click(object sender, RoutedEventArgs e) => await RunSearchAsync();

    private void Stop_Click(object sender, RoutedEventArgs e)
    {
        _workCts?.Cancel();
        CancelOuLoads();
    }

    private async Task RunSearchAsync()
    {
        var term = SearchBox.Text.Trim();
        var types = SelectedTypes(UsersCheck.IsChecked == true, ComputersCheck.IsChecked == true, GroupsCheck.IsChecked == true);
        if (types == ObjectTypeFlags.None)
        {
            SetStatus("Select at least one object type.");
            return;
        }

        if (term.Length < 2 && !SearchFilterBuilder.IsSpecificIdentifier(term))
        {
            SetStatus("Type at least 2 characters, or paste a GUID, SID, or distinguished name.");
            return;
        }

        await RunWorkAsync("Searching…", async token =>
        {
            var session = RequireSession();
            var filter = SearchFilterBuilder.QuickSearch(term, types);
            var result = await Task.Run(() => session.Search(filter, session.DefaultNamingContext, System.DirectoryServices.Protocols.SearchScope.Subtree, 1000, token), token);
            var rows = result.Items.Select(o => new ResultRow { Source = o }).ToList();
            ResultsGrid.ItemsSource = rows;
            var suffix = result.Canceled ? " Search canceled." : result.Truncated ? " Showing the first 1000. Narrow the search." : "";
            SearchCount.Text = rows.Count + (rows.Count == 1 ? " result" : " results") + suffix;
            SetStatus(rows.Count == 0 ? "No matches for \"" + term + "\"." : "Found " + rows.Count + "." + suffix);
        });
    }

    private static ObjectTypeFlags SelectedTypes(bool users, bool computers, bool groups)
    {
        var types = ObjectTypeFlags.None;
        if (users) types |= ObjectTypeFlags.User;
        if (computers) types |= ObjectTypeFlags.Computer;
        if (groups) types |= ObjectTypeFlags.Group;
        return types;
    }

    private async void ResultsGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (ResultsGrid.SelectedItem is ResultRow row)
            await OpenObjectAsync(row.DistinguishedName);
    }

    private async void ResultsGrid_MouseDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (ResultsGrid.SelectedItem is ResultRow row)
            await OpenObjectAsync(row.DistinguishedName);
    }

    private async void RecentList_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (RecentList.SelectedItem is not Core.Recent.RecentObject recent)
            return;
        RecentList.SelectedItem = null;
        await OpenObjectAsync(recent.DistinguishedName);
    }

    private void ExportSearch_Click(object sender, RoutedEventArgs e) =>
        ExportRows(ResultsGrid.ItemsSource as IEnumerable<ResultRow>, "ADScope search");

    private void ExportRows(IEnumerable<ResultRow>? rows, string title)
    {
        var list = rows?.Select(r => r.Source).ToList() ?? new List<DirectoryObject>();
        if (list.Count == 0)
        {
            SetStatus("There is nothing to export.");
            return;
        }

        var dialog = new SaveFileDialog
        {
            Filter = "CSV files (*.csv)|*.csv",
            FileName = "adscope.csv",
            Title = title
        };
        if (dialog.ShowDialog(this) != true)
            return;
        System.IO.File.WriteAllText(dialog.FileName, CsvExporter.ExportSearch(list));
        SetStatus("Exported " + list.Count + " rows.");
    }

    private ResultRow? CurrentRow() =>
        ResultsGrid.SelectedItem as ResultRow ?? OuGrid.SelectedItem as ResultRow ?? FindGrid.SelectedItem as ResultRow;

    private void CopyDn_Click(object sender, RoutedEventArgs e) => CopyValue(CurrentRow()?.DistinguishedName, "distinguished name");
    private void CopyUpn_Click(object sender, RoutedEventArgs e) => CopyValue(CurrentRow()?.Upn, "UPN");
    private void CopySid_Click(object sender, RoutedEventArgs e) => CopyValue(CurrentRow()?.Sid, "SID");
    private void CopySam_Click(object sender, RoutedEventArgs e) => CopyValue(CurrentRow()?.Account, "sAMAccountName");

    private void CopyValue(string? value, string label)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            SetStatus("That " + label + " is empty.");
            return;
        }

        Clipboard.SetText(value);
        SetStatus("Copied " + label + ".");
    }
}
