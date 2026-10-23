using System.Windows;
using System.Windows.Controls;
using ADScope.Core.Accounts;
using ADScope.Core.Errors;
using ADScope.Core.Audit;
using ADScope.Core.Export;
using ADScope.Core.Ldap;
using ADScope.Core.Models;
using ADScope.Dialogs;
using ADScope.Models;
using Microsoft.Win32;

namespace ADScope;

public partial class MainWindow
{
    private CancellationTokenSource? _ouCancel;
    private int _ouBusy;
    private int _ouNodes;
    private int _ouTreeGeneration;
    private int _ouListGeneration;

    private void LoadOuRoot()
    {
        var generation = ++_ouTreeGeneration;
        _ouListGeneration++;
        CancelOuLoads();
        _ouNodes = 0;
        OuTree.Items.Clear();
        OuGrid.ItemsSource = null;
        if (_session == null)
        {
            OuPathText.Text = "Connect to browse organizational units.";
            SetOuMessage(null);
            return;
        }

        if (string.IsNullOrWhiteSpace(_session.DefaultNamingContext))
        {
            OuPathText.Text = "The domain controller did not return a naming context.";
            SetOuMessage("The OU browser has no base distinguished name. Reconnect so the domain naming context can be read.");
            return;
        }

        var root = CreateOuItem(_session.DomainDnsName, _session.DefaultNamingContext, depth: 0);
        OuTree.Items.Add(root);
        OuPathText.Text = _session.DefaultNamingContext;
        _ = LoadOuChildrenAsync(root, expandWhenDone: true, generation);
    }

    private async void OuTree_Expanded(object sender, RoutedEventArgs e)
    {
        if (e.OriginalSource is not TreeViewItem item || item.Tag is not OuTreeNode node)
            return;

        var decision = OuBrowser.Decide(new OuLoadRequest(node.ChildrenLoaded, node.LoadInFlight, node.Depth, _ouNodes));
        if (decision == OuLoadDecision.DepthCapped)
        {
            SetOuMessage("This branch is deeper than ADScope will load (" + OuBrowser.MaxDepth + " levels).");
            return;
        }

        if (decision == OuLoadDecision.NodeCapped)
        {
            SetOuMessage("The OU browser stopped after " + OuBrowser.MaxLoadedNodes + " containers. Search for a name if the one you need is not shown.");
            return;
        }

        if (decision == OuLoadDecision.Load)
            await LoadOuChildrenAsync(item, expandWhenDone: false, _ouTreeGeneration);
    }

    private async Task LoadOuChildrenAsync(TreeViewItem item, bool expandWhenDone, int generation)
    {
        if (item.Tag is not OuTreeNode node || _session == null)
            return;
        if (OuBrowser.Decide(new OuLoadRequest(node.ChildrenLoaded, node.LoadInFlight, node.Depth, _ouNodes)) != OuLoadDecision.Load)
            return;

        node.LoadInFlight = true;
        var session = _session;
        using var operation = StartOuOperation(out var userToken);
        BeginOuBusy("Loading organizational units…");
        try
        {
            var result = await Task.Run(() => session.ReadChildContainers(node.DistinguishedName, operation.Token), operation.Token);
            if (generation != _ouTreeGeneration)
                return;
            if (operation.Token.IsCancellationRequested)
                throw new OperationCanceledException(operation.Token);

            item.Items.Clear();
            var childDepth = node.Depth + 1;
            var added = 0;
            foreach (var child in result.Nodes)
            {
                if (_ouNodes >= OuBrowser.MaxLoadedNodes)
                {
                    item.Items.Add(Notice("Stopped at " + OuBrowser.MaxLoadedNodes + " containers."));
                    break;
                }

                item.Items.Add(CreateOuItem(child.Name, child.DistinguishedName, childDepth));
                _ouNodes++;
                added++;
            }

            if (result.Truncated)
                item.Items.Add(Notice("Showing the first " + OuBrowser.MaxNodesPerLevel + " containers in this level."));

            node.ChildrenLoaded = true;
            node.LoadInFlight = false;
            if (expandWhenDone)
                item.IsExpanded = true;

            if (added == 0 && node.Depth == 0 && !result.Truncated)
                SetOuMessage("No organizational units or containers were found under " + session.DomainDnsName + ".");
            else if (result.Truncated)
                SetOuMessage("Showing the first " + OuBrowser.MaxNodesPerLevel + " containers in this level.");
            else if (_ouBusy <= 1)
                SetOuMessage(null);
        }
        catch (OperationCanceledException)
        {
            if (generation != _ouTreeGeneration)
                return;
            node.LoadInFlight = false;
            node.ChildrenLoaded = false;
            ResetForRetry(item);
            SetOuMessage(userToken.IsCancellationRequested
                ? "OU load canceled. Expand the folder to try again."
                : DirectoryErrorFormatter.SlowController(session.DomainController));
        }
        catch (Exception ex)
        {
            if (generation != _ouTreeGeneration)
                return;
            node.LoadInFlight = false;
            node.ChildrenLoaded = false;
            ResetForRetry(item);
            SetOuMessage(ErrorText(ex));
        }
        finally
        {
            node.LoadInFlight = false;
            EndOuBusy();
        }
    }

    private async void OuTree_Selected(object sender, RoutedPropertyChangedEventArgs<object> e)
    {
        if (OuTree.SelectedItem is not TreeViewItem item || item.Tag is not OuTreeNode node || _session == null)
            return;

        OuPathText.Text = node.DistinguishedName;
        var generation = ++_ouListGeneration;
        var treeGeneration = _ouTreeGeneration;
        var session = _session;
        using var operation = StartOuOperation(out var userToken);
        BeginOuBusy("Loading objects in this container…");
        try
        {
            var result = await Task.Run(() => session.Search(
                SearchFilterBuilder.ObjectsInContainer(),
                node.DistinguishedName,
                System.DirectoryServices.Protocols.SearchScope.OneLevel,
                OuBrowser.MaxObjectsPerContainer,
                operation.Token), operation.Token);
            if (generation != _ouListGeneration || treeGeneration != _ouTreeGeneration)
                return;
            OuGrid.ItemsSource = result.Items.Select(o => new ResultRow { Source = o }).ToList();
            if (result.Truncated)
                SetOuMessage("Showing the first " + OuBrowser.MaxObjectsPerContainer + " objects in this container.");
            else if (_ouBusy <= 1)
                SetOuMessage(null);
        }
        catch (OperationCanceledException)
        {
            if (generation != _ouListGeneration)
                return;
            SetOuMessage(userToken.IsCancellationRequested
                ? "Object list canceled."
                : DirectoryErrorFormatter.SlowController(session.DomainController));
        }
        catch (Exception ex)
        {
            if (generation != _ouListGeneration)
                return;
            OuGrid.ItemsSource = null;
            SetOuMessage(ErrorText(ex));
        }
        finally
        {
            EndOuBusy();
        }
    }

    private void OuCancel_Click(object sender, RoutedEventArgs e) => CancelOuLoads();

    private void CancelOuLoads()
    {
        var current = _ouCancel;
        _ouCancel = new CancellationTokenSource();
        current?.Cancel();
    }

    private CancellationTokenSource StartOuOperation(out CancellationToken userToken)
    {
        _ouCancel ??= new CancellationTokenSource();
        userToken = _ouCancel.Token;
        var linked = CancellationTokenSource.CreateLinkedTokenSource(userToken);
        linked.CancelAfter(TimeSpan.FromSeconds(OuBrowser.ClientTimeoutSeconds));
        return linked;
    }

    private void BeginOuBusy(string message)
    {
        _ouBusy++;
        OuStatusText.Text = message;
        OuStatusText.Visibility = Visibility.Visible;
        OuCancelButton.Visibility = Visibility.Visible;
    }

    private void EndOuBusy()
    {
        _ouBusy = Math.Max(0, _ouBusy - 1);
        if (_ouBusy > 0)
            return;
        OuCancelButton.Visibility = Visibility.Collapsed;
        if (OuStatusText.Text.StartsWith("Loading", StringComparison.Ordinal))
        {
            OuStatusText.Text = "";
            OuStatusText.Visibility = Visibility.Collapsed;
        }
    }

    private void SetOuMessage(string? message)
    {
        if (string.IsNullOrWhiteSpace(message))
        {
            if (_ouBusy == 0)
            {
                OuStatusText.Text = "";
                OuStatusText.Visibility = Visibility.Collapsed;
            }

            return;
        }

        OuStatusText.Text = message;
        OuStatusText.Visibility = Visibility.Visible;
    }

    private static TreeViewItem CreateOuItem(string header, string distinguishedName, int depth)
    {
        var item = new TreeViewItem
        {
            Header = header,
            Tag = new OuTreeNode { DistinguishedName = distinguishedName, Depth = depth }
        };
        if (depth < OuBrowser.MaxDepth)
            item.Items.Add(Placeholder());
        return item;
    }

    private static void ResetForRetry(TreeViewItem item)
    {
        item.Items.Clear();
        if (item.Tag is OuTreeNode node && node.Depth < OuBrowser.MaxDepth)
            item.Items.Add(Placeholder());
        item.IsExpanded = false;
    }

    private static TreeViewItem Notice(string text) => new() { Header = text, Tag = "notice" };

    private async void OuGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (OuGrid.SelectedItem is ResultRow row)
            await OpenObjectAsync(row.DistinguishedName);
    }

    private static TreeViewItem Placeholder() => new() { Header = "Loading…", Tag = "placeholder" };

    private async void Investigate_Click(object sender, RoutedEventArgs e)
    {
        if (!int.TryParse(DaysBox.Text.Trim(), out var days))
            days = 90;
        var users = FindUsers.IsChecked == true;
        var computers = FindComputers.IsChecked == true;
        await RunWorkAsync("Searching the directory…", async token =>
        {
            var session = RequireSession();
            string filter;
            if (FindLocked.IsChecked == true)
            {
                filter = SearchFilterBuilder.LockedUsers();
            }
            else if (FindDisabled.IsChecked == true)
            {
                var types = SelectedTypes(users, computers, false);
                filter = SearchFilterBuilder.Disabled(types == ObjectTypeFlags.None ? ObjectTypeFlags.User : types);
            }
            else if (FindExpiring.IsChecked == true)
            {
                if (session.MaxPasswordAge is not { } age || age <= TimeSpan.Zero)
                    throw new DirectoryRequestException("This domain does not expire passwords (maxPwdAge is 0), so there is nothing to list.");
                filter = SearchFilterBuilder.PasswordsExpiring(age, Math.Clamp(days, 0, 3650), DateTimeOffset.UtcNow, IncludeExpiredPasswords.IsChecked == true);
            }
            else
            {
                var types = SelectedTypes(users, computers, false);
                if (types == ObjectTypeFlags.None)
                    throw new DirectoryRequestException("Select users, computers, or both.");
                var cutoff = StaleAccountEvaluator.CutoffFileTimeUtc(DateTimeOffset.UtcNow, Math.Clamp(days, 1, 36500));
                filter = SearchFilterBuilder.Stale(types, cutoff, IncludeNever.IsChecked == true);
            }

            var result = await Task.Run(() => session.Search(filter, session.DefaultNamingContext, System.DirectoryServices.Protocols.SearchScope.Subtree, 2000, token), token);
            var rows = result.Items.Select(o => new ResultRow { Source = o }).ToList();
            FindGrid.ItemsSource = rows;
            var suffix = result.Truncated ? " Showing the first 2000." : "";
            FindCount.Text = rows.Count + suffix;
            SetStatus(rows.Count + " accounts." + suffix);
        });
    }

    private async void FindGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (FindGrid.SelectedItem is ResultRow row)
            await OpenObjectAsync(row.DistinguishedName);
    }

    private async void UnlockShown_Click(object sender, RoutedEventArgs e)
    {
        var rows = (FindGrid.ItemsSource as IEnumerable<ResultRow> ?? Array.Empty<ResultRow>())
            .Where(r => r.Source.Kind == DirectoryObjectKind.User && r.Source.Locked)
            .ToList();
        if (rows.Count == 0)
        {
            MessageWindow.ShowAlert(this, "Nothing to unlock", "None of the shown rows are locked user accounts. Run the Locked search first. Accounts that are only disabled are not locked.");
            return;
        }

        if (!MessageWindow.ShowConfirm(this, "Bulk unlock", "Unlock " + rows.Count + " locked user account(s)?", "Unlock"))
            return;

        var ok = 0;
        var failed = 0;
        await RunWorkAsync("Unlocking accounts…", async token =>
        {
            foreach (var row in rows)
            {
                token.ThrowIfCancellationRequested();
                try
                {
                    await Task.Run(() => RequireSession().Unlock(row.DistinguishedName), token);
                    Record("Unlock account", row.DistinguishedName, AuditOutcome.Success, "Bulk unlock");
                    ok++;
                }
                catch (Exception ex)
                {
                    Record("Unlock account", row.DistinguishedName, AuditOutcome.Failed, ErrorText(ex));
                    failed++;
                }
            }

            SetStatus("Unlocked " + ok + ". Failed " + failed + ". See the session log.");
            MessageWindow.ShowAlert(this, "Bulk unlock", "Unlocked " + ok + " account(s). " + failed + " failed. Failures are in the session log and usually mean this account lacks the unlock right on that OU. Run the search again to refresh the list.");
        });
    }

    private void ExportAudit_Click(object sender, RoutedEventArgs e)
    {
        if (_audit.Entries.Count == 0)
        {
            SetStatus("The session log is empty.");
            return;
        }

        var dialog = new SaveFileDialog
        {
            Filter = "CSV files (*.csv)|*.csv",
            FileName = "adscope-session-log.csv"
        };
        if (dialog.ShowDialog(this) != true)
            return;
        System.IO.File.WriteAllText(dialog.FileName, CsvExporter.ExportAudit(_audit.Entries));
        SetStatus("Exported the session log.");
    }

    private sealed class OuTreeNode
    {
        public required string DistinguishedName { get; init; }
        public int Depth { get; init; }
        public bool ChildrenLoaded { get; set; }
        public bool LoadInFlight { get; set; }
    }
}
