using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Windows;
using System.Windows.Controls;
using ADScope.Core.Accounts;
using ADScope.Core.Audit;
using ADScope.Core.Models;
using ADScope.Dialogs;
using ADScope.Directory;
using ADScope.Models;

namespace ADScope;

public partial class MainWindow
{
    private int _detailGeneration;

    private async Task OpenObjectAsync(string distinguishedName)
    {
        if (string.IsNullOrWhiteSpace(distinguishedName) || !distinguishedName.Contains('='))
            return;
        var generation = ++_detailGeneration;
        try
        {
            SetStatus("Reading " + distinguishedName + "…");
            var session = RequireSession();
            var obj = await Task.Run(() => session.Read(distinguishedName, CancellationToken.None));
            if (generation != _detailGeneration)
                return;
            ShowDetail(obj);
            TouchRecent(obj);
            SetStatus("Opened " + obj.Name + ".");
        }
        catch (Exception ex)
        {
            if (generation == _detailGeneration)
            {
                SetStatus(ErrorText(ex));
                MessageWindow.ShowAlert(this, "Couldn't read the object", ErrorText(ex));
            }
        }
    }

    private void ShowDetail(DirectoryObject obj)
    {
        _selected = obj;
        _lapsRevealed = false;
        DetailEmpty.Visibility = Visibility.Collapsed;
        DetailKind.Text = obj.KindLabel.ToUpperInvariant();
        DetailTitle.Text = obj.Name;
        FieldList.ItemsSource = FieldBuilder.For(obj, DateTimeOffset.Now);
        ActionPanel.Visibility = Visibility.Visible;

        var user = obj.Kind == DirectoryObjectKind.User;
        var computer = obj.Kind == DirectoryObjectKind.Computer;
        var group = obj.Kind == DirectoryObjectKind.Group;
        ResetPasswordButton.Visibility = user ? Visibility.Visible : Visibility.Collapsed;
        UnlockButton.Visibility = user ? Visibility.Visible : Visibility.Collapsed;
        UnlockButton.IsEnabled = obj.Locked;
        DisableButton.Visibility = (user || computer) && obj.Enabled ? Visibility.Visible : Visibility.Collapsed;
        EnableButton.Visibility = (user || computer) && !obj.Enabled ? Visibility.Visible : Visibility.Collapsed;
        ForceChangeButton.Visibility = user ? Visibility.Visible : Visibility.Collapsed;
        AddToGroupButton.Visibility = user || computer ? Visibility.Visible : Visibility.Collapsed;
        RemoveFromGroupButton.Visibility = user || computer ? Visibility.Visible : Visibility.Collapsed;
        AddMemberButton.Visibility = group ? Visibility.Visible : Visibility.Collapsed;
        RemoveMemberButton.Visibility = group ? Visibility.Visible : Visibility.Collapsed;
        ResetComputerButton.Visibility = computer ? Visibility.Visible : Visibility.Collapsed;
        RdpButton.Visibility = computer ? Visibility.Visible : Visibility.Collapsed;
        PingButton.Visibility = computer ? Visibility.Visible : Visibility.Collapsed;
        ShareButton.Visibility = computer ? Visibility.Visible : Visibility.Collapsed;
        EffectiveButton.Visibility = user || computer ? Visibility.Visible : Visibility.Collapsed;
        AclButton.Visibility = Visibility.Visible;
        AducButton.Visibility = Visibility.Visible;

        MemberHeading.Visibility = Visibility.Visible;
        MemberHeading.Text = group ? "Members" : "Member of";
        NestedButton.Visibility = Visibility.Visible;
        NestedButton.Content = group ? "Replace with all nested members" : "Replace with nested groups";
        MemberTree.Visibility = Visibility.Visible;
        FillTree(group ? obj.Members : obj.MemberOf.Where(m => m.DistinguishedName.Contains('=')).ToList(), group);

        LapsPanel.Visibility = computer ? Visibility.Visible : Visibility.Collapsed;
        if (computer)
        {
            if (obj.Laps == null)
            {
                LapsMeta.Text = "No LAPS password was returned. LAPS may be unset, or this account cannot read msLAPS-Password / ms-Mcs-AdmPwd.";
                LapsValue.Text = "—";
                LapsToggle.IsEnabled = false;
                LapsToggle.Content = "Show";
            }
            else
            {
                LapsMeta.Text = obj.Laps.Source + " · account " + obj.Laps.Account +
                    (obj.Laps.UpdatedUtc is DateTimeOffset when ? " · updated " + when.ToLocalTime().ToString("yyyy-MM-dd HH:mm") : "");
                LapsValue.Text = "••••••••";
                LapsToggle.IsEnabled = true;
                LapsToggle.Content = "Show";
            }
        }

        BitLockerPanel.Visibility = computer ? Visibility.Visible : Visibility.Collapsed;
        BitLockerStatus.Text = "";
        BitLockerKeys.Children.Clear();
        EffectiveHeading.Visibility = Visibility.Collapsed;
        EffectiveNote.Visibility = Visibility.Collapsed;
        EffectiveList.Visibility = Visibility.Collapsed;
        EffectiveList.ItemsSource = null;
        AclHeading.Visibility = Visibility.Collapsed;
        AclOwner.Visibility = Visibility.Collapsed;
        AclList.Visibility = Visibility.Collapsed;
        AclList.ItemsSource = null;
    }

    private void FillTree(IReadOnlyList<GroupRef> nodes, bool childrenAreMembers)
    {
        MemberTree.Items.Clear();
        foreach (var node in nodes)
        {
            var item = new TreeViewItem
            {
                Header = node.Name,
                Tag = node,
                ToolTip = node.DistinguishedName
            };
            if (node.DistinguishedName.Contains('='))
            {
                item.Items.Add(new TreeViewItem { Header = "Loading…", Tag = "placeholder" });
                item.Expanded += async (_, _) => await ExpandMemberAsync(item, childrenAreMembers);
            }

            item.MouseDoubleClick += async (_, args) =>
            {
                args.Handled = true;
                if (item.Tag is GroupRef group && group.DistinguishedName.Contains('='))
                    await OpenObjectAsync(group.DistinguishedName);
            };
            MemberTree.Items.Add(item);
        }
    }

    private async Task ExpandMemberAsync(TreeViewItem item, bool childrenAreMembers)
    {
        if (item.Tag is not GroupRef group || item.Items.Count != 1 || item.Items[0] is not TreeViewItem placeholder || placeholder.Tag as string != "placeholder")
            return;
        try
        {
            var session = RequireSession();
            var children = await Task.Run(() => session.ReadLinked(group.DistinguishedName, childrenAreMembers ? "member" : "memberOf", CancellationToken.None));
            item.Items.Clear();
            foreach (var child in children.Take(200))
            {
                var childItem = new TreeViewItem { Header = child.Name, Tag = child, ToolTip = child.DistinguishedName };
                if (child.DistinguishedName.Contains('='))
                    childItem.Items.Add(new TreeViewItem { Header = "Loading…", Tag = "placeholder" });
                childItem.Expanded += async (_, _) => await ExpandMemberAsync(childItem, childrenAreMembers);
                item.Items.Add(childItem);
            }
        }
        catch (Exception ex)
        {
            item.Items.Clear();
            item.Items.Add(new TreeViewItem { Header = ex.Message });
        }
    }

    private async void Nested_Click(object sender, RoutedEventArgs e)
    {
        if (_selected == null || _session == null)
            return;
        var target = _selected;
        await RunWorkAsync("Loading nested membership…", async token =>
        {
            IReadOnlyList<GroupRef> nodes;
            if (target.Kind == DirectoryObjectKind.Group)
            {
                var result = await Task.Run(() => _session!.Search(SearchFilterBuilderSafe(target.DistinguishedName), _session.DefaultNamingContext, System.DirectoryServices.Protocols.SearchScope.Subtree, 2000, token), token);
                nodes = result.Items.Select(o => new GroupRef(o.DistinguishedName, o.Name, o.Kind)).ToList();
            }
            else
            {
                nodes = await Task.Run(() => _session!.ReadNestedGroups(target.DistinguishedName, token), token);
            }

            FillTree(nodes, target.Kind == DirectoryObjectKind.Group);
            SetStatus(nodes.Count + " nested objects.");
        });
    }

    private static string SearchFilterBuilderSafe(string groupDn) =>
        Core.Ldap.SearchFilterBuilder.NestedMembersOf(groupDn);

    private async void ResetPassword_Click(object sender, RoutedEventArgs e)
    {
        if (_selected == null)
            return;
        var dialog = new ResetPasswordWindow(_selected.Name) { Owner = this };
        if (dialog.ShowDialog() != true || string.IsNullOrEmpty(dialog.Password))
            return;
        var password = dialog.Password;
        var mustChange = dialog.MustChange;
        var dn = _selected.DistinguishedName;
        try
        {
            await Task.Run(() => RequireSession().ResetPassword(dn, password, mustChange));
            try { Clipboard.SetText(password); } catch { /* clipboard can be busy */ }
            Record("Reset password", dn, AuditOutcome.Success, AccountMutations.ResetPasswordDetail(mustChange), password);
            SetStatus("Password reset. It is on the clipboard and was not written to the session log.");
            password = "";
            await OpenObjectAsync(dn);
        }
        catch (Exception ex)
        {
            Record("Reset password", dn, AuditOutcome.Failed, ErrorText(ex), password);
            MessageWindow.ShowAlert(this, "Password reset failed", ErrorText(ex));
        }
    }

    private async void Unlock_Click(object sender, RoutedEventArgs e)
    {
        if (_selected == null)
            return;
        if (!MessageWindow.ShowConfirm(this, "Unlock account", "Unlock " + _selected.Name + "?", "Unlock"))
            return;
        await Mutate("Unlock account", _selected.DistinguishedName, session => session.Unlock(_selected.DistinguishedName), "Unlocked " + _selected.Name + ".");
    }

    private async void Disable_Click(object sender, RoutedEventArgs e)
    {
        if (_selected == null)
            return;
        if (!MessageWindow.ShowConfirm(this, "Disable account", "Disable " + _selected.Name + "? They will not be able to sign in until the account is enabled.", "Disable"))
            return;
        await SetEnabledAsync(false);
    }

    private async void Enable_Click(object sender, RoutedEventArgs e)
    {
        if (_selected == null)
            return;
        if (!MessageWindow.ShowConfirm(this, "Enable account", "Enable " + _selected.Name + "?", "Enable"))
            return;
        await SetEnabledAsync(true);
    }

    private async Task SetEnabledAsync(bool enabled)
    {
        var obj = _selected!;
        await Mutate(enabled ? "Enable account" : "Disable account", obj.DistinguishedName,
            session => session.SetEnabled(obj.DistinguishedName, obj.Kind, obj.UserAccountControl, enabled),
            (enabled ? "Enabled " : "Disabled ") + obj.Name + ".");
    }

    private async void ForceChange_Click(object sender, RoutedEventArgs e)
    {
        if (_selected == null)
            return;
        if (!MessageWindow.ShowConfirm(this, "Force password change", "Require " + _selected.Name + " to change their password at next logon?", "Require change"))
            return;
        await Mutate("Force password change", _selected.DistinguishedName, session => session.ForcePasswordChange(_selected.DistinguishedName), "Password change will be required at next logon.");
    }

    private async void AddToGroup_Click(object sender, RoutedEventArgs e)
    {
        if (_selected == null)
            return;
        var member = _selected;
        var picker = new PickerWindow("Search for the group to add " + member.Name + " to.", term => SearchObjects(term, ObjectTypeFlags.Group))
        {
            Owner = this
        };
        if (picker.ShowDialog() != true || picker.Selected == null)
            return;
        var group = picker.Selected;
        if (!MessageWindow.ShowConfirm(this, "Add to group", "Add " + member.Name + " to " + group.Name + "?", "Add"))
            return;
        await Mutate("Add group member", member.DistinguishedName + " -> " + group.DistinguishedName,
            session => session.AddMember(group.DistinguishedName, member.DistinguishedName),
            "Added to " + group.Name + ".");
    }

    private async void RemoveFromGroup_Click(object sender, RoutedEventArgs e)
    {
        if (_selected == null)
            return;
        var groups = _selected.MemberOf.Where(g => g.DistinguishedName.Contains('=')).ToList();
        var picked = SelectMany(this, "Remove from groups", "Select the groups to remove " + _selected.Name + " from.", groups);
        if (picked == null || picked.Count == 0)
            return;
        if (!MessageWindow.ShowConfirm(this, "Remove from groups", "Remove " + _selected.Name + " from " + picked.Count + " group(s)?", "Remove"))
            return;
        var memberDn = _selected.DistinguishedName;
        foreach (var group in picked)
        {
            await Mutate("Remove group member", memberDn + " -> " + group.DistinguishedName,
                session => session.RemoveMember(group.DistinguishedName, memberDn),
                "Removed from " + group.Name + ".");
        }
    }

    private async void AddMember_Click(object sender, RoutedEventArgs e)
    {
        if (_selected == null)
            return;
        var group = _selected;
        var picker = new PickerWindow("Search for a user, computer, or group to add to " + group.Name + ".", term => SearchObjects(term, ObjectTypeFlags.All))
        {
            Owner = this
        };
        if (picker.ShowDialog() != true || picker.Selected == null)
            return;
        var member = picker.Selected;
        if (!MessageWindow.ShowConfirm(this, "Add member", "Add " + member.Name + " to " + group.Name + "?", "Add"))
            return;
        await Mutate("Add group member", member.DistinguishedName + " -> " + group.DistinguishedName,
            session => session.AddMember(group.DistinguishedName, member.DistinguishedName),
            "Added " + member.Name + ".");
    }

    private async void RemoveMember_Click(object sender, RoutedEventArgs e)
    {
        if (_selected == null)
            return;
        var picked = SelectMany(this, "Remove members", "Select members to remove from " + _selected.Name + ".", _selected.Members);
        if (picked == null || picked.Count == 0)
            return;
        if (!MessageWindow.ShowConfirm(this, "Remove members", "Remove " + picked.Count + " member(s) from " + _selected.Name + "?", "Remove"))
            return;
        var groupDn = _selected.DistinguishedName;
        foreach (var member in picked)
        {
            await Mutate("Remove group member", member.DistinguishedName + " -> " + groupDn,
                session => session.RemoveMember(groupDn, member.DistinguishedName),
                "Removed " + member.Name + ".");
        }
    }

    private async void ResetComputer_Click(object sender, RoutedEventArgs e)
    {
        if (_selected == null)
            return;
        var name = _selected.SamAccountName ?? _selected.Name;
        if (!MessageWindow.ShowConfirm(this, "Reset computer account",
                "Reset the computer account " + name + "? This breaks the secure channel. The computer must rejoin the domain or repair the trust before it can sign in again. The new machine password is not shown or logged.",
                "Reset account"))
            return;
        var dn = _selected.DistinguishedName;
        await Mutate("Reset computer account", dn,
            session => session.ResetComputerAccount(dn, name),
            "Computer account reset. " + AccountMutations.ResetComputerDetail());
    }

    private void Rdp_Click(object sender, RoutedEventArgs e)
    {
        var host = HostOf(_selected);
        if (host == null)
            return;
        Process.Start(new ProcessStartInfo("mstsc.exe", "/v:" + host) { UseShellExecute = true });
        Record("Start Remote Desktop", host, AuditOutcome.Success);
        SetStatus("Started Remote Desktop to " + host + ".");
    }

    private async void Ping_Click(object sender, RoutedEventArgs e)
    {
        var host = HostOf(_selected);
        if (host == null)
            return;
        SetStatus("Pinging " + host + "…");
        try
        {
            using var ping = new Ping();
            var reply = await ping.SendPingAsync(host, 3000);
            var text = reply.Status == IPStatus.Success
                ? $"Reply from {reply.Address} in {reply.RoundtripTime} ms."
                : "No reply from " + host + " (" + reply.Status + ").";
            SetStatus(text);
            MessageWindow.ShowAlert(this, "Ping " + host, text);
        }
        catch (Exception ex)
        {
            SetStatus(ex.Message);
            MessageWindow.ShowAlert(this, "Ping failed", ex.Message);
        }
    }

    private void Share_Click(object sender, RoutedEventArgs e)
    {
        var host = HostOf(_selected);
        if (host == null)
            return;
        Process.Start(new ProcessStartInfo("explorer.exe", @"\\" + host + @"\c$") { UseShellExecute = true });
        Record("Open C$", host, AuditOutcome.Success, "Explorer reports access denied itself if this account cannot read the share.");
        SetStatus("Opened \\\\" + host + "\\c$.");
    }

    private async void Effective_Click(object sender, RoutedEventArgs e)
    {
        if (_selected == null)
            return;
        var dn = _selected.DistinguishedName;
        await RunWorkAsync("Reading tokenGroups…", async token =>
        {
            var groups = await Task.Run(() => RequireSession().ReadEffectiveGroups(dn, token), token);
            EffectiveHeading.Visibility = Visibility.Visible;
            EffectiveNote.Visibility = Visibility.Visible;
            EffectiveList.Visibility = Visibility.Visible;
            EffectiveList.ItemsSource = groups.Select(g => g.Name + "    " + g.DistinguishedName).ToList();
            SetStatus(groups.Count + " effective security groups.");
        });
    }

    private async void Acl_Click(object sender, RoutedEventArgs e)
    {
        if (_selected == null)
            return;
        var dn = _selected.DistinguishedName;
        await RunWorkAsync("Reading permissions…", async token =>
        {
            var acl = await Task.Run(() => RequireSession().ReadAcl(dn, token), token);
            AclHeading.Visibility = Visibility.Visible;
            AclOwner.Visibility = Visibility.Visible;
            AclOwner.Text = acl.Error ?? acl.Owner;
            AclList.Visibility = Visibility.Visible;
            AclList.ItemsSource = acl.Entries;
            SetStatus(acl.Error ?? "Loaded " + acl.Entries.Count + " access entries.");
        });
    }

    private void Aduc_Click(object sender, RoutedEventArgs e)
    {
        if (_selected == null)
            return;
        try { Clipboard.SetText(_selected.DistinguishedName); } catch { /* ignore */ }
        var dsa = PathCombineSystem("dsa.msc");
        if (!FileExists(dsa))
        {
            MessageWindow.ShowAlert(this, "ADUC is not installed",
                "Active Directory Users and Computers (dsa.msc) is part of RSAT and is not installed on this PC. ADScope does not need it. The distinguished name is on the clipboard.");
            return;
        }

        Process.Start(new ProcessStartInfo("mmc.exe", "\"" + dsa + "\"") { UseShellExecute = true });
        SetStatus("Opened ADUC. The distinguished name is on the clipboard; ADUC cannot select an object from the command line.");
    }

    private void LapsToggle_Click(object sender, RoutedEventArgs e)
    {
        if (_selected?.Laps == null)
            return;
        if (!_lapsRevealed)
        {
            if (!MessageWindow.ShowConfirm(this, "Show LAPS password",
                    "Show the LAPS password for " + _selected.Name + "? It will be visible on screen. The session log records that you viewed it, not the password.",
                    "Show"))
                return;
            _lapsRevealed = true;
            LapsValue.Text = _selected.Laps.Password;
            LapsToggle.Content = "Hide";
            Record("View LAPS password", _selected.DistinguishedName, AuditOutcome.Success, "Value not recorded.", _selected.Laps.Password);
        }
        else
        {
            _lapsRevealed = false;
            LapsValue.Text = "••••••••";
            LapsToggle.Content = "Show";
        }
    }

    private void LapsCopy_Click(object sender, RoutedEventArgs e)
    {
        if (_selected?.Laps == null)
            return;
        if (!_lapsRevealed && !MessageWindow.ShowConfirm(this, "Copy LAPS password", "Copy the LAPS password to the clipboard? The session log will not store it.", "Copy"))
            return;
        Clipboard.SetText(_selected.Laps.Password);
        Record("Copy LAPS password", _selected.DistinguishedName, AuditOutcome.Success, "Value not recorded.", _selected.Laps.Password);
        SetStatus("LAPS password copied. It was not written to the session log.");
    }

    private async void BitLocker_Click(object sender, RoutedEventArgs e)
    {
        if (_selected == null)
            return;
        var dn = _selected.DistinguishedName;
        await RunWorkAsync("Reading BitLocker recovery keys…", async token =>
        {
            var result = await Task.Run(() => RequireSession().ReadBitLocker(dn, token), token);
            BitLockerKeys.Children.Clear();
            if (result.Error != null)
            {
                BitLockerStatus.Text = result.Error;
                return;
            }

            BitLockerStatus.Text = result.Keys.Count == 0
                ? "No recovery passwords were returned. BitLocker may not be stored here, or this account cannot read msFVE-RecoveryPassword."
                : result.Keys.Count + " recovery object(s).";
            foreach (var key in result.Keys)
            {
                var value = new TextBlock { Text = "••••••••", FontFamily = new System.Windows.Media.FontFamily("Consolas"), Margin = new Thickness(8, 0, 0, 0) };
                var toggle = new Button { Content = "Show", Margin = new Thickness(0, 4, 8, 0) };
                var copy = new Button { Content = "Copy", Margin = new Thickness(0, 4, 0, 0) };
                var secret = key.RecoveryPassword ?? "";
                toggle.Click += (_, _) =>
                {
                    if (value.Text == "••••••••")
                    {
                        if (!MessageWindow.ShowConfirm(this, "Show BitLocker key", "Show a BitLocker recovery key? The session log records the view, not the key.", "Show"))
                            return;
                        value.Text = string.IsNullOrEmpty(secret) ? "No password attribute" : secret;
                        toggle.Content = "Hide";
                        Record("View BitLocker recovery key", key.DistinguishedName, AuditOutcome.Success, "Value not recorded.", secret);
                    }
                    else
                    {
                        value.Text = "••••••••";
                        toggle.Content = "Show";
                    }
                };
                copy.Click += (_, _) =>
                {
                    if (string.IsNullOrEmpty(secret))
                        return;
                    Clipboard.SetText(secret);
                    Record("Copy BitLocker recovery key", key.DistinguishedName, AuditOutcome.Success, "Value not recorded.", secret);
                    SetStatus("Recovery key copied. It was not written to the session log.");
                };
                var row = new StackPanel();
                row.Children.Add(new TextBlock
                {
                    Text = FieldBuilder.NameOf(key.DistinguishedName) + (key.CreatedUtc is DateTimeOffset when ? " · " + when.ToLocalTime().ToString("yyyy-MM-dd") : ""),
                    Foreground = (System.Windows.Media.Brush)FindResource("MutedBrush"),
                    TextWrapping = TextWrapping.Wrap
                });
                var line = new StackPanel { Orientation = Orientation.Horizontal };
                line.Children.Add(toggle);
                line.Children.Add(copy);
                line.Children.Add(value);
                row.Children.Add(line);
                BitLockerKeys.Children.Add(row);
            }
        });
    }

    private void CopyField_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string text } && text.Length > 0)
            CopyValue(text, "value");
    }

    private void CopyDetailDn_Click(object sender, RoutedEventArgs e) =>
        CopyValue(_selected?.DistinguishedName, "distinguished name");

    private async Task Mutate(string action, string target, Action<LdapSession> work, string success)
    {
        var dn = _selected?.DistinguishedName;
        try
        {
            SetBusy(true);
            await Task.Run(() => work(RequireSession()));
            Record(action, target, AuditOutcome.Success, success);
            SetStatus(success);
            if (!string.IsNullOrEmpty(dn))
                await OpenObjectAsync(dn);
        }
        catch (Exception ex)
        {
            Record(action, target, AuditOutcome.Failed, ErrorText(ex));
            SetStatus(ErrorText(ex));
            MessageWindow.ShowAlert(this, action + " failed", ErrorText(ex));
        }
        finally
        {
            SetBusy(false);
        }
    }

    private IReadOnlyList<DirectoryObject> SearchObjects(string term, ObjectTypeFlags types)
    {
        if (term.Length < 2 && !Core.Ldap.SearchFilterBuilder.IsSpecificIdentifier(term))
            return Array.Empty<DirectoryObject>();
        var session = RequireSession();
        var filter = Core.Ldap.SearchFilterBuilder.QuickSearch(term, types);
        return session.Search(filter, session.DefaultNamingContext, System.DirectoryServices.Protocols.SearchScope.Subtree, 50, CancellationToken.None).Items;
    }

    private static string? HostOf(DirectoryObject? obj)
    {
        if (obj == null)
            return null;
        if (!string.IsNullOrWhiteSpace(obj.DnsHostName))
            return obj.DnsHostName;
        return obj.Name;
    }

    private static string PathCombineSystem(string file) =>
        System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), file);

    private static bool FileExists(string path) => System.IO.File.Exists(path);

    private static IReadOnlyList<GroupRef>? SelectMany(Window owner, string title, string prompt, IReadOnlyList<GroupRef> items)
    {
        if (items.Count == 0)
        {
            MessageWindow.ShowAlert(owner, title, "There is nothing in that list yet. Load the object again if you expected members.");
            return null;
        }

        var dialog = new Window
        {
            Title = title,
            Owner = owner,
            Width = 520,
            Height = 420,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Background = (System.Windows.Media.Brush)owner.FindResource("BgBrush"),
            Foreground = (System.Windows.Media.Brush)owner.FindResource("TextBrush")
        };
        var list = new ListBox { SelectionMode = SelectionMode.Extended, Margin = new Thickness(16, 8, 16, 8) };
        foreach (var item in items)
            list.Items.Add(new ListChoice(item));
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(16) };
        IReadOnlyList<GroupRef>? picked = null;
        var cancel = new Button { Content = "Cancel", Margin = new Thickness(0, 0, 8, 0), Padding = new Thickness(12, 6, 12, 6) };
        cancel.Click += (_, _) => dialog.Close();
        var ok = new Button { Content = "Continue", Padding = new Thickness(12, 6, 12, 6) };
        ok.Click += (_, _) =>
        {
            picked = list.SelectedItems.OfType<ListChoice>().Select(c => c.Value).ToList();
            dialog.Close();
        };
        buttons.Children.Add(cancel);
        buttons.Children.Add(ok);
        var root = new DockPanel();
        DockPanel.SetDock(buttons, Dock.Bottom);
        root.Children.Add(buttons);
        root.Children.Add(new TextBlock { Text = prompt, Margin = new Thickness(16, 16, 16, 0), TextWrapping = TextWrapping.Wrap });
        root.Children.Add(list);
        dialog.Content = root;
        dialog.ShowDialog();
        return picked;
    }

    private sealed class ListChoice
    {
        public ListChoice(GroupRef value) => Value = value;
        public GroupRef Value { get; }
        public override string ToString() => Value.Name + "    " + Value.DistinguishedName;
    }
}
