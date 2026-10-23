using System.Reflection;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using ADScope.Core.Audit;
using ADScope.Core.Errors;
using ADScope.Core.Models;
using ADScope.Core.Recent;
using ADScope.Dialogs;
using ADScope.Directory;

namespace ADScope;

public partial class MainWindow : Window
{
    private readonly SessionAuditLog _audit = new();
    private readonly RecentObjectStore _recent = new(20);
    private readonly string _recentPath;
    private LdapSession? _session;
    private CancellationTokenSource? _workCts;
    private int _busyGeneration;
    private DirectoryObject? _selected;
    private bool _lapsRevealed;

    public MainWindow()
    {
        InitializeComponent();
        var folder = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "ADScope");
        System.IO.Directory.CreateDirectory(folder);
        _recentPath = System.IO.Path.Combine(folder, "recent.json");
        VersionText.Text = "Version " + Version;
        AuditGrid.ItemsSource = _audit.Entries;
    }

    public static string Version =>
        Assembly.GetExecutingAssembly().GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion?.Split('+')[0]
        ?? "1.0.1";

    private async void Window_Loaded(object sender, RoutedEventArgs e)
    {
        LoadRecent();
        var hint = DomainLocator.Detect();
        if (string.IsNullOrWhiteSpace(hint.DnsName) && string.IsNullOrWhiteSpace(hint.DomainController))
        {
            SetStatus("This PC does not look domain-joined. Enter a domain to connect.");
            await PromptConnectAsync(hint, null);
            return;
        }

        SetStatus("Connecting to " + (hint.DomainController ?? hint.DnsName) + "…");
        try
        {
            await Task.Run(() => UseSession(LdapSession.Connect(new ConnectionRequest
            {
                Domain = hint.DnsName ?? "",
                DomainController = hint.DomainController,
                Integrated = true,
                PreferLdaps = true
            })));
            ShowConnected();
        }
        catch (Exception ex)
        {
            SetStatus(ErrorText(ex));
            await PromptConnectAsync(hint, ErrorText(ex));
        }
    }

    private void Window_Closed(object? sender, EventArgs e)
    {
        _workCts?.Cancel();
        _ouCancel?.Cancel();
        SaveRecent();
        _session?.Dispose();
        _session = null;
    }

    private void Nav_Checked(object sender, RoutedEventArgs e)
    {
        if (SearchPage == null)
            return;
        SearchPage.Visibility = NavSearch.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        DirectoryPage.Visibility = NavDirectory.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        InvestigatePage.Visibility = NavInvestigate.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        AuditPage.Visibility = NavAudit.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        if (NavDirectory.IsChecked == true && OuTree.Items.Count == 0)
            LoadOuRoot();
        if (NavAudit.IsChecked == true)
            AuditGrid.ItemsSource = _audit.Entries.ToList();
    }

    private async void Connect_Click(object sender, RoutedEventArgs e)
    {
        var hint = _session == null
            ? DomainLocator.Detect()
            : new DomainHint { DnsName = _session.DomainDnsName, DomainController = _session.DomainController, Source = "current" };
        await PromptConnectAsync(hint, null);
    }

    private async Task PromptConnectAsync(DomainHint hint, string? error)
    {
        var dialog = new ConnectWindow { Owner = this };
        dialog.Prefill(hint, error);
        if (dialog.ShowDialog() != true || dialog.Result == null)
        {
            if (_session == null)
                SetStatus("Not connected.");
            return;
        }

        var request = dialog.Result;
        try
        {
            SetBusy(true);
            SetStatus("Connecting…");
            var session = await Task.Run(() => LdapSession.Connect(request));
            UseSession(session);
            ShowConnected();
            if (NavDirectory.IsChecked == true)
                LoadOuRoot();
        }
        catch (Exception ex)
        {
            SetStatus(ErrorText(ex));
            MessageWindow.ShowAlert(this, "Couldn't connect", ErrorText(ex));
        }
        finally
        {
            request.ClearSecret();
            SetBusy(false);
        }
    }

    private void UseSession(LdapSession session)
    {
        var previous = _session;
        _session = session;
        previous?.Dispose();
    }

    private void ShowConnected()
    {
        if (_session == null)
            return;
        Title = "ADScope — " + _session.DomainDnsName;
        ConnectionText.Text = _session.TransportDescription + "  ·  " + _session.DomainController;
        BoundAsText.Text = _session.BoundAs;
        var note = string.IsNullOrWhiteSpace(_session.SecurityNote) ? "Connected." : _session.SecurityNote;
        SetStatus(note!);
        _audit.Record("Connect", _session.DomainController, AuditOutcome.Success, _session.TransportDescription + " as " + _session.BoundAs);
        RefreshAudit();
    }

    private void DismissNotice_Click(object sender, RoutedEventArgs e) =>
        NoticeBanner.Visibility = Visibility.Collapsed;

    private void About_Click(object sender, RoutedEventArgs e)
    {
        MessageWindow.ShowAlert(this, "ADScope " + Version, """
ADScope is a standalone Active Directory console. It does not require RSAT. Use it only on domains you administer.

A regular domain user can usually search and read non-confidential attributes, copy names, ping, and start Remote Desktop. Resetting passwords, unlocking, enabling or disabling accounts, changing group membership, resetting a computer, reading LAPS, and reading BitLocker recovery keys all require a delegated right or a privileged group such as Domain Admins or Account Operators.

Passwords are not stored and are not written to the session log. The Windows credential prompt is used for alternate accounts. LDAPS is preferred; if the certificate is not trusted, ADScope falls back to Kerberos signing and sealing unless you require LDAPS.

Open in ADUC only works when dsa.msc from RSAT is installed on this PC. ADScope itself does not need it.
""");
    }

    private void SetStatus(string text) => StatusText.Text = text;

    private void SetBusy(bool busy)
    {
        SearchButton.IsEnabled = !busy;
        ConnectButton.IsEnabled = !busy;
        StopButton.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
    }

    private async Task RunWorkAsync(string status, Func<CancellationToken, Task> work)
    {
        var generation = ++_busyGeneration;
        _workCts?.Cancel();
        _workCts = new CancellationTokenSource();
        var token = _workCts.Token;
        SetBusy(true);
        SetStatus(status);
        try
        {
            await work(token);
        }
        catch (OperationCanceledException)
        {
            if (generation == _busyGeneration)
                SetStatus("Canceled.");
        }
        catch (Exception ex)
        {
            if (generation != _busyGeneration)
                return;
            var message = ErrorText(ex);
            SetStatus(message);
            MessageWindow.ShowAlert(this, "ADScope", message);
        }
        finally
        {
            if (generation == _busyGeneration)
                SetBusy(false);
        }
    }

    private LdapSession RequireSession() =>
        _session ?? throw new DirectoryRequestException("Connect to a domain first.");

    private static string ErrorText(Exception ex) =>
        ex is DirectoryRequestException dre ? dre.Message : ex.Message;

    private void LoadRecent()
    {
        try
        {
            if (!System.IO.File.Exists(_recentPath))
                return;
            var items = JsonSerializer.Deserialize<List<RecentObject>>(System.IO.File.ReadAllText(_recentPath));
            if (items != null)
                _recent.ReplaceAll(items);
            RecentList.ItemsSource = _recent.Items.ToList();
        }
        catch
        {
            // A damaged recent file should not block the console.
        }
    }

    private void SaveRecent()
    {
        try
        {
            System.IO.File.WriteAllText(_recentPath, JsonSerializer.Serialize(_recent.Items));
        }
        catch
        {
            // Recent history is convenience data.
        }
    }

    private void TouchRecent(DirectoryObject obj)
    {
        _recent.Touch(new RecentObject(obj.DistinguishedName, obj.Name, obj.Kind, DateTimeOffset.UtcNow));
        RecentList.ItemsSource = _recent.Items.ToList();
        SaveRecent();
    }

    private void RefreshAudit()
    {
        if (AuditGrid != null)
            AuditGrid.ItemsSource = _audit.Entries.ToList();
    }

    private void Record(string action, string target, AuditOutcome outcome, string? detail = null, string? secret = null)
    {
        _audit.Record(action, target, outcome, detail, secret);
        RefreshAudit();
    }
}
