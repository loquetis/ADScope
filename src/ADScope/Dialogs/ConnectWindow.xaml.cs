using System.Windows;
using System.Windows.Interop;
using ADScope.Directory;

namespace ADScope.Dialogs;

public partial class ConnectWindow : Window
{
    private string? _user;
    private string? _password;

    public ConnectWindow()
    {
        InitializeComponent();
    }

    public ConnectionRequest? Result { get; private set; }

    public void Prefill(DomainHint hint, string? error)
    {
        if (!string.IsNullOrWhiteSpace(hint.DnsName))
            DomainBox.Text = hint.DnsName;
        if (!string.IsNullOrWhiteSpace(hint.DomainController))
            DcBox.Text = hint.DomainController;
        if (!string.IsNullOrWhiteSpace(error))
        {
            ErrorText.Text = error;
            ErrorText.Visibility = Visibility.Visible;
        }
    }

    private void Prompt_Click(object sender, RoutedEventArgs e)
    {
        ExplicitRadio.IsChecked = true;
        var owner = new WindowInteropHelper(this).Handle;
        if (!WindowsCredentialPrompt.TryPrompt(owner, "ADScope", "Enter credentials for the domain you administer. ADScope does not save this password.", out var credential))
            return;
        ClearSecret();
        _user = credential.UserName;
        _password = credential.Password;
        CredStatus.Text = "Ready to bind as " + _user + ".";
    }

    private void Connect_Click(object sender, RoutedEventArgs e)
    {
        var domain = DomainBox.Text.Trim();
        if (domain.Length == 0 && string.IsNullOrWhiteSpace(DcBox.Text))
        {
            ErrorText.Text = "Enter a domain DNS name or a domain controller.";
            ErrorText.Visibility = Visibility.Visible;
            return;
        }

        var integrated = IntegratedRadio.IsChecked == true;
        if (!integrated && string.IsNullOrEmpty(_password))
        {
            Prompt_Click(sender, e);
            if (string.IsNullOrEmpty(_password))
                return;
        }

        Result = new ConnectionRequest
        {
            Domain = domain,
            DomainController = string.IsNullOrWhiteSpace(DcBox.Text) ? null : DcBox.Text.Trim(),
            Integrated = integrated,
            UserName = integrated ? null : _user,
            Password = integrated ? null : _password,
            PreferLdaps = PreferLdapsBox.IsChecked == true || RequireLdapsBox.IsChecked == true,
            RequireLdaps = RequireLdapsBox.IsChecked == true
        };
        _password = null;
        DialogResult = true;
    }

    private void Cancel_Click(object sender, RoutedEventArgs e)
    {
        ClearSecret();
        DialogResult = false;
    }

    private void ClearSecret()
    {
        _password = null;
    }

    protected override void OnClosed(EventArgs e)
    {
        ClearSecret();
        base.OnClosed(e);
    }
}
