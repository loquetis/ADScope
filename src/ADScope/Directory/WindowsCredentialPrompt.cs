using System.Runtime.InteropServices;
using System.Text;

namespace ADScope.Directory;

public readonly record struct PromptedCredential(string UserName, string Password);

public static class WindowsCredentialPrompt
{
    public static bool TryPrompt(IntPtr owner, string caption, string message, out PromptedCredential credential)
    {
        credential = default;
        var info = new CredUiInfo
        {
            cbSize = Marshal.SizeOf<CredUiInfo>(),
            hwndParent = owner,
            pszCaptionText = caption,
            pszMessageText = message
        };
        uint authPackage = 0;
        bool save = false;
        var error = CredUIPromptForWindowsCredentials(
            ref info,
            0,
            ref authPackage,
            IntPtr.Zero,
            0,
            out var buffer,
            out var bufferSize,
            ref save,
            0);
        if (error == 1223)
            return false;
        if (error != 0 || buffer == IntPtr.Zero)
            throw new InvalidOperationException("Windows could not show the credential prompt (error " + error + ").");

        try
        {
            var user = new StringBuilder(1024);
            var domain = new StringBuilder(1024);
            var password = new StringBuilder(1024);
            var cchUser = user.Capacity;
            var cchDomain = domain.Capacity;
            var cchPassword = password.Capacity;
            var unpacked = CredUnPackAuthenticationBuffer(0, buffer, bufferSize, user, ref cchUser, domain, ref cchDomain, password, ref cchPassword);
            if (!unpacked)
                throw new InvalidOperationException("Windows returned credentials that could not be read.");

            var userName = user.ToString().Trim();
            var domainName = domain.ToString().Trim();
            var secret = password.ToString();
            Zero(password);
            if (string.IsNullOrWhiteSpace(userName))
                throw new InvalidOperationException("The credential prompt did not include a user name.");
            if (!userName.Contains('\\') && !userName.Contains('@') && domainName.Length > 0)
                userName = domainName + "\\" + userName;
            credential = new PromptedCredential(userName, secret);
            return true;
        }
        finally
        {
            CoTaskMemFree(buffer);
        }
    }

    public static (string User, string? Domain) Split(string userName, string? defaultDomain)
    {
        userName = userName.Trim();
        var slash = userName.IndexOf('\\');
        if (slash > 0)
            return (userName[(slash + 1)..], userName[..slash]);
        if (userName.Contains('@'))
            return (userName, null);
        return (userName, string.IsNullOrWhiteSpace(defaultDomain) ? null : defaultDomain);
    }

    private static void Zero(StringBuilder builder)
    {
        for (var i = 0; i < builder.Length; i++)
            builder[i] = '\0';
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CredUiInfo
    {
        public int cbSize;
        public IntPtr hwndParent;
        public string pszMessageText;
        public string pszCaptionText;
        public IntPtr hbmBanner;
    }

    [DllImport("credui.dll", CharSet = CharSet.Unicode)]
    private static extern int CredUIPromptForWindowsCredentials(
        ref CredUiInfo credInfo,
        int authError,
        ref uint authPackage,
        IntPtr inAuthBuffer,
        uint inAuthBufferSize,
        out IntPtr outAuthBuffer,
        out uint outAuthBufferSize,
        ref bool save,
        int flags);

    [DllImport("credui.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CredUnPackAuthenticationBuffer(
        int flags,
        IntPtr authBuffer,
        uint authBufferSize,
        StringBuilder userName,
        ref int maxUserName,
        StringBuilder domainName,
        ref int maxDomainName,
        StringBuilder password,
        ref int maxPassword);

    [DllImport("ole32.dll")]
    private static extern void CoTaskMemFree(IntPtr ptr);
}
