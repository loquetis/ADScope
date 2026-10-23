using System.DirectoryServices.AccountManagement;
using ADScope.Core.Audit;

namespace ADScope.Directory;

/// <summary>
/// Password, unlock, and enable/disable through AccountManagement when the process
/// is using the signed-in Windows identity. Explicit credentials stay on the LDAP connection
/// so the password does not have to be kept for a second API.
/// </summary>
internal sealed class IntegratedWriter : IDisposable
{
    private readonly PrincipalContext _context;

    private IntegratedWriter(PrincipalContext context) => _context = context;

    public static IntegratedWriter? TryCreate(string domainController, string containerDn)
    {
        try
        {
            var context = new PrincipalContext(
                ContextType.Domain,
                domainController,
                containerDn,
                ContextOptions.Negotiate | ContextOptions.Signing | ContextOptions.Sealing);
            return new IntegratedWriter(context);
        }
        catch
        {
            return null;
        }
    }

    public void ResetPassword(string distinguishedName, string password, bool mustChange)
    {
        using var user = FindUser(distinguishedName);
        user.SetPassword(password);
        if (mustChange)
            user.ExpirePasswordNow();
    }

    public void Unlock(string distinguishedName)
    {
        using var user = FindUser(distinguishedName);
        user.UnlockAccount();
    }

    public void ForcePasswordChange(string distinguishedName)
    {
        using var user = FindUser(distinguishedName);
        user.ExpirePasswordNow();
    }

    public void SetUserEnabled(string distinguishedName, bool enabled)
    {
        using var user = FindUser(distinguishedName);
        user.Enabled = enabled;
        user.Save();
    }

    public void SetComputerEnabled(string distinguishedName, bool enabled)
    {
        using var computer = ComputerPrincipal.FindByIdentity(_context, IdentityType.DistinguishedName, distinguishedName)
            ?? throw new InvalidOperationException("Computer account was not found: " + distinguishedName);
        computer.Enabled = enabled;
        computer.Save();
    }

    public static string Sanitize(Exception exception, string? secret)
    {
        var message = SecretRedactor.Redact(exception.Message, secret) ?? exception.Message;
        if (exception is PasswordException)
            return "The domain controller refused the password. Check length, complexity, history, and minimum age. " + message;
        return message;
    }

    private UserPrincipal FindUser(string distinguishedName) =>
        UserPrincipal.FindByIdentity(_context, IdentityType.DistinguishedName, distinguishedName)
        ?? throw new InvalidOperationException("User was not found: " + distinguishedName);

    public void Dispose() => _context.Dispose();
}
