namespace ADScope.Core.Errors;

public sealed class DirectoryRequestException : Exception
{
    public DirectoryRequestException(string message, int? ldapResultCode = null, Exception? inner = null)
        : base(message, inner)
    {
        LdapResultCode = ldapResultCode;
    }

    public int? LdapResultCode { get; }
}

public static class DirectoryErrorFormatter
{
    public static string Format(int ldapResultCode, string? serverMessage, string? server, string? targetDn = null)
    {
        var where = string.IsNullOrWhiteSpace(server) ? "the domain controller" : server.Trim();
        var target = string.IsNullOrWhiteSpace(targetDn) ? "" : $" ({targetDn})";
        var message = ldapResultCode switch
        {
            49 => "The domain controller rejected the credentials. Check the user name and password, then try again.",
            50 => $"Access denied{target}. This account does not have permission for that action. It needs a delegated right on the object, such as reset password, unlock, write members, or read LAPS.",
            81 or 91 or 52 => $"Couldn't reach a domain controller ({where}). Check the name, DNS, and that the network or VPN path to the domain is up.",
            85 => SlowController(server),
            32 => $"The directory object was not found{target}. It may have been moved or deleted.",
            34 => $"The distinguished name is not valid{target}.",
            16 => $"The domain controller does not recognize one of the requested attributes{target}. Windows LAPS or another optional schema may not be installed.",
            53 or 19 => PasswordPolicyMessage(serverMessage),
            68 => "An object with that name already exists.",
            1 => $"The domain controller returned an operations error{target}. Retry, or connect to a different domain controller.",
            _ => string.IsNullOrWhiteSpace(serverMessage)
                ? $"The directory request failed (LDAP {ldapResultCode}) against {where}{target}."
                : $"The directory request failed (LDAP {ldapResultCode}) against {where}{target}. {serverMessage}"
        };

        if (!string.IsNullOrWhiteSpace(serverMessage) &&
            serverMessage.Contains("0000001F", StringComparison.OrdinalIgnoreCase) &&
            !message.Contains("secure", StringComparison.OrdinalIgnoreCase))
        {
            message += " The domain controller asked for a more secure connection. Use LDAPS or Kerberos signing and sealing.";
        }

        return message;
    }

    public static string SlowController(string? server)
    {
        var where = string.IsNullOrWhiteSpace(server)
            ? "The domain controller"
            : "The domain controller (" + server.Trim() + ")";
        return where + " did not answer in time. It may be slow or unreachable. Check DNS and the network path, then try again or connect to a different domain controller.";
    }

    private static string PasswordPolicyMessage(string? serverMessage)
    {
        var hint = "The domain controller refused the password change. The usual cause is the password policy: length, complexity, history, or minimum age.";
        if (!string.IsNullOrWhiteSpace(serverMessage) &&
            (serverMessage.Contains("0000052D", StringComparison.OrdinalIgnoreCase) ||
             serverMessage.Contains("password", StringComparison.OrdinalIgnoreCase)))
            return hint;
        if (!string.IsNullOrWhiteSpace(serverMessage) &&
            serverMessage.Contains("0000001F", StringComparison.OrdinalIgnoreCase))
            return "The domain controller refused the change because the connection is not encrypted. ADScope needs LDAPS or Kerberos signing and sealing to set a password.";
        return hint;
    }
}
