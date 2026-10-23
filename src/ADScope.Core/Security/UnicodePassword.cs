namespace ADScope.Core.Security;

public static class UnicodePassword
{
    public static byte[] Encode(string password)
    {
        ArgumentNullException.ThrowIfNull(password);
        if (password.Length == 0)
            throw new ArgumentException("Password cannot be empty.", nameof(password));
        return Encoding.Unicode.GetBytes("\"" + password + "\"");
    }
}
