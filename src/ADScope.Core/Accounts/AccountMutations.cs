using ADScope.Core.Security;

namespace ADScope.Core.Accounts;

public enum ModOp
{
    Add,
    Delete,
    Replace
}

public sealed record AttributeModification(
    string Name,
    ModOp Operation,
    IReadOnlyList<string> StringValues,
    IReadOnlyList<byte[]> BinaryValues)
{
    public static AttributeModification ReplaceString(string name, string value) =>
        new(name, ModOp.Replace, new[] { value }, Array.Empty<byte[]>());

    public static AttributeModification ReplaceBinary(string name, byte[] value) =>
        new(name, ModOp.Replace, Array.Empty<string>(), new[] { value });

    public static AttributeModification AddString(string name, string value) =>
        new(name, ModOp.Add, new[] { value }, Array.Empty<byte[]>());

    public static AttributeModification DeleteString(string name, string value) =>
        new(name, ModOp.Delete, new[] { value }, Array.Empty<byte[]>());
}

public static class AccountMutations
{
    public static IReadOnlyList<AttributeModification> ResetPassword(string password, bool mustChangeAtNextLogon)
    {
        var mods = new List<AttributeModification>
        {
            AttributeModification.ReplaceBinary("unicodePwd", UnicodePassword.Encode(password))
        };
        if (mustChangeAtNextLogon)
            mods.Add(AttributeModification.ReplaceString("pwdLastSet", "0"));
        return mods;
    }

    public static IReadOnlyList<AttributeModification> Unlock() =>
        new[] { AttributeModification.ReplaceString("lockoutTime", "0") };

    public static AttributeModification SetEnabled(int currentUac, bool enabled)
    {
        var updated = AccountFlags.WithDisabled(currentUac, disabled: !enabled);
        return AttributeModification.ReplaceString("userAccountControl", updated.ToString(CultureInfo.InvariantCulture));
    }

    public static IReadOnlyList<AttributeModification> ForcePasswordChange() =>
        new[] { AttributeModification.ReplaceString("pwdLastSet", "0") };

    public static AttributeModification AddMember(string memberDn) =>
        AttributeModification.AddString("member", memberDn);

    public static AttributeModification RemoveMember(string memberDn) =>
        AttributeModification.DeleteString("member", memberDn);

    /// <summary>
    /// ADUC reset sets the computer password to the lowercase computer name without the trailing $.
    /// The plaintext password is only present inside the unicodePwd encoding.
    /// </summary>
    public static IReadOnlyList<AttributeModification> ResetComputerAccount(string samAccountName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(samAccountName);
        var name = samAccountName.Trim();
        if (name.EndsWith('$'))
            name = name[..^1];
        if (name.Length == 0)
            throw new ArgumentException("Computer name is required.", nameof(samAccountName));

        var password = name.ToLowerInvariant();
        return new[]
        {
            AttributeModification.ReplaceBinary("unicodePwd", UnicodePassword.Encode(password))
        };
    }

    public static string ResetPasswordDetail(bool mustChangeAtNextLogon) =>
        mustChangeAtNextLogon
            ? "User must change the password at next logon. The new password was not recorded."
            : "The new password was not recorded.";

    public static string ResetComputerDetail() =>
        "Computer trust password was reset. The new password was not recorded. The computer must repair its secure channel before it can sign in.";
}
