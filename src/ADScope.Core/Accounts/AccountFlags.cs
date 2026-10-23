namespace ADScope.Core.Accounts;

public static class AccountFlags
{
    public const int AccountDisable = 0x0000_0002;
    public const int Lockout = 0x0000_0010;
    public const int NormalAccount = 0x0000_0200;
    public const int WorkstationTrust = 0x0000_1000;
    public const int PasswordNeverExpires = 0x0001_0000;
    public const int PasswordExpired = 0x0080_0000;
    public const long AccountExpiresNever = 0x7FFF_FFFF_FFFF_FFFF;

    public static bool IsDisabled(int userAccountControl) =>
        (userAccountControl & AccountDisable) != 0;

    public static bool PasswordDoesNotExpire(int userAccountControl) =>
        (userAccountControl & PasswordNeverExpires) != 0;

    public static int WithDisabled(int userAccountControl, bool disabled) =>
        disabled
            ? userAccountControl | AccountDisable
            : userAccountControl & ~AccountDisable;

    public static bool IsLockedOut(long lockoutTime) => lockoutTime > 0;

    public static bool IsAccountExpired(long accountExpires, DateTimeOffset utcNow)
    {
        if (accountExpires == 0 || accountExpires >= AccountExpiresNever)
            return false;
        var when = AdTime.ToDateTimeOffset(accountExpires);
        return when.HasValue && when.Value <= utcNow;
    }

    public static bool MustChangePasswordAtNextLogon(long pwdLastSet) => pwdLastSet == 0;
}
