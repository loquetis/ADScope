namespace ADScope.Core.Accounts;

public static class AdTime
{
    public const long NeverFileTime = 0x7FFF_FFFF_FFFF_FFFF;

    public static DateTimeOffset? ToDateTimeOffset(long? fileTime)
    {
        if (fileTime is null or <= 0)
            return null;
        if (fileTime.Value >= NeverFileTime)
            return null;
        try
        {
            return DateTimeOffset.FromFileTime(fileTime.Value);
        }
        catch (ArgumentOutOfRangeException)
        {
            return null;
        }
    }

    public static long ToFileTimeUtc(DateTimeOffset value) =>
        value.ToUniversalTime().UtcDateTime.ToFileTimeUtc();

    public static DateTimeOffset? ParseGeneralizedTime(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return null;

        var text = value.Trim();
        string[] formats =
        {
            "yyyyMMddHHmmss.f'Z'",
            "yyyyMMddHHmmss.ff'Z'",
            "yyyyMMddHHmmss.fff'Z'",
            "yyyyMMddHHmmss.fffffff'Z'",
            "yyyyMMddHHmmss'Z'"
        };
        if (DateTimeOffset.TryParseExact(
                text,
                formats,
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                out var parsed))
            return parsed;
        return null;
    }

    /// <summary>
    /// Active Directory stores maxPwdAge as a negative count of 100-nanosecond intervals.
    /// Zero means the domain does not expire passwords.
    /// </summary>
    public static TimeSpan? ParseMaxPasswordAge(long raw)
    {
        if (raw == 0 || raw == long.MinValue)
            return null;
        var ticks = raw < 0 ? unchecked(-raw) : raw;
        if (ticks <= 0)
            return null;
        try
        {
            return TimeSpan.FromTicks(ticks);
        }
        catch (ArgumentOutOfRangeException)
        {
            return null;
        }
    }
}
