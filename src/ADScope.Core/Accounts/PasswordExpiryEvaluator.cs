namespace ADScope.Core.Accounts;

public readonly record struct PasswordExpiryEvaluation(
    bool NeverExpires,
    bool MustChangeAtNextLogon,
    bool Expired,
    bool ExpiresSoon,
    DateTimeOffset? ExpiresUtc,
    TimeSpan? Remaining);

public readonly record struct PasswordExpiryWindow(long NewestPwdLastSetFileTime, long? OldestPwdLastSetFileTime);

public static class PasswordExpiryEvaluator
{
    public static PasswordExpiryEvaluation Evaluate(
        DateTimeOffset? passwordLastSetUtc,
        TimeSpan? maxPasswordAge,
        bool passwordNeverExpires,
        bool mustChangeAtNextLogon,
        DateTimeOffset utcNow,
        int soonDays,
        DateTimeOffset? computedExpiryUtc = null)
    {
        if (soonDays < 0)
            throw new ArgumentOutOfRangeException(nameof(soonDays));

        if (passwordNeverExpires)
            return new PasswordExpiryEvaluation(true, false, false, false, null, null);

        if (mustChangeAtNextLogon)
            return new PasswordExpiryEvaluation(false, true, true, false, utcNow, TimeSpan.Zero);

        var domainExpires = maxPasswordAge is { } age && age > TimeSpan.Zero;
        if (computedExpiryUtc is null && !domainExpires)
            return new PasswordExpiryEvaluation(true, false, false, false, null, null);

        if (passwordLastSetUtc is null && computedExpiryUtc is null)
            return new PasswordExpiryEvaluation(false, false, false, false, null, null);

        var expires = computedExpiryUtc
            ?? (passwordLastSetUtc is null ? null : passwordLastSetUtc.Value + maxPasswordAge!.Value);
        if (expires is null)
            return new PasswordExpiryEvaluation(true, false, false, false, null, null);

        var remaining = expires.Value - utcNow;
        if (remaining <= TimeSpan.Zero)
            return new PasswordExpiryEvaluation(false, false, true, false, expires, TimeSpan.Zero);

        var soon = remaining <= TimeSpan.FromDays(soonDays);
        return new PasswordExpiryEvaluation(false, false, false, soon, expires, remaining);
    }

    public static PasswordExpiryWindow Window(
        TimeSpan maxPasswordAge,
        int withinDays,
        DateTimeOffset utcNow,
        bool includeAlreadyExpired)
    {
        if (maxPasswordAge <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(maxPasswordAge), "This domain does not expire passwords.");
        if (withinDays < 0 || withinDays > StaleAccountEvaluator.MaximumDays)
            throw new ArgumentOutOfRangeException(nameof(withinDays));

        var soon = TimeSpan.FromDays(withinDays);
        var newest = AdTime.ToFileTimeUtc(utcNow + soon - maxPasswordAge);
        long? oldest = includeAlreadyExpired ? null : AdTime.ToFileTimeUtc(utcNow - maxPasswordAge);
        return new PasswordExpiryWindow(newest, oldest);
    }
}
