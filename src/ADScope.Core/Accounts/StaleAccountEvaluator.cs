namespace ADScope.Core.Accounts;

public enum StaleReason
{
    Active,
    Stale,
    NeverLoggedOn
}

public readonly record struct StaleEvaluation(bool IsStale, StaleReason Reason, TimeSpan? Age);

public static class StaleAccountEvaluator
{
    public const int MinimumDays = 1;
    public const int MaximumDays = 36500;

    public static DateTimeOffset CutoffUtc(DateTimeOffset utcNow, int staleAfterDays)
    {
        ValidateDays(staleAfterDays);
        return utcNow - TimeSpan.FromDays(staleAfterDays);
    }

    public static long CutoffFileTimeUtc(DateTimeOffset utcNow, int staleAfterDays) =>
        AdTime.ToFileTimeUtc(CutoffUtc(utcNow, staleAfterDays));

    public static StaleEvaluation Evaluate(
        DateTimeOffset? lastLogonUtc,
        DateTimeOffset utcNow,
        int staleAfterDays,
        bool treatNeverLoggedOnAsStale)
    {
        var cutoff = CutoffUtc(utcNow, staleAfterDays);
        if (lastLogonUtc is null)
            return new StaleEvaluation(treatNeverLoggedOnAsStale, StaleReason.NeverLoggedOn, null);

        if (lastLogonUtc.Value > utcNow)
            return new StaleEvaluation(false, StaleReason.Active, TimeSpan.Zero);

        var stale = lastLogonUtc.Value <= cutoff;
        var age = utcNow - lastLogonUtc.Value;
        return new StaleEvaluation(stale, stale ? StaleReason.Stale : StaleReason.Active, age);
    }

    public static void ValidateDays(int staleAfterDays)
    {
        if (staleAfterDays < MinimumDays || staleAfterDays > MaximumDays)
            throw new ArgumentOutOfRangeException(
                nameof(staleAfterDays),
                $"Stale threshold must be between {MinimumDays} and {MaximumDays} days.");
    }
}
