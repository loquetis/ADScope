namespace ADScope.Core.Audit;

public enum AuditOutcome
{
    Success,
    Failed,
    Canceled
}

public sealed record AuditEntry(
    DateTimeOffset TimestampUtc,
    string Action,
    string Target,
    AuditOutcome Outcome,
    string? Detail);

public static class SecretRedactor
{
    private static readonly Regex Assignment = new(
        @"\b(password|passwd|pwd|unicodePwd|secret|laps|recovery(?:\s*key)?)\b\s*[:=]\s*(\S+)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant);

    public static string? Redact(string? text, string? secret = null)
    {
        if (string.IsNullOrEmpty(text))
            return text;
        var cleaned = Assignment.Replace(text, "$1=[redacted]");
        if (!string.IsNullOrEmpty(secret) && secret.Length >= 4)
            cleaned = cleaned.Replace(secret, "[redacted]", StringComparison.Ordinal);
        return cleaned;
    }
}

public sealed class SessionAuditLog
{
    private readonly List<AuditEntry> _entries = new();

    public IReadOnlyList<AuditEntry> Entries => _entries;

    public AuditEntry Record(string action, string target, AuditOutcome outcome, string? detail = null, string? secretToRedact = null)
    {
        if (string.IsNullOrWhiteSpace(action))
            throw new ArgumentException("Action is required.", nameof(action));
        if (string.IsNullOrWhiteSpace(target))
            throw new ArgumentException("Target is required.", nameof(target));

        var entry = new AuditEntry(
            DateTimeOffset.UtcNow,
            SecretRedactor.Redact(action.Trim(), secretToRedact)!,
            SecretRedactor.Redact(target.Trim(), secretToRedact)!,
            outcome,
            SecretRedactor.Redact(detail, secretToRedact));
        _entries.Add(entry);
        return entry;
    }

    public void Clear() => _entries.Clear();
}
