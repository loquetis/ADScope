namespace ADScope.Core.Security;

public readonly record struct PasswordStrengthResult(int Score, string Label, IReadOnlyList<string> Suggestions);

public static class PasswordStrengthMeter
{
    public static PasswordStrengthResult Evaluate(string? password)
    {
        if (string.IsNullOrEmpty(password))
            return new PasswordStrengthResult(0, "Empty", new[] { "Enter a password." });

        var score = 0;
        var suggestions = new List<string>();
        if (password.Length >= 8) score += 15;
        else suggestions.Add("Use at least 8 characters.");
        if (password.Length >= 12) score += 15;
        else suggestions.Add("Prefer 12 or more characters.");
        if (password.Length >= 16) score += 10;
        if (password.Length >= 20) score += 10;

        var upper = password.Any(char.IsUpper);
        var lower = password.Any(char.IsLower);
        var digit = password.Any(char.IsDigit);
        var symbol = password.Any(c => !char.IsLetterOrDigit(c));
        if (upper) score += 10;
        else suggestions.Add("Add an uppercase letter.");
        if (lower) score += 10;
        else suggestions.Add("Add a lowercase letter.");
        if (digit) score += 10;
        else suggestions.Add("Add a digit.");
        if (symbol) score += 15;
        else suggestions.Add("Add a symbol.");

        if (password.Distinct().Count() >= password.Length * 0.7)
            score += 10;
        else
            suggestions.Add("Avoid repeated characters.");

        if (HasRun(password, 4, static (a, b) => b - a is 1 or -1))
        {
            score -= 15;
            suggestions.Add("Avoid sequences such as abcd or 1234.");
        }

        if (HasRun(password, 3, static (a, b) => a == b))
        {
            score -= 10;
            suggestions.Add("Avoid repeated characters in a row.");
        }

        score = Math.Clamp(score, 0, 100);
        var label = score switch
        {
            0 => "Empty",
            < 30 => "Weak",
            < 55 => "Fair",
            < 80 => "Good",
            _ => "Strong"
        };
        if (suggestions.Count > 4)
            suggestions.RemoveRange(4, suggestions.Count - 4);
        return new PasswordStrengthResult(score, label, suggestions);
    }

    private static bool HasRun(string password, int length, Func<char, char, bool> step)
    {
        var run = 1;
        for (var i = 1; i < password.Length; i++)
        {
            run = step(password[i - 1], password[i]) ? run + 1 : 1;
            if (run >= length)
                return true;
        }

        return false;
    }
}
