using System.Text;
using ADScope.Core.Security;

namespace ADScope.Core.Tests;

public class PasswordGeneratorTests
{
    [Fact]
    public void Default_password_meets_length_and_classes()
    {
        var seen = new HashSet<string>();
        for (var i = 0; i < 40; i++)
        {
            var password = PasswordGenerator.Generate();
            Assert.Equal(20, password.Length);
            Assert.Contains(password, char.IsUpper);
            Assert.Contains(password, char.IsLower);
            Assert.Contains(password, char.IsDigit);
            Assert.Contains(password, c => !char.IsLetterOrDigit(c));
            Assert.DoesNotContain(password, c => PasswordGenerator.AmbiguousCharacters.Contains(c));
            seen.Add(password);
        }

        Assert.True(seen.Count >= 38, "Generated passwords should not collide.");
    }

    [Fact]
    public void Honors_length_and_optional_sets()
    {
        var password = PasswordGenerator.Generate(new PasswordOptions(12, Uppercase: false, Lowercase: true, Digits: true, Symbols: false, ExcludeAmbiguous: true));
        Assert.Equal(12, password.Length);
        Assert.DoesNotContain(password, char.IsUpper);
        Assert.Contains(password, char.IsLower);
        Assert.Contains(password, char.IsDigit);
        Assert.DoesNotContain(password, c => !char.IsLetterOrDigit(c));
    }

    [Fact]
    public void Rejects_impossible_options()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => PasswordGenerator.Generate(new PasswordOptions(4)));
        Assert.Throws<ArgumentException>(() => PasswordGenerator.Generate(new PasswordOptions(8, false, false, false, false)));
        Assert.Throws<ArgumentOutOfRangeException>(() => PasswordGenerator.Generate(new PasswordOptions(3, true, true, true, true)));
    }
}

public class PasswordStrengthTests
{
    [Fact]
    public void Empty_is_empty()
    {
        var result = PasswordStrengthMeter.Evaluate("");
        Assert.Equal(0, result.Score);
        Assert.Equal("Empty", result.Label);
    }

    [Fact]
    public void Short_sequence_is_weak()
    {
        var result = PasswordStrengthMeter.Evaluate("abc");
        Assert.True(result.Score < 30);
        Assert.Equal("Weak", result.Label);
        Assert.Contains(result.Suggestions, s => s.Contains("8 characters", StringComparison.Ordinal));
    }

    [Fact]
    public void Mixed_long_password_is_strong()
    {
        var result = PasswordStrengthMeter.Evaluate("Lp8!vQ2#nR5$wM7&zT4*");
        Assert.True(result.Score >= 80);
        Assert.Equal("Strong", result.Label);
    }

    [Fact]
    public void Generated_passwords_score_at_least_good()
    {
        for (var i = 0; i < 15; i++)
        {
            var password = PasswordGenerator.Generate();
            var result = PasswordStrengthMeter.Evaluate(password);
            Assert.True(result.Score >= 55, $"Score {result.Score} for a generated password.");
        }
    }
}

public class UnicodePasswordTests
{
    [Fact]
    public void Encodes_quoted_utf16le()
    {
        var bytes = UnicodePassword.Encode("a");
        Assert.Equal(new byte[] { 0x22, 0x00, 0x61, 0x00, 0x22, 0x00 }, bytes);
    }

    [Fact]
    public void Rejects_empty()
    {
        Assert.Throws<ArgumentException>(() => UnicodePassword.Encode(""));
    }

    [Fact]
    public void Encodes_non_ascii()
    {
        var bytes = UnicodePassword.Encode("Ä");
        Assert.Equal(Encoding.Unicode.GetBytes("\"Ä\""), bytes);
    }
}
