using System.Security.Cryptography;

namespace ADScope.Core.Security;

public sealed record PasswordOptions(
    int Length = 20,
    bool Uppercase = true,
    bool Lowercase = true,
    bool Digits = true,
    bool Symbols = true,
    bool ExcludeAmbiguous = true);

public static class PasswordGenerator
{
    public const string AmbiguousCharacters = "O0oIl1|";
    private const string Symbols = "!@#$%^&*-_=+?";

    public static string Generate(PasswordOptions? options = null)
    {
        options ??= new PasswordOptions();
        if (options.Length is < 8 or > 256)
            throw new ArgumentOutOfRangeException(nameof(options), "Password length must be between 8 and 256.");

        var upper = options.ExcludeAmbiguous ? "ABCDEFGHJKLMNPQRSTUVWXYZ" : "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        var lower = options.ExcludeAmbiguous ? "abcdefghijkmnpqrstuvwxyz" : "abcdefghijklmnopqrstuvwxyz";
        var digits = options.ExcludeAmbiguous ? "23456789" : "0123456789";
        var symbols = options.ExcludeAmbiguous ? Symbols : Symbols + "|";

        var sets = new List<string>(4);
        if (options.Uppercase) sets.Add(upper);
        if (options.Lowercase) sets.Add(lower);
        if (options.Digits) sets.Add(digits);
        if (options.Symbols) sets.Add(symbols);
        if (sets.Count == 0)
            throw new ArgumentException("Select at least one character set.", nameof(options));
        if (options.Length < sets.Count)
            throw new ArgumentException("Password length is shorter than the number of required character sets.", nameof(options));

        var all = string.Concat(sets);
        var chars = new char[options.Length];
        for (var i = 0; i < sets.Count; i++)
            chars[i] = sets[i][RandomNumberGenerator.GetInt32(sets[i].Length)];
        for (var i = sets.Count; i < chars.Length; i++)
            chars[i] = all[RandomNumberGenerator.GetInt32(all.Length)];

        for (var i = chars.Length - 1; i > 0; i--)
        {
            var j = RandomNumberGenerator.GetInt32(i + 1);
            (chars[i], chars[j]) = (chars[j], chars[i]);
        }

        return new string(chars);
    }
}
