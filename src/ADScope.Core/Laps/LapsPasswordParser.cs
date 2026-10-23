using System.Text.Json;
using ADScope.Core.Models;

namespace ADScope.Core.Laps;

public static class LapsPasswordParser
{
    public static LapsSecret? ParseWindowsLapsJson(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
            return null;
        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (!root.TryGetProperty("p", out var passwordElement))
                return null;
            var password = passwordElement.GetString();
            if (string.IsNullOrEmpty(password))
                return null;
            var account = root.TryGetProperty("n", out var name) ? name.GetString() : null;
            if (string.IsNullOrWhiteSpace(account))
                account = "Administrator";
            DateTimeOffset? updated = null;
            if (root.TryGetProperty("t", out var time))
                updated = ParseTime(time);
            return new LapsSecret(account, password, updated, "Windows LAPS");
        }
        catch (JsonException)
        {
            return null;
        }
    }

    public static LapsSecret? ParseLegacy(string? password, DateTimeOffset? expiresUtc)
    {
        if (string.IsNullOrEmpty(password))
            return null;
        return new LapsSecret("local administrator", password, expiresUtc, "Legacy LAPS (ms-Mcs-AdmPwd)");
    }

    private static DateTimeOffset? ParseTime(JsonElement time)
    {
        if (time.ValueKind == JsonValueKind.String)
        {
            var text = time.GetString();
            if (DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var parsed))
                return parsed;
            if (long.TryParse(text, out var fileTime))
                return Accounts.AdTime.ToDateTimeOffset(fileTime);
        }

        if (time.ValueKind == JsonValueKind.Number && time.TryGetInt64(out var numeric))
            return Accounts.AdTime.ToDateTimeOffset(numeric);
        return null;
    }
}
