namespace ADScope.Core.Text;

public static class DisplayFormat
{
    public static string Relative(DateTimeOffset? when, DateTimeOffset now)
    {
        if (when is null)
            return "Never";
        var age = now - when.Value;
        if (age < TimeSpan.FromMinutes(-1))
            return "in the future";
        if (age < TimeSpan.FromMinutes(1))
            return "just now";
        if (age.TotalHours < 1)
            return $"{(int)age.TotalMinutes} min ago";
        if (age.TotalDays < 2)
            return $"{(int)age.TotalHours} hours ago";
        return $"{(int)age.TotalDays} days ago";
    }

    public static string Timestamp(DateTimeOffset when) =>
        when.ToLocalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.CurrentCulture);

    public static string When(DateTimeOffset? when, DateTimeOffset now) =>
        when is null ? "—" : $"{Timestamp(when.Value)} ({Relative(when, now)})";

    public static string YesNo(bool value) => value ? "Yes" : "No";
}
