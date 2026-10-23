namespace ADScope.Core.Ldap;

public static class WellKnownSids
{
    public static readonly IReadOnlyDictionary<string, string> Names = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["S-1-1-0"] = "Everyone",
        ["S-1-3-0"] = "Creator Owner",
        ["S-1-3-1"] = "Creator Group",
        ["S-1-5-4"] = "Interactive",
        ["S-1-5-9"] = "Enterprise Domain Controllers",
        ["S-1-5-10"] = "SELF",
        ["S-1-5-11"] = "Authenticated Users",
        ["S-1-5-18"] = "LOCAL SYSTEM",
        ["S-1-5-19"] = "LOCAL SERVICE",
        ["S-1-5-20"] = "NETWORK SERVICE",
        ["S-1-5-32-544"] = "Administrators",
        ["S-1-5-32-545"] = "Users",
        ["S-1-5-32-546"] = "Guests",
        ["S-1-5-32-548"] = "Account Operators",
        ["S-1-5-32-549"] = "Server Operators",
        ["S-1-5-32-550"] = "Print Operators",
        ["S-1-5-32-551"] = "Backup Operators",
        ["S-1-5-32-554"] = "Pre-Windows 2000 Compatible Access",
        ["S-1-5-32-555"] = "Remote Desktop Users",
        ["S-1-5-32-559"] = "Performance Log Users",
        ["S-1-5-32-562"] = "Distributed COM Users"
    };

    public static string? TryGet(string sid) =>
        Names.TryGetValue(sid, out var name) ? name : null;
}
