namespace ADScope.Core.Models;

public enum DirectoryObjectKind
{
    Unknown = 0,
    User = 1,
    Computer = 2,
    Group = 3,
    OrganizationalUnit = 4,
    Container = 5,
    Contact = 6
}

[Flags]
public enum ObjectTypeFlags
{
    None = 0,
    User = 1,
    Computer = 2,
    Group = 4,
    All = User | Computer | Group
}

public sealed record GroupRef(string DistinguishedName, string Name, DirectoryObjectKind Kind);

public sealed record BitLockerKey(string DistinguishedName, string? RecoveryPassword, DateTimeOffset? CreatedUtc);

public sealed record LapsSecret(string Account, string Password, DateTimeOffset? UpdatedUtc, string Source);

public sealed class DirectoryObject
{
    public required string DistinguishedName { get; init; }
    public required string Name { get; init; }
    public required DirectoryObjectKind Kind { get; init; }
    public string? SamAccountName { get; init; }
    public string? UserPrincipalName { get; init; }
    public string? Email { get; init; }
    public string? Description { get; init; }
    public string? Sid { get; init; }
    public Guid? ObjectGuid { get; init; }
    public string? Title { get; init; }
    public string? Department { get; init; }
    public string? ManagerDn { get; init; }
    public string? Company { get; init; }
    public DateTimeOffset? LastLogon { get; init; }
    public string? LastLogonNote { get; init; }
    public DateTimeOffset? PasswordLastSet { get; init; }
    public DateTimeOffset? PasswordExpires { get; init; }
    public bool PasswordNeverExpires { get; init; }
    public bool MustChangePassword { get; init; }
    public bool PasswordExpired { get; init; }
    public bool Enabled { get; init; } = true;
    public bool Locked { get; init; }
    public bool AccountExpired { get; init; }
    public int UserAccountControl { get; init; }
    public List<GroupRef> MemberOf { get; init; } = new();
    public List<GroupRef> Members { get; init; } = new();
    public string? DnsHostName { get; init; }
    public string? OperatingSystem { get; init; }
    public string? OperatingSystemVersion { get; init; }
    public string? GroupCategory { get; init; }
    public string? GroupScope { get; init; }
    public string? ManagedByDn { get; init; }
    public LapsSecret? Laps { get; init; }
    public string ParentDn { get; init; } = "";
    public string ContainerPath { get; init; } = "";
    public DateTimeOffset? WhenCreated { get; init; }
    public int? PrimaryGroupId { get; init; }
    public string? PrimaryGroupSid { get; init; }

    public string KindLabel => Kind switch
    {
        DirectoryObjectKind.User => "User",
        DirectoryObjectKind.Computer => "Computer",
        DirectoryObjectKind.Group => "Group",
        DirectoryObjectKind.OrganizationalUnit => "OU",
        DirectoryObjectKind.Container => "Container",
        DirectoryObjectKind.Contact => "Contact",
        _ => "Object"
    };

    public string UpnOrDns => Kind == DirectoryObjectKind.Computer
        ? DnsHostName ?? ""
        : UserPrincipalName ?? "";

    public string StatusText
    {
        get
        {
            if (Kind == DirectoryObjectKind.Group)
                return string.IsNullOrEmpty(GroupCategory) ? "Group" : $"{GroupCategory} · {GroupScope}";
            if (Kind == DirectoryObjectKind.OrganizationalUnit)
                return "Organizational unit";
            if (Kind == DirectoryObjectKind.Container)
                return "Container";
            return AccountStatusText.Format(Enabled, Locked, AccountExpired, MustChangePassword);
        }
    }
}

public static class AccountStatusText
{
    public static string Format(bool enabled, bool locked, bool expired, bool mustChangePassword)
    {
        var parts = new List<string> { enabled ? "Enabled" : "Disabled" };
        if (locked)
            parts.Add("Locked");
        if (expired)
            parts.Add("Expired");
        if (mustChangePassword)
            parts.Add("Must change password");
        return string.Join(", ", parts);
    }
}
