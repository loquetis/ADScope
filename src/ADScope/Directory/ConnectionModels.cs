namespace ADScope.Directory;

public sealed class ConnectionRequest
{
    public string Domain { get; set; } = "";
    public string? DomainController { get; set; }
    public bool Integrated { get; set; } = true;
    public string? UserName { get; set; }
    public string? Password { get; set; }
    public bool PreferLdaps { get; set; } = true;
    public bool RequireLdaps { get; set; }

    public void ClearSecret() => Password = null;
}

public sealed class DomainHint
{
    public string? DnsName { get; init; }
    public string? DomainController { get; init; }
    public string Source { get; init; } = "none";
}

public sealed class DirectorySearchResult
{
    public required IReadOnlyList<Core.Models.DirectoryObject> Items { get; init; }
    public bool Truncated { get; init; }
    public bool Canceled { get; init; }
}

public sealed class BitLockerReadResult
{
    public IReadOnlyList<Core.Models.BitLockerKey> Keys { get; init; } = Array.Empty<Core.Models.BitLockerKey>();
    public string? Error { get; init; }
}

public sealed class AclReadResult
{
    public string Owner { get; init; } = "";
    public IReadOnlyList<string> Entries { get; init; } = Array.Empty<string>();
    public string? Error { get; init; }
}
