namespace ADScope.Core.Ldap;

/// <summary>
/// OU browser limits. The tree loads the domain root and one level of containers,
/// then loads further children only when a node is expanded.
/// </summary>
public static class OuBrowser
{
    public const int PageSize = 100;
    public const int MaxNodesPerLevel = 300;
    public const int MaxLoadedNodes = 2000;
    public const int MaxDepth = 20;
    public const int MaxPages = 8;
    public const int MaxObjectsPerContainer = 400;
    public const int ServerTimeLimitSeconds = 15;
    public const int ClientTimeoutSeconds = 20;

    /// <summary>
    /// One-level search for organizational units and container objects only.
    /// </summary>
    public const string ChildFilter = "(|(objectClass=organizationalUnit)(objectClass=container))";

    public static OuLoadDecision Decide(OuLoadRequest request)
    {
        if (request.ChildrenLoaded || request.LoadInFlight)
            return OuLoadDecision.Skip;
        if (request.Depth >= MaxDepth)
            return OuLoadDecision.DepthCapped;
        if (request.AlreadyLoaded >= MaxLoadedNodes)
            return OuLoadDecision.NodeCapped;
        return OuLoadDecision.Load;
    }
}

public readonly record struct OuLoadRequest(bool ChildrenLoaded, bool LoadInFlight, int Depth, int AlreadyLoaded);

public enum OuLoadDecision
{
    Load = 0,
    Skip = 1,
    DepthCapped = 2,
    NodeCapped = 3
}

public sealed record OuContainerNode(string DistinguishedName, string Name);

public sealed class OuChildrenResult
{
    public IReadOnlyList<OuContainerNode> Nodes { get; init; } = Array.Empty<OuContainerNode>();
    public bool Truncated { get; init; }
}

public static class OuContainerNodes
{
    public static string DisplayName(string? organizationalUnit, string? commonName, string? name, string? distinguishedName)
    {
        if (!string.IsNullOrWhiteSpace(organizationalUnit))
            return organizationalUnit.Trim();
        if (!string.IsNullOrWhiteSpace(commonName))
            return commonName.Trim();
        if (!string.IsNullOrWhiteSpace(name))
            return name.Trim();
        return LeafName(distinguishedName);
    }

    public static string LeafName(string? distinguishedName)
    {
        if (string.IsNullOrWhiteSpace(distinguishedName))
            return "(unknown)";
        if (DnParser.TryParse(distinguishedName, out var parsed) &&
            parsed.Rdns.Count > 0 &&
            parsed.Rdns[0].Attributes.Count > 0)
        {
            var value = parsed.Rdns[0].Attributes[0].Value;
            if (!string.IsNullOrWhiteSpace(value))
                return value;
        }

        return distinguishedName.Trim();
    }

    public static IReadOnlyList<OuContainerNode> Normalize(IEnumerable<OuContainerNode> nodes, int maxNodes)
    {
        ArgumentNullException.ThrowIfNull(nodes);
        if (maxNodes < 0)
            throw new ArgumentOutOfRangeException(nameof(maxNodes));

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var list = new List<OuContainerNode>();
        foreach (var node in nodes)
        {
            if (node == null || string.IsNullOrWhiteSpace(node.DistinguishedName))
                continue;
            var dn = node.DistinguishedName.Trim();
            if (!seen.Add(dn))
                continue;
            var label = string.IsNullOrWhiteSpace(node.Name) ? LeafName(dn) : node.Name.Trim();
            list.Add(new OuContainerNode(dn, label));
            if (list.Count >= maxNodes)
                break;
        }

        list.Sort(static (a, b) => string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase));
        return list;
    }
}

/// <summary>
/// Decides whether another paged LDAP result should be requested.
/// Stops on an empty page, an empty cookie, a repeated cookie, the result cap, or the page cap.
/// </summary>
public static class LdapPageCursor
{
    public static bool ShouldContinue(in LdapPage page)
    {
        if (page.EntriesOnPage <= 0)
            return false;
        if (page.Cookie is not { Length: > 0 } cookie)
            return false;
        if (page.PreviousCookie is { Length: > 0 } previous && cookie.AsSpan().SequenceEqual(previous))
            return false;
        if (page.Collected >= page.MaxResults)
            return false;
        if (page.PagesCompleted >= page.MaxPages)
            return false;
        return true;
    }
}

public readonly record struct LdapPage(
    int EntriesOnPage,
    byte[]? Cookie,
    byte[]? PreviousCookie,
    int Collected,
    int MaxResults,
    int PagesCompleted,
    int MaxPages);
