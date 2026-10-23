using ADScope.Core.Errors;
using ADScope.Core.Ldap;

namespace ADScope.Core.Tests;

public class OuBrowserTests
{
    [Fact]
    public void Container_filter_is_only_organizational_units_and_containers()
    {
        const string expected = "(|(objectClass=organizationalUnit)(objectClass=container))";
        Assert.Equal(expected, OuBrowser.ChildFilter);
        Assert.Equal(expected, SearchFilterBuilder.ContainerChildren());
        Assert.Equal(0, ParenthesisBalance(expected));
        Assert.StartsWith("(|", expected);
        Assert.EndsWith(")", expected);
        Assert.DoesNotContain("objectClass=user", expected, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("objectClass=computer", expected, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("objectClass=group", expected, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("objectClass=person", expected, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("objectClass=*", expected, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("builtinDomain", expected, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(false, false, 0, 0, OuLoadDecision.Load)]
    [InlineData(false, false, 1, 10, OuLoadDecision.Load)]
    [InlineData(false, false, 19, 1999, OuLoadDecision.Load)]
    [InlineData(true, false, 0, 0, OuLoadDecision.Skip)]
    [InlineData(false, true, 1, 0, OuLoadDecision.Skip)]
    [InlineData(true, true, 0, 0, OuLoadDecision.Skip)]
    [InlineData(false, false, 20, 0, OuLoadDecision.DepthCapped)]
    [InlineData(false, false, 21, 0, OuLoadDecision.DepthCapped)]
    [InlineData(false, false, 0, 2000, OuLoadDecision.NodeCapped)]
    [InlineData(false, false, 3, 5000, OuLoadDecision.NodeCapped)]
    public void Lazy_load_skips_work_that_is_already_done_or_past_the_cap(
        bool childrenLoaded, bool loadInFlight, int depth, int alreadyLoaded, OuLoadDecision expected)
    {
        var decision = OuBrowser.Decide(new OuLoadRequest(childrenLoaded, loadInFlight, depth, alreadyLoaded));
        Assert.Equal(expected, decision);
    }

    [Fact]
    public void Loaded_or_in_flight_wins_over_the_caps()
    {
        Assert.Equal(OuLoadDecision.Skip, OuBrowser.Decide(new OuLoadRequest(true, false, OuBrowser.MaxDepth, OuBrowser.MaxLoadedNodes)));
        Assert.Equal(OuLoadDecision.Skip, OuBrowser.Decide(new OuLoadRequest(false, true, OuBrowser.MaxDepth, OuBrowser.MaxLoadedNodes)));
    }

    [Fact]
    public void Paging_continues_only_while_a_new_cookie_and_room_remain()
    {
        var cookie = new byte[] { 1, 2, 3 };
        var next = new byte[] { 4, 5 };
        Assert.True(LdapPageCursor.ShouldContinue(Page(entries: 100, cookie, previous: null, collected: 100, pages: 1)));
        Assert.True(LdapPageCursor.ShouldContinue(Page(entries: 100, next, previous: cookie, collected: 200, pages: 2)));
        Assert.False(LdapPageCursor.ShouldContinue(Page(entries: 0, cookie, previous: null, collected: 100, pages: 2)));
        Assert.False(LdapPageCursor.ShouldContinue(Page(entries: 50, cookie: null, previous: cookie, collected: 150, pages: 2)));
        Assert.False(LdapPageCursor.ShouldContinue(Page(entries: 50, cookie: Array.Empty<byte>(), previous: cookie, collected: 150, pages: 2)));
        Assert.False(LdapPageCursor.ShouldContinue(Page(entries: 10, cookie.ToArray(), previous: cookie, collected: 110, pages: 2)));
        Assert.False(LdapPageCursor.ShouldContinue(Page(entries: 10, next, previous: cookie, collected: OuBrowser.MaxNodesPerLevel, pages: 3)));
        Assert.False(LdapPageCursor.ShouldContinue(Page(entries: 10, next, previous: cookie, collected: 10, pages: OuBrowser.MaxPages)));
    }

    [Fact]
    public void Display_name_prefers_ou_then_cn_then_name_then_the_dn_leaf()
    {
        Assert.Equal("Sales", OuContainerNodes.DisplayName("Sales", "Ignore", "Ignore", "OU=Sales,DC=example,DC=com"));
        Assert.Equal("Users", OuContainerNodes.DisplayName("  ", "Users", "Name", "CN=Users,DC=example,DC=com"));
        Assert.Equal("Name", OuContainerNodes.DisplayName(null, null, " Name ", "CN=Other,DC=example,DC=com"));
        Assert.Equal("West", OuContainerNodes.DisplayName(null, null, null, "OU=West,OU=Sales,DC=example,DC=com"));
        Assert.Equal("(unknown)", OuContainerNodes.DisplayName(null, null, " ", null));
    }

    [Fact]
    public void Normalize_drops_blank_and_duplicate_dns_and_caps_the_level()
    {
        var nodes = new[]
        {
            new OuContainerNode("OU=B,DC=example,DC=com", "B"),
            new OuContainerNode("ou=b,dc=example,dc=com", "duplicate"),
            new OuContainerNode("  ", "blank"),
            new OuContainerNode("OU=A,DC=example,DC=com", "A"),
            new OuContainerNode("OU=C,DC=example,DC=com", ""),
            new OuContainerNode("OU=D,DC=example,DC=com", "D")
        };

        var capped = OuContainerNodes.Normalize(nodes, 2);
        Assert.Equal(2, capped.Count);
        Assert.Equal(new[] { "A", "B" }, capped.Select(n => n.Name).ToArray());

        var all = OuContainerNodes.Normalize(nodes, 10);
        Assert.Equal(new[] { "A", "B", "C", "D" }, all.Select(n => n.Name).ToArray());
        Assert.Equal("OU=C,DC=example,DC=com", all[2].DistinguishedName);
    }

    [Fact]
    public void Slow_controller_message_names_the_server()
    {
        var message = DirectoryErrorFormatter.SlowController("dc1.example.com");
        Assert.Contains("dc1.example.com", message, StringComparison.Ordinal);
        Assert.Contains("did not answer in time", message, StringComparison.Ordinal);
        Assert.Contains("did not answer in time", DirectoryErrorFormatter.Format(85, "timeout", "dc1.example.com"), StringComparison.Ordinal);
        Assert.Contains("Couldn't reach a domain controller", DirectoryErrorFormatter.Format(81, null, "dc1.example.com"), StringComparison.Ordinal);
    }

    private static LdapPage Page(int entries, byte[]? cookie, byte[]? previous, int collected, int pages) =>
        new(entries, cookie, previous, collected, OuBrowser.MaxNodesPerLevel, pages, OuBrowser.MaxPages);

    private static int ParenthesisBalance(string filter)
    {
        var depth = 0;
        foreach (var c in filter)
        {
            if (c == '(')
                depth++;
            else if (c == ')')
                depth--;
            if (depth < 0)
                return depth;
        }

        return depth;
    }
}
