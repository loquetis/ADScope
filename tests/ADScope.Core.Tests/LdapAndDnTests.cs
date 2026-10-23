using ADScope.Core.Ldap;

namespace ADScope.Core.Tests;

public class LdapFilterTests
{
    [Theory]
    [InlineData("", "")]
    [InlineData("alice", "alice")]
    [InlineData("a*b", @"a\2ab")]
    [InlineData("a(b)c", @"a\28b\29c")]
    [InlineData(@"a\b", @"a\5cb")]
    [InlineData("*,(,)", @"\2a,\28,\29")]
    public void Escape_special_characters(string input, string expected)
    {
        Assert.Equal(expected, LdapFilter.Escape(input));
    }

    [Fact]
    public void Escape_null_and_nul()
    {
        Assert.Equal("", LdapFilter.Escape(null));
        Assert.Equal(@"\00", LdapFilter.Escape("\0"));
        Assert.Equal(@"a\00b", LdapFilter.Escape("a\0b"));
    }

    [Fact]
    public void Escape_does_not_touch_comma_or_space()
    {
        Assert.Equal("Doe, Jane", LdapFilter.Escape("Doe, Jane"));
    }

    [Fact]
    public void Escape_binary_is_lowercase_hex()
    {
        Assert.Equal(@"\00\0a\ff", LdapFilter.EscapeBinary(new byte[] { 0x00, 0x0A, 0xFF }));
    }
}

public class DnParserTests
{
    [Fact]
    public void Parses_standard_dn()
    {
        var dn = DnParser.Parse("CN=Alice,OU=Sales,OU=Users,DC=contoso,DC=com");
        Assert.Equal("Alice", dn.CommonName);
        Assert.Equal(new[] { "Sales", "Users" }, dn.OrganizationalUnits);
        Assert.Equal("contoso.com", dn.DomainDnsName);
        Assert.Equal("OU=Sales,OU=Users,DC=contoso,DC=com", dn.ParentDn);
        Assert.Equal("contoso.com / Users / Sales / Alice", dn.FriendlyPath);
        Assert.Equal("contoso.com / Users / Sales", dn.ContainerPath);
    }

    [Fact]
    public void Parses_escaped_comma_and_spaces_around_separators()
    {
        var dn = DnParser.Parse(@"CN=Doe\, John, OU=Users, DC=contoso, DC=com");
        Assert.Equal("Doe, John", dn.CommonName);
        Assert.Equal("OU=Users,DC=contoso,DC=com", dn.ParentDn);
        Assert.Equal("contoso.com", dn.DomainDnsName);
    }

    [Fact]
    public void Parses_hex_escapes_including_utf8()
    {
        var space = DnParser.Parse(@"CN=Space\20Here,DC=x,DC=y");
        Assert.Equal("Space Here", space.CommonName);

        var umlaut = DnParser.Parse(@"CN=\C3\A4,DC=x");
        Assert.Equal("ä", umlaut.CommonName);
    }

    [Fact]
    public void Parses_multivalued_rdn_and_semicolon()
    {
        var dn = DnParser.Parse("OU=Sales+OU=EMEA,DC=contoso,DC=com");
        Assert.Equal(2, dn.Rdns[0].Attributes.Count);
        Assert.Equal(new[] { "Sales", "EMEA" }, dn.OrganizationalUnits);

        var semi = DnParser.Parse("CN=Alice;OU=Users;DC=contoso;DC=com");
        Assert.Equal("Alice", semi.CommonName);
        Assert.Equal("contoso.com", semi.DomainDnsName);
    }

    [Fact]
    public void Parent_of_single_rdn_is_empty()
    {
        var dn = DnParser.Parse("DC=com");
        Assert.Equal("", dn.ParentDn);
        Assert.Equal("com", dn.FriendlyPath);
    }

    [Fact]
    public void Escape_roundtrip()
    {
        const string value = " Doe, \"Jane\" + #1 ";
        var escaped = DnParser.EscapeValue(value);
        Assert.Equal(value, DnParser.Unescape(escaped));
        Assert.StartsWith(@"\ ", escaped);
        Assert.Contains(@"\,", escaped);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("not a dn")]
    [InlineData("CN")]
    [InlineData("=Alice,DC=com")]
    public void Rejects_invalid_dn(string input)
    {
        Assert.False(DnParser.TryParse(input, out _));
        Assert.Throws<FormatException>(() => DnParser.Parse(input));
    }

    [Fact]
    public void Unescape_rejects_truncated_hex()
    {
        Assert.Throws<FormatException>(() => DnParser.Unescape(@"\2"));
        Assert.Throws<FormatException>(() => DnParser.Unescape(@"\"));
    }
}

public class SidConverterTests
{
    [Theory]
    [InlineData("S-1-1-0")]
    [InlineData("S-1-5-18")]
    [InlineData("S-1-5-32-544")]
    [InlineData("S-1-5-21-2127521184-1604012920-1887927527-72713")]
    public void Roundtrip(string sid)
    {
        var bytes = SidConverter.Parse(sid);
        Assert.Equal(sid, SidConverter.ToString(bytes));
        Assert.Equal(bytes, SidConverter.Parse(sid.ToLowerInvariant()));
    }

    [Fact]
    public void Everyone_sid_bytes()
    {
        var bytes = SidConverter.Parse("S-1-1-0");
        Assert.Equal(new byte[] { 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00 }, bytes);
    }

    [Fact]
    public void Replace_rid_builds_primary_group_sid()
    {
        var user = "S-1-5-21-100-200-300-1105";
        Assert.Equal("S-1-5-21-100-200-300-513", SidConverter.ReplaceRid(user, 513));
    }

    [Theory]
    [InlineData("")]
    [InlineData("S-1")]
    [InlineData("X-1-5-32-544")]
    [InlineData("S-1-5-nope")]
    public void TryParse_rejects_invalid(string sid)
    {
        Assert.False(SidConverter.TryParse(sid, out _));
    }

    [Fact]
    public void Well_known_administrators()
    {
        Assert.Equal("Administrators", WellKnownSids.TryGet("S-1-5-32-544"));
        Assert.Equal("Everyone", WellKnownSids.TryGet("s-1-1-0"));
    }

    [Fact]
    public void Guid_filter_uses_ad_byte_order()
    {
        var guid = Guid.Parse("00112233-4455-6677-8899-aabbccddeeff");
        var filter = LdapFilter.EscapeBinary(guid.ToByteArray());
        Assert.StartsWith(@"\", filter);
        Assert.Equal(16 * 3, filter.Length);
        Assert.Equal(guid, new Guid(SidRoundTrip(filter)));
    }

    private static byte[] SidRoundTrip(string escaped)
    {
        var hex = escaped.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        return hex.Select(h => Convert.ToByte(h, 16)).ToArray();
    }
}
