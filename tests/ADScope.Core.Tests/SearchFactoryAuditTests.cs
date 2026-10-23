using ADScope.Core.Accounts;
using ADScope.Core.Errors;
using ADScope.Core.Audit;
using ADScope.Core.Export;
using ADScope.Core.Laps;
using ADScope.Core.Ldap;
using ADScope.Core.Models;
using ADScope.Core.Recent;
using ADScope.Core.Text;

namespace ADScope.Core.Tests;

public class SearchFilterTests
{
    [Fact]
    public void Quick_search_escapes_injection()
    {
        var term = "admin)(|(objectClass=*";
        var filter = SearchFilterBuilder.QuickSearch(term, ObjectTypeFlags.All);
        Assert.DoesNotContain(")(|(objectClass=*", filter, StringComparison.Ordinal);
        Assert.Contains(@"admin\29\28|\28objectClass=\2a", filter, StringComparison.Ordinal);
        Assert.True(ParenthesesBalanced(filter));
        Assert.Contains("objectCategory=person", filter, StringComparison.Ordinal);
        Assert.Contains("objectCategory=computer", filter, StringComparison.Ordinal);
        Assert.Contains("objectCategory=group", filter, StringComparison.Ordinal);
    }

    [Fact]
    public void Quick_search_guid_and_sid_are_binary_equality()
    {
        var guid = Guid.Parse("00112233-4455-6677-8899-aabbccddeeff");
        var guidFilter = SearchFilterBuilder.QuickSearch(guid.ToString(), ObjectTypeFlags.User);
        Assert.Contains("objectGUID=" + LdapFilter.EscapeBinary(guid.ToByteArray()), guidFilter, StringComparison.Ordinal);
        Assert.DoesNotContain("sAMAccountName", guidFilter, StringComparison.Ordinal);

        const string sid = "S-1-5-21-1-2-3-1000";
        var sidFilter = SearchFilterBuilder.QuickSearch(sid, ObjectTypeFlags.Computer);
        Assert.Contains("objectSid=" + LdapFilter.EscapeBinary(SidConverter.Parse(sid)), sidFilter, StringComparison.Ordinal);
        Assert.Contains("objectCategory=computer", sidFilter, StringComparison.Ordinal);
        Assert.DoesNotContain("objectCategory=person", sidFilter, StringComparison.Ordinal);
    }

    [Fact]
    public void Quick_search_dn_is_equality()
    {
        const string dn = "CN=Alice,OU=Users,DC=contoso,DC=com";
        var filter = SearchFilterBuilder.QuickSearch(dn, ObjectTypeFlags.User);
        Assert.Contains("(distinguishedName=" + LdapFilter.Escape(dn) + ")", filter, StringComparison.Ordinal);
        Assert.True(SearchFilterBuilder.IsSpecificIdentifier(dn));
        Assert.False(SearchFilterBuilder.IsSpecificIdentifier("al"));
    }

    [Fact]
    public void Stale_locked_disabled_and_expiry_filters()
    {
        var now = new DateTimeOffset(2026, 10, 18, 0, 0, 0, TimeSpan.Zero);
        var cutoff = StaleAccountEvaluator.CutoffFileTimeUtc(now, 90);
        var stale = SearchFilterBuilder.Stale(ObjectTypeFlags.User | ObjectTypeFlags.Computer, cutoff, includeNeverLoggedOn: true);
        Assert.Contains($"(lastLogonTimestamp<={cutoff})", stale, StringComparison.Ordinal);
        Assert.Contains("(!(lastLogonTimestamp=*))", stale, StringComparison.Ordinal);
        Assert.True(ParenthesesBalanced(stale));

        var staleOnly = SearchFilterBuilder.Stale(ObjectTypeFlags.Computer, cutoff, false);
        Assert.DoesNotContain("!(lastLogonTimestamp=*)", staleOnly, StringComparison.Ordinal);

        Assert.Contains("(lockoutTime>=1)", SearchFilterBuilder.LockedUsers(), StringComparison.Ordinal);
        var disabled = SearchFilterBuilder.Disabled(ObjectTypeFlags.User | ObjectTypeFlags.Computer);
        Assert.Contains("1.2.840.113556.1.4.803:=2", disabled, StringComparison.Ordinal);

        var expiring = SearchFilterBuilder.PasswordsExpiring(TimeSpan.FromDays(90), 14, now, includeAlreadyExpired: false);
        Assert.Contains("1.2.840.113556.1.4.803:=65536", expiring, StringComparison.Ordinal);
        Assert.Contains("(!(pwdLastSet=0))", expiring, StringComparison.Ordinal);
        Assert.True(ParenthesesBalanced(expiring));
        Assert.DoesNotContain("password=", expiring, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Nested_membership_escapes_dn()
    {
        var filter = SearchFilterBuilder.NestedGroupsContaining("CN=Alice (admin),DC=x");
        Assert.Contains(@"CN=Alice \28admin\29,DC=x", filter, StringComparison.Ordinal);
        Assert.Contains("1.2.840.113556.1.4.1941", filter, StringComparison.Ordinal);
        Assert.True(ParenthesesBalanced(filter));
    }

    [Fact]
    public void Requires_a_type_and_text()
    {
        Assert.Throws<ArgumentException>(() => SearchFilterBuilder.QuickSearch("  ", ObjectTypeFlags.User));
        Assert.Throws<ArgumentException>(() => SearchFilterBuilder.ClassClause(ObjectTypeFlags.None));
        Assert.Throws<ArgumentException>(() => SearchFilterBuilder.Disabled(ObjectTypeFlags.Group));
    }

    private static bool ParenthesesBalanced(string filter)
    {
        var depth = 0;
        for (var i = 0; i < filter.Length; i++)
        {
            if (filter[i] == '\\')
            {
                i += 2;
                continue;
            }

            if (filter[i] == '(') depth++;
            else if (filter[i] == ')') depth--;
            if (depth < 0) return false;
        }

        return depth == 0;
    }
}

public class DirectoryObjectFactoryTests
{
    private static readonly DateTimeOffset Now = new(2026, 10, 18, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void Builds_a_locked_disabled_user()
    {
        var sid = SidConverter.Parse("S-1-5-21-1-2-3-1105");
        var pwdLast = AdTime.ToFileTimeUtc(Now.AddDays(-10));
        var attributes = new Dictionary<string, IReadOnlyList<string>>
        {
            ["objectClass"] = new[] { "top", "person", "organizationalPerson", "user" },
            ["displayName"] = new[] { "Alice Admin" },
            ["sAMAccountName"] = new[] { "alice" },
            ["userPrincipalName"] = new[] { "alice@contoso.com" },
            ["mail"] = new[] { "alice@contoso.com" },
            ["title"] = new[] { "Engineer" },
            ["department"] = new[] { "IT" },
            ["manager"] = new[] { "CN=Bob,OU=Users,DC=contoso,DC=com" },
            ["description"] = new[] { "Desk" },
            ["userAccountControl"] = new[] { (AccountFlags.NormalAccount | AccountFlags.AccountDisable).ToString() },
            ["lockoutTime"] = new[] { "132000" },
            ["pwdLastSet"] = new[] { pwdLast.ToString() },
            ["lastLogonTimestamp"] = new[] { AdTime.ToFileTimeUtc(Now.AddDays(-2)).ToString() },
            ["lastLogon"] = new[] { AdTime.ToFileTimeUtc(Now.AddDays(-1)).ToString() },
            ["accountExpires"] = new[] { "0" },
            ["memberOf"] = new[] { "CN=App Users,OU=Groups,DC=contoso,DC=com" },
            ["primaryGroupID"] = new[] { "513" },
            ["whenCreated"] = new[] { "20200101000000.0Z" }
        };
        var binary = new Dictionary<string, byte[]> { ["objectSid"] = sid, ["objectGuid"] = Guid.Parse("00112233-4455-6677-8899-aabbccddeeff").ToByteArray() };

        var user = DirectoryObjectFactory.Create(
            "CN=Alice Admin,OU=Users,DC=contoso,DC=com",
            attributes,
            binary,
            TimeSpan.FromDays(90),
            Now);

        Assert.Equal(DirectoryObjectKind.User, user.Kind);
        Assert.Equal("Alice Admin", user.Name);
        Assert.False(user.Enabled);
        Assert.True(user.Locked);
        Assert.False(user.AccountExpired);
        Assert.Equal("alice@contoso.com", user.UserPrincipalName);
        Assert.Equal("Engineer", user.Title);
        Assert.Equal("IT", user.Department);
        Assert.Equal(Now.AddDays(-1), user.LastLogon);
        Assert.Contains("lastLogon", user.LastLogonNote, StringComparison.Ordinal);
        Assert.Equal("OU=Users,DC=contoso,DC=com", user.ParentDn);
        Assert.Equal("contoso.com / Users", user.ContainerPath);
        Assert.Equal("S-1-5-21-1-2-3-513", user.PrimaryGroupSid);
        Assert.Equal("S-1-5-21-1-2-3-513", user.MemberOf[0].DistinguishedName);
        Assert.Contains(user.MemberOf, g => g.Name == "App Users");
        Assert.Equal("Disabled, Locked", user.StatusText);
        Assert.False(user.PasswordNeverExpires);
        Assert.Equal(Now.AddDays(80), user.PasswordExpires);
    }

    [Fact]
    public void Computer_prefers_windows_laps_and_detects_kind_before_user_class()
    {
        var attributes = new Dictionary<string, IReadOnlyList<string>>
        {
            ["objectClass"] = new[] { "top", "person", "organizationalPerson", "user", "computer" },
            ["cn"] = new[] { "CLIENT01" },
            ["dNSHostName"] = new[] { "client01.contoso.com" },
            ["operatingSystem"] = new[] { "Windows 11 Pro" },
            ["operatingSystemVersion"] = new[] { "10.0 (22631)" },
            ["userAccountControl"] = new[] { (AccountFlags.WorkstationTrust).ToString() },
            ["msLAPS-Password"] = new[] { """{"n":"Administrator","t":"2026-10-01T00:00:00Z","p":"Local-Secret"}""" },
            ["ms-Mcs-AdmPwd"] = new[] { "legacy-should-not-win" }
        };

        var computer = DirectoryObjectFactory.Create("CN=CLIENT01,OU=Workstations,DC=contoso,DC=com", attributes, utcNow: Now);
        Assert.Equal(DirectoryObjectKind.Computer, computer.Kind);
        Assert.Equal("client01.contoso.com", computer.DnsHostName);
        Assert.Equal("Windows 11 Pro", computer.OperatingSystem);
        Assert.NotNull(computer.Laps);
        Assert.Equal("Windows LAPS", computer.Laps!.Source);
        Assert.Equal("Administrator", computer.Laps.Account);
        Assert.Equal("Local-Secret", computer.Laps.Password);
        Assert.Equal(new DateTimeOffset(2026, 10, 1, 0, 0, 0, TimeSpan.Zero), computer.Laps.UpdatedUtc);
        Assert.True(computer.Enabled);
    }

    [Fact]
    public void Group_scope_and_members()
    {
        var attributes = new Dictionary<string, IReadOnlyList<string>>
        {
            ["objectClass"] = new[] { "top", "group" },
            ["cn"] = new[] { "App Users" },
            ["sAMAccountName"] = new[] { "App Users" },
            ["groupType"] = new[] { (GroupTypeParser.SecurityEnabled | GroupTypeParser.Global).ToString() },
            ["member"] = new[] { "CN=Alice,OU=Users,DC=contoso,DC=com", "CN=Bob,OU=Users,DC=contoso,DC=com" },
            ["managedBy"] = new[] { "CN=Alice,OU=Users,DC=contoso,DC=com" }
        };
        var group = DirectoryObjectFactory.Create("CN=App Users,OU=Groups,DC=contoso,DC=com", attributes, utcNow: Now);
        Assert.Equal("Security", group.GroupCategory);
        Assert.Equal("Global", group.GroupScope);
        Assert.Equal(2, group.Members.Count);
        Assert.Equal("Alice", group.Members[0].Name);
        Assert.Equal("Security · Global", group.StatusText);
        Assert.Null(group.Laps);
    }

    [Fact]
    public void Legacy_laps_and_empty_windows_json()
    {
        Assert.Null(LapsPasswordParser.ParseWindowsLapsJson("not-json"));
        Assert.Null(LapsPasswordParser.ParseWindowsLapsJson("""{"n":"Administrator"}"""));
        var legacy = LapsPasswordParser.ParseLegacy("abc", null);
        Assert.Equal("Legacy LAPS (ms-Mcs-AdmPwd)", legacy!.Source);
        Assert.Null(LapsPasswordParser.ParseLegacy("", null));
    }
}

public class AuditExportRecentTests
{
    [Fact]
    public void Audit_redacts_passwords_and_laps()
    {
        var log = new SessionAuditLog();
        log.Record(
            "Reset password",
            "CN=Alice,DC=contoso,DC=com",
            AuditOutcome.Success,
            "password=Sup3rSecret! extra pwd: hunter2",
            secretToRedact: "Sup3rSecret!");
        log.Record("View LAPS password", "CN=CLIENT01,DC=contoso,DC=com", AuditOutcome.Success, "laps=Local-Secret");
        var text = string.Join("\n", log.Entries.Select(e => e.Action + " " + e.Detail));
        Assert.DoesNotContain("Sup3rSecret!", text, StringComparison.Ordinal);
        Assert.DoesNotContain("hunter2", text, StringComparison.Ordinal);
        Assert.DoesNotContain("Local-Secret", text, StringComparison.Ordinal);
        Assert.Contains("[redacted]", text, StringComparison.Ordinal);
        var exported = CsvExporter.ExportAudit(log.Entries);
        Assert.Contains("Reset password", exported, StringComparison.Ordinal);
        Assert.Contains("[redacted]", exported, StringComparison.Ordinal);
        Assert.DoesNotContain("Sup3rSecret!", CsvExporter.ExportAudit(log.Entries), StringComparison.Ordinal);
    }

    [Fact]
    public void Csv_quotes_and_omits_secrets()
    {
        Assert.Equal("plain", CsvExporter.Escape("plain"));
        Assert.Equal("\"a,b\"", CsvExporter.Escape("a,b"));
        Assert.Equal("\"say \"\"hi\"\"\"", CsvExporter.Escape("say \"hi\""));

        var user = DirectoryObjectFactory.Create(
            "CN=Alice,OU=Users,DC=contoso,DC=com",
            new Dictionary<string, IReadOnlyList<string>>
            {
                ["objectClass"] = new[] { "user" },
                ["cn"] = new[] { "Alice, Jr" },
                ["description"] = new[] { "line\n2" },
                ["sAMAccountName"] = new[] { "alice" }
            });
        var csv = CsvExporter.ExportSearch(new[] { user });
        Assert.StartsWith("\uFEFF", csv);
        Assert.Contains("\"Alice, Jr\"", csv, StringComparison.Ordinal);
        Assert.Contains("\"line\n2\"", csv, StringComparison.Ordinal);
        Assert.DoesNotContain("unicodePwd", csv, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("LAPS", csv, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Recent_store_is_mru_and_capped()
    {
        var store = new RecentObjectStore(2);
        var first = new RecentObject("CN=A,DC=x", "A", DirectoryObjectKind.User, DateTimeOffset.UnixEpoch);
        var second = new RecentObject("CN=B,DC=x", "B", DirectoryObjectKind.Computer, DateTimeOffset.UnixEpoch);
        var third = new RecentObject("cn=a,dc=x", "A again", DirectoryObjectKind.User, DateTimeOffset.UnixEpoch.AddDays(1));
        store.Touch(first);
        store.Touch(second);
        store.Touch(third);
        Assert.Equal(2, store.Items.Count);
        Assert.Equal("A again", store.Items[0].DisplayName);
        Assert.Equal("B", store.Items[1].DisplayName);
        Assert.DoesNotContain(store.Items, i => i.DisplayName == "A");
    }

    [Fact]
    public void Relative_time_and_error_messages()
    {
        var now = new DateTimeOffset(2026, 10, 18, 12, 0, 0, TimeSpan.Zero);
        Assert.Equal("Never", DisplayFormat.Relative(null, now));
        Assert.Equal("just now", DisplayFormat.Relative(now.AddSeconds(-10), now));
        Assert.Equal("5 days ago", DisplayFormat.Relative(now.AddDays(-5).AddHours(-1), now));
        Assert.Equal("Yes", DisplayFormat.YesNo(true));

        var denied = DirectoryErrorFormatter.Format(50, null, "dc01.contoso.com", "CN=Alice,DC=contoso,DC=com");
        Assert.Contains("Access denied", denied, StringComparison.Ordinal);
        Assert.Contains("CN=Alice", denied, StringComparison.Ordinal);
        var down = Core.Errors.DirectoryErrorFormatter.Format(81, null, "dc01", null);
        Assert.Contains("Couldn't reach a domain controller", down, StringComparison.Ordinal);
        var creds = Core.Errors.DirectoryErrorFormatter.Format(49, "invalid", "dc01", null);
        Assert.Contains("credentials", creds, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Reset password", KnownDirectoryRights.Describe(new Guid("00299570-246d-11d0-a768-00aa006e0529")), StringComparison.Ordinal);
        Assert.Null(KnownDirectoryRights.Describe(Guid.Empty));
    }
}
