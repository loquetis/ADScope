using ADScope.Core.Laps;
using ADScope.Core.Ldap;
using ADScope.Core.Models;

namespace ADScope.Core.Accounts;

public static class DirectoryObjectFactory
{
    public static DirectoryObjectKind DetectKind(IEnumerable<string> objectClasses)
    {
        var set = new HashSet<string>(objectClasses, StringComparer.OrdinalIgnoreCase);
        if (set.Contains("computer"))
            return DirectoryObjectKind.Computer;
        if (set.Contains("group"))
            return DirectoryObjectKind.Group;
        if (set.Contains("organizationalUnit"))
            return DirectoryObjectKind.OrganizationalUnit;
        if (set.Contains("contact"))
            return DirectoryObjectKind.Contact;
        if (set.Contains("user") || set.Contains("person"))
            return DirectoryObjectKind.User;
        if (set.Contains("container") || set.Contains("builtinDomain") || set.Contains("domainDNS"))
            return DirectoryObjectKind.Container;
        return DirectoryObjectKind.Unknown;
    }

    public static DirectoryObject Create(
        string distinguishedName,
        IReadOnlyDictionary<string, IReadOnlyList<string>> attributes,
        IReadOnlyDictionary<string, byte[]>? binary = null,
        TimeSpan? maxPasswordAge = null,
        DateTimeOffset? utcNow = null,
        int soonDays = 14)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(distinguishedName);
        var now = utcNow ?? DateTimeOffset.UtcNow;
        var classes = GetAll(attributes, "objectClass");
        var kind = DetectKind(classes);
        var sam = GetOne(attributes, "sAMAccountName");
        var display = GetOne(attributes, "displayName");
        var cn = GetOne(attributes, "cn");
        var nameAttr = GetOne(attributes, "name");
        ParsedDn? parsed = DnParser.TryParse(distinguishedName, out var dn) ? dn : null;
        var name = FirstNonEmpty(display, cn, nameAttr, sam, parsed?.CommonName) ?? distinguishedName;

        string? sid = null;
        Guid? guid = null;
        if (binary != null)
        {
            if (TryGetBytes(binary, "objectSid", out var sidBytes) && sidBytes.Length >= 8)
            {
                try { sid = SidConverter.ToString(sidBytes); }
                catch (FormatException) { sid = null; }
            }

            if (TryGetBytes(binary, "objectGuid", out var guidBytes) && guidBytes.Length == 16)
                guid = new Guid(guidBytes);
        }

        var uac = (int)(GetInt64(attributes, "userAccountControl") ?? 0);
        var lockout = GetInt64(attributes, "lockoutTime") ?? 0;
        var accountExpires = GetInt64(attributes, "accountExpires") ?? 0;
        var pwdLastRaw = GetInt64(attributes, "pwdLastSet");
        var mustChange = pwdLastRaw == 0 && kind == DirectoryObjectKind.User;
        var pwdLastSet = pwdLastRaw is > 0 ? AdTime.ToDateTimeOffset(pwdLastRaw) : null;
        var never = AccountFlags.PasswordDoesNotExpire(uac);
        var computed = AdTime.ToDateTimeOffset(GetInt64(attributes, "msDS-UserPasswordExpiryTimeComputed"));
        var expiry = kind == DirectoryObjectKind.User
            ? PasswordExpiryEvaluator.Evaluate(pwdLastSet, maxPasswordAge, never, mustChange, now, soonDays, computed)
            : new PasswordExpiryEvaluation(false, false, false, false, null, null);

        var lastLogon = AdTime.ToDateTimeOffset(GetInt64(attributes, "lastLogon"));
        var replicated = AdTime.ToDateTimeOffset(GetInt64(attributes, "lastLogonTimestamp"));
        var last = Later(lastLogon, replicated);
        var lastNote = DescribeLastLogon(lastLogon, replicated);

        GroupClassification? group = null;
        if (kind == DirectoryObjectKind.Group)
            group = GroupTypeParser.Classify((int)(GetInt64(attributes, "groupType") ?? 0));

        LapsSecret? laps = null;
        if (kind == DirectoryObjectKind.Computer)
        {
            laps = LapsPasswordParser.ParseWindowsLapsJson(GetOne(attributes, "msLAPS-Password"))
                   ?? LapsPasswordParser.ParseLegacy(
                       GetOne(attributes, "ms-Mcs-AdmPwd"),
                       AdTime.ToDateTimeOffset(GetInt64(attributes, "ms-Mcs-AdmPwdExpirationTime")));
        }

        int? primaryId = null;
        string? primarySid = null;
        if (kind is DirectoryObjectKind.User or DirectoryObjectKind.Computer)
        {
            var rid = GetInt64(attributes, "primaryGroupID");
            if (rid is > 0 and <= int.MaxValue)
            {
                primaryId = (int)rid.Value;
                if (sid != null)
                    primarySid = SidConverter.ReplaceRid(sid, primaryId.Value);
            }
        }

        var memberOf = ToRefs(GetAll(attributes, "memberOf"));
        if (primarySid != null)
        {
            var label = WellKnownSids.TryGet(primarySid) ?? $"Primary group RID {primaryId}";
            memberOf.Insert(0, new GroupRef(primarySid, label, DirectoryObjectKind.Group));
        }

        return new DirectoryObject
        {
            DistinguishedName = distinguishedName,
            Name = name,
            Kind = kind,
            SamAccountName = sam,
            UserPrincipalName = GetOne(attributes, "userPrincipalName"),
            Email = GetOne(attributes, "mail"),
            Description = GetOne(attributes, "description"),
            Sid = sid,
            ObjectGuid = guid,
            Title = GetOne(attributes, "title"),
            Department = GetOne(attributes, "department"),
            ManagerDn = GetOne(attributes, "manager"),
            Company = GetOne(attributes, "company"),
            LastLogon = last,
            LastLogonNote = lastNote,
            PasswordLastSet = pwdLastSet,
            PasswordExpires = expiry.ExpiresUtc,
            PasswordNeverExpires = expiry.NeverExpires,
            MustChangePassword = expiry.MustChangeAtNextLogon,
            PasswordExpired = expiry.Expired,
            Enabled = !AccountFlags.IsDisabled(uac),
            Locked = AccountFlags.IsLockedOut(lockout),
            AccountExpired = AccountFlags.IsAccountExpired(accountExpires, now),
            UserAccountControl = uac,
            MemberOf = memberOf,
            Members = ToRefs(GetAll(attributes, "member")),
            DnsHostName = GetOne(attributes, "dNSHostName"),
            OperatingSystem = GetOne(attributes, "operatingSystem"),
            OperatingSystemVersion = GetOne(attributes, "operatingSystemVersion"),
            GroupCategory = group?.Category,
            GroupScope = group?.Scope,
            ManagedByDn = GetOne(attributes, "managedBy"),
            Laps = laps,
            ParentDn = parsed?.ParentDn ?? "",
            ContainerPath = parsed?.ContainerPath ?? "",
            WhenCreated = AdTime.ParseGeneralizedTime(GetOne(attributes, "whenCreated")),
            PrimaryGroupId = primaryId,
            PrimaryGroupSid = primarySid
        };
    }

    private static string DescribeLastLogon(DateTimeOffset? lastLogon, DateTimeOffset? replicated)
    {
        if (lastLogon != null && replicated != null)
        {
            return lastLogon >= replicated
                ? "Showing this domain controller's lastLogon, which is not replicated."
                : "Showing replicated lastLogonTimestamp, which can lag by up to 14 days.";
        }

        if (lastLogon != null)
            return "Showing this domain controller's lastLogon, which is not replicated.";
        if (replicated != null)
            return "Showing replicated lastLogonTimestamp, which can lag by up to 14 days.";
        return "No logon has been recorded.";
    }

    private static List<GroupRef> ToRefs(IReadOnlyList<string> dns)
    {
        var list = new List<GroupRef>(dns.Count);
        foreach (var dn in dns)
        {
            if (string.IsNullOrWhiteSpace(dn))
                continue;
            var name = DnParser.TryParse(dn, out var parsed)
                ? parsed.CommonName ?? parsed.Rdns[0].Attributes[0].Value
                : dn;
            var kind = dn.Contains("OU=", StringComparison.OrdinalIgnoreCase)
                ? DirectoryObjectKind.Unknown
                : DirectoryObjectKind.Group;
            list.Add(new GroupRef(dn, name, kind));
        }

        list.Sort((a, b) => string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase));
        return list;
    }

    private static DateTimeOffset? Later(DateTimeOffset? a, DateTimeOffset? b)
    {
        if (a is null) return b;
        if (b is null) return a;
        return a >= b ? a : b;
    }

    private static string? FirstNonEmpty(params string?[] values)
    {
        foreach (var value in values)
        {
            if (!string.IsNullOrWhiteSpace(value))
                return value;
        }

        return null;
    }

    private static string? GetOne(IReadOnlyDictionary<string, IReadOnlyList<string>> attributes, string name)
    {
        var all = GetAll(attributes, name);
        return all.Count == 0 ? null : all[0];
    }

    private static IReadOnlyList<string> GetAll(IReadOnlyDictionary<string, IReadOnlyList<string>> attributes, string name)
    {
        if (attributes.TryGetValue(name, out var direct))
            return direct;
        foreach (var pair in attributes)
        {
            if (pair.Key.Equals(name, StringComparison.OrdinalIgnoreCase))
                return pair.Value;
        }

        return Array.Empty<string>();
    }

    private static long? GetInt64(IReadOnlyDictionary<string, IReadOnlyList<string>> attributes, string name)
    {
        var text = GetOne(attributes, name);
        if (text == null)
            return null;
        return long.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var value) ? value : null;
    }

    private static bool TryGetBytes(IReadOnlyDictionary<string, byte[]> binary, string name, out byte[] bytes)
    {
        if (binary.TryGetValue(name, out bytes!))
            return true;
        foreach (var pair in binary)
        {
            if (pair.Key.Equals(name, StringComparison.OrdinalIgnoreCase))
            {
                bytes = pair.Value;
                return true;
            }
        }

        bytes = Array.Empty<byte>();
        return false;
    }
}
