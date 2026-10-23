using ADScope.Core.Accounts;
using ADScope.Core.Models;

namespace ADScope.Core.Ldap;

public static class SearchFilterBuilder
{
    public const string BitAndRule = "1.2.840.113556.1.4.803";
    public const string InChainRule = "1.2.840.113556.1.4.1941";
    public const int AccountDisableBit = 2;
    public const int PasswordNeverExpiresBit = 65536;

    public static string QuickSearch(string term, ObjectTypeFlags types)
    {
        if (string.IsNullOrWhiteSpace(term))
            throw new ArgumentException("Search text is required.", nameof(term));

        term = term.Trim();
        if (term.Length > 256)
            throw new ArgumentException("Search text is too long.", nameof(term));

        var classes = ClassClause(types);
        if (Guid.TryParse(term, out var guid))
            return $"(&{classes}(objectGUID={LdapFilter.EscapeBinary(guid.ToByteArray())}))";

        if (SidConverter.TryParse(term, out var sid))
            return $"(&{classes}(objectSid={LdapFilter.EscapeBinary(sid)}))";

        if (DnParser.TryParse(term, out var dn) && dn.GetAll("DC").Count > 0 && dn.Rdns.Count >= 2)
            return $"(&{classes}(distinguishedName={LdapFilter.Escape(term)}))";

        var escaped = LdapFilter.Escape(term);
        var or = "(|" +
                 $"(cn=*{escaped}*)" +
                 $"(name=*{escaped}*)" +
                 $"(displayName=*{escaped}*)" +
                 $"(sAMAccountName=*{escaped}*)" +
                 $"(userPrincipalName=*{escaped}*)" +
                 $"(mail=*{escaped}*)" +
                 $"(description=*{escaped}*)" +
                 $"(dNSHostName=*{escaped}*))";
        return $"(&{classes}{or})";
    }

    public static bool IsSpecificIdentifier(string? term)
    {
        if (string.IsNullOrWhiteSpace(term))
            return false;
        term = term.Trim();
        if (Guid.TryParse(term, out _))
            return true;
        if (SidConverter.TryParse(term, out _))
            return true;
        return DnParser.TryParse(term, out var dn) && dn.GetAll("DC").Count > 0 && dn.Rdns.Count >= 2;
    }

    public static string Stale(ObjectTypeFlags types, long cutoffFileTime, bool includeNeverLoggedOn)
    {
        var logon = includeNeverLoggedOn
            ? $"(|(lastLogonTimestamp<={cutoffFileTime.ToString(CultureInfo.InvariantCulture)})(!(lastLogonTimestamp=*)))"
            : $"(lastLogonTimestamp<={cutoffFileTime.ToString(CultureInfo.InvariantCulture)})";
        return $"(&{ClassClause(types)}{logon})";
    }

    public static string LockedUsers() =>
        "(&(objectCategory=person)(objectClass=user)(lockoutTime>=1))";

    public static string Disabled(ObjectTypeFlags types)
    {
        var flags = types & (ObjectTypeFlags.User | ObjectTypeFlags.Computer);
        if (flags == ObjectTypeFlags.None)
            throw new ArgumentException("Select users, computers, or both.", nameof(types));
        return $"(&{ClassClause(flags)}(userAccountControl:{BitAndRule}:={AccountDisableBit}))";
    }

    public static string PasswordsExpiring(TimeSpan maxPasswordAge, int withinDays, DateTimeOffset utcNow, bool includeAlreadyExpired)
    {
        var window = PasswordExpiryEvaluator.Window(maxPasswordAge, withinDays, utcNow, includeAlreadyExpired);
        var upper = window.NewestPwdLastSetFileTime.ToString(CultureInfo.InvariantCulture);
        var bounds = window.OldestPwdLastSetFileTime is long oldest
            ? $"(pwdLastSet>={oldest.ToString(CultureInfo.InvariantCulture)})(pwdLastSet<={upper})"
            : $"(pwdLastSet>=1)(pwdLastSet<={upper})";
        return $"(&(objectCategory=person)(objectClass=user){bounds}" +
               $"(!(pwdLastSet=0))" +
               $"(!(userAccountControl:{BitAndRule}:={PasswordNeverExpiresBit}))" +
               $"(!(userAccountControl:{BitAndRule}:={AccountDisableBit})))";
    }

    public static string NestedGroupsContaining(string memberDn) =>
        $"(&(objectCategory=group)(member:{InChainRule}:={LdapFilter.Escape(memberDn)}))";

    public static string NestedMembersOf(string groupDn) =>
        $"(memberOf:{InChainRule}:={LdapFilter.Escape(groupDn)})";

    public static string ContainerChildren() => OuBrowser.ChildFilter;

    public static string ObjectsInContainer() =>
        "(|(objectClass=user)(objectClass=group)(objectClass=contact))";

    public static string SidEqualsAny(IReadOnlyList<byte[]> sids)
    {
        if (sids.Count == 0)
            throw new ArgumentException("At least one SID is required.", nameof(sids));
        var clauses = string.Concat(sids.Select(s => $"(objectSid={LdapFilter.EscapeBinary(s)})"));
        return sids.Count == 1 ? clauses : $"(|{clauses})";
    }

    public static string ClassClause(ObjectTypeFlags types)
    {
        var parts = new List<string>(3);
        if (types.HasFlag(ObjectTypeFlags.User))
            parts.Add("(&(objectCategory=person)(objectClass=user))");
        if (types.HasFlag(ObjectTypeFlags.Computer))
            parts.Add("(objectCategory=computer)");
        if (types.HasFlag(ObjectTypeFlags.Group))
            parts.Add("(objectCategory=group)");
        if (parts.Count == 0)
            throw new ArgumentException("Select at least one object type.", nameof(types));
        return parts.Count == 1 ? parts[0] : "(|" + string.Concat(parts) + ")";
    }
}
