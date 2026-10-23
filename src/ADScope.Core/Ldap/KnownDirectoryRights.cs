namespace ADScope.Core.Ldap;

public static class KnownDirectoryRights
{
    private static readonly Dictionary<Guid, string> Map = new()
    {
        [new Guid("00299570-246d-11d0-a768-00aa006e0529")] = "Reset password",
        [new Guid("ab721a53-1e2f-11d0-9819-00aa0040529b")] = "Change password",
        [new Guid("bf967aba-0de6-11d0-a285-00aa003049e2")] = "User objects",
        [new Guid("bf967a86-0de6-11d0-a285-00aa003049e2")] = "Computer objects",
        [new Guid("bf967a9c-0de6-11d0-a285-00aa003049e2")] = "Group objects",
        [new Guid("e45795b2-9455-11d1-aebd-0000f80367c1")] = "Personal information",
        [new Guid("77b5b886-944a-11d1-aebd-0000f80367c1")] = "General information",
        [new Guid("e48d0154-bcf8-11d1-8702-00c04fb96050")] = "Public information",
        [new Guid("4c164200-20c0-11d0-a768-00aa006e0529")] = "User account restrictions",
        [new Guid("5f202010-79a5-11d0-9020-00c04fc2d4cf")] = "User logon",
        [new Guid("28630ebf-41d5-11d1-a9c1-0000f80367c1")] = "lockoutTime",
        [new Guid("bf9679c0-0de6-11d0-a285-00aa003049e2")] = "member",
        [new Guid("bf9679a8-0de6-11d0-a285-00aa003049e2")] = "memberOf"
    };

    public static string? Describe(Guid objectType)
    {
        if (objectType == Guid.Empty)
            return null;
        return Map.TryGetValue(objectType, out var name) ? name : null;
    }
}
