using System.DirectoryServices;
using System.Security.AccessControl;
using System.Security.Principal;
using ADScope.Core.Ldap;

namespace ADScope.Directory;

internal static class AclInspector
{
    public static readonly byte[] SdFlags = { 0x30, 0x03, 0x02, 0x01, 0x07 };

    public static AclReadResult Parse(byte[]? descriptor, Func<string, string> resolveSid)
    {
        if (descriptor is null || descriptor.Length == 0)
        {
            return new AclReadResult
            {
                Error = "The security descriptor was not returned. You may not have permission to read it."
            };
        }

        var security = new ActiveDirectorySecurity();
        security.SetSecurityDescriptorBinaryForm(descriptor);
        var ownerSid = security.GetOwner(typeof(SecurityIdentifier))?.Value ?? "";
        var owner = string.IsNullOrEmpty(ownerSid) ? "Unknown owner" : Label(ownerSid, resolveSid);
        var rules = security.GetAccessRules(true, true, typeof(SecurityIdentifier));
        var lines = new List<string>();
        foreach (ActiveDirectoryAccessRule rule in rules)
        {
            var sid = rule.IdentityReference.Value;
            var who = Label(sid, resolveSid);
            var kind = rule.AccessControlType == AccessControlType.Deny ? "Deny" : "Allow";
            var rights = Describe(rule.ActiveDirectoryRights);
            var specific = KnownDirectoryRights.Describe(rule.ObjectType);
            if (!string.IsNullOrEmpty(specific))
                rights = rights + " (" + specific + ")";
            var inherited = rule.IsInherited ? "inherited" : "explicit";
            lines.Add($"{kind}  {who}  —  {rights}  ({inherited}, {rule.InheritanceType})");
        }

        return new AclReadResult
        {
            Owner = "Owner: " + owner,
            Entries = lines
        };
    }

    private static string Label(string sid, Func<string, string> resolveSid)
    {
        var known = WellKnownSids.TryGet(sid);
        if (known != null)
            return known + "  " + sid;
        var resolved = resolveSid(sid);
        return string.IsNullOrWhiteSpace(resolved) ? sid : resolved + "  " + sid;
    }

    public static string Describe(ActiveDirectoryRights rights)
    {
        if (rights.HasFlag(ActiveDirectoryRights.GenericAll))
            return "Full control";

        var names = new List<string>();
        void Add(ActiveDirectoryRights flag, string label)
        {
            if (rights.HasFlag(flag))
                names.Add(label);
        }

        Add(ActiveDirectoryRights.GenericRead, "Generic read");
        Add(ActiveDirectoryRights.GenericWrite, "Generic write");
        Add(ActiveDirectoryRights.GenericExecute, "Generic execute");
        Add(ActiveDirectoryRights.Delete, "Delete");
        Add(ActiveDirectoryRights.WriteDacl, "Change permissions");
        Add(ActiveDirectoryRights.WriteOwner, "Take ownership");
        Add(ActiveDirectoryRights.CreateChild, "Create child");
        Add(ActiveDirectoryRights.DeleteChild, "Delete child");
        Add(ActiveDirectoryRights.ReadControl, "Read permissions");
        Add(ActiveDirectoryRights.WriteProperty, "Write properties");
        Add(ActiveDirectoryRights.ReadProperty, "Read properties");
        Add(ActiveDirectoryRights.ExtendedRight, "Extended rights");
        Add(ActiveDirectoryRights.Self, "Validated write");
        return names.Count == 0 ? rights.ToString() : string.Join(", ", names);
    }
}
