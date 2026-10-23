using System.Windows;
using ADScope.Core.Models;
using ADScope.Core.Text;

namespace ADScope.Models;

public sealed class ResultRow
{
    public required DirectoryObject Source { get; init; }
    public string Glyph => Source.Kind switch
    {
        DirectoryObjectKind.User => "\uE77B",
        DirectoryObjectKind.Computer => "\uE7F8",
        DirectoryObjectKind.Group => "\uE716",
        DirectoryObjectKind.OrganizationalUnit => "\uE8B7",
        DirectoryObjectKind.Container => "\uE8B7",
        _ => "\uE7C3"
    };
    public string KindLabel => Source.KindLabel;
    public string Name => Source.Name;
    public string Account => Source.SamAccountName ?? "";
    public string UpnOrDns => Source.UpnOrDns;
    public string Email => Source.Email ?? "";
    public string Description => Source.Description ?? "";
    public string Ou => Source.ContainerPath;
    public string Status => Source.StatusText;
    public string DistinguishedName => Source.DistinguishedName;
    public string Sid => Source.Sid ?? "";
    public string Upn => Source.UserPrincipalName ?? "";
    public string LastLogon => Source.LastLogon?.UtcDateTime.ToString("yyyy-MM-dd HH:mm") ?? "Never";
    public string PasswordExpires => Source.PasswordNeverExpires
        ? "Never"
        : Source.PasswordExpires?.UtcDateTime.ToString("yyyy-MM-dd") ?? "";
}

public sealed class FieldRow
{
    public string Label { get; init; } = "";
    public string Value { get; init; } = "—";
    public string? CopyText { get; init; }
    public Visibility CopyVisibility => string.IsNullOrEmpty(CopyText) ? Visibility.Collapsed : Visibility.Visible;
}

public static class FieldBuilder
{
    public static List<FieldRow> For(DirectoryObject obj, DateTimeOffset now)
    {
        var rows = new List<FieldRow>
        {
            Row("Name", obj.Name),
            Row("Account", obj.SamAccountName, obj.SamAccountName),
            Row("User principal name", obj.UserPrincipalName, obj.UserPrincipalName),
            Row("Email", obj.Email, obj.Email),
            Row("DNS host name", obj.DnsHostName, obj.DnsHostName)
        };
        if (obj.Kind == DirectoryObjectKind.User)
        {
            rows.Add(Row("Title", obj.Title));
            rows.Add(Row("Department", obj.Department));
            rows.Add(Row("Company", obj.Company));
            rows.Add(Row("Manager", NameOf(obj.ManagerDn), obj.ManagerDn));
        }

        if (obj.Kind == DirectoryObjectKind.Computer)
        {
            rows.Add(Row("Operating system", obj.OperatingSystem));
            rows.Add(Row("OS version", obj.OperatingSystemVersion));
        }

        if (obj.Kind == DirectoryObjectKind.Group)
        {
            rows.Add(Row("Type", obj.GroupCategory));
            rows.Add(Row("Scope", obj.GroupScope));
            rows.Add(Row("Managed by", NameOf(obj.ManagedByDn), obj.ManagedByDn));
        }

        rows.Add(Row("Description", obj.Description));
        rows.Add(Row("OU", string.IsNullOrEmpty(obj.ContainerPath) ? obj.ParentDn : obj.ContainerPath, obj.ParentDn));
        if (obj.Kind is DirectoryObjectKind.User or DirectoryObjectKind.Computer)
        {
            var logon = DisplayFormat.When(obj.LastLogon, now);
            if (!string.IsNullOrEmpty(obj.LastLogonNote))
                logon += "\n" + obj.LastLogonNote;
            rows.Add(Row("Last logon", logon));
            rows.Add(Row("Created", DisplayFormat.When(obj.WhenCreated, now)));
            rows.Add(Row("Enabled", DisplayFormat.YesNo(obj.Enabled)));
        }

        if (obj.Kind == DirectoryObjectKind.User)
        {
            rows.Add(Row("Locked", DisplayFormat.YesNo(obj.Locked)));
            rows.Add(Row("Account expired", DisplayFormat.YesNo(obj.AccountExpired)));
            rows.Add(Row("Password last set", obj.MustChangePassword ? "Must change at next logon" : DisplayFormat.When(obj.PasswordLastSet, now)));
            rows.Add(Row("Password never expires", DisplayFormat.YesNo(obj.PasswordNeverExpires)));
            rows.Add(Row("Password expires", obj.PasswordNeverExpires ? "Never" : obj.PasswordExpired ? "Expired" : DisplayFormat.When(obj.PasswordExpires, now)));
        }

        rows.Add(Row("SID", obj.Sid, obj.Sid));
        rows.Add(Row("GUID", obj.ObjectGuid?.ToString(), obj.ObjectGuid?.ToString()));
        rows.Add(Row("Distinguished name", obj.DistinguishedName, obj.DistinguishedName));
        return rows.Where(r => !string.IsNullOrWhiteSpace(r.Value) && r.Value != "—").ToList();
    }

    private static FieldRow Row(string label, string? value, string? copy = null)
    {
        var shown = string.IsNullOrWhiteSpace(value) ? "—" : value;
        return new FieldRow
        {
            Label = label,
            Value = shown,
            CopyText = string.IsNullOrWhiteSpace(copy) ? null : copy
        };
    }

    public static string NameOf(string? dn)
    {
        if (string.IsNullOrWhiteSpace(dn))
            return "";
        return Core.Ldap.DnParser.TryParse(dn, out var parsed)
            ? parsed.CommonName ?? parsed.Rdns[0].Attributes[0].Value
            : dn;
    }
}
