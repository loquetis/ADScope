using ADScope.Core.Audit;
using ADScope.Core.Models;

namespace ADScope.Core.Export;

public static class CsvExporter
{
    public static readonly string[] SearchHeaders =
    {
        "Type", "Name", "sAMAccountName", "UserPrincipalName", "DNSHostName", "Email",
        "Description", "OU", "DistinguishedName", "SID", "Enabled", "Locked", "LastLogonUtc"
    };

    public static string Escape(string? value)
    {
        value ??= "";
        var needsQuotes = value.Contains('"') || value.Contains(',') || value.Contains('\n') || value.Contains('\r');
        if (!needsQuotes)
            return value;
        return "\"" + value.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"";
    }

    public static string Export(IReadOnlyList<string> headers, IEnumerable<IReadOnlyList<string?>> rows)
    {
        var sb = new StringBuilder();
        sb.Append('\uFEFF');
        sb.AppendLine(string.Join(",", headers.Select(Escape)));
        foreach (var row in rows)
            sb.AppendLine(string.Join(",", row.Select(Escape)));
        return sb.ToString();
    }

    public static string ExportSearch(IEnumerable<DirectoryObject> rows)
    {
        var data = rows.Select(static r => (IReadOnlyList<string?>)new string?[]
        {
            r.KindLabel,
            r.Name,
            r.SamAccountName,
            r.UserPrincipalName,
            r.DnsHostName,
            r.Email,
            r.Description,
            r.ParentDn,
            r.DistinguishedName,
            r.Sid,
            r.Kind is DirectoryObjectKind.User or DirectoryObjectKind.Computer ? (r.Enabled ? "Yes" : "No") : "",
            r.Locked ? "Yes" : "No",
            r.LastLogon?.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss'Z'", CultureInfo.InvariantCulture)
        });
        return Export(SearchHeaders, data);
    }

    public static string ExportAudit(IEnumerable<AuditEntry> entries)
    {
        var rows = entries.Select(static e => (IReadOnlyList<string?>)new string?[]
        {
            e.TimestampUtc.ToString("yyyy-MM-dd HH:mm:ss'Z'", CultureInfo.InvariantCulture),
            e.Action,
            e.Target,
            e.Outcome.ToString(),
            e.Detail
        });
        return Export(new[] { "TimeUtc", "Action", "Target", "Outcome", "Detail" }, rows);
    }
}
