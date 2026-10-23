using System.Globalization;

namespace ADScope.Core.Ldap;

public sealed class RdnAttribute
{
    public RdnAttribute(string type, string value, string rawValue)
    {
        Type = type;
        Value = value;
        RawValue = rawValue;
    }

    public string Type { get; }
    public string Value { get; }
    public string RawValue { get; }
}

public sealed class Rdn
{
    public Rdn(string raw, IReadOnlyList<RdnAttribute> attributes)
    {
        Raw = raw;
        Attributes = attributes;
    }

    public string Raw { get; }
    public IReadOnlyList<RdnAttribute> Attributes { get; }
}

public sealed class ParsedDn
{
    public ParsedDn(string original, IReadOnlyList<Rdn> rdns)
    {
        Original = original;
        Rdns = rdns;
    }

    public string Original { get; }
    public IReadOnlyList<Rdn> Rdns { get; }
    public string LeafRdn => Rdns.Count == 0 ? "" : Rdns[0].Raw;

    public string ParentDn => Rdns.Count <= 1
        ? ""
        : string.Join(",", Rdns.Skip(1).Select(r => r.Raw));

    public string? CommonName => GetAll("CN").FirstOrDefault();
    public IReadOnlyList<string> OrganizationalUnits => GetAll("OU");
    public string DomainDnsName => string.Join(".", GetAll("DC"));

    public string FriendlyPath
    {
        get
        {
            var labels = new List<string>();
            var names = new List<string>();
            foreach (var rdn in Rdns)
            {
                var attr = rdn.Attributes[0];
                if (attr.Type.Equals("DC", StringComparison.OrdinalIgnoreCase))
                    labels.Add(attr.Value);
                else
                    names.Add(attr.Value);
            }

            var ordered = new List<string>();
            if (labels.Count > 0)
                ordered.Add(string.Join(".", labels));
            for (var i = names.Count - 1; i >= 0; i--)
                ordered.Add(names[i]);
            return string.Join(" / ", ordered);
        }
    }

    public string ContainerPath
    {
        get
        {
            if (string.IsNullOrEmpty(ParentDn))
                return "";
            return DnParser.Parse(ParentDn).FriendlyPath;
        }
    }

    public IReadOnlyList<string> GetAll(string type)
    {
        var list = new List<string>();
        foreach (var rdn in Rdns)
        {
            foreach (var attribute in rdn.Attributes)
            {
                if (attribute.Type.Equals(type, StringComparison.OrdinalIgnoreCase))
                    list.Add(attribute.Value);
            }
        }

        return list;
    }
}

public static class DnParser
{
    public static ParsedDn Parse(string dn)
    {
        if (string.IsNullOrWhiteSpace(dn))
            throw new FormatException("Distinguished name is empty.");

        var rdnStrings = SplitUnescaped(dn.Trim(), ',', ';');
        if (rdnStrings.Count == 0 || rdnStrings.All(string.IsNullOrWhiteSpace))
            throw new FormatException("Distinguished name is empty.");

        var rdns = new List<Rdn>(rdnStrings.Count);
        foreach (var rawRdn in rdnStrings)
        {
            var trimmed = TrimSeparatorSpace(rawRdn);
            if (trimmed.Length == 0)
                throw new FormatException("Distinguished name contains an empty RDN.");

            var avas = SplitUnescaped(trimmed, '+');
            var attributes = new List<RdnAttribute>(avas.Count);
            foreach (var ava in avas)
            {
                var piece = TrimSeparatorSpace(ava);
                var eq = IndexOfUnescaped(piece, '=');
                if (eq <= 0)
                    throw new FormatException($"RDN is missing an attribute type: {trimmed}");

                var type = TrimSeparatorSpace(piece[..eq]);
                var rawValue = eq + 1 >= piece.Length ? "" : TrimSeparatorSpace(piece[(eq + 1)..]);
                if (type.Length == 0)
                    throw new FormatException("Distinguished name contains an empty attribute type.");
                if (type.Any(c => !(char.IsLetterOrDigit(c) || c is '-' or '.')))
                    throw new FormatException($"Attribute type '{type}' is not valid.");

                attributes.Add(new RdnAttribute(type, Unescape(rawValue), rawValue));
            }

            rdns.Add(new Rdn(trimmed, attributes));
        }

        return new ParsedDn(dn.Trim(), rdns);
    }

    public static bool TryParse(string? dn, out ParsedDn parsed)
    {
        parsed = null!;
        if (string.IsNullOrWhiteSpace(dn))
            return false;
        try
        {
            parsed = Parse(dn);
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    public static string EscapeValue(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        var sb = new StringBuilder(value.Length);
        for (var i = 0; i < value.Length; i++)
        {
            var c = value[i];
            var edgeSpace = c == ' ' && (i == 0 || i == value.Length - 1);
            var leadingHash = c == '#' && i == 0;
            var special = c is '"' or '+' or ',' or ';' or '<' or '>' or '\\';
            if (c < 0x20 || c > 0x7E)
            {
                foreach (var b in Encoding.UTF8.GetBytes(new[] { c }))
                    sb.Append('\\').Append(b.ToString("X2", CultureInfo.InvariantCulture));
            }
            else if (special || edgeSpace || leadingHash)
            {
                sb.Append('\\').Append(c);
            }
            else
            {
                sb.Append(c);
            }
        }

        return sb.ToString();
    }

    public static string Unescape(string raw)
    {
        var sb = new StringBuilder(raw.Length);
        var hex = new List<byte>();
        void Flush()
        {
            if (hex.Count == 0)
                return;
            sb.Append(Encoding.UTF8.GetString(hex.ToArray()));
            hex.Clear();
        }

        for (var i = 0; i < raw.Length; i++)
        {
            if (raw[i] != '\\')
            {
                Flush();
                sb.Append(raw[i]);
                continue;
            }

            if (i + 1 >= raw.Length)
                throw new FormatException("Distinguished name has a trailing escape.");

            var next = raw[i + 1];
            if (IsHex(next))
            {
                if (i + 2 >= raw.Length || !IsHex(raw[i + 2]))
                    throw new FormatException("Distinguished name has an incomplete hex escape.");
                hex.Add(byte.Parse(raw.Substring(i + 1, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture));
                i += 2;
            }
            else
            {
                Flush();
                sb.Append(next);
                i++;
            }
        }

        Flush();
        return sb.ToString();
    }

    private static List<string> SplitUnescaped(string value, params char[] separators)
    {
        var parts = new List<string>();
        var start = 0;
        for (var i = 0; i < value.Length; i++)
        {
            if (Array.IndexOf(separators, value[i]) >= 0 && !IsEscaped(value, i))
            {
                parts.Add(value[start..i]);
                start = i + 1;
            }
        }

        parts.Add(value[start..]);
        return parts;
    }

    private static int IndexOfUnescaped(string value, char wanted)
    {
        for (var i = 0; i < value.Length; i++)
        {
            if (value[i] == wanted && !IsEscaped(value, i))
                return i;
        }

        return -1;
    }

    private static string TrimSeparatorSpace(string raw)
    {
        var start = 0;
        var end = raw.Length - 1;
        while (start <= end && raw[start] == ' ' && !IsEscaped(raw, start))
            start++;
        while (end >= start && raw[end] == ' ' && !IsEscaped(raw, end))
            end--;
        return start > end ? "" : raw[start..(end + 1)];
    }

    private static bool IsEscaped(string value, int index)
    {
        var slashes = 0;
        for (var i = index - 1; i >= 0 && value[i] == '\\'; i--)
            slashes++;
        return slashes % 2 == 1;
    }

    private static bool IsHex(char c) =>
        c is >= '0' and <= '9' or >= 'a' and <= 'f' or >= 'A' and <= 'F';
}
