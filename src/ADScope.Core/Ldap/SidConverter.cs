using System.Buffers.Binary;
using System.Globalization;

namespace ADScope.Core.Ldap;

public static class SidConverter
{
    public static string ToString(ReadOnlySpan<byte> sid)
    {
        if (sid.Length < 8)
            throw new FormatException("SID is too short.");

        var revision = sid[0];
        var count = sid[1];
        if (sid.Length != 8 + (count * 4))
            throw new FormatException("SID length does not match its sub-authority count.");

        ulong authority = 0;
        for (var i = 0; i < 6; i++)
            authority = (authority << 8) | sid[2 + i];

        var sb = new StringBuilder();
        sb.Append('S').Append('-').Append(revision).Append('-').Append(authority.ToString(CultureInfo.InvariantCulture));
        for (var i = 0; i < count; i++)
        {
            var sub = BinaryPrimitives.ReadUInt32LittleEndian(sid.Slice(8 + (i * 4), 4));
            sb.Append('-').Append(sub.ToString(CultureInfo.InvariantCulture));
        }

        return sb.ToString();
    }

    public static bool TryParse(string? sid, out byte[] bytes)
    {
        bytes = Array.Empty<byte>();
        if (string.IsNullOrWhiteSpace(sid))
            return false;

        var parts = sid.Trim().Split('-');
        if (parts.Length < 3)
            return false;
        if (!parts[0].Equals("S", StringComparison.OrdinalIgnoreCase))
            return false;
        if (!byte.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out var revision))
            return false;
        if (!ulong.TryParse(parts[2], NumberStyles.None, CultureInfo.InvariantCulture, out var authority))
            return false;
        if (authority > 0xFFFF_FFFF_FFFFUL)
            return false;

        var subCount = parts.Length - 3;
        if (subCount > 15)
            return false;

        var buffer = new byte[8 + (subCount * 4)];
        buffer[0] = revision;
        buffer[1] = (byte)subCount;
        for (var i = 0; i < 6; i++)
            buffer[2 + i] = (byte)((authority >> (8 * (5 - i))) & 0xFF);

        for (var i = 0; i < subCount; i++)
        {
            if (!uint.TryParse(parts[3 + i], NumberStyles.None, CultureInfo.InvariantCulture, out var sub))
                return false;
            BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(8 + (i * 4)), sub);
        }

        bytes = buffer;
        return true;
    }

    public static byte[] Parse(string sid)
    {
        if (!TryParse(sid, out var bytes))
            throw new FormatException($"'{sid}' is not a SID.");
        return bytes;
    }

    public static string ReplaceRid(string sid, int rid)
    {
        if (rid < 0)
            throw new ArgumentOutOfRangeException(nameof(rid));
        var last = sid.LastIndexOf('-');
        if (last <= 0 || !sid.StartsWith("S-", StringComparison.OrdinalIgnoreCase))
            throw new FormatException("SID is missing a RID.");
        return string.Concat(sid.AsSpan(0, last + 1), rid.ToString(CultureInfo.InvariantCulture));
    }
}
