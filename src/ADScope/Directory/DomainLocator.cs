using System.DirectoryServices.ActiveDirectory;
using System.Runtime.InteropServices;

namespace ADScope.Directory;

public static class DomainLocator
{
    public static DomainHint Detect()
    {
        try
        {
            var domain = Domain.GetComputerDomain();
            string? dc = null;
            try
            {
                dc = Trim(domain.FindDomainController().Name);
            }
            catch (ActiveDirectoryObjectNotFoundException)
            {
            }
            catch (ActiveDirectoryOperationException)
            {
            }
            catch (ActiveDirectoryServerDownException)
            {
            }

            return new DomainHint
            {
                DnsName = domain.Name,
                DomainController = dc,
                Source = "Active Directory"
            };
        }
        catch (ActiveDirectoryObjectNotFoundException)
        {
        }
        catch (PlatformNotSupportedException)
        {
        }
        catch (ActiveDirectoryOperationException)
        {
        }

        var dns = Environment.GetEnvironmentVariable("USERDNSDOMAIN");
        var logon = Trim(Environment.GetEnvironmentVariable("LOGONSERVER"));
        if (!string.IsNullOrWhiteSpace(dns))
        {
            return new DomainHint
            {
                DnsName = dns,
                DomainController = string.IsNullOrWhiteSpace(logon) ? null : logon,
                Source = "logon environment"
            };
        }

        if (TryDsGetDc(null, out var located))
            return located;

        return new DomainHint();
    }

    public static string? FindWritableDc(string domainDnsName)
    {
        if (string.IsNullOrWhiteSpace(domainDnsName))
            return null;
        if (TryDsGetDc(domainDnsName.Trim(), out var hint))
            return hint.DomainController;
        return null;
    }

    private static bool TryDsGetDc(string? domain, out DomainHint hint)
    {
        hint = new DomainHint();
        const uint writable = 0x10 | 0x1000 | 0x200 | 0x40000000;
        const uint dnsName = 0x00020000;
        var flags = string.IsNullOrWhiteSpace(domain) ? writable : writable | dnsName;
        if (!TryCall(domain, flags, out var info) && !TryCall(domain, 0x10 | 0x40000000 | (string.IsNullOrWhiteSpace(domain) ? 0 : dnsName), out info))
            return false;

        hint = new DomainHint
        {
            DnsName = info.DomainName,
            DomainController = Trim(info.DomainControllerName),
            Source = "DsGetDcName"
        };
        return !string.IsNullOrWhiteSpace(hint.DnsName) || !string.IsNullOrWhiteSpace(hint.DomainController);
    }

    private static bool TryCall(string? domain, uint flags, out DomainControllerInfo info)
    {
        info = default;
        var result = DsGetDcName(null, string.IsNullOrWhiteSpace(domain) ? null : domain, IntPtr.Zero, null, flags, out var buffer);
        if (result != 0 || buffer == IntPtr.Zero)
            return false;
        try
        {
            info = Marshal.PtrToStructure<DomainControllerInfo>(buffer);
            return true;
        }
        finally
        {
            NetApiBufferFree(buffer);
        }
    }

    public static string? Trim(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return null;
        return value.Trim().TrimStart('\\');
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct DomainControllerInfo
    {
        public string DomainControllerName;
        public string DomainControllerAddress;
        public uint DomainControllerAddressType;
        public Guid DomainGuid;
        public string DomainName;
        public string DnsForestName;
        public uint Flags;
        public string DcSiteName;
        public string ClientSiteName;
    }

    [DllImport("Netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int DsGetDcName(
        string? computerName,
        string? domainName,
        IntPtr domainGuid,
        string? siteName,
        uint flags,
        out IntPtr domainControllerInfo);

    [DllImport("Netapi32.dll")]
    private static extern int NetApiBufferFree(IntPtr buffer);
}
