using System.DirectoryServices.Protocols;
using System.Net;
using System.Text;
using ADScope.Core.Accounts;
using ADScope.Core.Audit;
using ADScope.Core.Errors;
using ADScope.Core.Ldap;
using ADScope.Core.Models;

namespace ADScope.Directory;

public sealed class LdapSession : IDisposable
{
    private static readonly string[] OptionalAttributes =
    {
        "msDS-UserPasswordExpiryTimeComputed",
        "msLAPS-Password",
        "msLAPS-PasswordExpirationTime",
        "ms-Mcs-AdmPwd",
        "ms-Mcs-AdmPwdExpirationTime"
    };

    private static readonly string[] ContainerAttributes =
    {
        "ou", "cn", "name", "objectClass", "distinguishedName"
    };

    private static readonly string[] SearchAttributes =
    {
        "objectClass", "cn", "name", "displayName", "sAMAccountName", "userPrincipalName", "mail",
        "description", "userAccountControl", "lockoutTime", "lastLogon", "lastLogonTimestamp",
        "pwdLastSet", "accountExpires", "dNSHostName", "operatingSystem", "operatingSystemVersion",
        "groupType", "whenCreated", "primaryGroupID", "objectSid", "objectGuid"
    };

    private static readonly string[] DetailAttributes = SearchAttributes.Concat(new[]
    {
        "title", "department", "manager", "company", "memberOf", "member", "managedBy"
    }).Concat(OptionalAttributes).ToArray();

    private readonly LdapConnection _connection;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly IntegratedWriter? _writer;
    private bool _disposed;

    private LdapSession(LdapConnection connection, IntegratedWriter? writer, ConnectionInfo info)
    {
        _connection = connection;
        _writer = writer;
        DomainController = info.DomainController;
        DomainDnsName = info.DomainDnsName;
        DefaultNamingContext = info.DefaultNamingContext;
        BoundAs = info.BoundAs;
        UsingLdaps = info.UsingLdaps;
        Signed = info.Signed;
        Sealed = info.Sealed;
        IntegratedAuthentication = info.IntegratedAuthentication;
        MaxPasswordAge = info.MaxPasswordAge;
        SecurityNote = info.SecurityNote;
    }

    public string DomainController { get; }
    public string DomainDnsName { get; }
    public string DefaultNamingContext { get; }
    public string BoundAs { get; }
    public bool UsingLdaps { get; }
    public bool Signed { get; }
    public bool Sealed { get; }
    public bool IntegratedAuthentication { get; }
    public TimeSpan? MaxPasswordAge { get; }
    public string? SecurityNote { get; private set; }

    public string TransportDescription
    {
        get
        {
            if (UsingLdaps && Signed) return "LDAPS · signed";
            if (UsingLdaps) return "LDAPS";
            if (Sealed) return "LDAP · signed and sealed";
            return "LDAP · signed";
        }
    }

    public static LdapSession Connect(ConnectionRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        var domain = NormalizeDomain(request.Domain);
        var (host, portOverride) = ParseHost(request.DomainController);
        if (string.IsNullOrWhiteSpace(host))
            host = DomainLocator.FindWritableDc(domain) ?? domain;
        if (string.IsNullOrWhiteSpace(host))
            throw new DirectoryRequestException("Enter a domain or domain controller.");

        try
        {
            Exception? ldapsError = null;
            var wantLdaps = request.PreferLdaps || request.RequireLdaps || portOverride == 636;
            if (wantLdaps)
            {
                try
                {
                    return Bind(request, host, portOverride ?? 636, ldaps: true, domain);
                }
                catch (Exception ex) when (!request.RequireLdaps && portOverride != 636 && IsTransportFailure(ex))
                {
                    ldapsError = ex;
                }
            }

            if (request.RequireLdaps)
                throw Wrap(ldapsError ?? new InvalidOperationException("LDAPS was required."), host, null);

            try
            {
                var session = Bind(request, host, portOverride ?? 389, ldaps: false, domain);
                if (ldapsError != null)
                    session.SecurityNote = "LDAPS was not available (" + Short(ldapsError) + "). Connected with Kerberos signing and sealing.";

                return session;
            }
            catch (Exception ex)
            {
                var wrapped = Wrap(ex, host, null);
                if (ldapsError != null)
                {
                    throw new DirectoryRequestException(
                        wrapped.Message + " LDAPS also failed: " + Short(ldapsError),
                        wrapped.LdapResultCode,
                        ex);
                }

                throw wrapped;
            }
        }
        finally
        {
            request.ClearSecret();
        }
    }

    public DirectorySearchResult Search(string filter, string? baseDn, SearchScope scope, int maxResults, CancellationToken cancellationToken)
    {
        return Gate(() =>
        {
            var entries = new List<SearchResultEntry>();
            var state = Query(baseDn ?? DefaultNamingContext, filter, scope, SearchAttributes, maxResults, cancellationToken, entries);
            var items = entries.Select(Map).Where(o => o.Kind != DirectoryObjectKind.Unknown).ToList();
            items.Sort(static (a, b) =>
            {
                var kind = a.Kind.CompareTo(b.Kind);
                return kind != 0 ? kind : string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase);
            });
            return new DirectorySearchResult
            {
                Items = items,
                Truncated = state.Truncated,
                Canceled = state.Canceled
            };
        }, cancellationToken);
    }

    public DirectoryObject Read(string distinguishedName, CancellationToken cancellationToken)
    {
        return Gate(() =>
        {
            SearchResultEntry? entry;
            try
            {
                entry = ReadEntry(distinguishedName, DetailAttributes);
            }
            catch (DirectoryRequestException ex) when (ex.LdapResultCode is 16 or 53)
            {
                entry = ReadEntry(distinguishedName, DetailAttributes.Except(OptionalAttributes, StringComparer.OrdinalIgnoreCase).ToArray());
            }

            if (entry == null)
                throw new DirectoryRequestException(DirectoryErrorFormatter.Format(32, null, DomainController, distinguishedName), 32);

            var (strings, binary) = Extract(entry);
            ReplaceRanged(distinguishedName, strings, "member", cancellationToken);
            ReplaceRanged(distinguishedName, strings, "memberOf", cancellationToken);
            var obj = DirectoryObjectFactory.Create(entry.DistinguishedName, strings, binary, MaxPasswordAge, DateTimeOffset.UtcNow);
            ResolvePrimaryGroup(obj);
            return obj;
        }, cancellationToken);
    }

    public IReadOnlyList<GroupRef> ReadLinked(string distinguishedName, string attribute, CancellationToken cancellationToken)
    {
        return Gate(() =>
        {
            var values = ReadAllValues(distinguishedName, attribute, cancellationToken);
            var shell = DirectoryObjectFactory.Create(
                distinguishedName,
                new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase)
                {
                    ["objectClass"] = new[] { attribute == "member" ? "group" : "user" },
                    [attribute] = values
                },
                utcNow: DateTimeOffset.UtcNow);
            return attribute == "member" ? shell.Members : shell.MemberOf.Where(g => g.DistinguishedName.Contains('=')).ToList();
        }, cancellationToken);
    }

    public IReadOnlyList<GroupRef> ReadNestedGroups(string memberDn, CancellationToken cancellationToken)
    {
        var result = Search(SearchFilterBuilder.NestedGroupsContaining(memberDn), DefaultNamingContext, SearchScope.Subtree, 1500, cancellationToken);
        return result.Items.Select(o => new GroupRef(o.DistinguishedName, o.Name, o.Kind)).ToList();
    }

    public IReadOnlyList<GroupRef> ReadEffectiveGroups(string distinguishedName, CancellationToken cancellationToken)
    {
        return Gate(() =>
        {
            var entry = ReadEntry(distinguishedName, new[] { "tokenGroups" });
            if (entry == null)
                return new List<GroupRef>();
            var sids = new List<byte[]>();
            if (entry.Attributes.Contains("tokenGroups"))
            {
                var attr = entry.Attributes["tokenGroups"];
                for (var i = 0; i < attr.Count; i++)
                {
                    if (attr[i] is byte[] bytes)
                        sids.Add(bytes);
                }
            }

            return ResolveSidNames(sids);
        }, cancellationToken);
    }

    public BitLockerReadResult ReadBitLocker(string computerDn, CancellationToken cancellationToken)
    {
        try
        {
            return Gate(() =>
            {
                var entries = new List<SearchResultEntry>();
                Query(computerDn, "(objectClass=msFVE-RecoveryInformation)", SearchScope.OneLevel,
                    new[] { "msFVE-RecoveryPassword", "name", "whenCreated", "distinguishedName" }, 50, cancellationToken, entries);
                var keys = new List<BitLockerKey>();
                foreach (var entry in entries)
                {
                    var (strings, _) = Extract(entry);
                    strings.TryGetValue("msFVE-RecoveryPassword", out var passwords);
                    strings.TryGetValue("whenCreated", out var created);
                    keys.Add(new BitLockerKey(
                        entry.DistinguishedName,
                        passwords?.FirstOrDefault(),
                        created?.FirstOrDefault() is string time ? AdTime.ParseGeneralizedTime(time) : null));
                }

                return new BitLockerReadResult { Keys = keys };
            }, cancellationToken);
        }
        catch (DirectoryRequestException ex) when (ex.LdapResultCode == 50)
        {
            return new BitLockerReadResult { Error = "You don't have permission to read BitLocker recovery keys for this computer." };
        }
        catch (DirectoryRequestException ex)
        {
            return new BitLockerReadResult { Error = ex.Message };
        }
    }

    public AclReadResult ReadAcl(string distinguishedName, CancellationToken cancellationToken)
    {
        try
        {
            return Gate(() =>
            {
                var request = new SearchRequest(distinguishedName, "(objectClass=*)", SearchScope.Base, "nTSecurityDescriptor");
                request.Controls.Add(new DirectoryControl("1.2.840.113556.1.4.801", AclInspector.SdFlags, true, true));
                var response = (SearchResponse)Send(request);
                if (response.Entries.Count == 0)
                    return new AclReadResult { Error = "The object was not found." };
                byte[]? sd = null;
                var entry = response.Entries[0];
                if (entry.Attributes.Contains("nTSecurityDescriptor") && entry.Attributes["nTSecurityDescriptor"].Count > 0 &&
                    entry.Attributes["nTSecurityDescriptor"][0] is byte[] bytes)
                    sd = bytes;
                return AclInspector.Parse(sd, sid =>
                {
                    var name = ResolveSidNames(new List<byte[]> { SidConverter.Parse(sid) }).FirstOrDefault();
                    return name?.Name ?? "";
                });
            }, cancellationToken);
        }
        catch (DirectoryRequestException ex)
        {
            return new AclReadResult { Error = ex.Message };
        }
        catch (FormatException ex)
        {
            return new AclReadResult { Error = ex.Message };
        }
    }

    public OuChildrenResult ReadChildContainers(string distinguishedName, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(distinguishedName))
            throw new DirectoryRequestException("The OU browser has no base distinguished name. Reconnect so the domain naming context can be read.");

        return Gate(() =>
        {
            var entries = new List<SearchResultEntry>();
            var state = Query(
                distinguishedName,
                SearchFilterBuilder.ContainerChildren(),
                SearchScope.OneLevel,
                ContainerAttributes,
                OuBrowser.MaxNodesPerLevel,
                cancellationToken,
                entries,
                OuBrowser.PageSize,
                OuBrowser.ServerTimeLimitSeconds,
                OuBrowser.MaxPages);
            if (state.Canceled)
                throw new OperationCanceledException(cancellationToken);

            var raw = new List<OuContainerNode>(entries.Count);
            foreach (var entry in entries)
            {
                var dn = entry.DistinguishedName;
                if (string.IsNullOrWhiteSpace(dn))
                    continue;
                var (strings, _) = Extract(entry);
                raw.Add(new OuContainerNode(
                    dn,
                    OuContainerNodes.DisplayName(First(strings, "ou"), First(strings, "cn"), First(strings, "name"), dn)));
            }

            return new OuChildrenResult
            {
                Nodes = OuContainerNodes.Normalize(raw, OuBrowser.MaxNodesPerLevel),
                Truncated = state.Truncated
            };
        }, cancellationToken);
    }

    public void ResetPassword(string distinguishedName, string password, bool mustChange)
    {
        Gate(() =>
        {
            if (_writer != null)
            {
                try
                {
                    _writer.ResetPassword(distinguishedName, password, mustChange);
                    return 0;
                }
                catch (Exception ex) when (UseLdapFallback(ex))
                {
                }
                catch (Exception ex)
                {
                    throw new DirectoryRequestException(IntegratedWriter.Sanitize(ex, password), null, ex);
                }
            }

            Modify(distinguishedName, AccountMutations.ResetPassword(password, mustChange));
            return 0;
        }, CancellationToken.None);
    }

    public void Unlock(string distinguishedName)
    {
        Gate(() =>
        {
            if (_writer != null)
            {
                try
                {
                    _writer.Unlock(distinguishedName);
                    return 0;
                }
                catch (Exception ex) when (UseLdapFallback(ex))
                {
                }
                catch (Exception ex)
                {
                    throw new DirectoryRequestException(IntegratedWriter.Sanitize(ex, null), null, ex);
                }
            }

            Modify(distinguishedName, AccountMutations.Unlock());
            return 0;
        }, CancellationToken.None);
    }

    public void SetEnabled(string distinguishedName, DirectoryObjectKind kind, int currentUac, bool enabled)
    {
        Gate(() =>
        {
            if (_writer != null)
            {
                try
                {
                    if (kind == DirectoryObjectKind.Computer)
                        _writer.SetComputerEnabled(distinguishedName, enabled);
                    else
                        _writer.SetUserEnabled(distinguishedName, enabled);
                    return 0;
                }
                catch (Exception ex) when (UseLdapFallback(ex))
                {
                }
                catch (Exception ex)
                {
                    throw new DirectoryRequestException(IntegratedWriter.Sanitize(ex, null), null, ex);
                }
            }

            Modify(distinguishedName, new[] { AccountMutations.SetEnabled(currentUac, enabled) });
            return 0;
        }, CancellationToken.None);
    }

    public void ForcePasswordChange(string distinguishedName)
    {
        Gate(() =>
        {
            if (_writer != null)
            {
                try
                {
                    _writer.ForcePasswordChange(distinguishedName);
                    return 0;
                }
                catch (Exception ex) when (UseLdapFallback(ex))
                {
                }
                catch (Exception ex)
                {
                    throw new DirectoryRequestException(IntegratedWriter.Sanitize(ex, null), null, ex);
                }
            }

            Modify(distinguishedName, AccountMutations.ForcePasswordChange());
            return 0;
        }, CancellationToken.None);
    }

    public void AddMember(string groupDn, string memberDn) =>
        Gate(() =>
        {
            Modify(groupDn, new[] { AccountMutations.AddMember(memberDn) });
            return 0;
        }, CancellationToken.None);

    public void RemoveMember(string groupDn, string memberDn) =>
        Gate(() =>
        {
            Modify(groupDn, new[] { AccountMutations.RemoveMember(memberDn) });
            return 0;
        }, CancellationToken.None);

    public void ResetComputerAccount(string computerDn, string samAccountName) =>
        Gate(() =>
        {
            Modify(computerDn, AccountMutations.ResetComputerAccount(samAccountName));
            return 0;
        }, CancellationToken.None);

    public void Dispose()
    {
        if (_disposed)
            return;
        _disposed = true;
        _writer?.Dispose();
        _connection.Dispose();
        _gate.Dispose();
    }

    private void Modify(string dn, IReadOnlyList<AttributeModification> changes)
    {
        var mods = changes.Select(ToModification).ToArray();
        Send(new ModifyRequest(dn, mods));
    }

    private static DirectoryAttributeModification ToModification(AttributeModification change)
    {
        var mod = new DirectoryAttributeModification
        {
            Name = change.Name,
            Operation = change.Operation switch
            {
                ModOp.Add => DirectoryAttributeOperation.Add,
                ModOp.Delete => DirectoryAttributeOperation.Delete,
                _ => DirectoryAttributeOperation.Replace
            }
        };
        foreach (var value in change.StringValues)
            mod.Add(value);
        foreach (var value in change.BinaryValues)
            mod.Add(value);
        return mod;
    }

    private T Gate<T>(Func<T> work, CancellationToken cancellationToken)
    {
        _gate.Wait(cancellationToken);
        try
        {
            return work();
        }
        finally
        {
            _gate.Release();
        }
    }

    private DirectoryResponse Send(DirectoryRequest request)
    {
        try
        {
            return _connection.SendRequest(request);
        }
        catch (Exception ex) when (ex is not DirectoryRequestException)
        {
            var dn = request switch
            {
                SearchRequest search => search.DistinguishedName,
                ModifyRequest modify => modify.DistinguishedName,
                _ => null
            };
            throw Wrap(ex, DomainController, dn);
        }
    }

    private QueryState Query(
        string baseDn,
        string filter,
        SearchScope scope,
        string[] attributes,
        int maxResults,
        CancellationToken cancellationToken,
        List<SearchResultEntry> sink,
        int pageSize = 250,
        int timeLimitSeconds = 25,
        int maxPages = 40)
    {
        if (pageSize < 1)
            pageSize = 1;
        if (maxPages < 1)
            maxPages = 1;
        if (maxResults < 1)
            maxResults = 1;

        var request = new SearchRequest(baseDn, filter, scope, attributes)
        {
            TimeLimit = TimeSpan.FromSeconds(Math.Max(1, timeLimitSeconds)),
            SizeLimit = 0
        };
        var page = new PageResultRequestControl(pageSize);
        request.Controls.Add(page);
        byte[]? previousCookie = null;
        var pagesCompleted = 0;
        while (true)
        {
            if (cancellationToken.IsCancellationRequested)
                return new QueryState(false, true);

            SearchResponse response;
            try
            {
                response = (SearchResponse)Send(request);
            }
            catch (DirectoryRequestException ex) when (ex.LdapResultCode == 50 && sink.Count == 0)
            {
                throw;
            }

            foreach (SearchResultEntry entry in response.Entries)
            {
                sink.Add(entry);
                if (sink.Count >= maxResults)
                    return new QueryState(true, false);
            }

            pagesCompleted++;
            var cookie = response.Controls.OfType<PageResultResponseControl>().FirstOrDefault()?.Cookie;
            var more = LdapPageCursor.ShouldContinue(new LdapPage(
                response.Entries.Count,
                cookie,
                previousCookie,
                sink.Count,
                maxResults,
                pagesCompleted,
                maxPages));
            if (!more)
            {
                var truncated = cookie is { Length: > 0 } &&
                                (sink.Count >= maxResults || pagesCompleted >= maxPages);
                return new QueryState(truncated, false);
            }

            previousCookie = cookie!.ToArray();
            page.Cookie = previousCookie.ToArray();
        }
    }

    private static string? First(Dictionary<string, IReadOnlyList<string>> values, string name) =>
        values.TryGetValue(name, out var list) ? list.FirstOrDefault() : null;

    private SearchResultEntry? ReadEntry(string dn, string[] attributes)
    {
        var response = (SearchResponse)Send(new SearchRequest(dn, "(objectClass=*)", SearchScope.Base, attributes)
        {
            TimeLimit = TimeSpan.FromSeconds(20)
        });
        return response.Entries.Count == 0 ? null : response.Entries[0];
    }

    private void ReplaceRanged(string dn, Dictionary<string, IReadOnlyList<string>> strings, string attribute, CancellationToken cancellationToken)
    {
        if (!strings.TryGetValue(attribute, out var current))
            return;
        if (current.Count < 1500 && !strings.Keys.Any(k => k.StartsWith(attribute + ";", StringComparison.OrdinalIgnoreCase)))
            return;
        strings[attribute] = ReadAllValues(dn, attribute, cancellationToken);
    }

    private List<string> ReadAllValues(string dn, string attribute, CancellationToken cancellationToken)
    {
        var values = new List<string>();
        var start = 0;
        for (var guard = 0; guard < 50; guard++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var requested = guard == 0 ? attribute : $"{attribute};range={start}-*";
            var entry = ReadEntry(dn, new[] { requested });
            if (entry == null)
                break;
            string? matched = null;
            foreach (string name in entry.Attributes.AttributeNames)
            {
                if (name.Equals(attribute, StringComparison.OrdinalIgnoreCase) ||
                    name.StartsWith(attribute + ";range=", StringComparison.OrdinalIgnoreCase))
                {
                    matched = name;
                    break;
                }
            }

            if (matched == null)
                break;
            var attr = entry.Attributes[matched];
            for (var i = 0; i < attr.Count; i++)
            {
                if (ValueString(attr[i]) is string text && text.Length > 0)
                    values.Add(text);
            }

            if (!matched.Contains("range=", StringComparison.OrdinalIgnoreCase))
                break;
            var spec = matched[(matched.IndexOf('=') + 1)..];
            var parts = spec.Split('-');
            if (parts.Length != 2 || parts[1] == "*" || !int.TryParse(parts[1], out var end))
                break;
            start = end + 1;
        }

        return values;
    }

    private void ResolvePrimaryGroup(DirectoryObject obj)
    {
        if (string.IsNullOrEmpty(obj.PrimaryGroupSid) || !SidConverter.TryParse(obj.PrimaryGroupSid, out var bytes))
            return;
        var resolved = ResolveSidNames(new List<byte[]> { bytes });
        if (resolved.Count == 0)
            return;
        var index = obj.MemberOf.FindIndex(g => g.DistinguishedName.Equals(obj.PrimaryGroupSid, StringComparison.OrdinalIgnoreCase));
        var group = resolved[0];
        var labeled = group with { Name = group.Name + " (primary)" };
        if (index >= 0)
            obj.MemberOf[index] = labeled;
        else
            obj.MemberOf.Insert(0, labeled);
    }

    private List<GroupRef> ResolveSidNames(List<byte[]> sids)
    {
        var results = new List<GroupRef>();
        var pending = new List<byte[]>();
        foreach (var sid in sids)
        {
            string text;
            try { text = SidConverter.ToString(sid); }
            catch (FormatException) { continue; }
            var known = WellKnownSids.TryGet(text);
            if (known != null)
                results.Add(new GroupRef(text, known, DirectoryObjectKind.Group));
            else
                pending.Add(sid);
        }

        for (var offset = 0; offset < pending.Count; offset += 40)
        {
            var batch = pending.Skip(offset).Take(40).ToList();
            var filter = SearchFilterBuilder.SidEqualsAny(batch);
            var response = (SearchResponse)Send(new SearchRequest(DefaultNamingContext, filter, SearchScope.Subtree, "cn", "sAMAccountName", "objectSid", "objectClass")
            {
                TimeLimit = TimeSpan.FromSeconds(20)
            });
            var found = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (SearchResultEntry entry in response.Entries)
            {
                if (!entry.Attributes.Contains("objectSid") || entry.Attributes["objectSid"][0] is not byte[] raw)
                    continue;
                string text;
                try { text = SidConverter.ToString(raw); }
                catch (FormatException) { continue; }
                found.Add(text);
                var (strings, _) = Extract(entry);
                var name = strings.TryGetValue("sAMAccountName", out var sam) && sam.Count > 0 ? sam[0]
                    : strings.TryGetValue("cn", out var cn) && cn.Count > 0 ? cn[0]
                    : text;
                var classes = strings.TryGetValue("objectClass", out var cls) ? cls : Array.Empty<string>();
                results.Add(new GroupRef(entry.DistinguishedName, name, DirectoryObjectFactory.DetectKind(classes)));
            }

            foreach (var sid in batch)
            {
                var text = SidConverter.ToString(sid);
                if (!found.Contains(text) && results.All(r => !r.DistinguishedName.Equals(text, StringComparison.OrdinalIgnoreCase)))
                    results.Add(new GroupRef(text, text, DirectoryObjectKind.Group));
            }
        }

        results.Sort(static (a, b) => string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase));
        return results;
    }

    private DirectoryObject Map(SearchResultEntry entry)
    {
        var (strings, binary) = Extract(entry);
        return DirectoryObjectFactory.Create(entry.DistinguishedName, strings, binary, MaxPasswordAge, DateTimeOffset.UtcNow);
    }

    private static (Dictionary<string, IReadOnlyList<string>> Strings, Dictionary<string, byte[]> Binary) Extract(SearchResultEntry entry)
    {
        var strings = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        var binary = new Dictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase);
        foreach (string rawName in entry.Attributes.AttributeNames)
        {
            var key = rawName;
            var semi = rawName.IndexOf(';');
            if (semi > 0)
                key = rawName[..semi];
            var attr = entry.Attributes[rawName];
            if (!strings.TryGetValue(key, out var list))
            {
                list = new List<string>();
                strings[key] = list;
            }

            for (var i = 0; i < attr.Count; i++)
            {
                if (attr[i] is byte[] bytes && IsBinary(key))
                {
                    if (!binary.ContainsKey(key))
                        binary[key] = bytes;
                    continue;
                }

                var text = ValueString(attr[i]);
                if (!string.IsNullOrEmpty(text))
                    list.Add(text);
            }
        }

        return (strings.ToDictionary(p => p.Key, p => (IReadOnlyList<string>)p.Value, StringComparer.OrdinalIgnoreCase), binary);
    }

    private static bool IsBinary(string name) =>
        name.Equals("objectSid", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("objectGuid", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("nTSecurityDescriptor", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("tokenGroups", StringComparison.OrdinalIgnoreCase);

    private static string? ValueString(object? value) => value switch
    {
        null => null,
        string text => text,
        byte[] bytes => Encoding.UTF8.GetString(bytes),
        _ => Convert.ToString(value, System.Globalization.CultureInfo.InvariantCulture)
    };

    private static LdapSession Bind(ConnectionRequest request, string host, int port, bool ldaps, string domain)
    {
        var identifier = new LdapDirectoryIdentifier(host, port, false, false);
        var connection = new LdapConnection(identifier)
        {
            AuthType = AuthType.Negotiate,
            Timeout = TimeSpan.FromSeconds(20)
        };
        connection.SessionOptions.ProtocolVersion = 3;
        connection.SessionOptions.ReferralChasing = ReferralChasingOptions.None;
        if (ldaps)
            connection.SessionOptions.SecureSocketLayer = true;
        string boundAs;
        if (request.Integrated || string.IsNullOrEmpty(request.Password))
        {
            boundAs = System.Security.Principal.WindowsIdentity.GetCurrent().Name;
        }
        else
        {
            var (user, userDomain) = WindowsCredentialPrompt.Split(request.UserName ?? "", domain);
            connection.Credential = new NetworkCredential(user, request.Password, userDomain);
            boundAs = string.IsNullOrEmpty(userDomain) ? user : userDomain + "\\" + user;
        }

        var signed = !ldaps;
        var sealedChannel = !ldaps;
        try
        {
            if (signed)
                connection.SessionOptions.Signing = true;
            if (sealedChannel)
                connection.SessionOptions.Sealing = true;
            connection.Bind();
        }
        catch (Exception first) when (ldaps)
        {
            try
            {
                connection.SessionOptions.Signing = false;
                connection.SessionOptions.Sealing = false;
                signed = false;
                sealedChannel = false;
                connection.Bind();
            }
            catch
            {
                connection.Dispose();
                throw first;
            }
        }
        catch
        {
            connection.Dispose();
            throw;
        }

        if (!ldaps)
        {
            try
            {
                if (!signed)
                    connection.SessionOptions.Signing = true;
                if (!sealedChannel)
                    connection.SessionOptions.Sealing = true;
                signed = true;
                sealedChannel = true;
            }
            catch (Exception ex)
            {
                connection.Dispose();
                throw new DirectoryRequestException(
                    "Couldn't enable Kerberos signing and sealing, so ADScope closed the connection instead of using unsigned LDAP. " + ex.Message,
                    null,
                    ex);
            }
        }

        try
        {
            var info = ReadRoot(connection, host, domain, boundAs, ldaps, signed, sealedChannel, request.Integrated || string.IsNullOrEmpty(request.Password));
            IntegratedWriter? writer = null;
            if (info.IntegratedAuthentication)
                writer = IntegratedWriter.TryCreate(host, info.DefaultNamingContext);
            return new LdapSession(connection, writer, info);
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }

    private static ConnectionInfo ReadRoot(LdapConnection connection, string host, string domain, string boundAs, bool ldaps, bool signed, bool sealedChannel, bool integrated)
    {
        var root = (SearchResponse)connection.SendRequest(new SearchRequest("", "(objectClass=*)", SearchScope.Base, "defaultNamingContext", "dnsHostName"));
        if (root.Entries.Count == 0)
            throw new DirectoryRequestException("The server did not return RootDSE. It may not be an Active Directory domain controller.", null);
        var (strings, _) = Extract(root.Entries[0]);
        var naming = strings.TryGetValue("defaultNamingContext", out var values) ? values.FirstOrDefault() : null;
        if (string.IsNullOrWhiteSpace(naming))
            throw new DirectoryRequestException("RootDSE did not include defaultNamingContext.", null);
        var dcName = strings.TryGetValue("dnsHostName", out var dns) ? dns.FirstOrDefault() : null;
        var dnsName = DnParser.TryParse(naming, out var parsed) && parsed.DomainDnsName.Length > 0
            ? parsed.DomainDnsName
            : domain;
        TimeSpan? maxAge = null;
        try
        {
            var policy = (SearchResponse)connection.SendRequest(new SearchRequest(naming, "(objectClass=*)", SearchScope.Base, "maxPwdAge"));
            if (policy.Entries.Count > 0)
            {
                var (policyStrings, _) = Extract(policy.Entries[0]);
                if (policyStrings.TryGetValue("maxPwdAge", out var ageText) &&
                    long.TryParse(ageText.FirstOrDefault(), out var raw))
                    maxAge = AdTime.ParseMaxPasswordAge(raw);
            }
        }
        catch (DirectoryOperationException)
        {
        }

        return new ConnectionInfo(dcName ?? host, dnsName, naming, boundAs, ldaps, signed, sealedChannel, integrated, maxAge, null);
    }

    private static bool UseLdapFallback(Exception ex) =>
        ex is PlatformNotSupportedException || ex.GetType().Name is "PrincipalServerDownException";

    private static bool IsTransportFailure(Exception ex)
    {
        if (ex is DirectoryRequestException dre && dre.LdapResultCode is 49 or 50 or 19)
            return false;
        if (ex is LdapException ldap && ldap.ErrorCode == 49)
            return false;
        return true;
    }

    private static DirectoryRequestException Wrap(Exception ex, string server, string? dn)
    {
        if (ex is DirectoryRequestException already)
            return already;
        if (ex is DirectoryOperationException op)
        {
            var code = (int)op.Response.ResultCode;
            return new DirectoryRequestException(DirectoryErrorFormatter.Format(code, op.Response.ErrorMessage, server, dn), code, ex);
        }

        if (ex is LdapException ldap)
        {
            var code = Normalize(ldap.ErrorCode, ldap.Message);
            var detail = string.IsNullOrWhiteSpace(ldap.ServerErrorMessage) ? ldap.Message : ldap.ServerErrorMessage;
            return new DirectoryRequestException(DirectoryErrorFormatter.Format(code, detail, server, dn), code, ex);
        }

        var message = ex.Message;
        if (message.Contains("certificate", StringComparison.OrdinalIgnoreCase))
        {
            return new DirectoryRequestException(
                $"The LDAPS certificate from {server} was not trusted. Trust the domain CA on this PC, or leave Require LDAPS off so ADScope can use Kerberos signing.",
                null,
                ex);
        }

        if (message.Contains("not operational", StringComparison.OrdinalIgnoreCase) ||
            message.Contains("unavailable", StringComparison.OrdinalIgnoreCase))
            return new DirectoryRequestException(DirectoryErrorFormatter.Format(81, message, server, dn), 81, ex);
        if (message.Contains("timed out", StringComparison.OrdinalIgnoreCase) ||
            message.Contains("timeout", StringComparison.OrdinalIgnoreCase) ||
            message.Contains("time limit", StringComparison.OrdinalIgnoreCase))
            return new DirectoryRequestException(DirectoryErrorFormatter.Format(85, message, server, dn), 85, ex);
        return new DirectoryRequestException(DirectoryErrorFormatter.Format(0, message, server, dn), null, ex);
    }

    private static int Normalize(int code, string? message)
    {
        if (code is 49 or 50 or 81 or 85 or 91 or 52 or 32 or 34 or 53 or 19 or 16 or 68 or 1)
            return code;
        if (message != null && message.Contains("not operational", StringComparison.OrdinalIgnoreCase))
            return 81;
        if (code is 0x31) return 49;
        if (code is 0x51) return 81;
        return code;
    }

    private static string Short(Exception ex) =>
        ex is DirectoryRequestException dre ? dre.Message : ex.Message;

    private static string NormalizeDomain(string? domain)
    {
        domain = domain?.Trim() ?? "";
        if (DnParser.TryParse(domain, out var dn) && dn.DomainDnsName.Length > 0)
            return dn.DomainDnsName;
        return domain.TrimStart('\\');
    }

    private static (string? Host, int? Port) ParseHost(string? value)
    {
        value = DomainLocator.Trim(value);
        if (string.IsNullOrWhiteSpace(value))
            return (null, null);
        var colon = value.LastIndexOf(':');
        if (colon > 0 && int.TryParse(value[(colon + 1)..], out var port))
            return (value[..colon], port);
        return (value, null);
    }

    private readonly record struct QueryState(bool Truncated, bool Canceled);

    private sealed record ConnectionInfo(
        string DomainController,
        string DomainDnsName,
        string DefaultNamingContext,
        string BoundAs,
        bool UsingLdaps,
        bool Signed,
        bool Sealed,
        bool IntegratedAuthentication,
        TimeSpan? MaxPasswordAge,
        string? SecurityNote);
}
