# ADScope

ADScope 1.0.1 is a standalone Active Directory console for Windows 10 and Windows 11 (64-bit). It is a single executable. It does not install anything, and it does not need RSAT (Remote Server Administration Tools).

Use it only on domains you administer. It changes live directory objects.

More apps: [coreydblackwell.com/apps](https://www.coreydblackwell.com/apps/).

## Requirements

- **Run:** Windows 10 or Windows 11, 64-bit. The published app is self-contained, so the PC does not need a separate .NET install or RSAT.
- **Build:** the [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0). Windows builds with `.\build.ps1`. Linux and macOS can cross-compile the same Windows executable with `./build.sh`. The executable still runs only on Windows.

## Run

Copy `ADScope.exe` to the PC and start it. No .NET install is required. The first launch unpacks the app into a temporary folder; that is normal for a self-contained single-file app.

- On a domain-joined PC, ADScope detects the domain and a writable domain controller, then binds with the signed-in Windows account.
- Otherwise, enter a domain or domain controller. Choose **Sign in…** to use the standard Windows credential prompt. The password is used only to bind. It is not written to disk and it is not written to the session log.
- LDAPS (port 636) is tried first. If the domain controller certificate is not trusted, ADScope falls back to LDAP with Kerberos signing and sealing. Check **Require LDAPS** to refuse that fallback.

A banner in the app repeats the administration notice. The status bar keeps the shorter line “For domains you administer.”

## What you can do

- Search users, computers, and groups by name, sAMAccountName, UPN, email, description, GUID, or SID. Results are a sortable table with type icons. Long searches can be stopped.
- User detail: display name, UPN, sAMAccountName, email, title, department, manager, OU, last logon, password last set, password never expires, enabled, locked, expired, member-of (expand a group or load the nested chain), SID, and distinguished name.
- User actions: generate a strong password and reset it (optional change-at-next-logon, strength meter, copy), unlock, enable, disable, force a password change, add or remove groups, copy DN/UPN/SID, open Active Directory Users and Computers when `dsa.msc` is installed.
- Computer detail: host name, DNS, operating system, version, last logon, enabled, OU, groups, LAPS password (only if you can read it; masked until you show it), and BitLocker recovery passwords (loaded on request).
- Computer actions: enable, disable, reset the computer account, Remote Desktop, ping, open `\\host\c$`.
- Group detail: security or distribution, scope, members with nested expand, managed by. Add or remove members.
- OU browser. Opening it loads the domain root and the first level of organizational units and containers. Further levels load when you expand a node. That search is paged, limited, and cancelable. A slow or unreachable domain controller is reported in the OU pane.
- Recently viewed objects, CSV export of search results, stale accounts, locked accounts, disabled accounts, passwords expiring soon, and bulk unlock.
- Effective security groups via `tokenGroups` (nested groups and the primary group).
- Who has permission: owner and DACL entries, with well-known SIDs and common extended rights such as reset password labeled in words.
- Session log of actions taken this run. Export it to CSV. Passwords, LAPS secrets, and BitLocker keys are redacted if they ever appear in a message.

Confirmation is required before disable, enable, unlock, group changes, computer reset, bulk unlock, and revealing LAPS or BitLocker secrets.

## Build

Requires the .NET 8 SDK.

Windows:

```powershell
.\build.ps1
```

Linux or macOS (cross-compiles the Windows app; the executable still runs only on Windows):

```bash
./build.sh
```

Both scripts run the unit tests, then publish:

`artifacts/win-x64/ADScope.exe`

The project is `net8.0-windows` WPF. Directory access uses `System.DirectoryServices` (domain discovery and security descriptors), `System.DirectoryServices.AccountManagement` (password, unlock, and enable/disable when you are using the signed-in Windows identity), and `System.DirectoryServices.Protocols` (LDAPS or signed LDAP, paged search, and all writes when you connected with explicit credentials).

## Tests

```bash
dotnet test tests/ADScope.Core.Tests/ADScope.Core.Tests.csproj -c Release
```

The tests do not need a domain. They cover:

- LDAP filter escaping and search filters that cannot be broken out of by names such as `admin)(|(objectClass=*`
- The OU browser filter `(objectClass=organizationalUnit)` or `(objectClass=container)`, and the lazy-load rules (skip a level that is already loaded, and stop at the depth and node caps)
- Paged-search stop conditions: empty page, empty cookie, repeated cookie, and the page or result cap
- Distinguished name parsing (escaped commas, hex and UTF-8 escapes, multi-valued RDNs, parent and OU path)
- SID and GUID binary forms, including primary-group RID replacement
- The password generator (length, character classes, ambiguous characters) and the strength meter
- unicodePwd UTF-16LE quoting, and computer-account reset encoding
- Stale-account thresholds, including the exact cutoff and accounts that never logged on
- Password expiry, `maxPwdAge`, and the LDAP window for “expiring soon”
- Account flags, group type, LAPS JSON, CSV quoting, the session log redactor, and the recent-object list

## Access: what works with a normal account

| Action | Typical domain user | Needs a delegated right or a privileged group |
| --- | --- | --- |
| Search and open users, computers, groups, and OUs | Yes, for attributes Authenticated Users can read | Confidential attributes are hidden by the directory |
| Copy DN, UPN, SID | Yes | |
| Ping, start Remote Desktop | Yes (the remote host still enforces its own login) | |
| Open `C$` | Only if this account may read the admin share | Often limited to administrators |
| Reset a password, force a password change | No | Reset password on that user. The connection must be LDAPS or signed and sealed |
| Unlock | No | Write `lockoutTime` (the unlock right) on that user |
| Enable or disable | No | Write `userAccountControl` |
| Change group membership | No | Write `member` on the group |
| Reset a computer account | No | Reset password on that computer. The computer must repair its trust afterward |
| Read LAPS | No | Read `msLAPS-Password` or legacy `ms-Mcs-AdmPwd` |
| Read BitLocker recovery keys | No | Read `msFVE-RecoveryPassword` under the computer |
| Read the ACL | Often yes | Some objects hide `nTSecurityDescriptor` |

Domain Admins can do all of these. Account Operators, or an OU delegation that grants the specific rights, can do the user operations inside that scope. A denied action is reported as access denied rather than a generic failure. If the domain controller cannot be reached, the message says so and names the server.

## Limitations

- The executable runs on Windows x64 only. It is not a Store app and it is not an installer.
- There is no offline directory. Every screen talks to a live domain controller.
- `lastLogon` is not replicated. ADScope shows the later of this DC’s `lastLogon` and the replicated `lastLogonTimestamp`, which can lag by up to 14 days. Stale-account search uses `lastLogonTimestamp`.
- Password expiry uses the domain `maxPwdAge` and, on the detail view, `msDS-UserPasswordExpiryTimeComputed` when the DC returns it. Fine-grained password settings that do not surface through that constructed attribute can disagree with the domain default.
- Windows LAPS encrypted passwords (`msLAPS-EncryptedPassword`) are not decrypted. The clear `msLAPS-Password` JSON and legacy `ms-Mcs-AdmPwd` values are shown when the directory returns them.
- Effective membership is `tokenGroups`: security groups only, including nested groups and the primary group. Distribution groups stay in the normal member-of list.
- “Who has permission” is the DACL on the object, not a Windows access check of a trustee’s effective rights. A few common property and extended-right GUIDs are labeled; other GUIDs are shown with the generic right.
- Open in ADUC starts `dsa.msc` when RSAT is installed. ADUC has no supported switch to select one object, so the distinguished name is copied to the clipboard.
- Resetting a computer account sets the trust password the way ADUC does (the lowercase computer name). ADScope does not display that password. The computer cannot authenticate until its secure channel is repaired or it rejoins.
- Alternate credentials are held by the LDAP connection in memory until you disconnect or exit. They are not stored in Recent, the session log, or CSV export.
- The UI was built and published from the source here. It has to be exercised against a real domain on Windows; this repository’s tests cover the directory logic, not a live domain controller.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to report issues and open pull requests. Please follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## License

MIT, see [LICENSE](LICENSE).

