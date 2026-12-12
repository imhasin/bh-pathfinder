# Misconfiguration checks behind `bh-pathfinder audit`

Working notes: which AD misconfigurations the `audit` command reports, where each check comes from, and what BloodHound data can't tell you.

## Sources cross-checked

- PingCastle healthcheck rule list (Stale Objects, Privileged Accounts, Trusts, Anomalies; points per rule) - <https://pingcastle.com/PingCastleFiles/ad_hc_rules_list.html>
- Tenable Identity Exposure "Indicators of Exposure" (113 IOEs with Critical/High/Medium/Low) - <https://www.tenable.com/ad-indicators/ioe>
- NSA/CISA/partners, *Detecting and Mitigating Active Directory Compromises* - <https://media.defense.gov/2024/Sep/25/2003553985/-1/-1/0/CTR-Detecting-and-Mitigating-AD-Compromises.PDF>
- Microsoft Enterprise Access Model / AD security best practices (Tier-0 definition, protected groups)
- SpecterOps BloodHound docs (edge and post-processing reference) - <https://bloodhound.specterops.io/>
- InsightRecon: public material only says "135+ checks" across identity configuration, privileged access, certificate services, Kerberos delegation, GPOs, trusts, PKI and hygiene; there is no public check list, so it was used only as a category cross-check.

Severity follows Tenable's labels where they exist, PingCastle's point weights otherwise, and is bumped when BloodHound shows the thing is actually reachable (e.g. Kerberoastable + privileged = critical).

## Implemented checks (from BloodHound data)

| Rule id | Severity | Category | Title |
|---|---|---|---|
| `ACC-KERBEROAST-PRIV` | critical | Accounts | Privileged accounts with an SPN (Kerberoastable) |
| `ACC-KERBEROAST` | high | Accounts | User accounts with an SPN (Kerberoastable) |
| `ACC-ASREP-PRIV` | critical | Accounts | Privileged accounts without Kerberos pre-authentication |
| `ACC-ASREP` | high | Accounts | Accounts without Kerberos pre-authentication |
| `ACC-PWD-NOT-REQUIRED` | high | Accounts | Accounts with PASSWD_NOTREQD set |
| `ACC-PWD-NEVER-EXPIRES-PRIV` | medium | Accounts | Privileged accounts whose password never expires |
| `ACC-PWD-NEVER-EXPIRES` | low | Accounts | Accounts whose password never expires |
| `ACC-PRIV-PWD-OLD` | high | Accounts | Privileged passwords older than 3 years |
| `ACC-KRBTGT-OLD` | high | Accounts | KRBTGT password older than 180 days |
| `ACC-SIDHISTORY-DANGEROUS` | critical | Accounts | Accounts with a privileged or same-domain SID in SIDHistory |
| `ACC-SIDHISTORY` | low | Accounts | Accounts carrying SIDHistory |
| `ACC-DESC-CREDS` | high | Accounts | Passwords in account descriptions |
| `ACC-PRIMARY-GROUP-PRIV` | critical | Accounts | Users whose primary group is a privileged group |
| `ACC-PRIMARY-GROUP` | medium | Accounts | Users with a non-default primary group |
| `ACC-ADMINCOUNT-STALE` | medium | Accounts | adminCount=1 on accounts outside protected groups |
| `ACC-NOT-SENSITIVE` | medium | Accounts | Privileged accounts not marked 'sensitive and cannot be delegated' |
| `ACC-NOT-PROTECTED-USERS` | medium | Accounts | Tier-0 accounts outside the Protected Users group |
| `ACC-DISABLED-IN-PRIV-GROUP` | low | Accounts | Disabled accounts still in privileged groups |
| `ACC-DORMANT-PRIV` | medium | Accounts | Privileged accounts inactive for 90+ days |
| `ACC-DORMANT` | low | Accounts | Enabled accounts inactive for 90+ days |
| `ACC-GUEST-ENABLED` | low | Accounts | Built-in Guest account is enabled |
| `DEL-UNCONSTRAINED-COMPUTER` | critical | Delegation | Non-DC computers trusted for unconstrained delegation |
| `DEL-UNCONSTRAINED-USER` | critical | Delegation | User accounts trusted for unconstrained delegation |
| `DEL-CONSTRAINED-TO-DC` | critical | Delegation | Constrained delegation configured towards Domain Controllers |
| `DEL-RBCD-ON-DC` | critical | Delegation | Resource-based delegation configured on Domain Controllers by non-Tier-0 principals |
| `DEL-PROTOCOL-TRANSITION` | medium | Delegation | Accounts allowed protocol transition (TrustedToAuthForDelegation) |
| `DEL-UNCONSTRAINED-DC` | info | Delegation | Domain Controllers flagged for unconstrained delegation (expected) |
| `PRIV-SCHEMA-ADMINS` | medium | Privileged groups | Schema Admins is not empty |
| `PRIV-BACKUP-SERVER-OPERATORS` | high | Privileged groups | Backup/Server Operators have members (Tier-0-equivalent: SeBackup→NTDS, service binPath→SYSTEM on a DC) |
| `PRIV-OPERATOR-GROUPS` | medium | Privileged groups | Account/Print Operators have members |
| `PRIV-DNSADMINS` | high | Privileged groups | DnsAdmins has members |
| `PRIV-COMPUTER-IN-ADMIN-GROUP` | high | Privileged groups | Non-DC computer accounts in privileged groups |
| `PRIV-PRE2000-ANONYMOUS` | high | Privileged groups | Everyone / Anonymous in Pre-Windows 2000 Compatible Access |
| `PRIV-PRE2000-AUTHUSERS` | low | Privileged groups | Authenticated Users in Pre-Windows 2000 Compatible Access |
| `PRIV-ADMIN-SPRAWL` | medium | Privileged groups | N enabled users hold Domain/Enterprise/built-in Administrator rights |
| `ACL-DCSYNC-NON-TIER0` | critical | ACLs / control paths | Non-Tier-0 principals can DCSync the domain |
| `ACL-EVERYONE-CONTROL-TIER0` | critical | ACLs / control paths | Everyone-like groups hold control rights over Tier-0 objects |
| `ACL-CONTROL-TIER0` | critical | ACLs / control paths | Non-Tier-0 principals control the domain, Tier-0 groups, DCs or AdminSDHolder |
| `ACL-EVERYONE-CONTROL` | high | ACLs / control paths | Everyone-like groups hold control rights over other objects |
| `ACL-CONTROL-PRIV-OBJECTS` | high | ACLs / control paths | Non-Tier-0 principals control privileged users or Tier-0 OUs |
| `ACL-EVERYONE-LOCAL-ADMIN` | high | ACLs / control paths | Everyone-like groups are local admin on computers |
| `ACL-LAPS-GMSA-BROAD` | high | ACLs / control paths | Everyone-like groups can read LAPS / gMSA passwords |
| `GPO-CONTROL-TIER0` | critical | GPOs | Non-Tier-0 principals can edit GPOs applied to the domain root or Domain Controllers |
| `GPO-CONTROL-ADMIN-OU` | high | GPOs | Non-Tier-0 principals can edit GPOs applied to OUs holding admin accounts |
| `SESS-TIER0-ON-MEMBER` | high | Credential exposure | Tier-0 accounts have sessions on non-DC computers |
| `COMP-NO-LAPS` | medium | Computers | some non-DC computers have no LAPS |
| `COMP-STALE` | low | Computers | Computer accounts inactive for 90+ days |
| `CFG-FUNCTIONAL-LEVEL` | medium | Domain configuration | Domain functional level is Windows Server 2008 R2 or older |
| `CFG-FUNCTIONAL-LEVEL` | low | Domain configuration | Domain functional level is Windows Server 2012 / 2012 R2 |
| `CFG-MAQ` | medium | Domain configuration | ms-DS-MachineAccountQuota is above 0 |
| `CFG-PWD-LENGTH` | high (<8) / medium | Domain configuration | Minimum password length is N |
| `CFG-PWD-COMPLEXITY` | medium | Domain configuration | Password complexity is not enforced |
| `CFG-NO-LOCKOUT` | medium | Domain configuration | Account lockout is disabled |
| `TRUST-NO-SID-FILTERING` | high | Trusts | External/forest trusts without SID filtering |
| `TRUST-LIST` | info | Trusts | Trust relationships found |
| `ADCS-ESC1` | critical / high | AD CS | Enrollee-supplies-subject client-auth template, no manager approval |
| `ADCS-ESC2` | critical / high | AD CS | Any-Purpose / no-EKU template enrollable by low-priv |
| `ADCS-ESC3` | critical / high | AD CS | Enrollment Agent (Certificate Request Agent EKU) template |
| `ADCS-ESC4` | critical / high | AD CS | Certificate template writable by a non-Tier-0 principal |
| `ADCS-ESC6` | critical / high | AD CS | CA has EDITF_ATTRIBUTESUBJECTALTNAME2 (SAN in any request) |
| `ADCS-ESC7` | high | AD CS | ManageCA / ManageCertificates held below Tier 0 |
| `ADCS-ESC9` | high / medium | AD CS | Template with CT_FLAG_NO_SECURITY_EXTENSION + client auth |

AD CS findings are computed in `adcs.py` from the collector's
`certtemplates`/`enterprisecas` files (ESC severities are bumped to critical when an
everyone-like principal can enrol). They are surfaced in both `quickwins` (with a Certipy
command) and `audit`. Severity cross-check: Certipy ESC catalogue; Tenable "ADCS Dangerous
Misconfigurations" (critical).

Obsolete-OS findings (`OS-OBSOLETE-*`, per OS family, DC variants one level higher) are generated dynamically.

Checks need the matching property in the collection; ones that are missing (older collectors don't export `machineaccountquota`, `minpwdlength`, `lockoutthreshold`, etc.) are listed under "Skipped" in the default (full) `audit` report instead of being reported as clean.

## Export columns

Each finding exports one row per affected object (`--html` buttons, `--export-dir`, `--json`).
Computers: name, operating system, enabled, domain controller, LAPS, last logon, password last set,
unconstrained delegation, SID. Users: enabled, privileged, adminCount, password last set, last logon,
password never expires, SPNs, SID (plus finding-specific columns such as `password_age_days`,
`days_inactive`, `sid_history`, `member_of`, `logged_on_computer`). ACL / delegation findings:
principal, principal type, right, target, target type, target tier. Domain / trust findings: setting and
value, or trust type / direction / SID filtering. Free-text attributes (e.g. description) are
deliberately excluded.

## Not assessable from BloodHound data

- **SMB signing / SMBv1 / NTLMv1 / LDAP signing & channel binding** - host/DC configuration, not in BloodHound data (PingCastle S-SMB-v1, S-OldNtlm; NSA/CISA)
- **MS14-068 / MS17-010 / Zerologon / PrintNightmare patch level** - needs a vulnerability scan (PingCastle S-Vuln-*, Tenable Netlogon IOE)
- **Spooler / coercion-capable RPC interfaces on DCs** - needs live RPC probing (PingCastle A-DC-Coerce)
- **GPP cpassword, GPO contents, audit policy, Defender ASR** - needs SYSVOL file content (PingCastle S-*GPO*, A-AuditDC)
- **SYSVOL / NETLOGON file permissions, logon-script ACLs** - file-system ACLs aren't collected (PingCastle P-DelegationLoginScript)
- **DNS zone secure-update settings, DnsAdmins DLL abuse config** - DNS data isn't collected (PingCastle A-DnsZoneUpdate*)
- **AD backup age, Recycle Bin, schema extensions, dsHeuristics** - partition/schema metadata isn't collected
- **Reversible-encryption flag, DES-only flag, AES support** - raw userAccountControl/msDS-SupportedEncryptionTypes aren't exported by most collectors
- **Exchange / WSUS / SCCM / Entra Connect server configuration** - application config; only the resulting ACL edges are visible
- **Fine-grained password policies (PSOs) applied to users** - PSO objects aren't collected
- **Kerberos armoring, AES-on-trusts, Seamless-SSO account age** - msDS-* settings not exported

## Not done yet

- AD CS ESC8 / ESC11 (HTTP / RPC enrollment **relay**): whether the web-enrollment or RPC
  endpoints are reachable needs live probing (Certipy `relay`), which BloodHound does not
  record. The template/CA **ACL-based** ESCs (ESC1/2/3/4/6/7/9) are now assessed (see the
  `ADCS-ESC*` rows above and `adcs.py`).
- AD CS ESC5 (vulnerable PKI object ACLs beyond templates/CA, e.g. the CA computer object or
  NTAuthStore) and ESC13/14/15/16 are not yet modelled.
