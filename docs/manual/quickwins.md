# `quickwins`

Scan node properties and ACL structure — not just the shortest-path graph — for
misconfigurations that are a complete win by themselves, without needing a multi-hop path.
Run it before committing to a path: a privileged Kerberoastable account or a non-obvious
DCSync holder may save the climb entirely.

## Usage

```bash
bh-pathfinder quickwins --data loot.zip
bh-pathfinder quickwins --neo4j-uri bolt://127.0.0.1:7687
```

Only the [common options](index.md#common-options-every-command) apply; `quickwins` adds no
flags of its own. `--json` / `--report FILE` work here too — see the
[shared finding-envelope schema](index.md#shared-finding-envelope-schema-json).

## What it flags

- **Kerberoastable accounts** (`hasspn`) — **critical** when the account is privileged.
- **AS-REP roastable accounts** (`dontreqpreauth`).
- **Privileged accounts with non-expiring passwords.**
- **Computers trusted for unconstrained delegation** (non-DC).
- **Broad groups** (`Domain Users` / `Everyone` / `Authenticated Users`) holding dangerous
  rights (`GenericAll`/`GenericWrite`/`WriteDacl`/`WriteOwner`/`ForceChangePassword`/`DCSync`/…)
  on a sensitive object.
- **DCSync rights held by a principal that isn't an obvious Tier-0 member** — easy to miss by
  eye in a large graph. In file mode this is derived from raw `GetChanges`+`GetChangesAll`.

## Example output

```bash
bh-pathfinder quickwins --data tests/corp_local_sample.zip
```

```
Quick wins
==========

[CRITICAL] Kerberoastable account (privileged!) - user SVC_SQL@CORP.LOCAL
  SVC_SQL has an SPN, so any authenticated domain user can request its service ticket and crack
  it offline. This account is privileged, so cracking it is a direct win.
  Try: GetUserSPNs.py DOMAIN/user:pass -dc-ip <dc> -request -outputfile spns.txt
       # then: hashcat -m 13100 spns.txt wordlist.txt   (target: SVC_SQL@CORP.LOCAL)

[CRITICAL] Non-obviously-privileged principal holds DCSync rights - domain CORP.LOCAL
  IT SUPPORT@CORP.LOCAL (Group) holds GetChanges+GetChangesAll on the domain without being an
  obvious Tier-0 member - an easy-to-miss full domain compromise path.
  Try: compromise a member of IT SUPPORT first, then:
       secretsdump.py DOMAIN/<member>@<dc> -just-dc

[HIGH] AS-REP roastable account (no Kerberos preauth) - user ASREP_USER@CORP.LOCAL
  Request an AS-REP with no credentials and crack it offline.
  Try: GetNPUsers.py DOMAIN/ -usersfile users.txt -no-pass -dc-ip <dc>
       # then: hashcat -m 18200 asrep.txt wordlist.txt
```

Each finding carries the exact tool invocation to abuse it. The defender's view of the same
ground — framed as findings with fixes — is [`audit`](audit.md).
