# bh-pathfinder

A standalone BloodHound quick-win hunter and Domain Admins path finder.
Point it at the zip/JSON a collector already produced (or a live neo4j
instance BloodHound loaded that data into) and it finds the shortest path
to Domain Admins, the shortest path from whatever you've already
compromised, and a list of quick-win misconfigurations - all explained in
plain English per hop, not just a chain of node names.

Works with output from any of the three common collectors, since they all
write the same BloodHound CE JSON shape:

- [`bloodhound-python`](https://github.com/dirkjanm/BloodHound.py)
- SharpHound / SharpHound CE
- NetExec's built-in collector (`nxc ldap <dc> -u USER -p PASS -M bloodhound`)

## Install

```bash
pipx install git+https://github.com/imhasin/bh-pathfinder.git
```

Optional, only needed for `--neo4j-uri` live mode:

```bash
pipx inject bh-pathfinder neo4j
```

To install from a local clone instead:

```bash
git clone https://github.com/imhasin/bh-pathfinder.git
cd bh-pathfinder
pipx install .
```

Use a full clone (no `--depth 1`): the version is read from git history.

This installs a `bh-pathfinder` command on your `PATH`.

## Upgrade

```bash
pipx upgrade bh-pathfinder --include-injected
```

Pulls latest `main` and prints `upgraded package bh-pathfinder from <old> to <new>`.
The version is derived from git (last `vX.Y.Z` tag + commits since, e.g.
`X.Y.(Z+1).devN+g<hash>`), so every push is a new version and the upgrade can't
silently no-op.

`--include-injected` also upgrades anything added with `pipx inject`.

Gotchas:

- An install from before git-derived versions (stuck on a static version) needs
  one `pipx upgrade` to move onto the new scheme; after that plain upgrades work.
- If pipx ever says the package is *unchanged ... installed from the local
  source* and suggests `pipx install --force bh-pathfinder`, don't run that: the tool
  isn't on PyPI, so that resolves the bare name against PyPI, not this repo.
  A clean rebuild from GitHub is:

  ```bash
  pipx install --force git+https://github.com/imhasin/bh-pathfinder.git
  ```
- Cutting a release: `git tag vX.Y.Z && git push origin vX.Y.Z`.

## Usage

```bash
# Summarise what got ingested
bh-pathfinder stats --data 20260101000000_bloodhound.zip

# Shortest path to Domain Admins from anywhere in the domain, plus from
# whatever you've already popped
bh-pathfinder paths --data 20260101000000_bloodhound.zip --owned jdoe

# Same, but also show the quietest (lowest-noise) route from owned objects
bh-pathfinder paths --data 20260101000000_bloodhound.zip --owned jdoe --owned-file owned.txt --stealth

# Hunt for Kerberoastable/AS-REP roastable/DCSync/unconstrained-delegation/
# broad-group-ACL quick wins
bh-pathfinder quickwins --data 20260101000000_bloodhound.zip

# Misconfiguration audit (PingCastle-style checks), grouped by severity
bh-pathfinder audit --data 20260101000000_bloodhound.zip
bh-pathfinder audit --data 20260101000000_bloodhound.zip --summary           # counts + one line per finding
bh-pathfinder audit --data 20260101000000_bloodhound.zip -v --min-severity high
bh-pathfinder audit --data 20260101000000_bloodhound.zip --json > audit.json

# Full report as one self-contained HTML file (filterable, per-finding export buttons)
bh-pathfinder audit --data 20260101000000_bloodhound.zip --html audit-report.html --summary

# One CSV per finding (all affected objects + relevant columns) plus all-findings.csv
bh-pathfinder audit --data 20260101000000_bloodhound.zip --export-dir audit-export

# Merge several collection runs (e.g. multiple domains) in one go
bh-pathfinder paths --data domain1.zip --data domain2.zip --owned-file owned.txt

# Read live from the neo4j instance BloodHound CE already loaded, instead
# of re-parsing files
bh-pathfinder paths --neo4j-uri bolt://127.0.0.1:7687 --neo4j-user neo4j \
    --neo4j-password bloodhoundcommunityedition --owned jdoe

# Same, but also write owned=true back onto those nodes in the live neo4j
# DB (the same property BloodHound's GUI sets via "Mark as Owned"), so it
# shows as owned in the BloodHound UI too, not just for this one run
bh-pathfinder paths --neo4j-uri bolt://127.0.0.1:7687 \
    --neo4j-password bloodhoundcommunityedition --owned jdoe --persist-owned

# Force colour even when piped, or force it off
bh-pathfinder paths --data 20260101000000_bloodhound.zip --owned jdoe --color always
bh-pathfinder paths --data 20260101000000_bloodhound.zip --owned jdoe --color never
```

## Commands

| Command | What it does |
|---|---|
| `stats` | Summarise the ingested graph — node/edge counts, node types, and the Domain/Enterprise-Admins-equivalent groups it found. |
| `paths` | Shortest path to Domain Admins from anywhere, plus the shortest path from your owned objects. The main command. |
| `quickwins` | Scan node properties and ACL structure for misconfigs that are a complete win on their own (Kerberoast, AS-REP roast, DCSync, unconstrained delegation, broad-group ACLs) — no multi-hop path needed. |
| `audit` | Defender-style misconfiguration report: ~55 PingCastle/Tenable/CISA-derived checks that BloodHound data can support, summarised and grouped Critical / High / Medium / Low / Info, each with a fix. |

## Options

Common to every command — one input source is required:

| Option | Effect |
|---|---|
| `--data PATH` | BloodHound `.zip`, a single `.json`, or a directory of `.json`. **Repeatable** to merge multiple collection runs. |
| `--neo4j-uri URI` | Read live from neo4j instead of files, e.g. `bolt://127.0.0.1:7687`. |
| `--neo4j-user` / `--neo4j-password` / `--neo4j-database` | neo4j connection details (default `neo4j` / prompted / `neo4j`). If `--neo4j-password` is omitted it is read from `NEO4J_PASSWORD`, or prompted for on a TTY. A password on the command line is visible to other local users (`ps`) and lands in shell history. |
| `--owned NAME` | Mark a principal as owned/compromised (name or SID). **Repeatable.** |
| `--owned-file FILE` | File with one owned principal per line (`#` comments allowed). |
| `--persist-owned` | With `--neo4j-uri`: also write `owned=true` onto the matched nodes in the live DB (what BloodHound's "Mark as Owned" sets), so they show as owned in the UI too. |
| `--color {auto,always,never}` | `auto` (default) colours only on a terminal and respects `NO_COLOR`. |

`paths` only:

| Option | Effect |
|---|---|
| `--owned-only` | Skip the any-source path; only compute the path from owned objects. |
| `--stealth` | Also compute the risk-weighted *quietest* route from owned objects (weighted Dijkstra over per-edge noise cost), even when it's a hop or two longer than the raw-shortest one. |

`audit` only:

| Option | Effect |
|---|---|
| `--summary` | Severity counts plus one line per finding, no detail. |
| `-v`, `--verbose` | List every affected object (default shows 5), the PingCastle/Tenable/CISA references, checks skipped because the collection lacked the property, and what BloodHound can't assess. |
| `--min-severity {critical,high,medium,low,info}` | Hide findings below this level. |
| `--json` | Machine-readable output (summary counts + findings, including the per-object rows). |
| `--html FILE` | Also write a self-contained HTML report: severity tiles (click to filter), search box, collapsible findings with the affected-object table, **Export CSV / Export JSON per finding**, export-all, print view. No external requests. |
| `--export-dir DIR` | Also write one file per finding (every affected object with its relevant columns, e.g. OS / last logon / LAPS for computers) plus `all-findings`. |
| `--export-format {csv,json}` | Format for `--export-dir` (default `csv`). |

## Which command / flag, when

- **New dataset, want a feel for it first** → `stats`. Confirms the collection parsed and
  shows which Tier-0 groups exist before you hunt paths.
- **Just landed a foothold, want the fastest route up** → `paths --owned <you>`. You get
  both the domain-wide shortest path and the one from your creds.
- **You care about not getting caught** → add `--stealth`. The quietest route trades a hop
  or two for avoiding loud edges (password resets, GPO pushes, DCSync).
- **You only care about the path from your own access** → `--owned-only` drops the
  any-source path and the noise with it.
- **Looking for an instant win before committing to a path** → `quickwins`. Roastable
  privileged accounts, non-obvious DCSync holders, and broad-group ACLs are each a win by
  themselves.
- **Want the full misconfiguration picture / something to hand to the domain owners** →
  `audit`. Same data, but framed as findings with fixes and grouped by severity;
  `--summary` for the one-screen version.
- **Files vs. `--neo4j-uri`** → use `--data` for a collector dump you have on disk (the
  usual case). Use `--neo4j-uri` when BloodHound CE already loaded the data into a live
  neo4j and you want to read its ground truth; add `--persist-owned` to push your owned
  marks back into that DB.
- **Multiple collection runs / several domains** → repeat `--data` to merge them in one
  pass.

`--owned <name>` (repeatable) or `--owned-file <path>` (one name/SID per
line, `#` comments allowed) mark principals as already compromised, so the
"from owned objects" search has a starting point.

Output is colour-coded by terminal by default (auto-detected, respects
`NO_COLOR`; override with `--color always`/`--color never`): edges are
coloured by operational cost tier - green for free/passive edges (group
membership, sessions), cyan for quiet credential-material reads (LAPS,
gMSA, shadow creds), yellow for active ACL/DCSync abuse, red for
loud/high-impact edges (password resets, GPO pushes, trust abuse) - and
quick-win severities get the same red/yellow/cyan treatment. Owned nodes
are bold green, Tier-0 targets are bold red.

## Example output

```
Shortest path to Domain Admins FROM OWNED OBJECTS
==================================================

Start:  User JDOE@CORP.LOCAL
End:    Group DOMAIN ADMINS@CORP.LOCAL
Length: 5 hop(s)  (2 noisy)
Flow:   JDOE@CORP.LOCAL -[MemberOf]-> HELPDESK@CORP.LOCAL -[GenericAll]-> IT SUPPORT@CORP.LOCAL -[AdminTo]-> WS02.CORP.LOCAL -[HasSession]-> ADMIN_ALICE@CORP.LOCAL -[MemberOf]-> DOMAIN ADMINS@CORP.LOCAL

Hop 1: [MemberOf] User JDOE@CORP.LOCAL -> Group HELPDESK@CORP.LOCAL
  User JDOE@CORP.LOCAL is a member of Group HELPDESK@CORP.LOCAL.
  How: No action needed here - this is inherited group membership...

Hop 2: [GenericAll] Group HELPDESK@CORP.LOCAL -> Group IT SUPPORT@CORP.LOCAL
  Group HELPDESK@CORP.LOCAL has full control (GenericAll) over Group IT SUPPORT@CORP.LOCAL.
  How: Full control means pick whichever is fastest: ... add {source} as a member ...
  Note: this hop is likely to be noticed (lockout/reset/alert-worthy).

Hop 3: [AdminTo] Group IT SUPPORT@CORP.LOCAL -> Computer WS02.CORP.LOCAL
  Group IT SUPPORT@CORP.LOCAL has local administrator rights on Computer WS02.CORP.LOCAL.
  How: RDP/PSRemote/PsExec/wmiexec onto WS02.CORP.LOCAL ...

Hop 4: [HasSession] Computer WS02.CORP.LOCAL -> User ADMIN_ALICE@CORP.LOCAL
  A user is (or recently was) logged on to Computer WS02.CORP.LOCAL ...
  How: If you already have admin on Computer WS02.CORP.LOCAL, dump its memory ...

Hop 5: [MemberOf] User ADMIN_ALICE@CORP.LOCAL -> Group DOMAIN ADMINS@CORP.LOCAL
  User ADMIN_ALICE@CORP.LOCAL is a member of Group DOMAIN ADMINS@CORP.LOCAL.
  How: No action needed here - this is inherited group membership...

----------------------------------------------------------------------
Bonus target: Group IT SUPPORT@CORP.LOCAL (hop 2 on the path above) ALSO
has a direct [DCSync] edge straight to Domain CORP.LOCAL - a second
high-value target reachable for free once you're that far along this path.
  ...
```

The `Flow:` line is a single-line, left-to-right node-and-arrow chain -
the same shape BloodHound's own graph view reads - so you get the whole
path at a glance before the per-hop breakdown. In a real terminal
everything above is also colour-coded (edges by cost tier, owned nodes in
bold green, the Domain Admins target in bold red).

## How the pathfinding works, and what it improves on

BloodHound's own "Shortest Path to Domain Admins" is a Cypher
`shortestPath()`/`allShortestPaths()` traversal over every edge kind its
schema marks as traversable, unweighted (every edge costs exactly one
hop), returning every path tied at the minimum hop count with no further
ranking and no awareness of whether a hop is actually usable.

`bh-pathfinder` keeps that same hop-count baseline (so results stay
comparable to what you'd see in the BloodHound UI) but adds:

1. **Multi-source search from owned objects.** "From owned objects" is
   computed as one search from a virtual zero-cost super-source wired to
   every owned node, instead of running the search once per owned node
   and reporting whichever came back first - you get the single best
   path across your whole foothold, and it tells you which owned object
   it actually started from.
2. **Disabled-account filtering.** Disabled user accounts are excluded as
   path *sources*, since a path that starts with credentials nobody can
   actually use isn't a real path.
3. **Tie-break ranking.** When multiple paths share the minimum hop
   count, the one with fewer noisy/detectable edges wins instead of an
   arbitrary one.
4. **A risk-weighted alternative route (`--stealth`).** Each edge type
   carries an operational-noise cost (see `explain.py`) - passive edges
   like group membership, sessions, and LAPS/gMSA reads cost little;
   password resets, DACL/owner rewrites, and DCSync cost a lot. The
   `--stealth` flag runs a weighted Dijkstra search for the quietest
   route to Domain Admins, even when it's a hop or two longer than the
   raw-shortest one, so you can choose noise vs. speed deliberately.
5. **Bonus-target detection.** After finding the winning path, every
   intermediate node already on it is checked for a direct edge to a
   *different* Tier-0 target than the one the path ends at - so you find
   out when the same foothold also exposes, say, Enterprise Admins or a
   DCSync-capable path, for free, instead of only ever hearing about the
   nearest crown jewel.
6. **Derived DCSync edges.** Like BloodHound, raw `GetChanges` and
   `GetChangesAll` ACEs are only meaningful together - they're combined
   into a single `DCSync` edge during ingestion rather than left as two
   separately-useless rights.

### Quick-win hunter

`bh-pathfinder quickwins` scans node properties and ACL structure (not
just the shortest-path graph) for misconfigurations that are a complete
win by themselves, without needing a multi-hop path: Kerberoastable and
AS-REP roastable accounts (flagged critical when the account is
privileged), privileged accounts with non-expiring passwords, computers
configured for unconstrained delegation, and broad groups
(`Domain Users`/`Everyone`/`Authenticated Users`) holding dangerous rights
(`GenericAll`/`GenericWrite`/`WriteDacl`/`WriteOwner`/`ForceChangePassword`/
`DCSync`/etc.) on a sensitive object - plus DCSync rights held by a
principal that *isn't* an obvious Tier-0 member, which is easy to miss by
eye in a large BloodHound graph.

### Misconfiguration audit

`bh-pathfinder audit` reports what is misconfigured and how to fix it
(`quickwins` is the same ground from the attacker's side). Checks are the
overlap of PingCastle's healthcheck rules, Tenable's Indicators of Exposure
and the NSA/CISA AD-compromise guidance, restricted to what BloodHound
collects:

- **Accounts** - Kerberoastable / AS-REP roastable (privileged = critical),
  `PASSWD_NOTREQD`, never-expiring and very old privileged passwords, old
  `krbtgt`, SIDHistory (same-domain/privileged = critical), primary-group
  tricks, stale `adminCount`, privileged accounts not "sensitive" / not in
  Protected Users, dormant and disabled-but-privileged accounts, passwords in
  descriptions.
- **Delegation** - unconstrained (non-DC), constrained/RBCD towards DCs,
  protocol transition.
- **Privileged groups** - Schema Admins, operator groups, DnsAdmins,
  computers in admin groups, Pre-Windows 2000 Compatible Access, admin sprawl.
- **ACLs / control paths** - non-Tier-0 DCSync, control over the domain,
  Tier-0 groups, DCs, AdminSDHolder, admin accounts and the OUs holding them,
  Everyone-like groups with rights / local admin / LAPS read, and GPOs applied
  to the domain root, DC OU or admin OUs that non-Tier-0 principals can edit.
- **Credential exposure** - Tier-0 sessions on non-DC machines.
- **Computers / domain / trusts** - obsolete OS, missing LAPS, stale
  computers, functional level, MachineAccountQuota, password policy, trusts
  without SID filtering.

**Exporting.** Every finding carries one row per affected object with the
columns that matter for that kind of object - e.g. 20 obsolete computers
export as 20 rows with name, operating system, enabled, DC, LAPS, last logon,
password last set and SID; ACL findings export principal / right / target;
accounts export enabled, privileged, password age, last logon, SPNs. Use
`--html` for the shareable report (per-finding *Export CSV* / *Export JSON*
buttons, exports follow the active severity/search filter) or `--export-dir`
for files. Free-text attributes such as `description` are never exported, and
CSV cells starting with `= + - @` are prefixed with `'` so AD-controlled
names can't become spreadsheet formulas. `--min-severity` applies to the
exports too.

Checks that need a property the collector didn't export (e.g.
`machineaccountquota`, `minpwdlength` - recent SharpHound CE only) are listed
under "Skipped" in `-v` rather than reported as clean. Severities colour
through the same `--color` setting as everything else. Full check table,
sources, and the list of PingCastle-style checks BloodHound can't see (SMB/LDAP
signing, GPP passwords, DNS, patch level, ...) are in
[`docs/misconfig-checks.md`](docs/misconfig-checks.md). In `--neo4j-uri`
mode, primary-group and trust-attribute checks are unavailable (those aren't
stored as node properties).

## Supported edges

`MemberOf`, `AdminTo`, `CanRDP`, `CanPSRemote`, `ExecuteDCOM`, `SQLAdmin`,
`HasSession`, `Owns`, `GenericAll`, `GenericWrite`, `WriteOwner`,
`WriteDacl`, `AllExtendedRights`, `ForceChangePassword`, `AddMember`,
`AddSelf`, `AddAllowedToAct`, `AllowedToAct`, `AllowedToDelegate`,
`TrustedForDelegation` (unconstrained delegation), `ReadLAPSPassword`,
`ReadGMSAPassword`, `SyncLAPSPassword`, `DCSync` (derived from
`GetChanges`+`GetChangesAll`), `AddKeyCredentialLink` (shadow credentials),
`WriteSPN`, `WriteAccountRestrictions` (RBCD), `HasSIDHistory`, `Contains`,
`GPLink`, `TrustedBy`, `SameForestTrust`. Each has a plain-English
sentence and a concrete abuse command in
[`src/bh_pathfinder/explain.py`](src/bh_pathfinder/explain.py).

## Testing it yourself - no AD lab needed

[`tests/generate_sample_data.py`](tests/generate_sample_data.py) builds a
small synthetic BloodHound CE dataset (the same JSON shape a real
collector writes) with a deliberate 5-hop path to Domain Admins, a
non-obvious DCSync holder, a Kerberoastable privileged account, an AS-REP
roastable account, an unconstrained-delegation computer, and a broad-group
ACL finding - everything the tool looks for, with no lab to stand up:

```bash
python3 tests/generate_sample_data.py
bh-pathfinder paths --data tests/corp_local_sample.zip --owned jdoe
bh-pathfinder quickwins --data tests/corp_local_sample.zip
```

## Limitations

- AD CS (certificate template / CA) misconfigurations aren't audited or
  modelled - BloodHound CE's cert-template/CA objects aren't ingested yet.
  Run Certipy (`certipy find`) or PingCastle separately for AD CS.
- Cross-forest/cross-domain trust abuse is represented structurally
  (`TrustedBy`/`SameForestTrust` edges exist and are explained) but not
  specially weighted or shortcut-detected beyond a normal edge.
- Only tested against the schema versions produced by current
  `bloodhound-python`, SharpHound CE, and NetExec's bloodhound module as
  of this writing (BloodHound CE's ingest format, `meta.version` 5/6).
  Legacy BloodHound 1.x/2.x/3.x on-disk formats (different key casing,
  `.csv`-based collection) aren't handled.
- `--neo4j-uri` mode reads whatever BloodHound already computed into
  neo4j and is the more "ground truth" option when you have a live
  instance, but it has only been exercised against the data this tool's
  own file-ingestion path produces (loaded via BloodHound CE), not a
  from-scratch 100k+ object production domain.

## License

MIT - see [LICENSE](LICENSE).
