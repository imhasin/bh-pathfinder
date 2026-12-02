# `audit`

The defender-side report: ~55 PingCastle/Tenable/CISA-derived misconfiguration checks that
BloodHound data can support, summarised and grouped Critical → Info, each with a fix. This is
the same ground `quickwins` covers from the attacker's side — use `audit` for the written
deliverable.

## Usage

```bash
bh-pathfinder audit --data loot.zip                          # full report
bh-pathfinder audit --data loot.zip --summary                # counts + one line per finding
bh-pathfinder audit --data loot.zip --min-severity high      # full detail (default), high+ only
bh-pathfinder audit --data loot.zip --compact                # dial back to truncated lists
bh-pathfinder audit --data loot.zip --json > audit.json      # machine-readable (shared schema)
bh-pathfinder audit --data loot.zip --report findings.md      # Markdown, for the report
bh-pathfinder audit --data loot.zip --html audit-report.html --summary
bh-pathfinder audit --data loot.zip --export-dir audit-export
```

## Options

In addition to the [common options](index.md#common-options-every-command) — which is where
`--json` and `--report FILE` live, since they're shared across every subcommand:

| Option | Effect |
|---|---|
| `--summary` | Severity counts plus one line per finding, no detail. |
| *(default)* | The full report: every affected object, the PingCastle/Tenable/CISA references, checks skipped because the collection lacked the property, and what BloodHound can't assess. |
| `--compact` | Dial the report back: truncate each finding to the first 5 affected objects and drop the references / skipped / out-of-scope sections. |
| `-v`, `--verbose` | Force the full report even under `--compact` (on by default otherwise; kept so existing invocations still work). |
| `--min-severity {critical,high,medium,low,info}` | Hide findings below this level (default `info`). Applies to exports too. |
| `--html FILE` | Also write a self-contained HTML report: severity tiles (click to filter), search box, collapsible findings with the affected-object table, **Export CSV / Export JSON per finding**, export-all, print view. No external requests. |
| `--export-dir DIR` | Also write one file per finding (every affected object with its relevant columns) plus `all-findings`. |
| `--export-format {csv,json}` | Format for `--export-dir` (default `csv`). |

## Example output

```bash
bh-pathfinder audit --data tests/corp_local_sample.zip --summary
```

```
AD misconfiguration audit - CORP.LOCAL
======================================

Data: 3 computers, 1 domain, 4 groups, 1 ou, 4 users

Summary by severity
  CRITICAL   3 finding(s)     3 object(s)  ###
  HIGH       3 finding(s)     3 object(s)  ###
  MEDIUM     2 finding(s)     2 object(s)  ##
  LOW        0 finding(s)     0 object(s)
  INFO       0 finding(s)     0 object(s)

== CRITICAL (3) ==
[CRITICAL] Non-Tier-0 principals can DCSync the domain - 1 affected  ACL-DCSYNC-NON-TIER0
[CRITICAL] Privileged accounts with an SPN (Kerberoastable) - 1 affected  ACC-KERBEROAST-PRIV
[CRITICAL] Non-DC computers trusted for unconstrained delegation - 1 affected  DEL-UNCONSTRAINED-COMPUTER

== HIGH (3) ==
[HIGH] Everyone-like groups hold control rights over other objects - 1 affected  ACL-EVERYONE-CONTROL
[HIGH] Accounts without Kerberos pre-authentication - 1 affected  ACC-ASREP
[HIGH] Tier-0 accounts have sessions on non-DC computers - 1 affected  SESS-TIER0-ON-MEMBER
```

Drop `--summary` for the full detail: each finding gains its description, fix, and every
affected object. With `--compact` the list is cut to the first 5 objects per finding.

`--json` emits the [shared finding-envelope schema](index.md#shared-finding-envelope-schema-json)
(one finding per affected object, `finding_type` namespaced as `misconfig.<rule-id>`); `--report
FILE` renders the same findings as Markdown, grouped by severity, for a SysReptor/Obsidian-style
report section. Both are independent of `--html`/`--export-dir` and can be combined with them.

## What's checked

The checks are the overlap of PingCastle's healthcheck rules, Tenable's Indicators of Exposure
and the NSA/CISA AD-compromise guidance, restricted to what BloodHound collects — accounts,
delegation, privileged groups, ACL/control paths, credential exposure, and
computers/domain/trusts. The full table, the identifier for every check, the sources, and the
PingCastle-style checks BloodHound **can't** see (SMB/LDAP signing, GPP passwords, DNS, patch
level, …) are on the [Misconfiguration checks](../misconfig-checks.md) page.

## Exporting safely

Every finding carries one row per affected object with the columns that matter for that object
kind (e.g. computers export name/OS/enabled/DC/LAPS/last-logon/password-last-set/SID; ACL
findings export principal/right/target). Free-text attributes such as `description` are never
exported, and CSV cells starting with `= + - @` are prefixed with `'` so AD-controlled names
can't become spreadsheet formulas. In `--neo4j-uri` mode, primary-group and trust-attribute
checks are unavailable (those aren't stored as node properties).
