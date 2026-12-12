# Manual — overview

`bh-pathfinder` has five subcommands. Every one needs exactly one input source — one or more
`--data` files (or a directory), **or** `--neo4j-uri` — and they share a block of common
options.

```
bh-pathfinder <command> [common options] [command options]
```

| Command | Page | What it does |
|---|---|---|
| `stats` | [stats](stats.md) | Summarise the ingested graph and the Tier-0 groups. |
| `paths` | [paths](paths.md) | Shortest path to Domain Admins from anywhere, and from your owned objects. |
| `quickwins` | [quickwins](quickwins.md) | Property/ACL misconfigs that are a complete win on their own. |
| `exposure` | [exposure](exposure.md) | Tier 0 exposure % and the choke-point edges into Tier 0. |
| `audit` | [audit](audit.md) | PingCastle-style misconfiguration report, grouped by severity, with fixes. |

## Common options (every command)

One input source is **required**:

| Option | Effect |
|---|---|
| `--data PATH` | BloodHound collector `.zip`, a single `.json`, or a directory of `.json`. **Repeatable** to merge multiple collection runs / domains. |
| `--neo4j-uri URI` | Read live from neo4j instead of files, e.g. `bolt://127.0.0.1:7687`. |
| `--neo4j-user USER` | neo4j username (default `neo4j`). |
| `--neo4j-password PASS` | neo4j password. If omitted it is read from `NEO4J_PASSWORD`, or prompted for on a TTY. A password on the command line is visible to other local users (`ps`) and lands in shell history — prefer the env var or the prompt. |
| `--neo4j-database NAME` | neo4j database (default `neo4j`). |
| `--owned NAME` | Mark a principal as owned/compromised (name or SID). **Repeatable.** |
| `--owned-file FILE` | File with one owned principal name/SID per line (`#` comments allowed). |
| `--persist-owned` | With `--neo4j-uri`: also write `owned=true` onto the matched nodes in the live DB (what BloodHound's "Mark as Owned" sets), so they show as owned in the UI too. Ignored in file mode. |
| `--tier0-name SUBSTR` | Also treat groups whose name contains `SUBSTR` as Tier 0 path targets (e.g. a custom admin group). **Repeatable.** Well-known Tier 0 (Domain/Enterprise/Schema Admins, Administrators, RID 500, domain controllers) is always matched by SID. `BHPF_TIER0_NAMES` (comma-separated) works as a fallback. |
| `--color {auto,always,never}` | `auto` (default) colours only on a terminal and respects `NO_COLOR`. |
| `--json` | Machine-readable output to stdout: the **shared finding-envelope schema** (below). Available on every command. |
| `--report FILE` | Write a **Markdown findings report** to `FILE`, built from the same schema (below). Available on every command. |

## Environment variables

| Variable | Effect |
|---|---|
| `NEO4J_PASSWORD` | neo4j password for `--neo4j-uri` mode, read when `--neo4j-password` is omitted. Takes priority over the interactive TTY prompt. |
| `NO_COLOR` | Any non-empty value disables colour output, overriding `--color auto` (but not `--color always`). See [no-color.org](https://no-color.org). |
| `BHPF_TIER0_NAMES` | Comma-separated name substrings treated as extra Tier 0 groups; used only when no `--tier0-name` is given. |
| `BHPF_QUIET_SCHEMA` | Any non-empty value silences the once-per-run stderr schema-drift warning (non-empty collector fields the ingester does not model, e.g. `computers.PrivilegedSessions x11`). |
| `BH_PATHFINDER_MAX_JSON_MB` | Caps the size of any single ingested JSON file (default `2048` MB); a BloodHound zip's total extracted size is capped at 4x that. Raise it only if a legitimately huge collection needs it. |

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success. |
| `1` | `paths` only: no Domain/Enterprise Admins-equivalent group found in the dataset, so there is no target to path to. |
| `2` | Usage/input error: no input source given, `--data` path doesn't exist or isn't a supported format, `--owned-file` isn't a regular file or exceeds the 4 MiB per-line-principal limit. |

## Shared finding-envelope schema (`--json`)

Every command's `--json` output is the same document shape — `schema_version "1.0"` — so it can
be piped or chained with imhasin's other offline/recon tools:

```json
{
  "schema_version": "1.0",
  "tool": "bh-pathfinder",
  "tool_version": "0.3.1.dev4+gabc1234",
  "target": "CORP.LOCAL",
  "generated_at": "2026-12-02T05:30:00Z",
  "findings": [
    {
      "target": "SVC_SQL@CORP.LOCAL",
      "finding_type": "misconfig.acc-kerberoast-priv",
      "severity": "critical",
      "evidence": {"spns": "MSSQLSvc/db01.corp.local:1433", "admincount": true},
      "timestamp": "2026-12-02T05:30:00Z",
      "description": "Any domain user can request a service ticket for this account...",
      "recommendation": "Remove the SPN or move the service to a gMSA...",
      "metadata": {"rule_id": "ACC-KERBEROAST-PRIV", "category": "Accounts", "refs": ["..."]}
    }
  ]
}
```

`target` (top level) is the run's primary target — the live `--neo4j-uri`, the ingested
domain name if one was found, or the `--data` path(s) otherwise. Each finding's own `target`
is the specific object/edge/path it's about. `finding_type` is a stable, tool-namespaced slug:

| Command | `finding_type` prefix | Example |
|---|---|---|
| `stats` | `stats.*` | `stats.summary`, `stats.highvalue-group` |
| `quickwins` | `quickwin.*` | `quickwin.kerberoastable-account` |
| `paths` | `path.*` | `path.owned-to-da`, `path.any-to-da`, `path.bonus-target` |
| `audit` | `misconfig.*` | `misconfig.acc-kerberoast-priv` (lower-cased `rule_id`) |

`severity` is always `critical`/`high`/`medium`/`low`/`info`. `evidence` is either a short
string or a structured object, whichever the finding naturally carries; check-specific detail
(rule IDs, references, raw path hops, ...) lives under `metadata` rather than at the top level,
so the envelope itself never changes shape between commands or future checks.

!!! note "Breaking change from pre-1.0 `audit --json`"
    `audit --json` previously had its own ad-hoc `{domain, summary, findings, skipped}` shape.
    It now emits this shared envelope instead (one finding per affected object, rather than one
    per check with a `rows` array) — a deliberate, documented change to the JSON output only;
    every other `audit` flag and behaviour is unaffected.

## Markdown findings report (`--report FILE`)

`--report FILE` renders the same findings as Markdown instead: a `#` title, then one `##`
heading per severity group, then one `###` heading per finding with its target, severity,
evidence and recommendation — written with the same `0600` permissions as the HTML/export
output, ready to paste into a SysReptor section or an Obsidian vault page.

```bash
bh-pathfinder audit --data loot.zip --report findings.md
```

```markdown
# bh-pathfinder audit - CORP.LOCAL

- Tool: bh-pathfinder 0.3.1.dev4+gabc1234
- Target: CORP.LOCAL
- Generated: 2026-12-02T05:30:00Z

## Critical (1)

### SVC_SQL@CORP.LOCAL - misconfig.acc-kerberoast-priv

- **Severity:** critical
- **Target:** SVC_SQL@CORP.LOCAL
- **Evidence:** admincount=True; spns=MSSQLSvc/db01.corp.local:1433
- **Description:** Any domain user can request a service ticket for this account...
- **Recommendation:** Remove the SPN or move the service to a gMSA...
```

## Fully passive — safe to run anytime

bh-pathfinder never talks to the target AD environment itself: it only reads an
already-collected dump off disk, or queries a `--neo4j-uri` instance you stood up yourself.
There is no wire traffic to a domain controller or any other target-side host at any point —
the only network call bh-pathfinder ever makes is to your own neo4j, if you chose that mode.
That makes it safe to run at any point in an engagement, unlike the *collectors* that feed it
(`bloodhound-python`/SharpHound/`nxc`) or the active-exploitation tools its output points you
at, which do touch the wire. See [Methodology](../methodology.md#passive-by-design) for how
that fits into the engagement flow.

## Colour coding

Output is colour-coded by **operational cost tier** so the expensive, noisy hops stand out:

- **green** — free/passive edges (group membership, sessions)
- **cyan** — quiet credential-material reads (LAPS, gMSA, shadow creds)
- **yellow** — active ACL/DCSync abuse
- **red** — loud/high-impact edges (password resets, GPO pushes, trust abuse)

Owned nodes render bold green; Tier-0 targets render bold red. Quick-win severities use the
same red/yellow/cyan scale. Force it through a pipe with `--color always`
(e.g. `… | less -R`), or off with `--color never`.

## Input: files vs. neo4j

- **`--data` (files)** is the usual case — a collector dump on disk. Nothing to install
  beyond the tool. bh-pathfinder parses the JSON and derives BloodHound's higher-level edges
  itself (notably `DCSync` from `GetChanges`+`GetChangesAll`).
- **`--neo4j-uri` (live)** reads whatever BloodHound CE already computed into neo4j — useful
  when you want its own ground truth. Add `--persist-owned` to push your owned marks back.

Both paths feed the identical pathfinding/quick-win/audit code, so results match.
