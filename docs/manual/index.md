# Manual — overview

`bh-pathfinder` has four subcommands. Every one needs exactly one input source — one or more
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
| `--color {auto,always,never}` | `auto` (default) colours only on a terminal and respects `NO_COLOR`. |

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
