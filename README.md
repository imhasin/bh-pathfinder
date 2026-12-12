# bh-pathfinder

A standalone BloodHound quick-win hunter and Domain Admins path finder. Point it at the zip or JSON a collector already produced (`bloodhound-python`, SharpHound, or NetExec's bloodhound module), or at a live neo4j instance, and it prints the shortest path to Domain Admins, the shortest path from what you already own, quick-win misconfigurations and a PingCastle-style audit, each explained per hop.

**Docs: https://imhasin.github.io/bh-pathfinder/** · [Changelog](CHANGELOG.md)

## Install

```bash
pipx install git+https://github.com/imhasin/bh-pathfinder.git
pipx inject bh-pathfinder neo4j        # only for --neo4j-uri live mode
```

Install from a full clone (no `--depth 1`) because the version is read from git history. Upgrade with `pipx upgrade bh-pathfinder --include-injected`.

## Usage

Every subcommand takes one input source — `--data` (repeatable: zip/JSON/directory) or `--neo4j-uri`
— plus a shared set of options. `--owned`/`--owned-file` unlock the owned-objects path search.

| Flag | Effect |
|---|---|
| `--data PATH` | Collector `.zip`, a single `.json`, or a directory of `.json`. Repeatable. |
| `--neo4j-uri URI` | Read live from neo4j instead of files, e.g. `bolt://127.0.0.1:7687`. |
| `--owned NAME` | Mark a principal as owned/compromised (name or SID). Repeatable. |
| `--owned-file FILE` | File with one owned principal per line. |
| `--persist-owned` | With `--neo4j-uri`: also write `owned=true` back to the live DB. |
| `--json` | Machine-readable output: the shared finding-envelope schema. |
| `--report FILE` | Markdown findings report, built from the same schema. |
| `--tier0-name SUBSTR` | Also treat groups whose name contains `SUBSTR` as Tier 0 (custom admin groups). Repeatable; `BHPF_TIER0_NAMES` is the env fallback. Built-in Tier 0 is matched by SID. |
| `--color {auto,always,never}` | Colour by severity/edge-cost; respects `NO_COLOR`. |
| `paths --owned-only` / `--no-stealth` | Skip the any-source path / skip the quietest-route search. |
| `exposure --top N` | Number of choke points to list (default 10). |
| `audit --summary` / `--min-severity` / `--html FILE` / `--export-dir DIR` | Audit output shaping and export. |

```bash
bh-pathfinder stats --data loot.zip                               # sanity-check an ingested dump
bh-pathfinder paths --data loot.zip --owned jdoe                  # path to DA from a foothold
bh-pathfinder quickwins --data loot.zip                           # standalone misconfig wins
bh-pathfinder exposure --data loot.zip --top 20                   # Tier 0 exposure % + choke points
bh-pathfinder paths --data loot.zip --owned jdoe --tier0-name "SQL Admins" # custom Tier 0 group
bh-pathfinder audit --data loot.zip --summary                     # PingCastle-style report, counts only
bh-pathfinder audit --data loot.zip --html audit.html --export-dir findings
bh-pathfinder paths --neo4j-uri bolt://127.0.0.1:7687 --owned jdoe # read live from neo4j instead
```

Full flag reference, output schema and exit codes: [manual](https://imhasin.github.io/bh-pathfinder/manual/).

## How it works

- Five commands (`stats`, `paths`, `quickwins`, `exposure`, `audit`) share one input: `--data` files or a directory, or `--neo4j-uri`.
- It parses the raw collector JSON off disk and derives the edges it needs, including `DCSync` from `GetChanges` plus `GetChangesAll`.
- Pathfinding is a shortest-path search to Domain Admins, from anywhere and from your owned objects, plus a risk-weighted quietest route. Each hop carries the concrete abuse command.
- `exposure` reports the share of enabled, non-Tier-0 users and computers with any attack path into Tier 0, and the choke-point edges into Tier 0 ranked by how many exposed principals sit behind each (the edges to fix first).
- Quick wins and the audit check node properties and ACLs directly, with a fix for each finding.
- It is fully passive: it never contacts a domain controller or any target-side host.

## Why it exists

BloodHound's own GUI and Cypher, [GoodHound](https://github.com/idnahacks/GoodHound) and [PlumHound](https://github.com/PlumHound/PlumHound) all need the data already ingested into a running neo4j, and GoodHound also needs the legacy SharpHound property set. GoodHound does paths only, and PlumHound only runs the Cypher you give it. bh-pathfinder reads the collector dump directly, so there is no setup before you get an operator-ready answer. On a shared synthetic graph it recovered the 5-hop owned to DA path and all six credential quick-wins; the full comparison and caveats are in the [benchmark](https://imhasin.github.io/bh-pathfinder/benchmark/).

## Documentation

The [docs site](https://imhasin.github.io/bh-pathfinder/) has the [manual](https://imhasin.github.io/bh-pathfinder/manual/) (every flag, per command), [recipes](https://imhasin.github.io/bh-pathfinder/recipes/), [methodology](https://imhasin.github.io/bh-pathfinder/methodology/), [misconfiguration checks](https://imhasin.github.io/bh-pathfinder/misconfig-checks/), the [benchmark](https://imhasin.github.io/bh-pathfinder/benchmark/), [limitations](https://imhasin.github.io/bh-pathfinder/limitations/) and [development](https://imhasin.github.io/bh-pathfinder/development/) notes. Sources are in [`docs/`](docs/).

## License

MIT, see [LICENSE](LICENSE).
