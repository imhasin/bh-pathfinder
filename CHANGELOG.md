# Changelog

All notable changes to bh-pathfinder are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the project version is derived from
git (last `vX.Y.Z` tag + commits since).

## [Unreleased]

### Added
- **Shared finding-envelope schema** (`schema.py`, schema_version `1.0`): `--json` now emits
  `{schema_version, tool, tool_version, target, generated_at, findings[]}` with each finding
  carrying `target`/`finding_type`/`severity`/`evidence`/`timestamp`/`description`/
  `recommendation`/`metadata` - the same shape used by imhasin's other recon tools, so output
  can be piped/chained between them. Added to `stats`, `paths` and `quickwins` (previously
  JSON-less); `audit --json` now emits this envelope instead of its old ad-hoc shape (see
  "Changed" below - this is the one intentional breaking change, on unreleased/pre-1.0 output).
- **`--report FILE`** on every subcommand: a Markdown findings report (one `###` heading per
  finding, grouped `##` by severity, with target/severity/evidence/recommendation) built from
  the same shared schema - pasteable straight into a SysReptor/Obsidian-style report section.
  Written with the same `0600` permissions as the HTML/export outputs.
- `--help` and the docs now note that bh-pathfinder is fully passive / zero wire-noise against
  the target AD environment: it only reads an already-collected dump off disk or queries a
  neo4j instance, never a domain controller, so it's safe to run at any point in an engagement.
- **Benchmark harness** (`bench/`): `load_neo4j.py` builds a 379-node synthetic AD graph in
  neo4j with planted ground truth (`ground_truth.json`); a head-to-head against **GoodHound**
  and **PlumHound** reading the same database, with real results in `results.json` and
  `bench/README.md`. bh-pathfinder recovers the full owned→DA path plus all six credential
  quick-wins; the comparators do paths only (and require the legacy SharpHound schema to run).
- **Documentation site** (MkDocs + Material, `docs/` + `mkdocs.yml`) auto-deployed to GitHub
  Pages via `.github/workflows/deploy.yml`: per-command manual with a worked example and
  example output for `stats`/`paths`/`quickwins`/`audit`, a PowerView-style recipes
  cheat-sheet, a methodology/flow page, and the benchmark write-up.

### Changed
- `audit --json` shape changed from its previous ad-hoc `{domain, summary, findings, skipped}`
  document to the shared finding-envelope schema above (findings are now one-per-affected-object
  rather than one-per-check-with-a-rows-array). This is a deliberate, documented breaking change
  to JSON output only - `--html`, `--export-dir`, `--summary`, `-v`, `--min-severity` and every
  other flag/behaviour of `audit` are unaffected.
- README rewritten as a four-part front door (what-and-why vs GoodHound/PlumHound · benchmark ·
  manual · engagement methodology); the exhaustive per-flag reference moved to the docs site to
  keep the README fast to scan.
- Completed `--help` coverage: `--neo4j-user` and `--neo4j-database` now carry help strings.
  No behaviour or argument changes.

## [0.x] — security hardening (#3)

### Changed
- Zip-bomb caps on ingestion, reports written `0600`, terminal-escape stripping on rendered
  output, and neo4j password handling moved to `NEO4J_PASSWORD` / interactive prompt (a
  password on the command line is visible via `ps` and shell history).

## [0.x] — audit command (#1, #2)

### Added
- `audit` command: broad AD misconfiguration scan (~55 PingCastle/Tenable/CISA-derived checks)
  grouped by severity, each with a fix.
- `audit` HTML report (`--html`: severity tiles, filterable findings, per-finding CSV/JSON
  export buttons) and per-finding data export (`--export-dir`, `--export-format`).
- Version derived from git so `pipx upgrade` picks up every push.

## [0.x] — paths & quickwins

### Added
- `--persist-owned` (write `owned=true` back to live neo4j), `--color` severity/edge-cost
  coding, and a BloodHound-style single-line `Flow:` summary.
- Derived `DCSync` edges from `GetChanges`+`GetChangesAll`; multi-source search from owned
  objects; tie-break ranking by noise; `--stealth` risk-weighted quietest route; bonus-target
  detection.

### Fixed
- False-positive unconstrained-delegation quick win on Domain Controllers.

## [0.1.0] — initial release

### Added
- Initial `bh-pathfinder`: BloodHound quick-win hunter and Domain Admins path finder with
  `stats`, `paths` and `quickwins`, file ingestion for `bloodhound-python` / SharpHound CE /
  NetExec bloodhound output, and an optional `--neo4j-uri` live-graph backend.

[Unreleased]: https://github.com/imhasin/bh-pathfinder/commits/main
