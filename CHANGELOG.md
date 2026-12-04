# Changelog

All notable changes to bh-pathfinder are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/). The installed version is derived from git (last
`vX.Y.Z` tag + commits since).

## [Unreleased]

## [1.1.1] - 2026-12-04

### Changed
- Scenario regression fixtures (`tests/boxes/`) now use fully generic synthetic data:
  technique-named scenarios, `*.EXAMPLE.LOCAL` domains, made-up principals, placeholder
  SIDs and placeholder passwords. No change to tool behaviour.

## [1.1.0] - 2026-12-04

### Added
- **`exposure` command.** Tier 0 exposure (share of enabled, non-Tier-0 users and
  computers with any path into Tier 0) and the choke-point edges into Tier 0,
  ranked by how many exposed principals sit behind each. Text and `--json`.
- **`--tier0-name SUBSTR`** (and `BHPF_TIER0_NAMES`) to declare custom Tier 0
  groups by name, now that built-in targets are matched by SID.
- **Schema-drift warning.** Non-empty collector fields the ingester does not
  model are reported once per run on stderr (e.g. `computers.PrivilegedSessions x11`);
  `BHPF_QUIET_SCHEMA=1` silences it.
- **Planted-findings regression corpus** (`tests/planted/`, SharpHound v6 schema):
  deep group nesting, DCSync rights split across groups, a lone GetChanges,
  localized (German) admin group names, look-alike decoy group names, and
  disabled / gMSA / krbtgt SPN decoys.

### Fixed
- **Unreachable or misconfigured neo4j no longer crashes with a driver traceback.** A refused connection, bad URI scheme or auth failure under `--neo4j-uri` (and `--persist-owned`) now prints one `error: could not read from neo4j at <uri>: <reason>` line and exits 2. The password is never echoed.
- **SharpHound v6 `LocalGroups` are ingested.** Local Administrators, Remote
  Desktop Users, Distributed COM Users and Remote Management Users (RIDs 544,
  555, 562, 580) now become AdminTo, CanRDP, ExecuteDCOM and CanPSRemote edges.
  Previously only the pre-v6 `LocalAdmins` arrays were read, so real v6
  collections produced no AdminTo edges and session-based chains were missed.
- **Path targets are matched by SID, not name.** Domain/Enterprise/Schema Admins,
  Administrators, RID 500 and domain controllers (not RODCs) are targets in any
  language; look-alike names such as "WORKSTATION ADMINISTRATORS" no longer are.
  Name hints remain only for objects without a SID.
- **DCSync is derived across group membership**, as BloodHound CE does: a
  principal holding GetChanges through one group and GetChangesAll through
  another now gets a DCSync edge. The edge is drawn from the highest principal
  holding both, so members of a qualifying group are not duplicated, but a
  principal granted both rights itself always keeps its own edge (removing the
  group's rights would not remove that grant). Membership cycles get one edge,
  and the derivation is linear in the size of the membership graph.
- **Quick wins list every DCSync holder**, not only the first one per domain.
- **Half replication rights no longer end a path.** GetChanges or GetChangesAll
  alone is not traversable; only DCSync is. This also stops the quiet-path search
  from pricing DCSync at a half-right's cost.
- **Kerberoast checks skip gMSA/MSA accounts and krbtgt (RID 502)**, and a
  quick win's "privileged" flag now follows nested Tier 0 membership by SID.

- **Hostile input hardening for the new ingest code.** The unmodelled-field check
  is iterative with a scan budget (a deeply nested field no longer raises
  RecursionError), and the schema-drift warning tracks at most 1000 fields and
  prints the top 20.

### Changed
- **Paths can end at a domain controller** when the hop into it is a takeover
  (admin rights, ACL control such as GenericAll/RBCD, delegation, LAPS on the
  DC), instead of continuing through an admin's session to the Domain Admins
  group. Logon-only access (CanRDP, CanPSRemote, ExecuteDCOM, SQLAdmin) never
  ends a path at a DC and never stands in for a real takeover: from a DC
  reached that way the search only continues through sessions on it, not the
  DC's own machine-account rights. The same rule applies to the quiet path,
  shortcuts and `exposure`. Path headings name a DC end as "Tier 0 (domain
  controller takeover)".
- **Name-only targets dropped.** Groups that were targets only because their
  name contained "ADMINISTRATORS" (e.g. Hyper-V Administrators, Storage Replica
  Administrators, custom admin groups) are no longer path targets. Add them back
  with `--tier0-name`.

- **Domain object is now a pathfinding target.** A principal holding DCSync
  (derived GetChanges + GetChangesAll), WriteDacl, GenericAll, Owns or
  WriteOwner on the domain head now *ends* a path, labelled as a domain
  takeover (DCSync-equivalent). Previously these produced "no path to Domain
  Admins" because only the DA group was a target — so a lone DCSync holder
  (a service account granted replication rights) or a WriteDacl-on-domain
  chain (Exchange Windows Permissions) looked like a dead end. DCSync is now preferred over its
  cheaper half-rights (GetChanges/GetChangesAll) as the hop label.
- **`paths`: "Outbound control from owned objects".** Transitive ACL control
  chains from owned principals, with per-hop abuse commands, even when the
  chain never reaches Tier 0 (e.g. user -WriteOwner-> group -GenericWrite->
  service account -GenericAll-> CA operator, which otherwise terminates below
  DA at an ADCS ESC9 step). Also in `--json` as `path.owned-control-reach` findings.
- **AD CS (ESC) checks.** `ingest.py` now parses `certtemplates`,
  `enterprisecas`, `rootcas`, `aiacas` and `ntauthstores` (previously ignored
  silently). New `adcs.py` module flags ESC1, ESC2, ESC3, ESC4, ESC6, ESC7 and
  ESC9 with ready-to-run Certipy commands, surfaced in both `quickwins` and
  `audit` (rule ids `ADCS-ESC*`). ESC8/ESC11 remain out of scope (need live
  relay probing) and are listed as such.
- **Quick wins:** credential-in-account-description (a very common foothold),
  and Tier-0-equivalent group membership — Backup/Server/Print/Account
  Operators, DnsAdmins, and Azure Admins/MSOL — each with the concrete abuse.
- `paths` now prints an explicit "no BloodHound-visible outbound control" note
  when an owned foothold is a dead end, pointing at host-side loot / ADCS that
  BloodHound does not collect, rather than a bare "no path".

### Changed
- Backup/Server Operators membership is split out of `PRIV-OPERATOR-GROUPS`
  into a new **high**-severity `PRIV-BACKUP-SERVER-OPERATORS` (Tier-0-equivalent:
  SeBackupPrivilege → NTDS.dit, service binPath → SYSTEM on a DC); Account/Print
  Operators stay `PRIV-OPERATOR-GROUPS` (medium).
- GenericWrite-on-user abuse text now also covers targeted Kerberoast (set a
  fake SPN, roast, clear it), not only shadow credentials.
- The AS-REP-roast quick-win command is templated to the specific target
  account instead of a generic `-usersfile users.txt` placeholder.
- The audit header names a multi-domain / forest collection as such instead of
  claiming to be a single domain.

## [1.0.0] - 2026-12-02

**Major release.** What broke against 0.3.0:

- `audit --json` output changed shape, from the ad-hoc `{domain, summary, findings, skipped}`
  document (one finding per check with a rows array) to the shared finding envelope
  `{schema_version, tool, tool_version, target, generated_at, findings[]}` with one finding per
  affected object. Parsers written for 0.x need updating.
- Default output is deeper: `paths` computes the risk-weighted quietest route by default and
  `audit` prints the full report. `--no-stealth` and `--compact` give the shorter 0.x output;
  `--stealth` is still accepted as a hidden no-op.

### Changed
- **Full-depth analysis is now the default; flags only narrow it.** `paths` computes the
  risk-weighted quietest owned→DA route by default (use `--no-stealth` to skip it; the old
  `--stealth` is a hidden no-op for compatibility). `audit` prints the full report by default
  — every affected object, references, skipped checks and out-of-scope notes — with `--compact`
  to truncate object lists and drop those sections (`--summary` still collapses to counts; `-v`
  still works and forces full detail even under `--compact`). All of this is purely local/passive
  (reads a dump off disk), so depth-by-default adds no target-side load — only a little more local
  runtime on big graphs, which `--no-stealth`/`--compact` dial back.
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
- README trimmed to install, how it works, why it exists and a docs link; the scale benchmark,
  testing and limitations move to the docs site, and two docs pages that still described the
  pre-1.0 `-v`-only detail are corrected.

### Added
- **Shared finding-envelope schema** (`schema.py`, schema_version `1.0`): `--json` now emits
  `{schema_version, tool, tool_version, target, generated_at, findings[]}` with each finding
  carrying `target`/`finding_type`/`severity`/`evidence`/`timestamp`/`description`/
  `recommendation`/`metadata` - the same shape used by imhasin's other recon tools, so output
  can be piped/chained between them. Added to `stats`, `paths` and `quickwins` (previously
  JSON-less); `audit --json` now emits this envelope instead of its old ad-hoc shape (see
  "Changed").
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
- **Scale and accuracy benchmark** (`bench/scale/`, `make benchmark`): seeded BloodHound CE
  dumps at 1k–50k users with planted misconfigurations and near-miss decoys for 14 audit
  rules. Findings are scored per rule at object level, the path is checked against BFS, and
  per-stage timings and peak RSS are recorded.
- Test suites: a table-driven rule corpus (positives and near-misses with severity), golden
  output for the sample dump, and an adversarial suite (hostile files, wrong-typed fields
  via seeded mutation fuzz, ReDoS).
- CI: a Python 3.9–3.13 matrix with a coverage gate, a live neo4j job using a service
  container, and a benchmark workflow you trigger manually.
- The neo4j mode now derives `DCSync` from raw `GetChanges`+`GetChangesAll`, as file mode
  already did (`BHGraph.derive_dcsync`).

### Fixed
- **Crash safety on malformed collector output.** A field of the wrong type (a number where
  a SID or list belongs, `Properties` that isn't an object, and so on) crashed the run with a
  traceback. Mutation fuzzing found 18 distinct crash sites. They're now validated at the
  ingest boundary and skipped.
- A FIFO, or a `*.json` symlink to `/dev/zero`, in a dump directory hung the run or exhausted
  memory. Only regular files are read now, with a bounded read.
- Deeply nested JSON (RecursionError), invalid encodings, a corrupt zip, a symlink loop or a
  directory named `*.json` all produced tracebacks. Each now gets a one-line warning, or a
  clean `error:` with exit code 2.
- `ACC-DESC-CREDS` flagged benign wording ("Password is managed by LAPS", "pwd is rotated
  monthly", "Password: N/A"). It now requires the value to look like a secret, meaning it
  contains a digit or a symbol. Precision on the benchmark decoys went from 0.30 to 1.0.
- `--owned-file` now has to be a regular file under 4 MB.
- A garbled sentence in the `AdminTo` hop explanation.

### Security
- Zip-bomb caps on ingestion, reports written `0600`, terminal-escape stripping on rendered
  output, and neo4j password handling moved to `NEO4J_PASSWORD` / interactive prompt (a
  password on the command line is visible via `ps` and shell history).
- Docs deploy moved to `actions/upload-pages-artifact` v4 (v3 is retired and the deploy was
  failing); `contents: read` by default, Pages write only on the deploy job.

## [0.3.0] - 2026-12-01

### Added
- `audit` command: broad AD misconfiguration scan (~55 PingCastle/Tenable/CISA-derived checks)
  grouped by severity, each with a fix.
- `audit` HTML report (`--html`: severity tiles, filterable findings, per-finding CSV/JSON
  export buttons) and per-finding data export (`--export-dir`, `--export-format`).
- Version derived from git so `pipx upgrade` picks up every push.

## [0.2.0] - 2026-11-29

### Added
- `--persist-owned` (write `owned=true` back to live neo4j), `--color` severity/edge-cost
  coding, and a BloodHound-style single-line `Flow:` summary.
- Derived `DCSync` edges from `GetChanges`+`GetChangesAll`; multi-source search from owned
  objects; tie-break ranking by noise; `--stealth` risk-weighted quietest route; bonus-target
  detection.

### Fixed
- False-positive unconstrained-delegation quick win on Domain Controllers.

## [0.1.0] - 2026-11-29

### Added
- Initial `bh-pathfinder`: BloodHound quick-win hunter and Domain Admins path finder with
  `stats`, `paths` and `quickwins`, file ingestion for `bloodhound-python` / SharpHound CE /
  NetExec bloodhound output, and an optional `--neo4j-uri` live-graph backend.

[Unreleased]: https://github.com/imhasin/bh-pathfinder/commits/main

[Unreleased]: https://github.com/imhasin/bh-pathfinder/compare/v1.1.1...HEAD
[1.1.1]: https://github.com/imhasin/bh-pathfinder/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/imhasin/bh-pathfinder/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/imhasin/bh-pathfinder/compare/v0.3.0...v1.0.0
[0.3.0]: https://github.com/imhasin/bh-pathfinder/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/imhasin/bh-pathfinder/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/imhasin/bh-pathfinder/releases/tag/v0.1.0
