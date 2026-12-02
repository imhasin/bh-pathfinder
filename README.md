# bh-pathfinder

📖 **Documentation: https://imhasin.github.io/bh-pathfinder/** — [Manual (every flag)](https://imhasin.github.io/bh-pathfinder/manual/) · [Recipes cheat-sheet](https://imhasin.github.io/bh-pathfinder/recipes/) · [Misconfiguration checks](https://imhasin.github.io/bh-pathfinder/misconfig-checks/) · [Methodology](https://imhasin.github.io/bh-pathfinder/methodology/)

A standalone BloodHound quick-win hunter and Domain Admins path finder. Point it at the zip/JSON a collector already produced (`bloodhound-python`, SharpHound/SharpHound CE, or NetExec's `nxc ldap -M bloodhound`) — or at a live neo4j instance — and it finds the shortest path to Domain Admins, the shortest path from whatever you've already compromised, the quick-win misconfigurations (Kerberoast, AS-REP roast, DCSync, unconstrained delegation, broad-group ACLs), and a PingCastle-style misconfiguration audit, each explained in plain English per hop rather than as a bare chain of node names. The point of difference is zero setup: unlike BloodHound's own GUI/Cypher, [GoodHound](https://github.com/idnahacks/GoodHound) and [PlumHound](https://github.com/PlumHound/PlumHound) — all of which need the data already ingested into a running neo4j (plus APOC, and for GoodHound the legacy SharpHound property set) — bh-pathfinder reads the raw collector dump directly off disk, derives the edges it needs (including `DCSync` from `GetChanges`+`GetChangesAll`), and prints an operator-ready answer in well under a second. A live-neo4j mode is there when you want BloodHound's own computed ground truth, but it is never required.

## Benchmarked against GoodHound and PlumHound

`bench/` loads a 379-node / 473-edge synthetic AD graph into neo4j ([`bench/load_neo4j.py`](bench/load_neo4j.py)) with planted ground truth ([`bench/ground_truth.json`](bench/ground_truth.json)): a 5-hop path from an owned foothold to Domain Admins, three privileged Kerberoastable accounts, two AS-REP roastable accounts, one non-DC unconstrained-delegation host, and a non-Tier-0 principal holding `GetChanges`+`GetChangesAll` on the domain. All three tools read the **same** database. bh-pathfinder recovered the full 5-hop owned→DA path *with per-hop exploitation notes* plus all six credential quick-wins, in ~0.7 s (neo4j) / ~0.3 s (reading the zip directly). GoodHound risk-scored the same attack path but does paths only — it surfaces none of the Kerberoast / AS-REP / unconstrained-delegation quick-wins, and it would not run at all until the graph was given the legacy SharpHound properties it depends on (`highvalue` on every node, edge `cost`, a DC with a global-catalog SPN and `lastlogontimestamp`), which bh-pathfinder needs none of. PlumHound is a query-report engine: it tabulates whatever Cypher you hand it, with no built-in owned-start pathing or quick-win ranking. The honest caveats — the graph is synthetic and small (so the *capability/recall* gap is the result, not the sub-second timings), the comparators were given the schema they require so they could run at all, and `DCSync` is excluded from the neo4j score because the raw loader doesn't compute BloodHound's derived edge (bh-pathfinder's **file** mode derives it itself, verified separately on [`tests/corp_local_sample.zip`](tests/corp_local_sample.zip)) — and the full matrix are in [`bench/results.json`](bench/results.json) and [`bench/README.md`](bench/README.md), fully reproducible with `bench/load_neo4j.py`.

| | bh-pathfinder | GoodHound | PlumHound |
|---|---|---|---|
| Owned → Domain Admins path, explained per hop | ✅ | path only, risk-scored | only if you write the query |
| Kerberoast / AS-REP / unconstrained-deleg quick-wins | ✅ 6/6 | ❌ not a feature | ❌ not a feature |
| Runs with **no neo4j / no BloodHound ingestion** | ✅ (reads the zip) | ❌ | ❌ |
| Needs the legacy SharpHound schema to start | no | yes (crashes without) | n/a |

## Install

```bash
pipx install git+https://github.com/imhasin/bh-pathfinder.git      # installs the `bh-pathfinder` command
pipx inject bh-pathfinder neo4j                                    # only for --neo4j-uri live mode
```

Install from a local clone with `pipx install .` (use a full clone, no `--depth 1` — the version is read from git history). Upgrade with `pipx upgrade bh-pathfinder --include-injected`.

## Manual

Four commands share one input source — one or more `--data` files (or a directory), **or** `--neo4j-uri`:

```bash
bh-pathfinder stats     --data loot.zip                      # what got ingested + the Tier-0 groups
bh-pathfinder paths     --data loot.zip --owned jdoe         # shortest path to DA, and from your foothold
bh-pathfinder quickwins --data loot.zip                      # Kerberoast / AS-REP / DCSync / unconstrained / broad-ACL
bh-pathfinder audit     --data loot.zip --summary            # PingCastle-style misconfig report, grouped by severity
```

| Command | What it does |
|---|---|
| `stats` | Node/edge counts, node types, and the Domain/Enterprise-Admins-equivalent groups found. |
| `paths` | Shortest path to Domain Admins from anywhere, plus from your owned objects. The main command. `--owned-only`, `--stealth`. |
| `quickwins` | Property/ACL misconfigs that are a complete win on their own — no multi-hop path needed. |
| `audit` | Defender-style misconfiguration report: ~55 PingCastle/Tenable/CISA-derived checks, grouped Critical→Info, each with a fix. `--summary`, `-v`, `--min-severity`, `--json`, `--report`, `--html`, `--export-dir`. |

Common options: `--data PATH` (repeatable, merges runs) · `--neo4j-uri` / `--neo4j-user` / `--neo4j-password` / `--neo4j-database` · `--owned NAME` (repeatable) / `--owned-file FILE` · `--persist-owned` (write `owned=true` back to neo4j) · `--color {auto,always,never}` · `--json` (every command — a shared finding-envelope schema, the same shape across imhasin's recon tools) · `--report FILE` (every command — the same findings as Markdown, ready to paste into a report).

bh-pathfinder is fully passive against the target: every command reads an already-collected dump off disk or queries a neo4j instance you stood up — it never itself talks to a domain controller or any other target-side host, so it's safe to run at any point in an engagement.

**The exhaustive per-flag reference, with a worked example and example output for every command, lives in the docs site** — [imhasin.github.io/bh-pathfinder](https://imhasin.github.io/bh-pathfinder/) — to keep this README the fast front door. Start points: [Manual overview](https://imhasin.github.io/bh-pathfinder/manual/), [`paths`](https://imhasin.github.io/bh-pathfinder/manual/paths/), [`audit`](https://imhasin.github.io/bh-pathfinder/manual/audit/), and the [recipes cheat-sheet](https://imhasin.github.io/bh-pathfinder/recipes/).

## Methodology — how it runs in an engagement

The data comes from whatever collector already ran; bh-pathfinder is the read side. A typical flow once a BloodHound dump exists:

1. **`stats --data loot.zip`** — confirm the collection parsed and see which Tier-0 groups exist before hunting anything.
2. **`quickwins --data loot.zip`** — look for an instant win first. A privileged Kerberoastable account or a non-obvious DCSync holder is a win on its own and may save the multi-hop path entirely.
3. **`paths --data loot.zip --owned <foothold>`** — once you have a foothold, get both the domain-wide shortest path and the one from your creds. Add `--stealth` when detection matters: it trades a hop or two for the quietest route (avoiding password resets, GPO pushes, DCSync). Use `--owned-only` to drop the any-source path and its noise. Each hop comes with the concrete abuse command, so the path doubles as a runbook.
4. **`audit --data loot.zip --html report.html`** — for the written deliverable. Same data, reframed as findings with fixes and grouped by severity; `--summary` for the one-screen view, `--export-dir` for one CSV/JSON per finding, `--min-severity high` to focus the client conversation.

Reading **files** is the usual case and needs nothing installed beyond the tool. Switch to **`--neo4j-uri`** when BloodHound CE has already loaded the data into a live neo4j and you want its own computed edges as ground truth; add `--persist-owned` to push your owned marks back into that DB so they also show in the BloodHound UI. Several collection runs or several domains? Repeat `--data` to merge them in one pass. Output is colour-coded by edge cost tier (green passive → red loud/high-impact) so the expensive, noisy hops stand out at a glance.

## Testing it — no AD lab needed

```bash
python3 tests/generate_sample_data.py                        # writes tests/corp_local_sample.zip
bh-pathfinder paths     --data tests/corp_local_sample.zip --owned jdoe
bh-pathfinder quickwins --data tests/corp_local_sample.zip
```

The generated dataset carries a deliberate 5-hop path to Domain Admins, a non-obvious DCSync holder, a privileged Kerberoastable account, an AS-REP roastable account, an unconstrained-delegation computer, and a broad-group ACL — everything the tool looks for.

## Limitations

- AD CS (certificate template/CA) misconfigurations aren't modelled — run Certipy (`certipy find`) or PingCastle separately.
- Cross-forest/cross-domain trust abuse is represented structurally (`TrustedBy`/`SameForestTrust` edges) but not specially weighted.
- Only the schema versions produced by current `bloodhound-python`, SharpHound CE and NetExec's bloodhound module (BloodHound CE ingest, `meta.version` 5/6) are handled — not legacy BloodHound 1.x–3.x on-disk formats.
- `--neo4j-uri` mode reads whatever BloodHound already computed and has been exercised against this tool's own file-ingested data loaded via BloodHound CE, not a from-scratch 100k+ object production domain.

## License

MIT — see [LICENSE](LICENSE).
