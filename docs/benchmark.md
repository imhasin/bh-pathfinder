# Benchmark

bh-pathfinder vs the two tools it's an alternative to: **GoodHound** (busiest attack paths to
high-value) and **PlumHound** (BloodHound query-report engine). Every tool reads the **same**
neo4j database, so the comparison is apples-to-apples. The harness, planted answers and full
results live in [`bench/`](https://github.com/imhasin/bh-pathfinder/tree/main/bench) and are
fully reproducible.

## Dataset

[`bench/load_neo4j.py`](https://github.com/imhasin/bh-pathfinder/blob/main/bench/load_neo4j.py)
loads a **379-node / 473-edge** synthetic AD graph into neo4j — 300 benign filler users plus
planted ground truth
([`bench/ground_truth.json`](https://github.com/imhasin/bh-pathfinder/blob/main/bench/ground_truth.json)):

- a **5-hop path** from an owned foothold (`JDOE`) to Domain Admins
- **3 privileged Kerberoastable** accounts (`SVC_SQL`/`WEB`/`BACKUP`)
- **2 AS-REP roastable** accounts (`LEGACY1`/`2`)
- **1 non-DC unconstrained-delegation** host (`WS07`)
- a non-Tier-0 principal (`IT SUPPORT`) holding `GetChanges`+`GetChangesAll` on the domain (DCSync)

## Results

| Capability | bh-pathfinder | GoodHound | PlumHound |
|---|---|---|---|
| Shortest path owned→DA (5 hops), explained per hop | ✅ | path only, risk-scored | only if you write the query |
| 3 privileged Kerberoastable | ✅ 3/3 | ❌ not a feature | ❌ not a feature |
| 2 AS-REP roastable | ✅ 2/2 | ❌ | ❌ |
| Non-DC unconstrained delegation | ✅ | ❌ | ❌ |
| Plain-English remediation / exploit per finding | ✅ | partial (risk score, no remediation) | ❌ |
| Runs with **no neo4j / no BloodHound ingestion** | ✅ (reads the zip) | ❌ | ❌ |

bh-pathfinder recovered the full 5-hop owned→DA path *with per-hop exploitation notes* plus all
six credential quick-wins, in ~0.7 s (neo4j) / ~0.3 s (file mode). GoodHound risk-scored the
same attack path but does paths only — none of the credential quick-wins — and would not run
until the graph was given the legacy SharpHound properties it depends on (`highvalue` on every
node, edge `cost`, a DC with a global-catalog SPN and `lastlogontimestamp`), which bh-pathfinder
needs none of. PlumHound tabulates whatever Cypher you hand it, with no built-in owned-start
pathing or quick-win ranking.

## Honest caveats

- The graph is **synthetic and small**, so the **capability/recall gap** is the result — not
  the sub-second timings.
- GoodHound and PlumHound were **given the schema they require** so they could run at all; that
  setup burden is itself part of the comparison.
- **`DCSync` is excluded from the neo4j score** because the raw loader doesn't compute
  BloodHound's derived `DCSync` edge, so *no* tool saw it there at the time. bh-pathfinder's
  **file** mode derives it itself from raw `GetChanges`+`GetChangesAll`. Since the scale-benchmark
  release the neo4j mode does too.

## Scale and accuracy

Seeded synthetic dumps at 1k–50k users with planted misconfigurations for 14 audit rules,
plus near-miss decoys, are scored at object level. The method and full results are in
[`bench/scale/`](https://github.com/imhasin/bh-pathfinder/tree/main/bench/scale) and
[`bench/scale/results/latest.md`](https://github.com/imhasin/bh-pathfinder/blob/main/bench/scale/results/latest.md),
and `make benchmark` reproduces them. The near-miss decoys are disabled accounts, DCs instead of
member servers, `GetChanges` without `GetChangesAll`, "Password is managed by LAPS", and logons
60 days old against the 90-day threshold. The run also checks the owned → DA path against an
independent BFS.

| Users | Nodes / edges | Ingest | Audit | Quick wins | Path | Peak RSS |
|---|---|---|---|---|---|---|
| 1,000 | 1.3k / 3.7k | 0.04 s | 0.02 s | 0.01 s | 0.01 s | 40 MB |
| 5,000 | 6.4k / 18k | 0.23 s | 0.15 s | 0.05 s | 0.11 s | 66 MB |
| 20,000 | 25k / 72k | 1.3 s | 1.2 s | 0.19 s | 0.52 s | 166 MB |
| 50,000 | 64k / 179k | 3.5 s | 2.1 s | 0.52 s | 1.8 s | 361 MB |

Every scored rule reached precision and recall 1.0 over 3 seeds × 4 sizes (2,964 planted
objects). None of the 2,208 decoys were flagged, and the path length matched BFS on every run. Before this release, the `ACC-DESC-CREDS` regex flagged benign wording such
as "Password is managed by LAPS" (precision 0.30 on the 1k corpus). The corpus was written to
the documented rule semantics, so this measures the implementation, not how well the rules fit
real environments.

**Scope.** The benchmark scores 14 of the roughly 50 rules. There is no recognised offline
baseline for the audit: PingCastle and Purple Knight need a live domain, and GoodHound and
PlumHound do not implement these checks, so the audit has no baseline comparison. Timings are
from one 4-vCPU Linux VM on Python 3.13.

## Reproduce

```bash
# 1. neo4j with the data (APOC needed only for GoodHound's path-combine)
docker run -d --name neo4j -p127.0.0.1:7687:7687 -e NEO4J_AUTH=neo4j/bloodhoundpass neo4j:4.4
pip install neo4j
NEO4J_PASSWORD=bloodhoundpass python3 bench/load_neo4j.py bolt://127.0.0.1:7687 neo4j --wipe   # throwaway DB only: erases it first

# 2. bh-pathfinder (also runs with no neo4j: --data <zip>)
bh-pathfinder paths     --neo4j-uri bolt://127.0.0.1:7687 --neo4j-user neo4j --neo4j-password bloodhoundpass --owned 'JDOE@CORP.LOCAL'
bh-pathfinder quickwins --neo4j-uri bolt://127.0.0.1:7687 --neo4j-user neo4j --neo4j-password bloodhoundpass
bh-pathfinder audit     --neo4j-uri bolt://127.0.0.1:7687 --neo4j-user neo4j --neo4j-password bloodhoundpass

# 3. comparators
python3 -m goodhound -u neo4j -p bloodhoundpass -s bolt://127.0.0.1:7687 --db-skip -o stdout
python3 PlumHound.py --server bolt://127.0.0.1:7687 -u neo4j -p bloodhoundpass -q '<cypher>' --ox stdout
```

Full matrix, timings and method notes:
[`bench/results.json`](https://github.com/imhasin/bh-pathfinder/blob/main/bench/results.json)
and [`bench/README.md`](https://github.com/imhasin/bh-pathfinder/blob/main/bench/README.md).
