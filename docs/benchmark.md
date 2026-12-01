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
  BloodHound's derived `DCSync` edge, so *no* tool saw it there. bh-pathfinder's **file** mode
  derives it itself from raw `GetChanges`+`GetChangesAll` — verified separately on
  `tests/corp_local_sample.zip`, where it reports "Non-obviously-privileged principal holds
  DCSync rights".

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
