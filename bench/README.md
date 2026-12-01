# bh-pathfinder benchmark

Head-to-head against the tools bh-pathfinder is an alternative to: **GoodHound** (busiest
attack paths to high-value) and **PlumHound** (BloodHound query-report engine). Every tool
reads the *same* neo4j database so the comparison is apples-to-apples; `results.json` has
the numbers and `ground_truth.json` the planted answers.

## Reproduce

```bash
# 1. neo4j with the data (APOC needed only for GoodHound's path-combine)
docker run -d --name neo4j -p127.0.0.1:7687:7687 -e NEO4J_AUTH=neo4j/bloodhoundpass neo4j:4.4
pip install neo4j
NEO4J_PASSWORD=bloodhoundpass python3 bench/load_neo4j.py bolt://127.0.0.1:7687 neo4j --wipe   # throwaway DB only: erases it first

# 2. bh-pathfinder (also runs with no neo4j at all: --data <zip>)
bh-pathfinder paths     --neo4j-uri bolt://127.0.0.1:7687 --neo4j-user neo4j --neo4j-password bloodhoundpass --owned 'JDOE@CORP.LOCAL'
bh-pathfinder quickwins --neo4j-uri bolt://127.0.0.1:7687 --neo4j-user neo4j --neo4j-password bloodhoundpass
bh-pathfinder audit     --neo4j-uri bolt://127.0.0.1:7687 --neo4j-user neo4j --neo4j-password bloodhoundpass

# 3. comparators
python3 -m goodhound -u neo4j -p bloodhoundpass -s bolt://127.0.0.1:7687 --db-skip -o stdout
python3 PlumHound.py --server bolt://127.0.0.1:7687 -u neo4j -p bloodhoundpass -q '<cypher>' --ox stdout
```

## Headline

| | bh-pathfinder | GoodHound | PlumHound |
|---|---|---|---|
| Owned → Domain Admins path, explained per hop | ✅ | path only, risk-scored | only if you write the query |
| Kerberoast / AS-REP / unconstrained-deleg quick-wins | ✅ 6/6 | ❌ not a feature | ❌ not a feature |
| Runs with **no neo4j / no BloodHound ingestion** | ✅ (reads the zip) | ❌ | ❌ |
| Needs legacy SharpHound props to start | no | yes (crashes without) | n/a |

See `results.json` for the full matrix, timings and fairness notes.
