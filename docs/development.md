# Development

## Running the tests

```bash
pip install -e '.[dev]'
make test              # unit, golden, rule-corpus and adversarial suites
make coverage          # branch-coverage gate (84%)
make test-adversarial  # hostile collector output only
make golden            # regenerate golden output after an intended change
make test-neo4j        # live round-trip against a THROWAWAY neo4j (wipes it)
```

Install from a full clone, not `--depth 1`: the version is read from git history.

## Suites

| Suite | What it covers |
|---|---|
| `test_rule_corpus.py` | 37 labelled positive and near-miss cases across 14 rules, with severity asserted, plus a seeded slice of the scale corpus scored end to end |
| `test_golden.py` | Rendered audit (text and JSON), quick wins and the 5-hop path for the sample dump, pinned to a fixed "now" |
| `test_adversarial.py` | Deeply nested JSON, bad encodings, not-a-zip, zip-slip names, symlink loops, FIFOs, `/dev/zero`, hostile filenames, wrong-typed fields (seeded mutation fuzz of the real sample), and a ReDoS check on the description regex |
| `test_live_neo4j.py` | File ingest and neo4j fetch must agree (CI runs it against a `neo4j:5` service container) |

CI runs on Python 3.9 to 3.13. The neo4j job runs against a real server.

The [benchmark](benchmark.md) page covers `make benchmark` and the scale corpus.
