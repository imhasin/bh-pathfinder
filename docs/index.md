# bh-pathfinder

A standalone **BloodHound quick-win hunter and Domain Admins path finder**. Point it at the
zip/JSON a collector already produced — or a live neo4j instance — and it finds the shortest
path to Domain Admins, the shortest path *from whatever you've already compromised*, the
quick-win misconfigurations, Tier 0 exposure with its choke points, and a PingCastle-style misconfiguration audit, each explained in
plain English per hop.

The point of difference is **zero setup**. BloodHound's own GUI/Cypher,
[GoodHound](https://github.com/idnahacks/GoodHound) and
[PlumHound](https://github.com/PlumHound/PlumHound) all need the data already ingested into a
running neo4j (plus APOC, and for GoodHound the legacy SharpHound property set). bh-pathfinder
reads the raw collector dump directly off disk, derives the edges it needs — including `DCSync`
from `GetChanges`+`GetChangesAll` — and prints an operator-ready answer in well under a second.
A `--neo4j-uri` mode is there when you want BloodHound's own computed ground truth, but it is
never required. See the [benchmark](benchmark.md) for the head-to-head.

## Install

```bash
pipx install git+https://github.com/imhasin/bh-pathfinder.git      # installs `bh-pathfinder`
pipx inject bh-pathfinder neo4j                                    # only for --neo4j-uri live mode
```

From a local clone: `pipx install .` (use a full clone, no `--depth 1` — the version is read
from git history). Upgrade: `pipx upgrade bh-pathfinder --include-injected`.

## Works with any of the three collectors

They all write the same BloodHound CE JSON shape:

- [`bloodhound-python`](https://github.com/dirkjanm/BloodHound.py)
- SharpHound / SharpHound CE
- NetExec's bloodhound module (`nxc ldap <dc> -u USER -p PASS -M bloodhound`)

## Quickstart

```bash
# the five commands, each takes --data (a .zip / .json / dir) or --neo4j-uri
bh-pathfinder stats     --data loot.zip                   # what got ingested + the Tier-0 groups
bh-pathfinder quickwins --data loot.zip                   # instant wins: Kerberoast/AS-REP/DCSync/unconstrained/broad-ACL
bh-pathfinder paths     --data loot.zip --owned jdoe      # shortest path to DA, and from your foothold
bh-pathfinder exposure  --data loot.zip                   # Tier 0 exposure % + choke points into Tier 0
bh-pathfinder audit     --data loot.zip --summary         # PingCastle-style misconfig report
```

No AD lab? Generate a synthetic dataset with every finding baked in:

```bash
python3 tests/generate_sample_data.py                     # writes tests/corp_local_sample.zip
bh-pathfinder paths --data tests/corp_local_sample.zip --owned jdoe
```

The generated dataset carries a deliberate 5-hop path to Domain Admins, a non-obvious DCSync
holder, a privileged Kerberoastable account, an AS-REP roastable account, an
unconstrained-delegation computer, and a broad-group ACL: everything the tool looks for.

## Where to go next

- **[Manual](manual/index.md)** — every command and flag, with a worked example and example output.
- **[Recipes](recipes.md)** — flat, copy-paste cheat-sheet grouped by engagement task.
- **[Methodology](methodology.md)** — how it runs end-to-end in an engagement.
- **[Benchmark](benchmark.md)** — bh-pathfinder vs GoodHound vs PlumHound on the same graph.
- **[Misconfiguration checks](misconfig-checks.md)** — the full `audit` check table and sources.
- **[Limitations](limitations.md)** — what is not modelled and which schema versions are handled.
- **[Development](development.md)** — running the tests, suites and CI.
- **[Changelog](https://github.com/imhasin/bh-pathfinder/blob/main/CHANGELOG.md)** — what changed in each release.
