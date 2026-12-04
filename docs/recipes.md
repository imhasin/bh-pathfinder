# Recipes

Flat, copy-paste cheat-sheet grouped by engagement task. Swap `loot.zip` for your collector
dump (or a `--neo4j-uri`), and `jdoe` for the principal you've compromised.

## Triage a fresh dump

```bash
# did it parse? what Tier-0 groups exist?
bh-pathfinder stats --data loot.zip

# merge several collection runs / domains into one view
bh-pathfinder stats --data run1.zip --data run2.zip --data domainB.zip
```

## Find the path from what I've popped

```bash
# shortest path to DA from your foothold (and the domain-wide one)
bh-pathfinder paths --data loot.zip --owned jdoe

# several owned principals from a file
bh-pathfinder paths --data loot.zip --owned-file owned.txt

# only the path from my access, drop the domain-wide one
bh-pathfinder paths --data loot.zip --owned jdoe --owned-only

# the quietest route, even if a hop or two longer
bh-pathfinder paths --data loot.zip --owned jdoe        # quietest route is included by default
```

## List the instant wins

```bash
# Kerberoast / AS-REP / DCSync / unconstrained delegation / broad-group ACLs
bh-pathfinder quickwins --data loot.zip
```

```bash
# Kerberoastable targets, pulled straight out
bh-pathfinder quickwins --data loot.zip | grep -A2 Kerberoastable

# AS-REP roastable targets
bh-pathfinder quickwins --data loot.zip | grep -A2 'AS-REP'
```

## Measure Tier 0 exposure / find the edges to cut

```bash
# what share of users/computers can reach Tier 0, and the top choke points
bh-pathfinder exposure --data loot.zip

# more choke points, machine-readable
bh-pathfinder exposure --data loot.zip --top 25 --json > exposure.json

# count a custom admin group as Tier 0 too (repeatable)
bh-pathfinder exposure --data loot.zip --tier0-name "SQL Admins" --tier0-name "Helpdesk L3"
```

## Audit for the report

```bash
# one-screen severity summary
bh-pathfinder audit --data loot.zip --summary

# full detail, only the findings worth a client conversation
bh-pathfinder audit --data loot.zip --min-severity high   # full detail is the default

# shareable HTML (filterable, per-finding CSV/JSON export buttons)
bh-pathfinder audit --data loot.zip --html audit-report.html

# one CSV per finding + all-findings.csv, for the appendix
bh-pathfinder audit --data loot.zip --export-dir audit-export

# machine-readable, for your own tooling
bh-pathfinder audit --data loot.zip --json > audit.json
```

## Pipe findings into other tooling / write the report section

```bash
# shared finding-envelope schema (schema_version "1.0") - same shape on every subcommand
bh-pathfinder audit --data loot.zip --json | jq '.findings[] | select(.severity=="critical")'

# chain into another tool that reads the same schema
bh-pathfinder quickwins --data loot.zip --json | some-other-tool --from-findings -

# Markdown findings report, ready to paste into SysReptor/Obsidian
bh-pathfinder audit --data loot.zip --report findings.md
bh-pathfinder paths  --data loot.zip --owned jdoe --report path-section.md
```

## Read live from neo4j

```bash
# BloodHound CE already loaded the data — read its ground truth
bh-pathfinder paths --neo4j-uri bolt://127.0.0.1:7687 \
    --neo4j-user neo4j --neo4j-password 'bloodhoundcommunityedition' --owned jdoe

# also write owned=true back so it shows in the BloodHound UI
bh-pathfinder paths --neo4j-uri bolt://127.0.0.1:7687 \
    --neo4j-password 'bloodhoundcommunityedition' --owned jdoe --persist-owned
```

!!! tip "Keep the password off the command line"
    Set `NEO4J_PASSWORD` (or let the tool prompt on a TTY) instead of `--neo4j-password`; a
    password on the command line is visible via `ps` and lands in shell history.

## Pipe / colour tricks

```bash
bh-pathfinder paths --data loot.zip --owned jdoe --color always | less -R   # keep colour through a pipe
bh-pathfinder quickwins --data loot.zip --color never > wins.txt            # plain text for a file
```

## No AD lab? Generate one

```bash
python3 tests/generate_sample_data.py                        # writes tests/corp_local_sample.zip
bh-pathfinder paths     --data tests/corp_local_sample.zip --owned jdoe
bh-pathfinder quickwins --data tests/corp_local_sample.zip
bh-pathfinder audit     --data tests/corp_local_sample.zip --summary
```
