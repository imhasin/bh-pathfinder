# `stats`

Summarise the ingested graph — node/edge counts, node types, and the
Domain/Enterprise-Admins-equivalent groups that were found. Run it first on any new dataset
to confirm the collection parsed and to see which Tier-0 groups exist before hunting paths.

## Usage

```bash
bh-pathfinder stats --data loot.zip
bh-pathfinder stats --data run1.zip --data run2.zip          # merge several runs
bh-pathfinder stats --neo4j-uri bolt://127.0.0.1:7687        # read a live DB
```

Only the [common options](index.md#common-options-every-command) apply; `stats` adds no flags
of its own. Marking `--owned` principals here is harmless (the count reflects it) but the
owned-path search only runs under [`paths`](paths.md). `--json` / `--report FILE` work here too
— see the [shared finding-envelope schema](index.md#shared-finding-envelope-schema-json).

## Example output

```
Nodes: 13  Edges: 13  Owned: 0
  Computer: 3
  Domain: 1
  Group: 4
  OU: 1
  User: 4

High-value (Domain/Enterprise Admins-equivalent) groups found: 1
  - Group DOMAIN ADMINS@CORP.LOCAL
```

If **Nodes** is far lower than you expect, the collection was partial or the wrong file was
passed. If **no high-value group** is reported, `paths` has nothing to aim at — check the
collection covered the domain object.
