# exposure

Tier 0 exposure and choke points, computed offline from collector data.

## Usage

```bash
bh-pathfinder exposure --data corp_bloodhound.zip
bh-pathfinder exposure --data corp_bloodhound.zip --top 20 --json
```

## Options

| Option | Effect |
|---|---|
| `--top N` | Number of choke points to list (default 10). |

Plus the [common options](index.md#common-options-every-command).

## What it computes

- **Tier 0** is every path target (Domain/Enterprise/Schema Admins, Administrators, the RID-500 account,
  domain controllers, domain objects, any `--tier0-name` group) plus every transitive member of a target
  group. Membership is not an attack step: members already *are* Tier 0.
- **Exposure** is the share of enabled, non-Tier-0 users and computers that have any attack path into
  Tier 0, the same measure BloodHound Enterprise reports as exposure.
- **Choke points** are edges from outside Tier 0 into it, ranked by how many exposed principals can reach
  the edge's source. Removing a top choke point cuts up to that many principals' paths (an upper bound: a
  principal may also have another route).

Half replication rights (`GetChanges` or `GetChangesAll` alone) are not traversed; only the derived
`DCSync` edge is. Logon-only access to a domain controller (CanRDP, CanPSRemote, ExecuteDCOM, SQLAdmin)
counts only when it leads on through a privileged session on that DC; such a choke point is shown as
`DC01.CORP.LOCAL (logon access) -[HasSession]-> ...`. Scoring is a single pass over the graph, so a
flat network with thousands of exposed hosts stays fast.

## Example output

```text
Tier 0 exposure: 13 of 23 enabled non-Tier-0 users/computers (56.5%) have an attack path into Tier 0 (18 Tier 0 objects).

Top choke points (edges into Tier 0, by principals that can reach their source):
      6  Computer SRV01.CORP.LOCAL -[HasSession]-> User ADMIN.ALICE@CORP.LOCAL
      1  Computer APP01.CORP.LOCAL -[AllowedToDelegate]-> Computer DC01.CORP.LOCAL
      1  User KURT@FILIALE.LOCAL -[GenericAll]-> Group DOMÄNEN-ADMINS@FILIALE.LOCAL
```

With `--json`, the first finding is `exposure.tier0` (severity by exposure band: critical 96%+, high 81–95%,
medium 41–80%, low below 41%), followed by one `exposure.choke-point` finding per edge.
