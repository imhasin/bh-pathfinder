# `paths`

The main command. Finds the shortest path to Domain Admins from anywhere in the domain, and —
when you mark what you've compromised — the shortest path from your owned objects, each hop
annotated with the concrete abuse technique.

## Usage

```bash
bh-pathfinder paths --data loot.zip                          # domain-wide shortest path only
bh-pathfinder paths --data loot.zip --owned jdoe            # + path from your foothold
bh-pathfinder paths --data loot.zip --owned-file owned.txt   # quietest route included by default
bh-pathfinder paths --data loot.zip --owned jdoe --owned-only
bh-pathfinder paths --neo4j-uri bolt://127.0.0.1:7687 --owned jdoe --persist-owned
```

## Options

In addition to the [common options](index.md#common-options-every-command):

| Option | Effect |
|---|---|
| `--owned-only` | Skip the any-source path; only compute the path from owned objects. Drops the domain-wide path and its noise. |
| *(default)* | The risk-weighted **quietest** route from owned objects (weighted Dijkstra over per-edge noise cost) is computed by default, even when it's a hop or two longer than the raw-shortest one. |
| `--no-stealth` | Skip that quietest-route computation. |

`--owned` / `--owned-file` (common options) are what give the "from owned objects" search a
starting point — pass the principals you've compromised. `--json` / `--report FILE` (also
common options) emit the path(s) and any bonus-target findings as the
[shared finding-envelope schema](index.md#shared-finding-envelope-schema-json), one finding per
path plus one per bonus target.

## Worked example

```bash
bh-pathfinder paths --data tests/corp_local_sample.zip --owned jdoe
```

```
Shortest path to Domain Admins FROM OWNED OBJECTS
=================================================

Start:  User JDOE@CORP.LOCAL
End:    Group DOMAIN ADMINS@CORP.LOCAL
Length: 5 hop(s)  (1 noisy)
Flow:   JDOE@CORP.LOCAL -[MemberOf]-> HELPDESK@CORP.LOCAL -[GenericAll]-> IT SUPPORT@CORP.LOCAL -[AdminTo]-> WS02.CORP.LOCAL -[HasSession]-> ADMIN_ALICE@CORP.LOCAL -[MemberOf]-> DOMAIN ADMINS@CORP.LOCAL

Hop 2: [GenericAll] Group HELPDESK@CORP.LOCAL -> Group IT SUPPORT@CORP.LOCAL
  Group HELPDESK@CORP.LOCAL has full control (GenericAll) over Group IT SUPPORT@CORP.LOCAL.
  How: Full control means pick whichever is fastest: if a group, add HELPDESK as a member
       (net rpc group addmem); if a user, reset its password or write a shadow credential
       (certipy/Whisker); if a computer, write RBCD.
  Note: this hop is likely to be noticed (lockout/reset/alert-worthy).

Hop 3: [AdminTo] Group IT SUPPORT@CORP.LOCAL -> Computer WS02.CORP.LOCAL
  Group IT SUPPORT@CORP.LOCAL has local administrator rights on Computer WS02.CORP.LOCAL.
  How: RDP/PSRemote/PsExec/wmiexec onto WS02 and dump LSASS (nxc smb <t> -M lsassy, or secretsdump.py).

Hop 4: [HasSession] Computer WS02.CORP.LOCAL -> User ADMIN_ALICE@CORP.LOCAL
  A user is (or recently was) logged on to WS02, so whoever controls it can harvest ALICE's creds.
  How: With admin on WS02, dump its memory to pull ADMIN_ALICE's cached credentials out of LSASS.
```

The **`Flow:`** line is the whole path at a glance — the same left-to-right node-and-arrow
shape BloodHound's graph view reads — followed by a per-hop breakdown. `(N noisy)` counts the
hops likely to trip detection. In a terminal everything is colour-coded by edge cost.

### Bonus targets

After the winning path, every intermediate node already on it is checked for a direct edge to
a *different* Tier-0 target. When one exists you get a "Bonus target" note — e.g. a group on
the path that also has a direct `DCSync` edge to the domain — so you learn when the same
foothold exposes a second crown jewel for free.

## How the pathfinding compares to BloodHound

BloodHound's own "Shortest Path to Domain Admins" is an unweighted Cypher `shortestPath()` over
every traversable edge, returning every path tied at the minimum hop count with no ranking and
no awareness of whether a hop is usable. `bh-pathfinder` keeps that hop-count baseline (results
stay comparable to the UI) and adds:

1. **Multi-source search from owned objects** via a virtual zero-cost super-source wired to
   every owned node — the single best path across your whole foothold, and it tells you which
   owned object it started from.
2. **Disabled-account filtering** — disabled users are excluded as path *sources*.
3. **Tie-break ranking** — when paths tie on hops, the one with fewer noisy edges wins.
4. **A risk-weighted alternative (default; `--no-stealth` to skip)** — weighted Dijkstra for the quietest route.
5. **Bonus-target detection** (above).
6. **Derived `DCSync` edges** — `GetChanges`+`GetChangesAll` combined, as BloodHound does.
