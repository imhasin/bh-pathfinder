# bh-pathfinder

A standalone BloodHound quick-win hunter and Domain Admins path finder.
Point it at the zip/JSON a collector already produced (or a live neo4j
instance BloodHound loaded that data into) and it finds the shortest path
to Domain Admins, the shortest path from whatever you've already
compromised, and a list of quick-win misconfigurations - all explained in
plain English per hop, not just a chain of node names.

Works with output from any of the three common collectors, since they all
write the same BloodHound CE JSON shape:

- [`bloodhound-python`](https://github.com/dirkjanm/BloodHound.py)
- SharpHound / SharpHound CE
- NetExec's built-in collector (`nxc ldap <dc> -u USER -p PASS -M bloodhound`)

## Install

```bash
pipx install git+https://github.com/imhasin/bh-pathfinder.git
```

Optional, only needed for `--neo4j-uri` live mode:

```bash
pipx inject bh-pathfinder neo4j
```

To install from a local clone instead:

```bash
git clone https://github.com/imhasin/bh-pathfinder.git
cd bh-pathfinder
pipx install .
```

This installs a `bh-pathfinder` command on your `PATH`.

## Usage

```bash
# Summarise what got ingested
bh-pathfinder stats --data 20260101000000_bloodhound.zip

# Shortest path to Domain Admins from anywhere in the domain, plus from
# whatever you've already popped
bh-pathfinder paths --data 20260101000000_bloodhound.zip --owned jdoe

# Same, but also show the quietest (lowest-noise) route from owned objects
bh-pathfinder paths --data 20260101000000_bloodhound.zip --owned jdoe --owned-file owned.txt --stealth

# Hunt for Kerberoastable/AS-REP roastable/DCSync/unconstrained-delegation/
# broad-group-ACL quick wins
bh-pathfinder quickwins --data 20260101000000_bloodhound.zip

# Merge several collection runs (e.g. multiple domains) in one go
bh-pathfinder paths --data domain1.zip --data domain2.zip --owned-file owned.txt

# Read live from the neo4j instance BloodHound CE already loaded, instead
# of re-parsing files
bh-pathfinder paths --neo4j-uri bolt://127.0.0.1:7687 --neo4j-user neo4j \
    --neo4j-password bloodhoundcommunityedition --owned jdoe

# Same, but also write owned=true back onto those nodes in the live neo4j
# DB (the same property BloodHound's GUI sets via "Mark as Owned"), so it
# shows as owned in the BloodHound UI too, not just for this one run
bh-pathfinder paths --neo4j-uri bolt://127.0.0.1:7687 \
    --neo4j-password bloodhoundcommunityedition --owned jdoe --persist-owned

# Force colour even when piped, or force it off
bh-pathfinder paths --data 20260101000000_bloodhound.zip --owned jdoe --color always
bh-pathfinder paths --data 20260101000000_bloodhound.zip --owned jdoe --color never
```

`--owned <name>` (repeatable) or `--owned-file <path>` (one name/SID per
line, `#` comments allowed) mark principals as already compromised, so the
"from owned objects" search has a starting point.

Output is colour-coded by terminal by default (auto-detected, respects
`NO_COLOR`; override with `--color always`/`--color never`): edges are
coloured by operational cost tier - green for free/passive edges (group
membership, sessions), cyan for quiet credential-material reads (LAPS,
gMSA, shadow creds), yellow for active ACL/DCSync abuse, red for
loud/high-impact edges (password resets, GPO pushes, trust abuse) - and
quick-win severities get the same red/yellow/cyan treatment. Owned nodes
are bold green, Tier-0 targets are bold red.

## Example output

```
Shortest path to Domain Admins FROM OWNED OBJECTS
==================================================

Start:  User JDOE@CORP.LOCAL
End:    Group DOMAIN ADMINS@CORP.LOCAL
Length: 5 hop(s)  (2 noisy)
Flow:   JDOE@CORP.LOCAL -[MemberOf]-> HELPDESK@CORP.LOCAL -[GenericAll]-> IT SUPPORT@CORP.LOCAL -[AdminTo]-> WS02.CORP.LOCAL -[HasSession]-> ADMIN_ALICE@CORP.LOCAL -[MemberOf]-> DOMAIN ADMINS@CORP.LOCAL

Hop 1: [MemberOf] User JDOE@CORP.LOCAL -> Group HELPDESK@CORP.LOCAL
  User JDOE@CORP.LOCAL is a member of Group HELPDESK@CORP.LOCAL.
  How: No action needed here - this is inherited group membership...

Hop 2: [GenericAll] Group HELPDESK@CORP.LOCAL -> Group IT SUPPORT@CORP.LOCAL
  Group HELPDESK@CORP.LOCAL has full control (GenericAll) over Group IT SUPPORT@CORP.LOCAL.
  How: Full control means pick whichever is fastest: ... add {source} as a member ...
  Note: this hop is likely to be noticed (lockout/reset/alert-worthy).

Hop 3: [AdminTo] Group IT SUPPORT@CORP.LOCAL -> Computer WS02.CORP.LOCAL
  Group IT SUPPORT@CORP.LOCAL has local administrator rights on Computer WS02.CORP.LOCAL.
  How: RDP/PSRemote/PsExec/wmiexec onto WS02.CORP.LOCAL ...

Hop 4: [HasSession] Computer WS02.CORP.LOCAL -> User ADMIN_ALICE@CORP.LOCAL
  A user is (or recently was) logged on to Computer WS02.CORP.LOCAL ...
  How: If you already have admin on Computer WS02.CORP.LOCAL, dump its memory ...

Hop 5: [MemberOf] User ADMIN_ALICE@CORP.LOCAL -> Group DOMAIN ADMINS@CORP.LOCAL
  User ADMIN_ALICE@CORP.LOCAL is a member of Group DOMAIN ADMINS@CORP.LOCAL.
  How: No action needed here - this is inherited group membership...

----------------------------------------------------------------------
Bonus target: Group IT SUPPORT@CORP.LOCAL (hop 2 on the path above) ALSO
has a direct [DCSync] edge straight to Domain CORP.LOCAL - a second
high-value target reachable for free once you're that far along this path.
  ...
```

The `Flow:` line is a single-line, left-to-right node-and-arrow chain -
the same shape BloodHound's own graph view reads - so you get the whole
path at a glance before the per-hop breakdown. In a real terminal
everything above is also colour-coded (edges by cost tier, owned nodes in
bold green, the Domain Admins target in bold red).

## How the pathfinding works, and what it improves on

BloodHound's own "Shortest Path to Domain Admins" is a Cypher
`shortestPath()`/`allShortestPaths()` traversal over every edge kind its
schema marks as traversable, unweighted (every edge costs exactly one
hop), returning every path tied at the minimum hop count with no further
ranking and no awareness of whether a hop is actually usable.

`bh-pathfinder` keeps that same hop-count baseline (so results stay
comparable to what you'd see in the BloodHound UI) but adds:

1. **Multi-source search from owned objects.** "From owned objects" is
   computed as one search from a virtual zero-cost super-source wired to
   every owned node, instead of running the search once per owned node
   and reporting whichever came back first - you get the single best
   path across your whole foothold, and it tells you which owned object
   it actually started from.
2. **Disabled-account filtering.** Disabled user accounts are excluded as
   path *sources*, since a path that starts with credentials nobody can
   actually use isn't a real path.
3. **Tie-break ranking.** When multiple paths share the minimum hop
   count, the one with fewer noisy/detectable edges wins instead of an
   arbitrary one.
4. **A risk-weighted alternative route (`--stealth`).** Each edge type
   carries an operational-noise cost (see `explain.py`) - passive edges
   like group membership, sessions, and LAPS/gMSA reads cost little;
   password resets, DACL/owner rewrites, and DCSync cost a lot. The
   `--stealth` flag runs a weighted Dijkstra search for the quietest
   route to Domain Admins, even when it's a hop or two longer than the
   raw-shortest one, so you can choose noise vs. speed deliberately.
5. **Bonus-target detection.** After finding the winning path, every
   intermediate node already on it is checked for a direct edge to a
   *different* Tier-0 target than the one the path ends at - so you find
   out when the same foothold also exposes, say, Enterprise Admins or a
   DCSync-capable path, for free, instead of only ever hearing about the
   nearest crown jewel.
6. **Derived DCSync edges.** Like BloodHound, raw `GetChanges` and
   `GetChangesAll` ACEs are only meaningful together - they're combined
   into a single `DCSync` edge during ingestion rather than left as two
   separately-useless rights.

### Quick-win hunter

`bh-pathfinder quickwins` scans node properties and ACL structure (not
just the shortest-path graph) for misconfigurations that are a complete
win by themselves, without needing a multi-hop path: Kerberoastable and
AS-REP roastable accounts (flagged critical when the account is
privileged), privileged accounts with non-expiring passwords, computers
configured for unconstrained delegation, and broad groups
(`Domain Users`/`Everyone`/`Authenticated Users`) holding dangerous rights
(`GenericAll`/`GenericWrite`/`WriteDacl`/`WriteOwner`/`ForceChangePassword`/
`DCSync`/etc.) on a sensitive object - plus DCSync rights held by a
principal that *isn't* an obvious Tier-0 member, which is easy to miss by
eye in a large BloodHound graph.

## Supported edges

`MemberOf`, `AdminTo`, `CanRDP`, `CanPSRemote`, `ExecuteDCOM`, `SQLAdmin`,
`HasSession`, `Owns`, `GenericAll`, `GenericWrite`, `WriteOwner`,
`WriteDacl`, `AllExtendedRights`, `ForceChangePassword`, `AddMember`,
`AddSelf`, `AddAllowedToAct`, `AllowedToAct`, `AllowedToDelegate`,
`TrustedForDelegation` (unconstrained delegation), `ReadLAPSPassword`,
`ReadGMSAPassword`, `SyncLAPSPassword`, `DCSync` (derived from
`GetChanges`+`GetChangesAll`), `AddKeyCredentialLink` (shadow credentials),
`WriteSPN`, `WriteAccountRestrictions` (RBCD), `HasSIDHistory`, `Contains`,
`GPLink`, `TrustedBy`, `SameForestTrust`. Each has a plain-English
sentence and a concrete abuse command in
[`src/bh_pathfinder/explain.py`](src/bh_pathfinder/explain.py).

## Testing it yourself - no AD lab needed

[`tests/generate_sample_data.py`](tests/generate_sample_data.py) builds a
small synthetic BloodHound CE dataset (the same JSON shape a real
collector writes) with a deliberate 5-hop path to Domain Admins, a
non-obvious DCSync holder, a Kerberoastable privileged account, an AS-REP
roastable account, an unconstrained-delegation computer, and a broad-group
ACL finding - everything the tool looks for, with no lab to stand up:

```bash
python3 tests/generate_sample_data.py
bh-pathfinder paths --data tests/corp_local_sample.zip --owned jdoe
bh-pathfinder quickwins --data tests/corp_local_sample.zip
```

## Limitations

- ADCS edges (`ESC1`-`ESC14`-style certificate-template abuse) aren't
  modelled - BloodHound CE's cert-template/CA nodes aren't ingested.
  Run Certipy/`certipy-find` separately for AD CS attack surface.
- Cross-forest/cross-domain trust abuse is represented structurally
  (`TrustedBy`/`SameForestTrust` edges exist and are explained) but not
  specially weighted or shortcut-detected beyond a normal edge.
- Only tested against the schema versions produced by current
  `bloodhound-python`, SharpHound CE, and NetExec's bloodhound module as
  of this writing (BloodHound CE's ingest format, `meta.version` 5/6).
  Legacy BloodHound 1.x/2.x/3.x on-disk formats (different key casing,
  `.csv`-based collection) aren't handled.
- `--neo4j-uri` mode reads whatever BloodHound already computed into
  neo4j and is the more "ground truth" option when you have a live
  instance, but it has only been exercised against the data this tool's
  own file-ingestion path produces (loaded via BloodHound CE), not a
  from-scratch 100k+ object production domain.

## License

MIT - see [LICENSE](LICENSE).
