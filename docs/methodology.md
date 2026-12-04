# Methodology

How bh-pathfinder runs end-to-end in an engagement. The data comes from whatever collector
already ran — bh-pathfinder is the read side.

## The flow

```
collector dump (.zip)  ->  stats  ->  quickwins  ->  paths --owned <foothold>  ->  audit --html
   bloodhound-python         |           |                   |                        |
   SharpHound CE          parsed?     instant win?      route up from creds      client report
   nxc -M bloodhound
```

### 1. Confirm the collection — `stats`

```bash
bh-pathfinder stats --data loot.zip
```

Check the node count is sane and that a Domain/Enterprise-Admins group was found. If `stats`
shows a near-empty graph, the collection was partial — re-collect before trusting any path.

### 2. Look for an instant win — `quickwins`

```bash
bh-pathfinder quickwins --data loot.zip
```

A privileged Kerberoastable account, an AS-REP roastable account, or a non-obvious DCSync
holder is a win on its own and may remove the need for a multi-hop path entirely. Each finding
prints the exact tool invocation. Do this before committing effort to a path.

### 3. Route up from your foothold — `paths`

```bash
bh-pathfinder paths --data loot.zip --owned <foothold>
```

You get the domain-wide shortest path *and* the path from your creds, each hop annotated with
the concrete abuse technique — so the path doubles as a runbook. Decisions at this step:

- **Detection matters?** The risk-weighted quietest route is computed by default (`--no-stealth` to skip); it avoids loud
  edges like password resets, GPO pushes and DCSync, trading a hop or two).
- **Only care about your own access?** `--owned-only` drops the any-source path and its noise.
- **Watch the `Flow:` line and the `(N noisy)` count** to see the whole chain and how loud it
  is before reading the per-hop detail.
- **Watch for "Bonus target" notes** — a node already on your path that also reaches a
  *different* Tier-0 target for free.

### 4. Size the problem — `exposure`

```bash
bh-pathfinder exposure --data loot.zip
```

One number for the report (the share of enabled, non-Tier-0 users and computers with any path
into Tier 0) plus the choke-point edges into Tier 0, ranked by how many exposed principals sit
behind each: the fixes with the biggest payoff. A custom admin group the built-in SID match
misses goes in with `--tier0-name` (works on `paths` and `audit` too).

### 5. Write it up — `audit`

```bash
bh-pathfinder audit --data loot.zip --html report.html
```

Same data, reframed as findings with fixes and grouped by severity. `--summary` for the
one-screen view, `--export-dir` for one CSV/JSON per finding (report appendix),
`--min-severity high` to focus the client conversation.

## Files vs. live neo4j

- **Files (`--data`)** — the usual case. Nothing to install beyond the tool; bh-pathfinder
  derives BloodHound's higher-level edges itself (including `DCSync`).
- **Live (`--neo4j-uri`)** — when BloodHound CE has already ingested the data and you want its
  own computed ground truth. Add `--persist-owned` to push your owned marks back into the DB
  so they also show in the BloodHound UI. Both input paths feed the identical analysis code.

## Multiple domains / runs

Repeat `--data` to merge several collection runs or domains in a single pass:

```bash
bh-pathfinder paths --data domainA.zip --data domainB.zip --owned-file owned.txt
```

## Passive by design

bh-pathfinder never talks to the target AD environment itself: every command either reads an
already-collected dump off disk (`--data`) or queries a neo4j instance you stood up (
`--neo4j-uri`). It makes no connection to a domain controller, or any other target-side host, at
any point — the *only* wire traffic bh-pathfinder itself ever generates is to your own neo4j, if
you use that mode. That's a different risk profile from the collectors that feed it
(`bloodhound-python`/SharpHound/`nxc`, which do authenticate to the domain) and from the
exploitation tools its `paths`/`quickwins` output points you at (which are, by definition,
active). In practice: it's safe to run bh-pathfinder itself at any point in an engagement,
including before you've agreed a testing window, since the analysis step adds no footprint of
its own on top of whatever collection already happened.

## What to run separately

bh-pathfinder is scoped to what BloodHound collects. AD CS template/CA **ACL** ESCs
(ESC1/2/3/4/6/7/9) are assessed from the collected `certtemplates`/`enterprisecas` data, but
for the enrollment-**relay** ESCs (ESC8/ESC11), which depend on reachable web/RPC endpoints,
run **Certipy** (`certipy find`/`certipy relay`). For the host-level checks BloodHound can't
see (SMB/LDAP signing, GPP passwords, DNS, patch level) run **PingCastle** alongside it.
