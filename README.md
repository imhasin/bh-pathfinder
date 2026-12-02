# bh-pathfinder

A standalone BloodHound quick-win hunter and Domain Admins path finder. Point it at the zip or JSON a collector already produced (`bloodhound-python`, SharpHound, or NetExec's bloodhound module), or at a live neo4j instance, and it prints the shortest path to Domain Admins, the shortest path from what you already own, quick-win misconfigurations and a PingCastle-style audit, each explained per hop.

**Docs: https://imhasin.github.io/bh-pathfinder/** · [Changelog](CHANGELOG.md)

## Install

```bash
pipx install git+https://github.com/imhasin/bh-pathfinder.git
pipx inject bh-pathfinder neo4j        # only for --neo4j-uri live mode
```

Install from a full clone (no `--depth 1`) because the version is read from git history. Upgrade with `pipx upgrade bh-pathfinder --include-injected`.

## How it works

- Four commands (`stats`, `paths`, `quickwins`, `audit`) share one input: `--data` files or a directory, or `--neo4j-uri`.
- It parses the raw collector JSON off disk and derives the edges it needs, including `DCSync` from `GetChanges` plus `GetChangesAll`.
- Pathfinding is a shortest-path search to Domain Admins, from anywhere and from your owned objects, plus a risk-weighted quietest route. Each hop carries the concrete abuse command.
- Quick wins and the audit check node properties and ACLs directly, with a fix for each finding.
- It is fully passive: it never contacts a domain controller or any target-side host.

## Why it exists

BloodHound's own GUI and Cypher, [GoodHound](https://github.com/idnahacks/GoodHound) and [PlumHound](https://github.com/PlumHound/PlumHound) all need the data already ingested into a running neo4j, and GoodHound also needs the legacy SharpHound property set. GoodHound does paths only, and PlumHound only runs the Cypher you give it. bh-pathfinder reads the collector dump directly, so there is no setup before you get an operator-ready answer. On a shared synthetic graph it recovered the 5-hop owned to DA path and all six credential quick-wins; the full comparison and caveats are in the [benchmark](https://imhasin.github.io/bh-pathfinder/benchmark/).

## Documentation

The [docs site](https://imhasin.github.io/bh-pathfinder/) has the [manual](https://imhasin.github.io/bh-pathfinder/manual/) (every flag, per command), [recipes](https://imhasin.github.io/bh-pathfinder/recipes/), [methodology](https://imhasin.github.io/bh-pathfinder/methodology/), [misconfiguration checks](https://imhasin.github.io/bh-pathfinder/misconfig-checks/), the [benchmark](https://imhasin.github.io/bh-pathfinder/benchmark/), [limitations](https://imhasin.github.io/bh-pathfinder/limitations/) and [development](https://imhasin.github.io/bh-pathfinder/development/) notes. Sources are in [`docs/`](docs/).

## License

MIT, see [LICENSE](LICENSE).
