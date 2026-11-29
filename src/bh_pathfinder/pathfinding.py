"""
Attack-path computation over a BHGraph.

BloodHound's own "Shortest Path to Domain Admins" is, under the hood, a
Cypher `shortestPath()`/`allShortestPaths()` traversal over every edge kind
flagged as "traversable" in its schema, unweighted (every edge costs 1 hop),
starting from either "any node" or a user-picked source. It returns
*every* shortest path tied at the minimum hop count, with no further
ranking, and no awareness of whether a hop is actually usable right now
(e.g. the source account is disabled, or a path end is a dead branch with
no continuation) and no awareness that two edges at the same hop count can
differ wildly in operational noise.

This module keeps that baseline (hop-count shortest path, `mode="hops"`)
but adds:

  1. Multi-source search: "from owned objects" is computed as one search
     from a virtual super-source connected (cost 0) to every owned node,
     instead of repeating the search per-owned-node and reporting
     whichever happens to be returned first.
  2. Dead/unusable node filtering: disabled accounts are excluded as
     path *sources* (their creds can't be used), so you don't get handed
     a "path" that starts from an account nobody can actually log in as.
  3. A second, risk-weighted search (`mode="stealth"`) using the edge
     "cost" values from explain.py (noisy ACL-abuse/DCSync/GPO edges cost
     more than passive group-membership/session/LAPS edges), so you can
     see the quietest route even when it's a hop or two longer than the
     raw-shortest one.
  4. Tie-break ranking: when several paths share the minimum hop count,
     prefer the one touching fewer distinct principals and with fewer
     "noisy" edges, instead of returning an arbitrary one.
"""

from __future__ import annotations

from dataclasses import dataclass

import networkx as nx

from .explain import get_edge_info
from .graphmodel import BHGraph

SUPER_SOURCE = "__BHPF_SUPER_SOURCE__"


@dataclass
class PathHop:
    src: str
    dst: str
    edge_type: str


@dataclass
class PathResult:
    nodes: list[str]
    hops: list[PathHop]
    mode: str
    start_label: str  # which real owned/source node the path actually starts from

    @property
    def length(self) -> int:
        return len(self.hops)

    def noisy_hop_count(self) -> int:
        return sum(1 for h in self.hops if get_edge_info(h.edge_type).noisy)


def _usable_source_nodes(graph: BHGraph, candidates: list[str]) -> list[str]:
    """Drop candidates that can't actually be used to authenticate right
    now (disabled accounts). Computers/groups/domains have no 'enabled'
    concept so they're always kept."""
    usable = []
    for n in candidates:
        data = graph.g.nodes.get(n, {})
        if data.get("type") == "User" and data.get("enabled") is False:
            continue
        usable.append(n)
    return usable


def _build_super_source(graph: BHGraph, sources: list[str]) -> nx.MultiDiGraph:
    g = graph.g.copy()
    g.add_node(SUPER_SOURCE, type="VirtualSource", name="(owned objects)")
    for s in sources:
        if g.has_node(s):
            g.add_edge(SUPER_SOURCE, s, key="__OWNED__", type="__OWNED__")
    return g


def _extract_hops(g: nx.MultiDiGraph, path_nodes: list[str]) -> list[PathHop]:
    hops = []
    for a, b in zip(path_nodes, path_nodes[1:]):
        # pick the cheapest/parallel edge type deterministically: prefer
        # the lowest-cost edge type if several connect the same pair.
        edge_dict = g.get_edge_data(a, b) or {}
        best_key = None
        best_cost = None
        for key in edge_dict:
            if key == "__OWNED__":
                continue
            cost = get_edge_info(key).cost
            if best_cost is None or cost < best_cost:
                best_cost, best_key = cost, key
        if best_key is None:
            continue
        hops.append(PathHop(a, b, best_key))
    return hops


def shortest_path_hops(graph: BHGraph, sources: list[str], targets: list[str]) -> PathResult | None:
    """BloodHound-equivalent: unweighted shortest path by hop count, from
    a (possibly multi-node) source set to a (possibly multi-node) target
    set, using a virtual super-source so all sources are searched at once."""
    sources = _usable_source_nodes(graph, sources)
    if not sources or not targets:
        return None
    g = _build_super_source(graph, sources)
    best_path = None
    for target in targets:
        if not g.has_node(target):
            continue
        try:
            path = nx.shortest_path(g, SUPER_SOURCE, target)
        except (nx.NetworkXNoPath, nx.NodeNotFound):
            continue
        real_path = path[1:]  # drop the virtual super-source
        if best_path is None or len(real_path) < len(best_path):
            best_path = real_path
        elif len(real_path) == len(best_path):
            # tie-break: fewer noisy hops
            cand_hops = _extract_hops(g, real_path)
            cur_hops = _extract_hops(g, best_path)
            cand_noisy = sum(1 for h in cand_hops if get_edge_info(h.edge_type).noisy)
            cur_noisy = sum(1 for h in cur_hops if get_edge_info(h.edge_type).noisy)
            if cand_noisy < cur_noisy:
                best_path = real_path
    if best_path is None:
        return None
    hops = _extract_hops(g, best_path)
    start_label = graph.display(best_path[0])
    return PathResult(nodes=best_path, hops=hops, mode="hops", start_label=start_label)


def stealthiest_path(graph: BHGraph, sources: list[str], targets: list[str]) -> PathResult | None:
    """Weighted alternative: minimises total operational 'cost' (noise +
    complexity) rather than raw hop count. Can surface a longer-but-quieter
    route than the pure hop-count search."""
    sources = _usable_source_nodes(graph, sources)
    if not sources or not targets:
        return None
    g = _build_super_source(graph, sources)

    # networkx weighted shortest path needs a simple DiGraph with one
    # weight per edge; collapse parallel edges to their cheapest option.
    simple = nx.DiGraph()
    simple.add_nodes_from(g.nodes(data=True))
    for u, v, k, data in g.edges(keys=True, data=True):
        if k == "__OWNED__":
            weight = 0
        else:
            weight = get_edge_info(k).cost
        if simple.has_edge(u, v):
            if weight < simple[u][v]["weight"]:
                simple[u][v]["weight"] = weight
                simple[u][v]["key"] = k
        else:
            simple.add_edge(u, v, weight=weight, key=k)

    best_path = None
    best_cost = None
    for target in targets:
        if not simple.has_node(target):
            continue
        try:
            cost, path = nx.single_source_dijkstra(simple, SUPER_SOURCE, target, weight="weight")
        except (nx.NetworkXNoPath, nx.NodeNotFound):
            continue
        if best_cost is None or cost < best_cost:
            best_cost, best_path = cost, path
    if best_path is None:
        return None
    real_path = best_path[1:]
    hops = []
    for a, b in zip(real_path, real_path[1:]):
        key = simple[a][b]["key"]
        hops.append(PathHop(a, b, key))
    start_label = graph.display(real_path[0])
    return PathResult(nodes=real_path, hops=hops, mode="stealth", start_label=start_label)


def find_shortcut(graph: BHGraph, result: PathResult, targets: list[str]) -> PathHop | None:
    """BloodHound's pathfinding always resolves to a single Tier-0 target
    picked ahead of time (usually just "Domain Admins"), so it never tells
    you when the route it drew also happens to expose *another* Tier-0
    group for free. This checks every intermediate node already on the
    winning path for a direct, single-hop edge to a high-value target
    other than the one the path already ends at - i.e. "while you're
    here, you also own this other crown-jewel group for no extra steps"."""
    already_reached = result.nodes[-1]
    for nid in result.nodes[:-1]:
        ed_lookup = graph.g.get_edge_data
        for target in targets:
            if target == already_reached or target in result.nodes:
                continue
            ed = ed_lookup(nid, target)
            if ed:
                best_key = min(ed, key=lambda k: get_edge_info(k).cost)
                return PathHop(nid, target, best_key)
    return None
