"""
Tier 0 exposure and choke points, computed offline.

Exposure (as BloodHound Enterprise defines it): the share of enabled users and
computers that have *any* attack path into Tier 0.

Tier 0 here = the path targets (SID-based DA/EA/Admins groups, RID-500, DCs,
Domain nodes) plus every principal that is a transitive member of a target
group (membership is not an attack step, it IS Tier 0).

Choke point = a traversable edge from a non-Tier-0 node into Tier 0. Each is
scored by how many exposed principals can reach its source node, i.e. how
much exposure removing that single edge could take away (an upper bound:
a principal may also have another route).
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass

import networkx as nx

from .graphmodel import BHGraph
from .pathfinding import _traversable_copy, real_node


@dataclass
class ChokePoint:
    src: str
    dst: str
    edge_type: str
    principals_behind: int
    via_logon: bool = False  # src is a DC reached by logon access only (its sessions are the route)


@dataclass
class ExposureReport:
    population: int
    exposed: list[str]
    tier0: set
    choke_points: list[ChokePoint]

    @property
    def exposure_pct(self) -> float:
        return round(100.0 * len(self.exposed) / self.population, 1) if self.population else 0.0


def _reverse_reach(g, seeds: set) -> set:
    """All nodes that can reach any seed over the traversable graph."""
    seen, q = set(seeds), deque(seeds)
    while q:
        cur = q.popleft()
        for src in g.predecessors(cur):
            if src not in seen:
                seen.add(src)
                q.append(src)
    return seen


def _behind_counts(g, sources: set, exposed: list[str], chunk: int = 4096) -> dict[str, int]:
    """For each source node, how many exposed principals can reach it.

    One forward pass over the condensation DAG per chunk of principals, with a
    bitmask per node, instead of one reverse search per source: stays
    near-linear when thousands of hosts hold a Tier 0 session."""
    counts = {s: 0 for s in sources}
    if not sources or not exposed:
        return counts
    relevant = _reverse_reach(g, set(sources))  # only these can feed a source
    sub = nx.DiGraph()
    sub.add_nodes_from(relevant)
    sub.add_edges_from((u, v) for u, v in g.subgraph(relevant).edges() if u != v)
    dag = nx.condensation(sub)
    scc_of = dag.graph["mapping"]
    order = list(nx.topological_sort(dag))
    exposed = [e for e in exposed if e in relevant]
    for start in range(0, len(exposed), chunk):
        part = exposed[start:start + chunk]
        mask = dict.fromkeys(order, 0)
        for i, e in enumerate(part):
            mask[scc_of[e]] |= 1 << i
        for c in order:  # predecessors before successors
            m = mask[c]
            if m:
                for nxt in dag.successors(c):
                    mask[nxt] |= m
        for s in sources:
            counts[s] += bin(mask[scc_of[s]]).count("1")
    return counts


def _population(graph: BHGraph) -> list[str]:
    out = []
    for n, d in graph.g.nodes(data=True):
        if d.get("type") in ("User", "Computer") and d.get("enabled") is not False:
            out.append(n)
    return out


def tier0_set(graph: BHGraph) -> set:
    targets = set(graph.find_path_targets())
    t0 = set(targets)
    for t in targets:
        if graph.g.nodes.get(t, {}).get("type") in ("Group", "Base"):
            t0 |= graph.members_via_memberof(t)
    return t0


def analyze(graph: BHGraph, top: int = 10) -> ExposureReport:
    # same traversal rules as the path search: no half replication rights, and
    # logon access to a DC only continues through sessions on it
    g = _traversable_copy(graph)
    t0 = tier0_set(graph)
    population = _population(graph)
    reach = _reverse_reach(g, t0)
    exposed = sorted(n for n in population if n in reach and n not in t0)
    pop_non_t0 = [n for n in population if n not in t0]

    edges = {}
    for u, v, k in g.edges(keys=True):
        if v in t0 and u not in t0:
            edges.setdefault((u, v), k)
    behind = _behind_counts(g, {u for u, _ in edges}, exposed)
    chokes = [ChokePoint(u, v, k, behind[u]) for (u, v), k in edges.items()]
    chokes.sort(key=lambda c: (-c.principals_behind, graph.display(real_node(g, c.src)), c.src, c.dst))
    top = max(0, top)
    picked = chokes[:top]
    for c in picked:
        if c.src != real_node(g, c.src):
            c.src, c.via_logon = real_node(g, c.src), True
    return ExposureReport(population=len(pop_non_t0), exposed=exposed, tier0=t0, choke_points=picked)
