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

from .graphmodel import BHGraph
from .pathfinding import HALF_RIGHTS


@dataclass
class ChokePoint:
    src: str
    dst: str
    edge_type: str
    principals_behind: int


@dataclass
class ExposureReport:
    population: int
    exposed: list[str]
    tier0: set
    choke_points: list[ChokePoint]

    @property
    def exposure_pct(self) -> float:
        return round(100.0 * len(self.exposed) / self.population, 1) if self.population else 0.0


def _reverse_reach(g, seeds: set, skip_into: set | None = None) -> set:
    """All nodes that can reach any seed over traversable edges."""
    seen, q = set(seeds), deque(seeds)
    while q:
        cur = q.popleft()
        for src, _, k in g.in_edges(cur, keys=True):
            if k in HALF_RIGHTS or src in seen:
                continue
            seen.add(src)
            q.append(src)
    return seen


def _population(graph: BHGraph) -> list[str]:
    out = []
    for n, d in graph.g.nodes(data=True):
        if d.get("type") == "User" and d.get("enabled") is not False:
            out.append(n)
        elif d.get("type") == "Computer" and d.get("enabled") is not False:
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
    g = graph.g
    t0 = tier0_set(graph)
    population = [n for n in _population(graph)]
    reach = _reverse_reach(g, t0)
    exposed = sorted(n for n in population if n in reach and n not in t0)
    pop_non_t0 = [n for n in population if n not in t0]

    edges = {}
    for u, v, k in g.edges(keys=True):
        if v in t0 and u not in t0 and k not in HALF_RIGHTS:
            edges.setdefault((u, v), k)
    behind_cache: dict[str, int] = {}
    exposed_set = set(exposed)
    chokes = []
    for (u, v), k in edges.items():
        if u not in behind_cache:
            behind_cache[u] = len(_reverse_reach(g, {u}) & exposed_set)
        chokes.append(ChokePoint(u, v, k, behind_cache[u]))
    chokes.sort(key=lambda c: (-c.principals_behind, graph.display(c.src)))
    return ExposureReport(population=len(pop_non_t0), exposed=exposed, tier0=t0, choke_points=chokes[:top])
