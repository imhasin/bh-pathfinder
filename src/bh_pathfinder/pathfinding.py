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


# GetChanges / GetChangesAll alone grant nothing: only the derived DCSync edge
# (both rights, possibly via different groups) is a usable hop into a domain.
HALF_RIGHTS = {"GetChanges", "GetChangesAll", "GetChangesInFilteredSet"}


# Edges that let a principal log on to / run code on a host as *itself*,
# without control of the host. Reaching a domain controller this way is not a
# takeover: such a hop cannot end a path at the DC, and the only way on from
# there is a privileged user's session on it (BloodHound's CanRDP -> HasSession
# chain), not the DC's own machine-account rights.
ACCESS_ONLY_EDGES = frozenset({"CanRDP", "CanPSRemote", "ExecuteDCOM", "SQLAdmin"})
# Real node ids are upper-cased, so a lower-case marker can never collide.
_LOGON_SUFFIX = "::logon"


def _traversable_copy(graph: BHGraph) -> nx.MultiDiGraph:
    """Copy of the graph that path searches and exposure run on: half
    replication rights removed, and access-only edges into a domain controller
    redirected to a 'logged on to the DC' stand-in node that can only continue
    through the DC's sessions. Stand-ins carry shadow_of=<dc id>."""
    g = graph.g.copy()
    g.remove_edges_from([(u, v, k) for u, v, k in g.edges(keys=True) if k in HALF_RIGHTS])
    dcs = [n for n, d in g.nodes(data=True) if d.get("type") == "Computer" and graph.is_domain_controller(n)]
    for dc in dcs:
        access = [(u, k) for u, _, k in g.in_edges(dc, keys=True) if k in ACCESS_ONLY_EDGES]
        if not access:
            continue
        stand_in = dc + _LOGON_SUFFIX
        g.add_node(stand_in, **{**g.nodes[dc], "shadow_of": dc})
        for u, k in access:
            g.remove_edge(u, dc, key=k)
            g.add_edge(u, stand_in, key=k, type=k)
        for _, dst, k in list(g.out_edges(dc, keys=True)):
            if k == "HasSession":
                g.add_edge(stand_in, dst, key=k, type=k)
    return g


def real_node(g: nx.MultiDiGraph, n: str) -> str:
    """Map a DC logon stand-in back to the DC it stands for."""
    return g.nodes[n].get("shadow_of", n) if g.has_node(n) else n


def _unshadow(g: nx.MultiDiGraph, nodes: list[str], hops: list[PathHop]) -> tuple[list[str], list[PathHop]]:
    return ([real_node(g, n) for n in nodes],
            [PathHop(real_node(g, h.src), real_node(g, h.dst), h.edge_type) for h in hops])


def _build_super_source(graph: BHGraph, sources: list[str]) -> nx.MultiDiGraph:
    g = _traversable_copy(graph)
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
        # A derived DCSync edge runs parallel to its two (cheaper) halves
        # GetChanges/GetChangesAll; label the hop with the capability that is
        # actually exploitable, not the half-right that merely costs less.
        if "DCSync" in edge_dict:
            best_key = "DCSync"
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
    nodes, hops = _unshadow(g, best_path, _extract_hops(g, best_path))
    start_label = graph.display(nodes[0])
    return PathResult(nodes=nodes, hops=hops, mode="hops", start_label=start_label)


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
        if k in HALF_RIGHTS:
            continue
        if k == "__OWNED__":
            weight = 0
        else:
            weight = get_edge_info(k).cost
        if simple.has_edge(u, v):
            # prefer the exploitable DCSync label over its cheaper halves,
            # otherwise keep the cheapest edge
            if k == "DCSync" or (weight < simple[u][v]["weight"] and simple[u][v]["key"] != "DCSync"):
                if k == "DCSync":
                    simple[u][v]["weight"] = min(weight, simple[u][v]["weight"])
                    simple[u][v]["key"] = "DCSync"
                else:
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
    nodes, hops = _unshadow(g, real_path, hops)
    start_label = graph.display(nodes[0])
    return PathResult(nodes=nodes, hops=hops, mode="stealth", start_label=start_label)


# Edges that mean "take control of / compromise the destination object".
# Pure traversal/visibility edges (CanRDP, HasSession, Contains, GPLink, ...)
# are deliberately excluded: this view answers "what can I take over", not
# "where can I move".
CONTROL_EDGE_TYPES = frozenset({
    "Owns", "GenericAll", "GenericWrite", "WriteOwner", "WriteDacl",
    "AllExtendedRights", "ForceChangePassword", "AddMember", "AddSelf",
    "AddKeyCredentialLink", "WriteSPN", "WriteAccountRestrictions",
    "AddAllowedToAct", "AllowedToAct", "AllowedToDelegate", "ReadGMSAPassword",
    "ReadLAPSPassword", "SyncLAPSPassword", "DCSync", "DumpSMSAPassword",
    "WritePKIEnrollmentFlag", "WritePKINameFlag",
})


@dataclass
class ControlReach:
    start: str
    target: str
    hops: list[PathHop]

    @property
    def length(self) -> int:
        return len(self.hops)

    @property
    def nodes(self) -> list[str]:
        return [self.start] + [h.dst for h in self.hops]


def control_reach_from_owned(graph: BHGraph, owned: list[str], *,
                             exclude: set[str] | None = None,
                             max_targets: int = 50) -> list[ControlReach]:
    """Objects an owned principal can take control of by chaining MemberOf
    (inheritance) and control-ACL edges, *even when the chain never reaches
    Tier-0*. This is the gap BloodHound's DA-only queries leave: e.g.
    Certified's judith -WriteOwner-> Management -GenericWrite-> management_svc
    -GenericAll-> ca_operator chain is fully visible but terminates below DA
    (the final hop is ADCS ESC9), so a DA-only search prints nothing.

    Returns the shortest control chain to each distinct object reached via at
    least one real control edge (not pure group membership), excluding the
    owned principals themselves and anything in `exclude` (typically the nodes
    already shown on the DA path)."""
    owned = _usable_source_nodes(graph, owned)
    if not owned:
        return []
    exclude = set(exclude or [])
    allowed = CONTROL_EDGE_TYPES | {"MemberOf"}
    simple = nx.DiGraph()
    simple.add_nodes_from(graph.g.nodes)
    for u, v, k in graph.g.edges(keys=True):
        if k not in allowed or u == v:
            continue
        existing = simple.get_edge_data(u, v)
        if existing is None:
            simple.add_edge(u, v, key=k)
        elif existing["key"] == "MemberOf" and k != "MemberOf":
            # prefer a control-edge label over a parallel MemberOf so the hop
            # reads as the actual capability
            simple[u][v]["key"] = k
    simple.add_node(SUPER_SOURCE)
    for s in owned:
        if simple.has_node(s):
            simple.add_edge(SUPER_SOURCE, s, key="__OWNED__")
    try:
        paths = nx.single_source_shortest_path(simple, SUPER_SOURCE)
    except nx.NodeNotFound:
        return []
    owned_set = set(owned)
    out: list[ControlReach] = []
    for target, path in paths.items():
        if target == SUPER_SOURCE or target in owned_set or target in exclude:
            continue
        real = path[1:]  # drop super-source
        if len(real) < 2:
            continue
        hops, has_control = [], False
        for a, b in zip(real, real[1:]):
            k = simple[a][b]["key"]
            if k != "MemberOf":
                has_control = True
            hops.append(PathHop(a, b, k))
        if not has_control:
            continue
        out.append(ControlReach(start=real[0], target=target, hops=hops))
    out.sort(key=lambda r: (r.length, graph.display(r.target)))
    return out[:max_targets]


def find_shortcut(graph: BHGraph, result: PathResult, targets: list[str]) -> PathHop | None:
    """BloodHound's pathfinding always resolves to a single Tier-0 target
    picked ahead of time (usually just "Domain Admins"), so it never tells
    you when the route it drew also happens to expose *another* Tier-0
    group for free. This checks every intermediate node already on the
    winning path for a direct, single-hop edge to a high-value target
    other than the one the path already ends at - i.e. "while you're
    here, you also own this other crown-jewel group for no extra steps"."""
    already_reached = result.nodes[-1]
    # a DC entered by logon access only offers its sessions, not its own rights
    logon_only = {h.dst for h in result.hops if h.edge_type in ACCESS_ONLY_EDGES
                  and graph.g.nodes.get(h.dst, {}).get("type") == "Computer" and graph.is_domain_controller(h.dst)}
    for nid in result.nodes[:-1]:
        ed_lookup = graph.g.get_edge_data
        for target in targets:
            if target == already_reached or target in result.nodes:
                continue
            ed = ed_lookup(nid, target) or {}
            # same rules as the path search: no half replication rights, and
            # logon access to a DC is not a takeover of it
            is_dc = graph.g.nodes.get(target, {}).get("type") == "Computer"
            keys = [k for k in ed if k not in HALF_RIGHTS and not (is_dc and k in ACCESS_ONLY_EDGES)
                    and (nid not in logon_only or k == "HasSession")]
            if keys:
                best_key = min(keys, key=lambda k: get_edge_info(k).cost)
                return PathHop(nid, target, best_key)
    return None
