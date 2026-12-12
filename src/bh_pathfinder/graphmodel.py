"""
Thin wrapper around a networkx MultiDiGraph holding a BloodHound-style graph.

Node id = ObjectIdentifier (SID/GUID string), always uppercase.
Node attrs: type (User/Computer/Group/Domain/GPO/OU/Container), name
(display name, usually name@DOMAIN), owned (bool), enabled (bool or None
if not applicable), highvalue (bool), props (dict of raw properties).

Edge: (src_id, dst_id, key=edge_type) with attrs: type=edge_type.
Direction always matches BloodHound's convention: the edge points from the
principal that HOLDS the capability to the object/principal it affects
(e.g. User -[AdminTo]-> Computer, User -[MemberOf]-> Group,
Computer -[HasSession]-> User).
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field

import networkx as nx

from .safeio import strip_control


HIGH_VALUE_GROUP_NAME_HINTS = (
    "DOMAIN ADMINS",
    "ENTERPRISE ADMINS",
    "ADMINISTRATORS",
    "SCHEMA ADMINS",
    "BUILTIN\\ADMINISTRATORS",
)


# Path terminals by SID (language- and rename-proof). BloodHound ids are
# DOMAINSID-RID, or DOMAIN-S-1-5-32-RID for builtin groups.
TIER0_TARGET_GROUP_SUFFIXES = ("-512", "-518", "-519", "-S-1-5-32-544")
TIER0_TARGET_USER_SUFFIXES = ("-500",)
DOMAIN_CONTROLLER_GROUP_SUFFIXES = ("-516",)
RODC_GROUP_SUFFIXES = ("-521",)
REPLICATION_RIGHTS = ("GetChanges", "GetChangesAll", "GetChangesInFilteredSet")


def _looks_like_sid(oid: str) -> bool:
    return "S-1-" in (oid or "").upper()


def sid_has_suffix(oid: str, suffixes: tuple) -> bool:
    """RID/SID suffix match that also accepts a bare builtin SID
    ("S-1-5-32-544") as well as BloodHound's "DOMAIN-S-1-5-32-544" form."""
    oid = (oid or "").upper()
    return oid.endswith(suffixes) or any(s.startswith("-S-1-") and oid == s[1:] for s in suffixes)


@dataclass
class BHGraph:
    g: nx.MultiDiGraph = field(default_factory=nx.MultiDiGraph)
    # ObjectIdentifier (upper) -> node id, for fast dedupe
    domain_sid: str | None = None
    # AD CS: structured records the ESC checks read (templates/CAs). Node-type
    # objects are also added to `g` so control chains can reach a template.
    cert_templates: list = field(default_factory=list)
    enterprise_cas: list = field(default_factory=list)
    # Operator-declared custom Tier 0 group name substrings (--tier0-name).
    # BHPF_TIER0_NAMES (comma-separated) is read as a fallback.
    extra_tier0_names: list = field(default_factory=list)
    # (object type, key) -> count of non-empty collector fields the ingester ignored
    ignored_keys: dict = field(default_factory=dict)

    def add_node(
        self,
        object_id: str,
        node_type: str,
        name: str,
        *,
        enabled: bool | None = None,
        highvalue: bool = False,
        admincount: bool = False,
        props: dict | None = None,
    ) -> None:
        if not isinstance(object_id, str) or not object_id.strip():
            return
        oid = object_id.upper()
        if not isinstance(name, str):
            name = ""
        if not isinstance(node_type, str):
            node_type = "Base"
        if not isinstance(props, dict):
            props = None
        # names/properties come from the target directory: drop terminal control chars
        name = strip_control(name)
        node_type = strip_control(node_type)
        if props:
            props = {k: strip_control(v) for k, v in props.items()}
        if self.g.has_node(oid):
            # merge - a full object record (this call) always wins over an
            # earlier placeholder created by ensure_node() (whose name is
            # just the raw object id, since it had nothing else to go on).
            existing = self.g.nodes[oid]
            is_placeholder = existing.get("name") in (None, "", oid, object_id)
            if name and (is_placeholder or not existing.get("name")):
                existing["name"] = name
            if node_type and (is_placeholder or existing.get("type") in (None, "Base")):
                existing["type"] = node_type
            if enabled is not None:
                existing["enabled"] = enabled
            existing["highvalue"] = existing.get("highvalue") or highvalue
            existing["admincount"] = existing.get("admincount") or admincount
            if props:
                existing.setdefault("props", {}).update(props)
            return
        self.g.add_node(
            oid,
            type=node_type,
            name=name or strip_control(oid),
            owned=False,
            enabled=enabled,
            highvalue=highvalue,
            admincount=admincount,
            props=props or {},
        )

    def ensure_node(self, object_id: str, node_type: str = "Base", name: str | None = None) -> str:
        """Add a placeholder node if it doesn't exist yet (e.g. referenced
        by an ACE/membership before its own object was ingested), return
        the normalised id."""
        if not isinstance(object_id, str) or not object_id.strip():
            return None
        oid = object_id.upper()
        if not self.g.has_node(oid):
            self.add_node(oid, node_type, name or oid)
        return oid

    def add_edge(self, src: str, dst: str, edge_type: str, *, source_props: dict | None = None) -> None:
        src = self.ensure_node(src)
        dst = self.ensure_node(dst)
        if not src or not dst or not isinstance(edge_type, str) or src == dst:
            return
        edge_type = strip_control(edge_type)
        if self.g.has_edge(src, dst, key=edge_type):
            return
        self.g.add_edge(src, dst, key=edge_type, type=edge_type, source_props=source_props if isinstance(source_props, dict) else {})

    def derive_dcsync(self) -> int:
        """Add BloodHound's derived DCSync edge wherever a principal holds both
        GetChanges and GetChangesAll on the same object. Idempotent. Runs after
        file ingest and after a neo4j fetch (a DB loaded without BloodHound's own
        post-processing has only the two raw rights). Returns edges added."""
        # BloodHound CE semantics (CalculateCrossProductNodeSets): a principal can
        # DCSync when it holds both rights directly OR through group membership,
        # even if each right arrives through a different group. The edge is drawn
        # from the highest principal that has both, so members of a group that
        # already holds both reach it through MemberOf instead of getting their own.
        # A principal granted both rights itself always keeps its own edge:
        # removing an enclosing group's rights would leave that explicit grant
        # in place, so the audit and quick wins must still name it.
        #
        bit = {"GetChanges": 1, "GetChangesAll": 2}
        direct: dict[str, dict[str, int]] = {}
        up: dict[str, list] = {}    # member -> groups it is in
        down: dict[str, list] = {}  # group -> its members
        for u, v, k in self.g.edges(keys=True):
            if k in bit:
                held = direct.setdefault(v, {})
                held[u] = held.get(u, 0) | bit[k]
            elif k == "MemberOf":
                up.setdefault(u, []).append(v)
                down.setdefault(v, []).append(u)
        added = 0
        for target, holders in direct.items():
            for n in self._dcsync_principals(target, holders, up, down):
                if not self.g.has_edge(n, target, key="DCSync"):
                    self.add_edge(n, target, "DCSync")
                    added += 1
        return added

    @staticmethod
    def _dcsync_principals(target: str, holders: dict, up: dict, down: dict) -> set:
        """Principals that get their own DCSync edge on target. holders maps
        principal -> bitmask (1 = GetChanges, 2 = GetChangesAll) of rights
        granted directly. Linear in the part of the membership graph below
        holders of a *single* right: only there can rights from two branches
        meet, so a domain whose holders all have both rights costs nothing."""
        both = 3
        out = {h for h, m in holders.items() if m == both and h != target}  # explicit grants
        partial = [h for h, m in holders.items() if m != both]
        if not partial:
            return out
        # R: everything below a single-right holder (where rights can combine)
        region, stack = set(partial), list(partial)
        while stack:
            for src in down.get(stack.pop(), ()):
                if src not in region:
                    region.add(src)
                    stack.append(src)
        # Parents outside R carry either nothing or both rights (they sit
        # below full holders only); find which, in two linear passes.
        ext = {p for n in region for p in up.get(n, ()) if p not in region}
        above, stack = set(ext), list(ext)
        while stack:
            for p in up.get(stack.pop(), ()):
                if p not in above and p not in region:
                    above.add(p)
                    stack.append(p)
        full_ext = {h for h in above if holders.get(h, 0) == both}
        stack = list(full_ext)
        while stack:
            for src in down.get(stack.pop(), ()):
                if src in above and src not in full_ext:
                    full_ext.add(src)
                    stack.append(src)
        parents = {n: set(up.get(n, ())) for n in region}
        # Kahn order over R, groups before their members
        indeg = {n: sum(1 for p in parents[n] if p in region) for n in region}
        ready = [n for n, d in indeg.items() if d == 0]
        eff: dict = {}
        covered: dict = {}
        while ready:
            n = ready.pop()
            mask, cov = holders.get(n, 0), False
            for p in parents[n]:
                pm = eff[p] if p in region else (both if p in full_ext else 0)
                mask |= pm
                cov = cov or pm == both
            eff[n], covered[n] = mask, cov
            for m in down.get(n, ()):
                if m in region:
                    indeg[m] -= 1
                    if indeg[m] == 0:
                        ready.append(m)
        if len(eff) < len(region):
            return out | BHGraph._dcsync_cycles(target, holders, region, parents, full_ext)
        for n in region:
            if n != target and eff[n] == both and holders.get(n, 0) != both and not covered[n]:
                out.add(n)
        return out

    @staticmethod
    def _dcsync_cycles(target, holders, region, parents, full_ext) -> set:
        """Slow path for membership cycles below a single-right holder: the
        same rule over the condensation (one member carries a cycle's edge)."""
        both = 3
        h = nx.DiGraph()
        h.add_nodes_from(region)
        h.add_edges_from((n, p) for n in region for p in parents[n] if p in region)
        dag = nx.condensation(h)
        scc_of = dag.graph["mapping"]
        eff, covered = {}, {}
        for c in reversed(list(nx.topological_sort(dag))):  # groups before members
            members = dag.nodes[c]["members"]
            mask, cov = 0, False
            for x in members:
                mask |= holders.get(x, 0)
                for p in parents[x]:
                    if p not in region and p in full_ext:
                        mask, cov = mask | both, True
            for parent in dag.successors(c):
                mask |= eff[parent]
                cov = cov or eff[parent] == both
            eff[c], covered[c] = mask, cov
        out = set()
        for n in region:
            c = scc_of[n]
            if n == target or eff[c] != both or holders.get(n, 0) == both or covered[c]:
                continue
            members = dag.nodes[c]["members"]
            if len(members) > 1 and (any(holders.get(x, 0) == both for x in members) or n != min(members)):
                continue  # one member of the cycle carries the edge for the rest
            out.add(n)
        return out

    def mark_owned(self, object_id_or_name: str) -> bool:
        """Mark a node owned by exact ObjectIdentifier, or by case-insensitive
        name match. Returns True if a node was found and marked."""
        needle = object_id_or_name.strip()
        oid = needle.upper()
        if self.g.has_node(oid):
            self.g.nodes[oid]["owned"] = True
            return True
        needle_low = needle.lower()
        found = False
        for nid, data in self.g.nodes(data=True):
            name = (data.get("name") or "").lower()
            if name == needle_low or name.split("@")[0] == needle_low:
                data["owned"] = True
                found = True
        return found

    def owned_nodes(self) -> list[str]:
        return [n for n, d in self.g.nodes(data=True) if d.get("owned")]

    def find_da_like_nodes(self) -> list[str]:
        """Find Domain Admins / Enterprise Admins / BUILTIN\\Administrators
        equivalent groups - the conventional 'high value' pathfinding
        target set, same ones BloodHound's default queries use."""
        declared = self.extra_tier0_names or os.environ.get("BHPF_TIER0_NAMES", "").split(",")
        extra = [x.strip().upper() for x in declared if x and x.strip()]
        targets = []
        for nid, data in self.g.nodes(data=True):
            ntype = data.get("type")
            name = (data.get("name") or "").upper()
            if ntype == "Group":
                if extra and any(h in name for h in extra):
                    targets.append(nid)  # operator-declared custom Tier 0 (--tier0-name / BHPF_TIER0_NAMES)
                elif data.get("highvalue") or sid_has_suffix(nid, TIER0_TARGET_GROUP_SUFFIXES):
                    targets.append(nid)
                elif not _looks_like_sid(nid) and any(h in name for h in HIGH_VALUE_GROUP_NAME_HINTS):
                    # name fallback only for objects without a SID (e.g. hand-built graphs)
                    targets.append(nid)
            elif ntype == "User" and nid.upper().endswith(TIER0_TARGET_USER_SUFFIXES):
                targets.append(nid)
            elif ntype == "Computer" and self.is_domain_controller(nid):
                targets.append(nid)
        return targets

    def is_domain_controller(self, nid: str) -> bool:
        data = self.g.nodes.get(nid, {})
        props = data.get("props") or {}
        groups = [dst.upper() for _, dst, k in self.g.out_edges(nid, keys=True) if k == "MemberOf"]
        if any(gid.endswith(RODC_GROUP_SUFFIXES) for gid in groups):
            return False  # read-only DCs are not Tier 0 in BloodHound CE's default model
        if any(str(k).lower() == "isdc" and v is True for k, v in props.items()):
            return True
        return any(gid.endswith(DOMAIN_CONTROLLER_GROUP_SUFFIXES) for gid in groups)

    def members_via_memberof(self, gid: str) -> set:
        """Every principal that is a (transitive) member of gid."""
        seen, stack = set(), [gid]
        while stack:
            cur = stack.pop()
            for src, _, k in self.g.in_edges(cur, keys=True):
                if k == "MemberOf" and src not in seen:
                    seen.add(src)
                    stack.append(src)
        return seen

    def ancestors_via_memberof(self, nid: str) -> set:
        """Every group nid belongs to, transitively (unbounded nesting)."""
        seen, stack = set(), [nid]
        while stack:
            cur = stack.pop()
            for _, dst, k in self.g.out_edges(cur, keys=True):
                if k == "MemberOf" and dst not in seen:
                    seen.add(dst)
                    stack.append(dst)
        return seen

    def find_path_targets(self) -> list[str]:
        """Pathfinding terminals: the DA-like groups PLUS every Domain node.

        Holding DCSync (GetChanges+GetChangesAll), WriteDacl, GenericAll,
        Owns or WriteOwner on the domain object - or control of a GPO linked
        to the domain root - is a full domain takeover, so those edges must be
        able to *end* a path. BloodHound's stock 'Shortest Path to Domain
        Admins' misses them because it targets only the Domain Admins group,
        which is exactly why a lone DCSync holder (e.g. a service account
        granted replication rights) otherwise shows 'no path'. The only edges that
        point into a Domain node are control ACEs and GPLink, so reaching one
        is always meaningful."""
        targets = self.find_da_like_nodes()
        seen = set(targets)
        for nid, data in self.g.nodes(data=True):
            if data.get("type") == "Domain" and nid not in seen:
                targets.append(nid)
                seen.add(nid)
        return targets

    def domain_name(self) -> str | None:
        """Display name of the first Domain-type node, if any was ingested."""
        for _, data in self.g.nodes(data=True):
            if data.get("type") == "Domain":
                return data.get("name")
        return None

    def display(self, nid: str) -> str:
        if not self.g.has_node(nid):
            return nid
        data = self.g.nodes[nid]
        return f"{data.get('type', '?')} {data.get('name', nid)}"

    def node_count(self) -> int:
        return self.g.number_of_nodes()

    def edge_count(self) -> int:
        return self.g.number_of_edges()

    def stats(self) -> dict:
        types: dict[str, int] = {}
        for _, data in self.g.nodes(data=True):
            t = data.get("type", "?")
            types[t] = types.get(t, 0) + 1
        return {
            "nodes": self.node_count(),
            "edges": self.edge_count(),
            "by_type": types,
            "owned": len(self.owned_nodes()),
        }
