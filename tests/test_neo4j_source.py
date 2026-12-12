#!/usr/bin/env python3
"""
Exercises neo4j_source.fetch_graph_from_neo4j() against a mocked neo4j
driver (no live neo4j server needed) to verify the Cypher result parsing
and graph-building logic, using the same scenario as
generate_sample_data.py so output can be diff'd against the file-ingest
path's result.

This does NOT replace testing against a real BloodHound CE + neo4j
instance - it only proves the query/parsing code is correct for a
response shaped the way the real driver returns it.
"""

from __future__ import annotations

import sys
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

DOMAIN_SID = "S-1-5-21-1111111111-2222222222-3333333333"


def sid(suffix):
    return f"{DOMAIN_SID}-{suffix}"


NODE_ROWS = [
    {"oid": DOMAIN_SID, "labels": ["Domain"], "name": "CORP.LOCAL", "enabled": None,
     "highvalue": True, "admincount": None, "hasspn": None, "dontreqpreauth": None,
     "unconstraineddelegation": None, "pwdneverexpires": None, "haslaps": None, "isdc": None},
    {"oid": sid("512"), "labels": ["Group"], "name": "DOMAIN ADMINS@CORP.LOCAL", "enabled": None,
     "highvalue": True, "admincount": True, "hasspn": None, "dontreqpreauth": None,
     "unconstraineddelegation": None, "pwdneverexpires": None, "haslaps": None, "isdc": None},
    {"oid": sid("1500"), "labels": ["Group"], "name": "IT SUPPORT@CORP.LOCAL", "enabled": None,
     "highvalue": False, "admincount": False, "hasspn": None, "dontreqpreauth": None,
     "unconstraineddelegation": None, "pwdneverexpires": None, "haslaps": None, "isdc": None},
    {"oid": sid("1600"), "labels": ["User", "Base"], "name": "JDOE@CORP.LOCAL", "enabled": True,
     "highvalue": False, "admincount": False, "hasspn": False, "dontreqpreauth": False,
     "unconstraineddelegation": False, "pwdneverexpires": False, "haslaps": None, "isdc": None},
    {"oid": sid("1601"), "labels": ["User", "Base"], "name": "ADMIN_ALICE@CORP.LOCAL", "enabled": True,
     "highvalue": False, "admincount": True, "hasspn": False, "dontreqpreauth": False,
     "unconstraineddelegation": False, "pwdneverexpires": False, "haslaps": None, "isdc": None},
    {"oid": sid("2000"), "labels": ["Computer", "Base"], "name": "WS02.CORP.LOCAL", "enabled": True,
     "highvalue": False, "admincount": False, "hasspn": None, "dontreqpreauth": None,
     "unconstraineddelegation": False, "pwdneverexpires": None, "haslaps": True, "isdc": False},
]

EDGE_ROWS = [
    {"src": sid("1600"), "dst": sid("1500"), "kind": "MemberOf"},
    {"src": sid("1500"), "dst": sid("2000"), "kind": "AdminTo"},
    {"src": sid("2000"), "dst": sid("1601"), "kind": "HasSession"},
    {"src": sid("1601"), "dst": sid("512"), "kind": "MemberOf"},
    {"src": sid("1500"), "dst": DOMAIN_SID, "kind": "DCSync"},
]


class FakeResult(list):
    def single(self):
        return self[0] if self else None


class FakeSession:
    def __init__(self):
        self.queries = []
        self.set_owned_calls = []

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def run(self, query, *args, **kwargs):
        self.queries.append(query)
        if "SET n.owned" in query:
            oids = kwargs.get("oids", [])
            self.set_owned_calls.append(oids)
            matched = {row["oid"] for row in NODE_ROWS} & set(oids)
            return FakeResult([{"updated": len(matched)}])
        if "labels(n)" in query:
            return FakeResult(NODE_ROWS)
        return FakeResult(EDGE_ROWS)


class FakeDriver:
    def __init__(self):
        self._session = FakeSession()

    def session(self, database=None):
        return self._session

    def close(self):
        pass


def main() -> None:
    fake_driver = FakeDriver()
    fake_neo4j_module = mock.MagicMock()
    fake_neo4j_module.GraphDatabase.driver.return_value = fake_driver

    with mock.patch.dict(sys.modules, {"neo4j": fake_neo4j_module}):
        from bh_pathfinder.neo4j_source import fetch_graph_from_neo4j
        from bh_pathfinder.pathfinding import shortest_path_hops
        from bh_pathfinder.quickwins import find_quick_wins

        graph = fetch_graph_from_neo4j("bolt://fake:7687", "neo4j", "pass")

    assert graph.node_count() == 6, f"expected 6 nodes, got {graph.node_count()}"
    assert graph.edge_count() == 5, f"expected 5 edges, got {graph.edge_count()}"

    graph.mark_owned("jdoe")
    targets = graph.find_da_like_nodes()
    assert len(targets) == 1, f"expected 1 DA-like group, got {targets}"

    result = shortest_path_hops(graph, graph.owned_nodes(), targets)
    assert result is not None, "expected a path from jdoe to Domain Admins"
    assert result.length == 4, f"expected 4-hop path, got {result.length}: {[h.edge_type for h in result.hops]}"
    edge_sequence = [h.edge_type for h in result.hops]
    assert edge_sequence == ["MemberOf", "AdminTo", "HasSession", "MemberOf"], edge_sequence

    wins = find_quick_wins(graph)
    dcsync_wins = [w for w in wins if "DCSync" in w.title]
    assert len(dcsync_wins) == 1, f"expected the non-obvious DCSync quick win, got {wins}"

    # --persist-owned: writing owned=true back onto the live graph.
    with mock.patch.dict(sys.modules, {"neo4j": fake_neo4j_module}):
        from bh_pathfinder.neo4j_source import persist_owned_in_neo4j
        updated = persist_owned_in_neo4j(
            "bolt://fake:7687", "neo4j", "pass", "neo4j", graph.owned_nodes(),
        )
    assert updated == 1, f"expected 1 node persisted as owned, got {updated}"
    assert fake_driver._session.set_owned_calls, "expected a SET n.owned query to have run"
    assert fake_driver._session.set_owned_calls[-1] == [sid("1600")], fake_driver._session.set_owned_calls

    print(f"  persisted owned=true on {updated} node(s) in neo4j: {fake_driver._session.set_owned_calls[-1]}")
    print("All neo4j_source mock assertions passed:")
    print(f"  nodes={graph.node_count()} edges={graph.edge_count()}")
    print(f"  jdoe -> DA path: {' -> '.join(edge_sequence)} ({result.length} hops)")
    print(f"  quick wins found: {[w.title for w in wins]}")


if __name__ == "__main__":
    main()
