#!/usr/bin/env python3
"""Unit tests for pathfinding.py built directly on BHGraph, independent of
file/neo4j ingestion, to pin down: multi-source search, disabled-account
filtering, noisy-edge tie-breaking, the risk-weighted stealth path, and
bonus-target ("shortcut") detection."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from bh_pathfinder.graphmodel import BHGraph
from bh_pathfinder.pathfinding import find_shortcut, shortest_path_hops, stealthiest_path


def test_disabled_account_excluded_as_source():
    g = BHGraph()
    g.add_node("DISABLED", "User", "disabled@x", enabled=False)
    g.add_node("ENABLED", "User", "enabled@x", enabled=True)
    g.add_node("DA", "Group", "DOMAIN ADMINS@x", highvalue=True)
    g.add_edge("DISABLED", "DA", "AddMember")   # 1-hop, but unusable
    g.add_edge("ENABLED", "DA", "MemberOf")     # 1-hop, but via a live account
    g.g.nodes["DISABLED"]["admincount"] = False

    res = shortest_path_hops(g, ["DISABLED", "ENABLED"], ["DA"])
    assert res is not None
    assert res.nodes[0] == "ENABLED", f"expected ENABLED as start, got {res.nodes[0]}"
    print("PASS: disabled account excluded as a path source")


def test_multi_source_picks_the_actual_shortest():
    g = BHGraph()
    g.add_node("OWNED_FAR", "User", "far@x")
    g.add_node("OWNED_NEAR", "User", "near@x")
    g.add_node("MID", "Group", "MID@x")
    g.add_node("DA", "Group", "DOMAIN ADMINS@x", highvalue=True)
    g.add_edge("OWNED_FAR", "MID", "MemberOf")
    g.add_edge("MID", "DA", "AddMember")
    g.add_edge("OWNED_NEAR", "DA", "GenericAll")

    res = shortest_path_hops(g, ["OWNED_FAR", "OWNED_NEAR"], ["DA"])
    assert res is not None
    assert res.length == 1, f"expected the 1-hop OWNED_NEAR route, got length {res.length} from {res.nodes}"
    assert res.nodes[0] == "OWNED_NEAR"
    print("PASS: multi-source super-source search finds the globally shortest route")


def test_tie_break_prefers_fewer_noisy_hops():
    g = BHGraph()
    g.add_node("SRC", "User", "src@x")
    g.add_node("A", "Group", "A@x")
    g.add_node("B", "Group", "B@x")
    g.add_node("DA", "Group", "DOMAIN ADMINS@x", highvalue=True)
    # Two 2-hop routes; MemberOf is non-noisy, ForceChangePassword is noisy.
    g.add_edge("SRC", "A", "MemberOf")
    g.add_edge("A", "DA", "MemberOf")
    g.add_edge("SRC", "B", "MemberOf")
    g.add_edge("B", "DA", "ForceChangePassword")

    res = shortest_path_hops(g, ["SRC"], ["DA"])
    assert res is not None
    assert res.length == 2
    assert res.noisy_hop_count() == 0, f"expected the non-noisy tie-break winner, got {[h.edge_type for h in res.hops]}"
    print("PASS: equal-length ties are broken in favour of fewer noisy edges")


def test_stealth_path_can_be_longer_but_quieter():
    g = BHGraph()
    g.add_node("SRC", "User", "src@x")
    g.add_node("MID", "Group", "MID@x")
    g.add_node("DA", "Group", "DOMAIN ADMINS@x", highvalue=True)
    g.add_edge("SRC", "DA", "ForceChangePassword")   # 1 hop, very noisy (cost 4)
    g.add_edge("SRC", "MID", "MemberOf")              # 2 hops, both quiet (cost 0 + 1)
    g.add_edge("MID", "DA", "HasSession")

    hop_res = shortest_path_hops(g, ["SRC"], ["DA"])
    stealth_res = stealthiest_path(g, ["SRC"], ["DA"])
    assert hop_res.length == 1
    assert stealth_res.length == 2, f"expected the longer quiet route, got {stealth_res.length}"
    assert stealth_res.nodes != hop_res.nodes
    print("PASS: --stealth picks the quieter, longer route over the noisy 1-hop one")


def test_bonus_target_detection():
    g = BHGraph()
    g.add_node("SRC", "User", "src@x")
    g.add_node("MID", "Group", "MID@x")
    g.add_node("DA", "Group", "DOMAIN ADMINS@x", highvalue=True)
    g.add_node("EA", "Group", "ENTERPRISE ADMINS@x", highvalue=True)
    g.add_edge("SRC", "MID", "MemberOf")
    g.add_edge("MID", "DA", "MemberOf")
    # MID also reaches EA directly in one hop, equally short - a bonus,
    # not the path already reported for DA.
    g.add_edge("MID", "EA", "GenericAll")

    res = shortest_path_hops(g, ["SRC"], ["DA", "EA"])
    assert res is not None
    assert res.nodes[-1] in ("DA", "EA")
    other_target = "EA" if res.nodes[-1] == "DA" else "DA"
    shortcut = find_shortcut(g, res, ["DA", "EA"])
    assert shortcut is not None, "expected a bonus-target hit on the other Tier-0 group"
    assert shortcut.dst == other_target
    assert shortcut.src == "MID"
    print(f"PASS: bonus-target detection found {shortcut.src} -> {shortcut.dst} ({shortcut.edge_type})")


if __name__ == "__main__":
    test_disabled_account_excluded_as_source()
    test_multi_source_picks_the_actual_shortest()
    test_tie_break_prefers_fewer_noisy_hops()
    test_stealth_path_can_be_longer_but_quieter()
    test_bonus_target_detection()
    print("\nAll pathfinding unit tests passed.")
