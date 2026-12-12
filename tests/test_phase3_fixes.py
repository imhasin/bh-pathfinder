"""Regression tests for the review fixes on the phase 3 accuracy work.

- Logon-only access to a DC (CanRDP / CanPSRemote / ExecuteDCOM / SQLAdmin) is
  not a takeover: it cannot end a path, cannot hide a real takeover path, and
  only continues through sessions on the DC.
- A principal granted DCSync itself keeps its own edge; membership cycles get one.
- Hostile input: deep nesting, crafted group chains, many unknown fields and
  flat networks stay fast and never crash.
"""
from __future__ import annotations

import io
import json
import sys
import time
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from bh_pathfinder import cli
from bh_pathfinder.exposure import analyze as analyze_exposure
from bh_pathfinder.graphmodel import BHGraph
from bh_pathfinder.ingest import _has_content, load
from bh_pathfinder.pathfinding import (
    PathHop, PathResult, find_shortcut, shortest_path_hops, stealthiest_path,
)
from bh_pathfinder.quickwins import find_quick_wins

D = "S-1-5-21-10-20-30"
DOM, DA, DCG, DU = D, f"{D}-512", f"{D}-516", f"{D}-513"
DC, HAL, DAN = f"{D}-1000", f"{D}-1101", f"{D}-1102"


def _base() -> BHGraph:
    g = BHGraph()
    g.add_node(DOM, "Domain", "CORP.LOCAL")
    g.add_node(DA, "Group", "DOMAIN ADMINS@CORP.LOCAL")
    g.add_node(DCG, "Group", "DOMAIN CONTROLLERS@CORP.LOCAL")
    g.add_node(DU, "Group", "DOMAIN USERS@CORP.LOCAL")
    g.add_node(DC, "Computer", "DC01.CORP.LOCAL")
    g.add_edge(DC, DCG, "MemberOf")
    g.add_node(HAL, "User", "HAL@CORP.LOCAL", enabled=True)
    g.add_node(DAN, "User", "DAN@CORP.LOCAL", enabled=True)
    g.add_edge(DAN, DA, "MemberOf")
    return g


def _path(g, src=HAL):
    return shortest_path_hops(g, [src], g.find_path_targets())


def _edges(res):
    return [h.edge_type for h in res.hops]


ACCESS = ["CanRDP", "CanPSRemote", "ExecuteDCOM", "SQLAdmin"]


@pytest.mark.parametrize("edge", ACCESS)
def test_logon_access_to_dc_does_not_end_a_path(edge):
    g = _base()
    g.add_edge(HAL, DC, edge)
    assert _path(g) is None
    assert stealthiest_path(g, [HAL], g.find_path_targets()) is None


@pytest.mark.parametrize("edge", ACCESS)
def test_logon_access_to_dc_does_not_mask_real_takeover(edge):
    g = _base()
    g.add_edge(HAL, DC, edge)
    g.add_edge(HAL, DAN, "GenericAll")
    for res in (_path(g), stealthiest_path(g, [HAL], g.find_path_targets())):
        assert res.nodes[-1] == DA and _edges(res) == ["GenericAll", "MemberOf"]


def test_logon_access_to_dc_continues_through_a_session_with_real_ids():
    g = _base()
    g.add_edge(HAL, DC, "CanPSRemote")
    g.add_edge(DC, DAN, "HasSession")
    res = _path(g)
    assert _edges(res) == ["CanPSRemote", "HasSession", "MemberOf"]
    assert res.nodes == [HAL, DC, DAN, DA]  # no internal stand-in ids leak out
    assert all(g.g.has_node(n) for n in res.nodes)


def test_logon_access_does_not_grant_the_dcs_own_rights():
    g = _base()
    g.add_edge(HAL, DC, "CanRDP")
    g.add_edge(DCG, DOM, "GetChanges")
    g.add_edge(DCG, DOM, "GetChangesAll")
    g.derive_dcsync()
    assert _path(g) is None


@pytest.mark.parametrize("edge", ["GenericAll", "AdminTo", "AllowedToDelegate", "ReadLAPSPassword"])
def test_takeover_edge_into_dc_still_ends_a_path(edge):
    g = _base()
    g.add_edge(HAL, DC, edge)
    g.add_edge(HAL, DC, "CanRDP")  # a parallel logon edge must not relabel the hop
    res = _path(g)
    assert res.nodes == [HAL, DC] and _edges(res) == [edge]


def test_shortcut_ignores_half_rights_and_logon_access():
    g = _base()
    other = f"{D}-1200"
    g.add_node(other, "Group", "IT@CORP.LOCAL")
    g.add_edge(HAL, other, "MemberOf")
    g.add_edge(other, DA, "AddMember")
    g.add_edge(HAL, DOM, "GetChanges")  # half right: not a shortcut to the domain
    g.add_edge(HAL, DC, "CanRDP")       # logon access: not a shortcut to the DC
    res = _path(g)
    assert res.nodes[-1] == DA
    assert find_shortcut(g, res, g.find_path_targets()) is None


def test_exposure_counts_logon_access_only_with_a_session_route():
    g = _base()
    g.add_edge(HAL, DC, "CanRDP")
    assert HAL not in analyze_exposure(g).exposed
    g.add_edge(DC, DAN, "HasSession")
    rep = analyze_exposure(g)
    assert HAL in rep.exposed
    assert any(c.src == DC and c.via_logon and c.principals_behind == 1 for c in rep.choke_points)
    assert all(g.g.has_node(c.src) for c in rep.choke_points)


# ------------------------------------------------------------------ DCSync

def _rights(g, who, *rights):
    for r in rights:
        g.add_edge(who, DOM, r)


def _dcsync_sources(g):
    return {u for u, v, k in g.g.edges(keys=True) if k == "DCSync"}


def test_direct_dcsync_grant_kept_when_a_group_also_has_it():
    g = _base()
    grp = f"{D}-1300"
    g.add_node(grp, "Group", "SYNC ADMINS@CORP.LOCAL")
    g.add_edge(HAL, grp, "MemberOf")
    _rights(g, HAL, "GetChanges", "GetChangesAll")
    _rights(g, grp, "GetChanges", "GetChangesAll")
    g.derive_dcsync()
    assert {HAL, grp} <= _dcsync_sources(g)
    holders = [w.detail for w in find_quick_wins(g) if "DCSync" in w.title]
    assert any(d.startswith("HAL@") for d in holders) and any(d.startswith("SYNC ADMINS@") for d in holders)


def test_member_reaching_rights_only_through_group_gets_no_duplicate_edge():
    g = _base()
    grp = f"{D}-1300"
    g.add_node(grp, "Group", "SYNC ADMINS@CORP.LOCAL")
    g.add_edge(HAL, grp, "MemberOf")
    _rights(g, grp, "GetChanges", "GetChangesAll")
    g.derive_dcsync()
    assert HAL not in _dcsync_sources(g) and grp in _dcsync_sources(g)
    assert _edges(_path(g)) == ["MemberOf", "DCSync"]


def test_dcsync_split_across_a_membership_cycle():
    g = _base()
    a, b = f"{D}-1401", f"{D}-1402"
    g.add_node(a, "Group", "A@CORP.LOCAL")
    g.add_node(b, "Group", "B@CORP.LOCAL")
    g.add_edge(a, b, "MemberOf")
    g.add_edge(b, a, "MemberOf")
    g.add_edge(HAL, a, "MemberOf")
    _rights(g, a, "GetChanges")
    _rights(g, b, "GetChangesAll")
    g.derive_dcsync()
    assert len(_dcsync_sources(g) & {a, b}) == 1 and HAL not in _dcsync_sources(g)
    assert _path(g) is not None


@pytest.mark.adversarial
def test_dcsync_derivation_is_fast_on_crafted_deep_nesting():
    g = _base()
    chain = [f"{D}-{5000 + i}" for i in range(800)]
    for c in chain:
        g.add_node(c, "Group", c)
    for x, y in zip(chain, chain[1:]):
        g.add_edge(x, y, "MemberOf")
    _rights(g, chain[-1], "GetChangesAll")
    for j in range(3000):
        u = f"{D}-{100000 + j}"
        g.add_node(u, "User", u)
        g.add_edge(u, chain[0], "MemberOf")
        _rights(g, u, "GetChanges")
    t = time.perf_counter()
    added = g.derive_dcsync()
    assert added == 3000
    assert time.perf_counter() - t < 10


# ------------------------------------------------------------- hostile input

@pytest.mark.adversarial
def test_has_content_survives_very_deep_nesting():
    d = cur = {}
    for _ in range(100_000):
        cur["k"] = {}
        cur = cur["k"]
    assert _has_content(d) is True  # past the scan budget: reported (conservative), no crash
    shallow = cur = {}
    for _ in range(900):
        cur["k"] = {}
        cur = cur["k"]
    assert _has_content(shallow) is False
    cur["v"] = "x"
    assert _has_content(shallow) is True


def _write(tmp_path, computers):
    meta = {"type": "computers", "count": len(computers), "version": 6, "methods": 0}
    (tmp_path / "computers.json").write_text(json.dumps({"data": computers, "meta": meta}), encoding="utf-8")


def _cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            cli.main(argv)
        except SystemExit as exc:
            assert not exc.code, err.getvalue()
    return out.getvalue(), err.getvalue()


@pytest.mark.adversarial
def test_deeply_nested_unknown_field_does_not_crash(tmp_path):
    d = cur = {}
    for _ in range(900):
        cur["k"] = {}
        cur = cur["k"]
    _write(tmp_path, [{"ObjectIdentifier": f"{D}-2000", "Properties": {"name": "WKS"}, "Weird": d}])
    _cli(["stats", "--data", str(tmp_path), "--color", "never"])


@pytest.mark.adversarial
def test_schema_warning_is_bounded(tmp_path, monkeypatch):
    monkeypatch.delenv("BHPF_QUIET_SCHEMA", raising=False)
    obj = {"ObjectIdentifier": f"{D}-2000", "Properties": {"name": "WKS"}}
    obj.update({f"K{i}\x1b[2J": [1] for i in range(20_000)})
    _write(tmp_path, [obj])
    _, err = _cli(["stats", "--data", str(tmp_path), "--color", "never"])
    assert len(err) < 4000 and "more" in err and "\x1b" not in err


@pytest.mark.adversarial
def test_exposure_is_fast_on_a_flat_network():
    g = _base()
    for j in range(5000):
        u = f"{D}-{100000 + j}"
        g.add_node(u, "User", u, enabled=True)
        g.add_edge(u, DU, "MemberOf")
    for i in range(1000):
        c = f"{D}-{20000 + i}"
        g.add_node(c, "Computer", c, enabled=True)
        g.add_edge(DU, c, "AdminTo")
        g.add_edge(c, DAN, "HasSession")
    t = time.perf_counter()
    rep = analyze_exposure(g)
    assert time.perf_counter() - t < 10
    # 5000 users + 1000 hosts exposed; each host's session choke has all users + itself behind it
    assert len(rep.exposed) == 6000 and rep.choke_points[0].principals_behind == 5001


def test_bare_builtin_administrators_sid_is_a_target():
    g = BHGraph()
    g.add_node("S-1-5-32-544", "Group", "ADMINISTRATORS@CORP.LOCAL")
    g.add_node("DOMAIN-S-1-5-32-544", "Group", "ADMINISTRATORS@DOMAIN")
    assert {"S-1-5-32-544", "DOMAIN-S-1-5-32-544"} <= set(g.find_path_targets())


def test_cli_title_names_a_dc_end(tmp_path):
    def dump(kind, data):
        meta = {"type": kind, "count": len(data), "version": 6, "methods": 0}
        (tmp_path / f"{kind}.json").write_text(json.dumps({"data": data, "meta": meta}), encoding="utf-8")
    dump("computers", [{"ObjectIdentifier": DC, "PrimaryGroupSID": DCG, "Properties": {"name": "DC01.CORP.LOCAL"},
                        "Aces": [{"PrincipalSID": HAL, "PrincipalType": "User", "RightName": "GenericAll",
                                  "IsInherited": False}]}])
    dump("users", [{"ObjectIdentifier": HAL, "Properties": {"name": "HAL@CORP.LOCAL", "enabled": True}}])
    dump("groups", [{"ObjectIdentifier": DA, "Properties": {"name": "DOMAIN ADMINS@CORP.LOCAL"}, "Members": []}])
    out, _ = _cli(["paths", "--data", str(tmp_path), "--owned", "HAL", "--owned-only", "--color", "never"])
    assert "Shortest path to Tier 0 (domain controller takeover) FROM OWNED OBJECTS" in out
