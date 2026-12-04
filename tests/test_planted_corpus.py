"""Regression tests from a planted-findings corpus (SharpHound CE v6 schema).

tests/planted/ is a 56-object, two-domain collection built to trip common
BloodHound-analysis mistakes. Every case below is either a true finding the
tool must report or a decoy it must not. Ground truth was computed by an
independent oracle following BloodHound CE semantics.

  CORP.LOCAL     English well-known names
  FILIALE.LOCAL  German well-known names (DOMÄNEN-ADMINS = RID 512)
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from bh_pathfinder.exposure import analyze as analyze_exposure
from bh_pathfinder.ingest import load
from bh_pathfinder.misconfigs import run_audit
from bh_pathfinder.pathfinding import shortest_path_hops
from bh_pathfinder.quickwins import find_quick_wins

DATA = str(Path(__file__).parent / "planted")


@pytest.fixture(scope="module")
def graph():
    return load([DATA])


def _owned_path(g, who):
    for n in g.g.nodes:
        g.g.nodes[n]["owned"] = False
    assert g.mark_owned(who), who
    return shortest_path_hops(g, g.owned_nodes(), g.find_path_targets())


def _names(g, ids):
    return {g.g.nodes[n].get("name") for n in ids}


def test_v6_localgroups_become_adminto(graph):
    # SharpHound v6 puts local admins under LocalGroups (RID 544), not LocalAdmins
    adminto = {(graph.g.nodes[u]["name"], graph.g.nodes[v]["name"])
               for u, v, k in graph.g.edges(keys=True) if k == "AdminTo"}
    assert ("SERVER ADMINS@CORP.LOCAL", "SRV01.CORP.LOCAL") in adminto
    assert ("LAT.LARRY@CORP.LOCAL", "WKS04.CORP.LOCAL") in adminto


@pytest.mark.parametrize("who,hops", [
    ("helpdesk.carol", 2), ("frank", 2), ("dave", 5), ("erin", 5), ("op.oscar", 6), ("lat.larry", 8),
])
def test_planted_paths_with_exact_hops(graph, who, hops):
    res = _owned_path(graph, who)
    assert res is not None, f"{who}: no path"
    assert res.length == hops, f"{who}: {res.length} hops != {hops}"


def test_localized_domain_admins_is_a_target(graph):
    assert "DOMÄNEN-ADMINS@FILIALE.LOCAL" in _names(graph, graph.find_path_targets())
    res = _owned_path(graph, "kurt")
    assert res is not None and res.length == 1


@pytest.mark.parametrize("who", ["wks.will", "rep.rita", "half.hank", "svc_sql", "asrep.bob"])
def test_decoys_have_no_path(graph, who):
    # name decoys (WORKSTATION ADMINISTRATORS, DOMAIN ADMINS REPORTING) and a half replication right
    assert _owned_path(graph, who) is None, who


def test_name_decoys_are_not_targets(graph):
    targets = _names(graph, graph.find_path_targets())
    assert "WORKSTATION ADMINISTRATORS@CORP.LOCAL" not in targets
    assert "DOMAIN ADMINS REPORTING@CORP.LOCAL" not in targets


def test_dcsync_unrolls_groups(graph):
    holders = {graph.g.nodes[u]["name"] for u, v, k in graph.g.edges(keys=True) if k == "DCSync"}
    assert "SPLIT.SAM@CORP.LOCAL" in holders       # GetChanges via REPL A + GetChangesAll via REPL B
    assert "SYNC.SVC@CORP.LOCAL" in holders
    assert "HALF.HANK@CORP.LOCAL" not in holders   # GetChanges only


def test_dcsync_audit_flags_both_non_tier0(graph):
    rows = [f for f in run_audit(graph).findings if f.rule_id == "ACL-DCSYNC-NON-TIER0"]
    text = " ".join(str(r) for r in rows)
    assert "SPLIT.SAM" in text and "SYNC.SVC" in text
    assert "HALF.HANK" not in text and "DEEP.DAN" not in text


def test_kerberoast_excludes_managed_disabled_and_krbtgt(graph):
    targets = {w.target for w in find_quick_wins(graph) if w.title.startswith("Kerberoastable")}
    assert targets == {"user SVC_SQL@CORP.LOCAL", "user SVC_BACKUP@CORP.LOCAL"}


def test_nested_kerberoastable_admin_is_privileged(graph):
    wins = {w.target: w for w in find_quick_wins(graph) if w.title.startswith("Kerberoastable")}
    assert wins["user SVC_BACKUP@CORP.LOCAL"].severity == "critical"   # DA via TIER0 SERVICE ACCOUNTS


def test_exposure_matches_oracle(graph):
    rep = analyze_exposure(graph)
    assert len(rep.exposed) == 13 and rep.population == 23


def test_opt_in_custom_tier0_name(monkeypatch):
    monkeypatch.setenv("BHPF_TIER0_NAMES", "WORKSTATION ADMINISTRATORS")
    g = load([DATA])
    assert "WORKSTATION ADMINISTRATORS@CORP.LOCAL" in _names(g, g.find_path_targets())
