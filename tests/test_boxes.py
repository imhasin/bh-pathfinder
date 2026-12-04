#!/usr/bin/env python3
"""Regression tests built from small, synthetic AD attack-path scenarios.

Each fixture under tests/boxes/<scenario>/ is a minimal BloodHound CE collector
dump with generic names (*.EXAMPLE.LOCAL domains, made-up users, placeholder
SIDs) that reproduces only the BloodHound-visible edges/properties a given
escalation technique depends on. Any passwords in description fields are
obvious placeholders. For each scenario we assert that bh-pathfinder recovers
the escalation the way an operator would read it: an owned->Domain Admins path,
an owned->domain-takeover path (DCSync/WriteDacl on the domain object), an
outbound control chain, or the specific quick win / audit rule that is the crux.

These pin the Phase-2 fixes (domain object as a path target, outbound control
from owned, AD CS ESC checks, credential-in-description and Tier-0-equivalent
group quick wins). Scenarios whose escalation pivots through host-side loot
that BloodHound never collects (an AD Recycle Bin restore, etc.) assert the
honest "no modelled path" blind spot instead.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from bh_pathfinder.adcs import analyze as analyze_adcs
from bh_pathfinder.ingest import load
from bh_pathfinder.misconfigs import run_audit
from bh_pathfinder.pathfinding import control_reach_from_owned, shortest_path_hops
from bh_pathfinder.quickwins import find_quick_wins

BOXES = Path(__file__).parent / "boxes"


def _graph(box, owned=None):
    g = load([str(BOXES / box)])
    if owned:
        assert g.mark_owned(owned), f"could not mark owned {owned} in {box}"
    return g


def _owned_path(g):
    return shortest_path_hops(g, g.owned_nodes(), g.find_path_targets())


def _end_type(g, res):
    return g.g.nodes.get(res.nodes[-1], {}).get("type")


def _end_name(g, res):
    return (g.g.nodes.get(res.nodes[-1], {}).get("name") or "").upper()


def _edges(res):
    return [h.edge_type for h in res.hops]


def _qw_titles(g):
    return [w.title for w in find_quick_wins(g)]


def _audit_rules(g):
    return {f.rule_id for f in run_audit(g).findings}


# --------------------------------------------------------------------------
# paths that reach the Domain Admins group
# --------------------------------------------------------------------------

@pytest.mark.parametrize("box,owned,must_have_edges", [
    ("rbcd-genericall", "helpdesk", {"GenericAll"}),
    ("acl-owner-chain", "mia.ross", {"GenericWrite", "WriteOwner"}),
    ("gmsa-delegation", "kevin.hale", {"ReadGMSAPassword", "AllowedToDelegate"}),
    ("laps-reader", "svc_installer", {"ReadLAPSPassword"}),
])
def test_owned_path_reaches_domain_admins(box, owned, must_have_edges):
    g = _graph(box, owned)
    res = _owned_path(g)
    assert res is not None, f"{box}: expected an owned->DA path"
    # Tier 0 end: the DA/Administrators group, or (since DCs are SID-based targets)
    # the domain controller itself when the hop into it is already a takeover
    # (RBCD/GenericAll, constrained delegation, LAPS on the DC).
    if _end_type(g, res) == "Computer":
        assert g.is_domain_controller(res.nodes[-1]), f"{box}: path ends on a non-DC computer"
    else:
        assert _end_type(g, res) == "Group"
        assert any(h in _end_name(g, res) for h in ("DOMAIN ADMINS", "ADMINISTRATORS"))
    assert must_have_edges <= set(_edges(res)), f"{box}: edges {_edges(res)} missing {must_have_edges}"


# --------------------------------------------------------------------------
# paths that end on the domain object itself = DCSync/WriteDacl takeover
# (the Phase-2 fix: the domain node is now a pathfinding target)
# --------------------------------------------------------------------------

@pytest.mark.parametrize("box,owned,last_edge", [
    ("dcsync-service", "svc_reports", "DCSync"),
    ("dcsync-chain", "erin", "DCSync"),
    ("exchange-writedacl", "svc-crm", "WriteDacl"),
])
def test_owned_path_reaches_domain_takeover(box, owned, last_edge):
    g = _graph(box, owned)
    res = _owned_path(g)
    assert res is not None, f"{box}: expected an owned->domain-takeover path"
    assert _end_type(g, res) == "Domain", f"{box}: path should end on the Domain node"
    assert res.hops[-1].edge_type == last_edge, f"{box}: last hop {_edges(res)} != {last_edge}"


# --------------------------------------------------------------------------
# outbound control chains that need not reach Tier 0
# --------------------------------------------------------------------------

def test_esc9_control_reach_chain():
    g = _graph("esc9-control-chain", "amy.lee")
    assert _owned_path(g) is None, "esc9-control-chain: there is no BH path to DA (ESC9 is ADCS)"
    reaches = control_reach_from_owned(g, g.owned_nodes())
    reached = {g.g.nodes.get(r.target, {}).get("name", "").upper() for r in reaches}
    assert any("CERT_OPERATOR" in n for n in reached), f"expected cert_operator in control reach, got {reached}"
    assert any("MGMT_SVC" in n for n in reached)


def test_asrep_control_reach_forcechangepassword():
    g = _graph("asrep-backup-ops", "helpdesk")
    reaches = control_reach_from_owned(g, g.owned_nodes())
    edges = {h.edge_type for r in reaches for h in r.hops}
    reached = {g.g.nodes.get(r.target, {}).get("name", "").upper() for r in reaches}
    assert "ForceChangePassword" in edges
    assert any("AUDITOR" in n for n in reached)


# --------------------------------------------------------------------------
# quick-win-driven scenarios
# --------------------------------------------------------------------------

@pytest.mark.parametrize("box,owned,substr", [
    ("kerberoast-admin", "svc_sql", "Kerberoastable account"),
    ("asrep-backup-ops", "helpdesk", "AS-REP roastable"),
    ("dcsync-service", "fred.lane", "DCSync rights"),
    ("desc-creds-backup", "tom.baker", "Credential in account description"),
    ("desc-creds-backup", "tom.baker", "Tier-0-equivalent group membership (Backup Operators)"),
    ("server-operators", "svc-scanner", "Tier-0-equivalent group membership (Server Operators)"),
    ("dnsadmins", "lucy.hart", "Tier-0-equivalent group membership (Dnsadmins)"),
    ("azure-admins", "svc_sync", "Tier-0-equivalent group membership (Azure Admins)"),
    ("esc1-template", "liam.ford", "ESC1"),
    ("esc9-control-chain", "amy.lee", "ESC9"),
])
def test_quickwin_present(box, owned, substr):
    g = _graph(box, owned)
    titles = _qw_titles(g)
    assert any(substr in t for t in titles), f"{box}: quick win '{substr}' not in {titles}"


# --------------------------------------------------------------------------
# audit-rule-driven scenarios
# --------------------------------------------------------------------------

@pytest.mark.parametrize("box,rule", [
    ("dnsadmins", "PRIV-DNSADMINS"),
    ("server-operators", "PRIV-BACKUP-SERVER-OPERATORS"),
    ("asrep-backup-ops", "PRIV-BACKUP-SERVER-OPERATORS"),
    ("desc-creds-backup", "ACC-DESC-CREDS"),
    ("esc1-template", "ADCS-ESC1"),
    ("esc9-control-chain", "ADCS-ESC9"),
    ("exchange-writedacl", "ACL-CONTROL-TIER0"),
    ("dcsync-service", "ACL-DCSYNC-NON-TIER0"),
    ("dcsync-chain", "ACL-DCSYNC-NON-TIER0"),
    ("gmsa-delegation", "DEL-CONSTRAINED-TO-DC"),
])
def test_audit_rule_fires(box, rule):
    g = _graph(box)
    assert rule in _audit_rules(g), f"{box}: audit rule {rule} did not fire"


# --------------------------------------------------------------------------
# honest blind spot: an AD Recycle Bin restore is not a BloodHound edge
# --------------------------------------------------------------------------

def test_recycle_bin_no_modelled_path():
    g = _graph("recycle-bin-blind", "svc_archive")
    assert _owned_path(g) is None
    assert not control_reach_from_owned(g, g.owned_nodes())


# --------------------------------------------------------------------------
# AD CS parsing + no crashes across every fixture
# --------------------------------------------------------------------------

def test_esc1_detail():
    g = _graph("esc1-template")
    f = [x for x in analyze_adcs(g) if x.rule_id == "ADCS-ESC1"]
    assert f and f[0].enrollable_by_anyone, "ESC1 should be enrollable by Domain Users"
    assert "certipy" in f[0].command


@pytest.mark.parametrize("box", sorted(p.name for p in BOXES.iterdir() if p.is_dir()))
def test_every_box_loads_without_error(box):
    g = _graph(box)
    assert g.node_count() > 0
    # all four analyses must run cleanly on every fixture
    find_quick_wins(g)
    run_audit(g)
    analyze_adcs(g)
    shortest_path_hops(g, [n for n in g.g.nodes], g.find_path_targets())
