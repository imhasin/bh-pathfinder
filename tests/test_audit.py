#!/usr/bin/env python3
"""Unit tests for misconfigs.run_audit built directly on BHGraph."""

from __future__ import annotations

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from bh_pathfinder.graphmodel import BHGraph
from bh_pathfinder.colors import Painter
from bh_pathfinder.misconfigs import SEVERITIES, run_audit
from bh_pathfinder.render import audit_to_json, render_audit

DOM = "S-1-5-21-1-2-3"
NOW = time.time()
DAY = 86400


def sid(rid):
    return f"{DOM}-{rid}"


def base_graph() -> BHGraph:
    g = BHGraph()
    g.domain_sid = DOM
    g.add_node(DOM, "Domain", "CORP.LOCAL", highvalue=True, props={"functionallevel": "2008 R2"})
    g.add_node(sid(512), "Group", "DOMAIN ADMINS@CORP.LOCAL", highvalue=True)
    g.add_node(sid(516), "Group", "DOMAIN CONTROLLERS@CORP.LOCAL", highvalue=True)
    g.add_node(sid(513), "Group", "DOMAIN USERS@CORP.LOCAL")
    g.add_node(sid(1000), "Computer", "DC01.CORP.LOCAL", props={"operatingsystem": "Windows Server 2008 R2"})
    g.add_edge(sid(1000), sid(516), "MemberOf")
    return g


def findings(g, **kw):
    return {f.rule_id: f for f in run_audit(g, now=NOW).findings}


def test_account_checks():
    g = base_graph()
    g.add_node(sid(1100), "User", "ADM@CORP.LOCAL", enabled=True, props={
        "pwdneverexpires": True, "pwdlastset": NOW - 4 * 365 * DAY, "sensitive": False,
        "description": "temp password: Winter2024!"})
    g.add_edge(sid(1100), sid(512), "MemberOf")
    g.add_node(sid(1101), "User", "SVC@CORP.LOCAL", enabled=True, props={"hasspn": True, "passwordnotreqd": True})
    g.add_node(sid(502), "User", "KRBTGT@CORP.LOCAL", enabled=True, props={"pwdlastset": NOW - 400 * DAY})
    g.add_node(sid(1102), "User", "DEAD@CORP.LOCAL", enabled=True, props={"lastlogontimestamp": NOW - 200 * DAY,
                                                                          "sidhistory": [f"{DOM}-512"]})
    f = findings(g)
    assert "ACC-PWD-NEVER-EXPIRES-PRIV" in f and f["ACC-PWD-NEVER-EXPIRES-PRIV"].severity == "medium"
    assert "ACC-PRIV-PWD-OLD" in f
    assert "ACC-NOT-SENSITIVE" in f
    assert "ACC-DESC-CREDS" in f and "Winter2024" not in " ".join(f["ACC-DESC-CREDS"].objects)
    assert f["ACC-KERBEROAST"].severity == "high"
    assert "ACC-PWD-NOT-REQUIRED" in f
    assert "ACC-KRBTGT-OLD" in f
    assert f["ACC-SIDHISTORY-DANGEROUS"].severity == "critical"
    assert "ACC-DORMANT" in f
    assert "ACC-KERBEROAST-PRIV" not in f
    print("PASS: account checks")


def test_delegation_and_dc_exclusion():
    g = base_graph()
    g.add_node(sid(1200), "Computer", "WS@CORP.LOCAL", props={"unconstraineddelegation": True})
    g.g.nodes[sid(1200)]["unconstrained_delegation"] = True
    g.g.nodes[sid(1000)]["unconstrained_delegation"] = True  # DC: expected
    g.add_node(sid(1201), "Computer", "SRV@CORP.LOCAL")
    g.add_edge(sid(1201), sid(1000), "AllowedToDelegate")
    f = findings(g)
    assert f["DEL-UNCONSTRAINED-COMPUTER"].objects == ["WS@CORP.LOCAL"]
    assert f["DEL-UNCONSTRAINED-DC"].severity == "info"
    assert f["DEL-CONSTRAINED-TO-DC"].severity == "critical"
    print("PASS: delegation checks, DCs excluded from unconstrained finding")


def test_acl_checks():
    g = base_graph()
    g.add_node(sid(1300), "Group", "HELPDESK@CORP.LOCAL")
    g.add_node(sid(1301), "User", "ADMIN2@CORP.LOCAL", enabled=True, props={})
    g.add_edge(sid(1301), sid(512), "MemberOf")
    g.add_edge(sid(1300), sid(512), "AddMember")          # control over DA group -> critical
    g.add_edge(sid(1300), sid(1301), "ForceChangePassword")  # priv user -> high
    g.add_edge(sid(1300), sid(1000), "AdminTo")           # admin on DC -> critical
    g.add_edge(sid(513), sid(1301), "GenericAll")         # everyone-like -> high (user target)
    g.add_edge(sid(513), sid(512), "GenericWrite")        # everyone-like on tier0 -> critical
    g.add_edge(sid(1300), DOM, "DCSync")
    f = findings(g)
    assert any("HELPDESK" in o and "AddMember" in o for o in f["ACL-CONTROL-TIER0"].objects)
    assert any("AdminTo" in o for o in f["ACL-CONTROL-TIER0"].objects)
    assert any("ForceChangePassword" in o for o in f["ACL-CONTROL-PRIV-OBJECTS"].objects)
    assert f["ACL-EVERYONE-CONTROL-TIER0"].severity == "critical"
    assert f["ACL-DCSYNC-NON-TIER0"].objects == ["HELPDESK@CORP.LOCAL (Group)"]
    # Domain Admins itself holding control must not be reported
    g2 = base_graph()
    g2.add_edge(sid(512), DOM, "GenericAll")
    assert "ACL-CONTROL-TIER0" not in findings(g2)
    print("PASS: ACL / control-path checks")


def test_gpo_and_sessions():
    g = base_graph()
    g.add_node("DCOU", "OU", "DOMAIN CONTROLLERS@CORP.LOCAL")
    g.add_edge(sid(1000), "DCOU", "Contains")
    g.add_node("GPO1", "GPO", "WORKSTATION POLICY@CORP.LOCAL")
    g.add_edge("GPO1", "DCOU", "GPLink")
    g.add_node(sid(1400), "Group", "GPO EDITORS@CORP.LOCAL")
    g.add_edge(sid(1400), "GPO1", "GenericWrite")
    g.add_node(sid(1401), "User", "ADM@CORP.LOCAL", enabled=True)
    g.add_edge(sid(1401), sid(512), "MemberOf")
    g.add_node(sid(1402), "Computer", "WS1@CORP.LOCAL")
    g.add_edge(sid(1402), sid(1401), "HasSession")
    f = findings(g)
    assert "GPO-CONTROL-TIER0" in f
    assert "SESS-TIER0-ON-MEMBER" in f
    print("PASS: GPO control and tier-0 session checks")


def test_domain_and_trusts_and_os():
    g = base_graph()
    g.g.nodes[DOM]["props"].update({"machineaccountquota": 10, "minpwdlength": 7, "lockoutthreshold": 0,
                                    "pwdproperties": 0})
    g.g.nodes[DOM]["trusts"] = [{"TargetDomainName": "EXT.LOCAL", "TrustType": "External",
                                 "TrustDirection": "Bidirectional", "SidFilteringEnabled": False,
                                 "IsTransitive": False}]
    g.add_node(sid(1500), "Computer", "OLD@CORP.LOCAL", props={"operatingsystem": "Windows Server 2003", "haslaps": False})
    f = findings(g)
    assert f["CFG-FUNCTIONAL-LEVEL"].severity == "medium"
    assert f["CFG-MAQ"].severity == "medium"
    assert f["CFG-PWD-LENGTH"].severity == "high"
    assert "CFG-NO-LOCKOUT" in f and "CFG-PWD-COMPLEXITY" in f
    assert "TRUST-NO-SID-FILTERING" in f
    assert any(r.startswith("OS-OBSOLETE-WINDOWSSERVER2003") for r in f)
    assert any(r.startswith("OS-OBSOLETE-DC-") for r in f)
    print("PASS: domain config, trust and obsolete-OS checks")


def test_rendering_groups_by_severity():
    g = base_graph()
    g.add_node(sid(1101), "User", "SVC@CORP.LOCAL", enabled=True, props={"hasspn": True})
    res = run_audit(g, now=NOW)
    out = render_audit(res)
    assert "Summary by severity" in out and "== HIGH (" in out
    order = [out.index(f"== {s.upper()} (") for s in SEVERITIES if f"== {s.upper()} (" in out]
    assert order == sorted(order)
    assert "\033[" not in out
    assert "\033[" in render_audit(res, Painter(enabled=True))
    assert "findings" in audit_to_json(res)
    short = render_audit(res, summary_only=True, min_severity="high")
    assert "== MEDIUM (" not in short
    print("PASS: severity-grouped rendering, colour toggle, JSON, min-severity")


if __name__ == "__main__":
    test_account_checks()
    test_delegation_and_dc_exclusion()
    test_acl_checks()
    test_gpo_and_sessions()
    test_domain_and_trusts_and_os()
    test_rendering_groups_by_severity()
    print("All audit tests passed")
