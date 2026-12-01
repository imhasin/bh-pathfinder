#!/usr/bin/env python3
"""Unit tests for misconfig.py - the broad AD misconfiguration audit.

Builds small, targeted BHGraph fixtures for each rule family rather than
relying on luck from real sample data, so every rule is actually exercised
(including false-positive regression cases that were caught against real
SharpHound CE output: the Windows-FILETIME-epoch 'never logged on'
sentinel, and Domain/Enterprise Admins legitimately holding GPO rights).
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from bh_pathfinder.graphmodel import BHGraph
from bh_pathfinder.misconfig import find_misconfigs, risk_score, severity_counts

WINDOWS_EPOCH_SENTINEL = -11644473600
DAY = 86400


def _rule_ids(findings):
    return {f.rule_id for f in findings}


def test_windows_filetime_sentinel_is_not_a_misconfig():
    """Regression: real SharpHound CE data represents 'never logged on' as
    the Windows FILETIME epoch (1601-01-01) in Unix seconds, not 0/-1. This
    must NOT be read as a ~155,000-day-old logon."""
    g = BHGraph()
    g.add_node("U1", "User", "neverloggedon@x", enabled=True,
               props={"lastlogontimestamp": WINDOWS_EPOCH_SENTINEL, "pwdlastset": time.time() - 10 * DAY})
    findings = find_misconfigs(g)
    assert "SO-01" not in _rule_ids(findings), "sentinel 'never' timestamp was misread as a huge age"
    print("PASS: Windows-FILETIME-epoch sentinel is not treated as a real logon age")


def test_privileged_group_holding_gpo_rights_is_not_flagged():
    """Regression: Domain Admins/Enterprise Admins legitimately have
    GenericAll on GPOs by default - that must not be reported as a weak
    GPO delegation finding."""
    g = BHGraph()
    g.add_node("DA", "Group", "DOMAIN ADMINS@x", highvalue=True, admincount=True)
    g.add_node("GPO1", "GPO", "Default Domain Policy@x")
    g.add_edge("DA", "GPO1", "GenericAll")
    findings = find_misconfigs(g)
    assert "TR-04" not in _rule_ids(findings), f"privileged group on GPO wrongly flagged: {findings}"
    print("PASS: Domain Admins holding GPO rights is not a false positive")


def test_non_tier0_principal_on_gpo_is_flagged():
    g = BHGraph()
    g.add_node("HELPDESK", "Group", "HELPDESK@x")
    g.add_node("GPO1", "GPO", "Default Domain Policy@x")
    g.add_edge("HELPDESK", "GPO1", "GenericAll")
    findings = find_misconfigs(g)
    assert "TR-04" in _rule_ids(findings)
    hit = [f for f in findings if f.rule_id == "TR-04"][0]
    assert hit.severity == "critical"
    print("PASS: a non-Tier-0 group with GPO rights is flagged critical")


def test_broad_group_on_sensitive_object_is_flagged():
    g = BHGraph()
    g.add_node("DU", "Group", "DOMAIN USERS@x")
    g.add_node("OU1", "OU", "FINANCE@x")
    g.add_edge("DU", "OU1", "GenericWrite")
    findings = find_misconfigs(g)
    assert "TR-03" in _rule_ids(findings)
    print("PASS: Domain Users with GenericWrite on an OU is flagged (TR-03)")


def test_privileged_account_delegation_and_protected_users_checks():
    g = BHGraph()
    g.add_node("ADM", "User", "admin@x", enabled=True, admincount=True,
               props={"sensitive": False, "pwdneverexpires": True})
    findings = find_misconfigs(g)
    ids = _rule_ids(findings)
    assert "PA-01" in ids, "sensitive=False privileged account should be flagged"
    assert "PA-02" in ids, "privileged account not in Protected Users should be flagged"
    assert "PA-04" in ids, "privileged account with non-expiring password should be flagged"
    print("PASS: PA-01/PA-02/PA-04 all fire for an exposed privileged account")


def test_protected_users_membership_clears_pa02():
    g = BHGraph()
    g.add_node("PU", "Group", "PROTECTED USERS@x")
    g.add_node("ADM", "User", "admin@x", enabled=True, admincount=True, props={"sensitive": True})
    g.add_edge("ADM", "PU", "MemberOf")
    findings = find_misconfigs(g)
    assert "PA-02" not in _rule_ids(findings), "member of Protected Users should clear PA-02"
    assert "PA-01" not in _rule_ids(findings), "sensitive=True should clear PA-01"
    print("PASS: Protected Users membership + sensitive=True clears PA-01/PA-02")


def test_builtin_accounts_excluded_from_privileged_checks():
    g = BHGraph()
    g.add_node("KRB", "User", "KRBTGT@x", enabled=False, admincount=True,
               props={"sensitive": False, "pwdlastset": time.time() - 5 * DAY})
    findings = find_misconfigs(g)
    assert not any(f.target.endswith("KRBTGT@x") and f.rule_id in ("PA-01", "PA-02")
                   for f in findings), "krbtgt should be excluded from PA-01/PA-02 noise"
    print("PASS: krbtgt is excluded from the generic privileged-account checks")


def test_sidhistory_and_password_in_description():
    g = BHGraph()
    g.add_node("ADM", "User", "admin@x", enabled=True, admincount=True,
               props={"sensitive": True, "sidhistory": ["S-1-5-21-1-2-3-500"]})
    g.add_node("SVC", "User", "svc@x", enabled=True,
               props={"description": "backup account, password: Summer2024!"})
    findings = find_misconfigs(g)
    ids = _rule_ids(findings)
    assert "PA-07" in ids, "SID history on a privileged account should be flagged"
    assert "PA-10" in ids, "password-looking text in description should be flagged"
    pa10 = [f for f in findings if f.rule_id == "PA-10"][0]
    assert pa10.severity == "critical"
    print("PASS: PA-07 (SID history) and PA-10 (password in description) both fire")


def test_krbtgt_rotation_age():
    g = BHGraph()
    g.add_node("KRB", "User", "KRBTGT@x", enabled=False,
               props={"pwdlastset": time.time() - 400 * DAY})
    findings = find_misconfigs(g)
    hit = [f for f in findings if f.rule_id == "SO-07"]
    assert hit and hit[0].severity == "high", f"expected high-severity stale krbtgt, got {hit}"
    print("PASS: a 400-day-old krbtgt password is flagged high severity (SO-07)")


def test_passwordnotreqd_and_stale_computer_password():
    g = BHGraph()
    g.add_node("U1", "User", "u1@x", enabled=True, props={"passwordnotreqd": True})
    g.add_node("C1", "Computer", "ws01@x", enabled=True,
               props={"pwdlastset": time.time() - 120 * DAY})
    findings = find_misconfigs(g)
    ids = _rule_ids(findings)
    assert "SO-04" in ids, "PASSWD_NOTREQD should be flagged"
    assert "SO-03" in ids, "120-day-stale computer password should be flagged"
    print("PASS: SO-04 (empty password allowed) and SO-03 (stale computer password) fire")


def test_unconstrained_delegation_user_vs_computer_vs_dc():
    g = BHGraph()
    g.add_node("DC", "Computer", "dc01@x", enabled=True, props={"unconstraineddelegation": True})
    g.add_node("DCGROUP", "Group", "DOMAIN CONTROLLERS@x")
    g.add_edge("DC", "DCGROUP", "MemberOf")
    g.add_node("WS", "Computer", "ws02@x", enabled=True, props={"unconstraineddelegation": True})
    g.add_node("USR", "User", "weirduser@x", enabled=True, props={"unconstraineddelegation": True})
    findings = find_misconfigs(g)
    ids = _rule_ids(findings)
    an01_targets = [f.target for f in findings if f.rule_id == "AN-01"]
    assert "Computer ws02@x" in an01_targets, "non-DC computer with unconstrained delegation should be flagged"
    assert "Computer dc01@x" not in an01_targets, "a real DC should NOT be flagged for unconstrained delegation"
    assert "AN-02" in ids, "a user account with unconstrained delegation should be flagged"
    print("PASS: AN-01 fires for a non-DC computer, excludes real DCs, AN-02 fires for a user")


def test_rbcd_and_protocol_transition():
    g = BHGraph()
    g.add_node("SRC", "Computer", "src@x", enabled=True, props={"trustedtoauth": True})
    g.add_node("DST", "Computer", "dst@x", enabled=True)
    g.add_edge("SRC", "DST", "AllowedToDelegate")
    g.add_node("ATTACKER", "Computer", "attacker@x", enabled=True)
    g.add_node("VICTIM", "Computer", "victim@x", enabled=True)
    g.add_edge("ATTACKER", "VICTIM", "AllowedToAct")
    findings = find_misconfigs(g)
    ids = _rule_ids(findings)
    assert "TR-05" in ids, "constrained delegation with protocol transition should be flagged"
    assert "AN-03" in ids, "RBCD configuration should be flagged"
    print("PASS: TR-05 (protocol transition) and AN-03 (RBCD) both fire")


def test_functional_level_and_pre2000_group():
    g = BHGraph()
    g.add_node("DOM", "Domain", "x.local", props={"functionallevel": "2008"})
    g.add_node("PRE2K", "Group", "PRE-WINDOWS 2000 COMPATIBLE ACCESS@x")
    g.add_node("AU", "Group", "AUTHENTICATED USERS@x")
    g.add_edge("AU", "PRE2K", "MemberOf")
    findings = find_misconfigs(g)
    ids = _rule_ids(findings)
    assert "AN-05" in ids, "functional level 2008 should be flagged as below baseline"
    assert "TR-02" in ids, "Authenticated Users in Pre-Windows 2000 group should be flagged"
    print("PASS: AN-05 (functional level) and TR-02 (pre-2000 compat group) both fire")


def test_disabled_account_in_privileged_group():
    g = BHGraph()
    g.add_node("U1", "User", "stale_admin@x", enabled=False, admincount=True, props={"sensitive": True})
    findings = find_misconfigs(g)
    assert "PA-03" in _rule_ids(findings)
    print("PASS: PA-03 fires for a disabled account still carrying admincount")


def test_severity_grouping_and_risk_score():
    g = BHGraph()
    g.add_node("ADM", "User", "admin@x", enabled=True, admincount=True, props={"sensitive": False})
    findings = find_misconfigs(g)
    counts = severity_counts(findings)
    assert counts["high"] >= 1
    score = risk_score(findings)
    assert score == sum({"critical": 10, "high": 5, "medium": 2, "low": 1, "info": 0}[f.severity] for f in findings)
    print(f"PASS: severity_counts/risk_score are internally consistent ({counts}, score={score})")


if __name__ == "__main__":
    test_windows_filetime_sentinel_is_not_a_misconfig()
    test_privileged_group_holding_gpo_rights_is_not_flagged()
    test_non_tier0_principal_on_gpo_is_flagged()
    test_broad_group_on_sensitive_object_is_flagged()
    test_privileged_account_delegation_and_protected_users_checks()
    test_protected_users_membership_clears_pa02()
    test_builtin_accounts_excluded_from_privileged_checks()
    test_sidhistory_and_password_in_description()
    test_krbtgt_rotation_age()
    test_passwordnotreqd_and_stale_computer_password()
    test_unconstrained_delegation_user_vs_computer_vs_dc()
    test_rbcd_and_protocol_transition()
    test_functional_level_and_pre2000_group()
    test_disabled_account_in_privileged_group()
    test_severity_grouping_and_risk_score()
    print("\nAll misconfig audit unit tests passed.")
