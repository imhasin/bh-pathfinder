#!/usr/bin/env python3
"""Table-driven detection tests: labelled positive and near-miss negative cases per
audit rule, asserting the rule fires (or doesn't) on that object and at what severity.
Plus a seeded slice of the scale benchmark corpus (bench/scale) scored end to end."""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "src"))

from bh_pathfinder.graphmodel import BHGraph
from bh_pathfinder.ingest import load
from bh_pathfinder.misconfigs import run_audit

DOM = "S-1-5-21-1-2-3"
NOW = 1767225600.0
DAY = 86400
T = f"{DOM}-4000"  # the object under test


def sid(rid):
    return f"{DOM}-{rid}"


def base() -> BHGraph:
    g = BHGraph()
    g.domain_sid = DOM
    g.add_node(DOM, "Domain", "CORP.LOCAL", highvalue=True)
    g.add_node(sid(512), "Group", "DOMAIN ADMINS@CORP.LOCAL", highvalue=True)
    g.add_node(sid(516), "Group", "DOMAIN CONTROLLERS@CORP.LOCAL", highvalue=True)
    g.add_node(sid(513), "Group", "DOMAIN USERS@CORP.LOCAL")
    g.add_node(sid(1000), "Computer", "DC01.CORP.LOCAL", props={"operatingsystem": "Windows Server 2022",
                                                               "unconstraineddelegation": True})
    g.add_edge(sid(1000), sid(516), "MemberOf")
    g.add_node(sid(1001), "Computer", "LAPSREF.CORP.LOCAL", props={"haslaps": True})  # LAPS collected
    return g


def user(**props):
    def build(g):
        enabled = props.pop("enabled", True)
        priv = props.pop("_priv", False)
        g.add_node(T, "User", "TARGET@CORP.LOCAL", enabled=enabled, props=dict(props))
        if priv:
            g.add_edge(T, sid(512), "MemberOf")
    return build


def computer(**props):
    def build(g):
        enabled = props.pop("enabled", True)
        g.add_node(T, "Computer", "TARGET.CORP.LOCAL", enabled=enabled, props=dict(props))
        g.add_edge(T, sid(513), "MemberOf")
    return build


def edge(src_type, right, target):
    def build(g):
        g.add_node(T, src_type, "TARGET@CORP.LOCAL", enabled=True)
        g.add_edge(T, target, right)
    return build


def edges(src_type, *pairs):
    def build(g):
        g.add_node(T, src_type, "TARGET@CORP.LOCAL", enabled=True)
        for right, target in pairs:
            g.add_edge(T, target, right)
    return build


def session_on(computer_id):
    def build(g):
        g.add_node(T, "User", "TARGET@CORP.LOCAL", enabled=True)
        g.add_edge(T, sid(512), "MemberOf")
        if computer_id != sid(1000):
            g.add_node(computer_id, "Computer", "WS.CORP.LOCAL", props={"haslaps": True})
        g.add_edge(computer_id, T, "HasSession")
    return build


# (case id, rule, builder, expected severity or None for "must not fire on T")
CASES = [
    ("kerb-pos", "ACC-KERBEROAST", user(hasspn=True), "high"),
    ("kerb-priv-pos", "ACC-KERBEROAST-PRIV", user(hasspn=True, _priv=True), "critical"),
    ("kerb-disabled-neg", "ACC-KERBEROAST", user(hasspn=True, enabled=False), None),
    ("kerb-priv-not-in-other", "ACC-KERBEROAST", user(hasspn=True, _priv=True), None),
    ("asrep-pos", "ACC-ASREP", user(dontreqpreauth=True), "high"),
    ("asrep-priv-pos", "ACC-ASREP-PRIV", user(dontreqpreauth=True, _priv=True), "critical"),
    ("asrep-off-neg", "ACC-ASREP", user(dontreqpreauth=False), None),
    ("asrep-string-true", "ACC-ASREP", user(dontreqpreauth="True"), "high"),
    ("pwdnr-pos", "ACC-PWD-NOT-REQUIRED", user(passwordnotreqd=True), "high"),
    ("pwdnr-disabled-neg", "ACC-PWD-NOT-REQUIRED", user(passwordnotreqd=True, enabled=False), None),
    ("desc-pos-1", "ACC-DESC-CREDS", user(description="temp password: Winter2024!"), "high"),
    ("desc-pos-2", "ACC-DESC-CREDS", user(description="pwd=Sup3rS3cret"), "high"),
    ("desc-pos-3", "ACC-DESC-CREDS", user(description="Password is P@ssw0rd1"), "high"),
    ("desc-neg-laps", "ACC-DESC-CREDS", user(description="Password is managed by LAPS"), None),
    ("desc-neg-vault", "ACC-DESC-CREDS", user(description="Password: see the vault"), None),
    ("desc-neg-rotated", "ACC-DESC-CREDS", user(description="pwd is rotated monthly"), None),
    ("desc-neg-na", "ACC-DESC-CREDS", user(description="Password: N/A"), None),
    ("desc-neg-plain", "ACC-DESC-CREDS", user(description="Reset password via SSPR portal"), None),
    ("dormant-pos", "ACC-DORMANT", user(lastlogontimestamp=NOW - 200 * DAY), "low"),
    ("dormant-60d-neg", "ACC-DORMANT", user(lastlogontimestamp=NOW - 60 * DAY), None),
    ("sidhist-da-pos", "ACC-SIDHISTORY-DANGEROUS", user(sidhistory=[sid(512)]), "critical"),
    ("sidhist-builtin-admins-pos", "ACC-SIDHISTORY-DANGEROUS", user(sidhistory=["S-1-5-21-9-9-9-544"]), "critical"),
    ("sidhist-foreign-user-neg", "ACC-SIDHISTORY-DANGEROUS", user(sidhistory=["S-1-5-21-9-9-9-1234"]), None),
    ("sidhist-garbage-type", "ACC-SIDHISTORY-DANGEROUS", user(sidhistory=12345), None),
    ("unconstrained-pos", "DEL-UNCONSTRAINED-COMPUTER", computer(unconstraineddelegation=True, haslaps=True), "critical"),
    ("unconstrained-off-neg", "DEL-UNCONSTRAINED-COMPUTER", computer(unconstraineddelegation=False, haslaps=True), None),
    ("nolaps-pos", "COMP-NO-LAPS", computer(haslaps=False), "medium"),
    ("laps-neg", "COMP-NO-LAPS", computer(haslaps=True), None),
    ("stale-pos", "COMP-STALE", computer(haslaps=True, lastlogontimestamp=NOW - 400 * DAY), "low"),
    ("stale-recent-neg", "COMP-STALE", computer(haslaps=True, lastlogontimestamp=NOW - 10 * DAY), None),
    ("dcsync-pos", "ACL-DCSYNC-NON-TIER0", edges("Group", ("GetChanges", DOM), ("GetChangesAll", DOM)), "critical"),
    ("dcsync-half-neg", "ACL-DCSYNC-NON-TIER0", edges("Group", ("GetChanges", DOM)), None),
    ("control-da-pos", "ACL-CONTROL-TIER0", edge("User", "GenericAll", sid(512)), "critical"),
    ("control-domain-pos", "ACL-CONTROL-TIER0", edge("User", "WriteDacl", DOM), "critical"),
    ("control-plain-group-neg", "ACL-CONTROL-TIER0", edge("User", "GenericAll", sid(513)), None),
    ("session-member-pos", "SESS-TIER0-ON-MEMBER", session_on(sid(3000)), "high"),
    ("session-dc-neg", "SESS-TIER0-ON-MEMBER", session_on(sid(1000)), None),
]


def _rule_hits(g, rule):
    g.derive_dcsync()  # what file ingest and the neo4j fetch both do
    for f in run_audit(g, now=NOW).findings:
        if f.rule_id == rule:
            ids = {str(r.get("object_id", "")).upper() for r in f.rows}
            names = {str(r.get("principal", "")).upper() for r in f.rows}
            return f, (T.upper() in ids or "TARGET@CORP.LOCAL" in names)
    return None, False


@pytest.mark.parametrize("case,rule,builder,severity", CASES, ids=[c[0] for c in CASES])
def test_rule_case(case, rule, builder, severity):
    g = base()
    builder(g)
    finding, hit = _rule_hits(g, rule)
    if severity is None:
        assert not hit, f"{rule} wrongly fired on the near-miss in {case}"
    else:
        assert hit, f"{rule} missed the planted object in {case}"
        assert finding.severity == severity


@pytest.mark.parametrize("seed", [1, 2])
def test_scale_corpus_slice(tmp_path, seed):
    """300-user slice of the benchmark corpus: every planted object found, no decoy flagged."""
    out = tmp_path / "corpus"
    subprocess.run([sys.executable, str(ROOT / "bench" / "scale" / "generate.py"), "--users", "300",
                    "--seed", str(seed), "--now", str(NOW), "--out", str(out)], check=True)
    truth = json.loads((out / "truth.json").read_text(encoding="utf-8"))
    g = load([str(out)])
    by_name = {str(d.get("name", "")).upper(): n for n, d in g.g.nodes(data=True)}
    pred: dict[str, set] = {}
    for f in run_audit(g, now=NOW).findings:
        for r in f.rows:
            oid = r.get("object_id") or by_name.get(str(r.get("principal", "")).upper())
            if oid:
                pred.setdefault(f.rule_id, set()).add(oid.upper())
    for rule, expected in truth["rules"].items():
        exp = {x.upper() for x in expected}
        got = pred.get(rule, set())
        assert exp <= got, f"{rule}: missed {sorted(exp - got)[:5]}"
        assert not (got - exp), f"{rule}: false positives {sorted(got - exp)[:5]}"
