#!/usr/bin/env python3
"""Tests for the shared finding-envelope schema (schema.py), its per-command
adapters (render.py) and the Markdown report renderer, plus an end-to-end
--json / --report smoke test through the real CLI parser."""

from __future__ import annotations

import json
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from bh_pathfinder import cli, schema
from bh_pathfinder.graphmodel import BHGraph
from bh_pathfinder.misconfigs import run_audit
from bh_pathfinder.pathfinding import PathHop, PathResult, find_shortcut, shortest_path_hops
from bh_pathfinder.quickwins import QuickWin, find_quick_wins
from bh_pathfinder.render import (
    audit_findings_to_shared,
    path_to_shared,
    quickwins_to_shared,
    render_markdown_report,
    shortcut_to_shared,
    stats_to_shared,
)
from bh_pathfinder.schema import SharedFinding, build_envelope, slugify

DOM = "S-1-5-21-1-2-3"
NOW = time.time()

_ENVELOPE_KEYS = {"schema_version", "tool", "tool_version", "target", "generated_at", "findings"}
_FINDING_KEYS = {"target", "finding_type", "severity", "evidence", "timestamp",
                 "description", "recommendation", "metadata"}
SEVERITY_VALUES = {"critical", "high", "medium", "low", "info"}


def _sample_graph() -> BHGraph:
    g = BHGraph()
    g.domain_sid = DOM
    g.add_node(DOM, "Domain", "CORP.LOCAL", highvalue=True)
    g.add_node(f"{DOM}-512", "Group", "DOMAIN ADMINS@CORP.LOCAL", highvalue=True)
    g.add_node(f"{DOM}-516", "Group", "DOMAIN CONTROLLERS@CORP.LOCAL", highvalue=True)
    g.add_node(f"{DOM}-1000", "Computer", "DC01.CORP.LOCAL")
    g.add_edge(f"{DOM}-1000", f"{DOM}-516", "MemberOf")
    g.add_node(f"{DOM}-1100", "User", "JDOE@CORP.LOCAL", enabled=True)
    g.add_edge(f"{DOM}-1100", f"{DOM}-512", "MemberOf")
    g.add_node(f"{DOM}-1101", "User", "SVC@CORP.LOCAL", enabled=True,
               props={"hasspn": True, "serviceprincipalnames": ["MSSQLSvc/db:1433"]})
    return g


# --------------------------------------------------------------------------
# envelope shape
# --------------------------------------------------------------------------

def test_build_envelope_shape_and_types():
    findings = [SharedFinding(target="DC01.CORP.LOCAL", finding_type="stats.summary", severity="info")]
    env = build_envelope("CORP.LOCAL", findings)
    assert set(env) == _ENVELOPE_KEYS
    assert env["schema_version"] == "1.0"
    assert env["tool"] == "bh-pathfinder"
    assert isinstance(env["tool_version"], str) and env["tool_version"]
    assert env["target"] == "CORP.LOCAL"
    # ISO-8601 UTC, e.g. 2026-12-02T05:30:00Z
    assert env["generated_at"].endswith("Z") and "T" in env["generated_at"]
    assert isinstance(env["findings"], list) and len(env["findings"]) == 1
    f = env["findings"][0]
    assert set(f) == _FINDING_KEYS
    assert f["severity"] in SEVERITY_VALUES
    assert f["timestamp"] == env["generated_at"]  # stamped from generated_at when not set
    # round-trips through json.dumps with no surprises
    json.dumps(env)
    print("PASS: envelope has the exact documented top-level/finding keys and types")


def test_finding_timestamp_not_overwritten_when_set():
    f = SharedFinding(target="x", finding_type="t", severity="low", timestamp="2020-01-01T00:00:00Z")
    env = build_envelope("x", [f], generated_at="2026-01-01T00:00:00Z")
    assert env["findings"][0]["timestamp"] == "2020-01-01T00:00:00Z"
    print("PASS: a finding's own timestamp is preserved")


def test_slugify():
    assert slugify("Kerberoastable account (privileged!)") == "kerberoastable-account"
    assert slugify("Broad group holds GenericWrite on a sensitive object") == \
        "broad-group-holds-genericwrite-on-a-sensitive-object"
    assert slugify("") == "finding"
    assert slugify(None) == "finding"
    print("PASS: slugify strips parens and normalises to hyphens")


# --------------------------------------------------------------------------
# per-command adapters
# --------------------------------------------------------------------------

def test_stats_to_shared():
    g = _sample_graph()
    stats = g.stats()
    da = g.find_da_like_nodes()
    findings = stats_to_shared(g, stats, da)
    types = [f.finding_type for f in findings]
    assert "stats.summary" in types
    assert any(f.finding_type == "stats.highvalue-group" for f in findings)
    assert all(f.severity in SEVERITY_VALUES for f in findings)
    summary = next(f for f in findings if f.finding_type == "stats.summary")
    assert summary.evidence["nodes"] == stats["nodes"]
    print("PASS: stats_to_shared carries counts and high-value groups")


def test_quickwins_to_shared():
    g = _sample_graph()
    wins = find_quick_wins(g)
    assert wins, "fixture should trigger at least the Kerberoast quick win"
    shared = quickwins_to_shared(wins)
    assert len(shared) == len(wins)
    for w, s in zip(wins, shared):
        assert s.target == w.target
        assert s.finding_type.startswith("quickwin.")
        assert s.severity == w.severity
        assert s.evidence == w.command
    print("PASS: quickwins_to_shared is a 1:1 mapping with command as evidence")


def test_audit_findings_to_shared_flattens_rows():
    g = _sample_graph()
    result = run_audit(g, now=NOW)
    shared = audit_findings_to_shared(result)
    total_objects = sum(len(f.objects) for f in result.findings)
    assert len(shared) == total_objects
    kerb = next(f for f in shared if f.finding_type == "misconfig.acc-kerberoast")
    assert kerb.target == "SVC@CORP.LOCAL"
    assert kerb.severity == "high"
    assert kerb.recommendation  # carries the fix text
    assert isinstance(kerb.evidence, dict)
    assert kerb.metadata["rule_id"] == "ACC-KERBEROAST"
    print("PASS: audit_findings_to_shared emits one shared finding per affected object")


def test_path_and_shortcut_to_shared():
    g = _sample_graph()
    g.add_node(f"{DOM}-519", "Group", "ENTERPRISE ADMINS@CORP.LOCAL", highvalue=True)
    g.add_edge(f"{DOM}-1100", f"{DOM}-519", "AddMember")  # bonus target off the main path
    targets = g.find_da_like_nodes()
    res = shortest_path_hops(g, [f"{DOM}-1100"], targets)
    assert res is not None
    shared = path_to_shared(g, res, "path.owned-to-da", "test path")
    assert shared.finding_type == "path.owned-to-da"
    assert shared.severity == "critical"
    assert shared.metadata["mode"] == "hops"
    assert isinstance(shared.metadata["hops"], list)

    shortcut = find_shortcut(g, res, targets)
    if shortcut:
        sc = shortcut_to_shared(g, shortcut, res)
        assert sc.finding_type == "path.bonus-target"
        assert sc.severity in SEVERITY_VALUES
    print("PASS: path_to_shared/shortcut_to_shared carry hop metadata and a sane severity")


# --------------------------------------------------------------------------
# markdown report
# --------------------------------------------------------------------------

def test_markdown_report_groups_by_severity_and_has_required_fields():
    findings = [
        SharedFinding(target="A", finding_type="misconfig.a", severity="critical",
                      evidence="e1", description="d1", recommendation="r1"),
        SharedFinding(target="B", finding_type="misconfig.b", severity="low", evidence={"k": "v"}),
    ]
    env = build_envelope("CORP.LOCAL", findings)
    md = render_markdown_report(env, "bh-pathfinder audit - CORP.LOCAL")
    assert md.startswith("# bh-pathfinder audit - CORP.LOCAL")
    assert "## Critical (1)" in md and "## Low (1)" in md
    assert md.index("## Critical") < md.index("## Low")
    assert "### A - misconfig.a" in md
    assert "**Recommendation:** r1" in md
    assert "k=v" in md  # dict evidence flattened to key=value
    print("PASS: markdown report groups by severity with target/evidence/recommendation")


def test_markdown_report_empty_findings_does_not_crash():
    env = build_envelope("CORP.LOCAL", [])
    md = render_markdown_report(env, "empty")
    assert "No findings." in md
    print("PASS: an empty findings list renders a clean 'No findings.' report")


def test_markdown_report_escapes_hostile_object_names():
    """AD object names are attacker-influenced: a crafted name must not be
    able to inject a fake Markdown heading/fence or break the document, and
    unicode must survive without raising."""
    hostile = "\n## FAKE HEADING\n```evil``` `backtick` \r\n ☃ emoji\U0001F600"
    findings = [SharedFinding(target=hostile, finding_type="misconfig.x", severity="high",
                              evidence={"note": hostile}, description=hostile)]
    env = build_envelope("CORP.LOCAL", findings)
    md = render_markdown_report(env, "title")
    heading_lines = [ln for ln in md.split("\n") if ln.startswith("#")]
    # exactly the 3 headings *we* generated: report title, severity group, finding -
    # the embedded "\n## FAKE HEADING\n" in the hostile string must not add a 4th.
    assert len(heading_lines) == 3, f"expected exactly 3 real headings, got: {heading_lines}"
    assert all(ln.startswith(("# ", "## ", "### ")) for ln in heading_lines)
    assert "```" not in md  # backtick fences neutralised
    assert "☃" in md and "\U0001F600" in md  # unicode preserved, no crash
    print("PASS: hostile/unicode object names can't inject Markdown structure and don't crash")


def test_markdown_report_unknown_severity_goes_to_other():
    findings = [SharedFinding(target="X", finding_type="t", severity="weird-value")]
    env = build_envelope("x", findings)
    md = render_markdown_report(env, "t")
    assert "## Other (1)" in md
    print("PASS: a non-standard severity value is still rendered, under 'Other'")


# --------------------------------------------------------------------------
# non-JSON-serialisable evidence/metadata must not crash the CLI's --json
# --------------------------------------------------------------------------

def test_envelope_json_dump_survives_unserialisable_metadata():
    findings = [SharedFinding(target="X", finding_type="t", severity="low",
                              metadata={"weird": {1, 2, 3}})]  # a set isn't JSON-serialisable
    env = build_envelope("x", findings)
    # cli.py dumps with default=str precisely so this can't crash
    out = json.dumps(env, default=str)
    assert "weird" in out
    print("PASS: json.dumps(..., default=str) tolerates non-serialisable metadata values")


# --------------------------------------------------------------------------
# end-to-end through the real CLI parser
# --------------------------------------------------------------------------

SAMPLE_ZIP = Path(__file__).parent / "corp_local_sample.zip"


def _run_cli_json(argv, capsys):
    parser = cli.build_parser()
    args = parser.parse_args(argv)
    cli._resolve_neo4j_password(args)
    args.func(args)
    out = capsys.readouterr().out
    return json.loads(out)


def test_cli_json_envelope_for_every_subcommand(capsys):
    assert SAMPLE_ZIP.exists(), "tests/corp_local_sample.zip fixture is missing"
    for sub in ("stats", "quickwins", "audit"):
        env = _run_cli_json([sub, "--data", str(SAMPLE_ZIP), "--json"], capsys)
        assert set(env) == _ENVELOPE_KEYS
        assert env["findings"], f"{sub} --json should produce at least one finding on the sample data"
        for f in env["findings"]:
            assert set(f) == _FINDING_KEYS
            assert f["severity"] in SEVERITY_VALUES

    env = _run_cli_json(["paths", "--data", str(SAMPLE_ZIP), "--owned", "jdoe", "--json"], capsys)
    assert set(env) == _ENVELOPE_KEYS
    assert any(f["finding_type"].startswith("path.") for f in env["findings"])
    print("PASS: --json produces the shared envelope for stats/quickwins/audit/paths")


def test_cli_report_writes_markdown_file(capsys):
    assert SAMPLE_ZIP.exists()
    with tempfile.TemporaryDirectory() as d:
        out_path = Path(d) / "sub" / "audit.md"
        parser = cli.build_parser()
        args = parser.parse_args(["audit", "--data", str(SAMPLE_ZIP), "--report", str(out_path)])
        cli._resolve_neo4j_password(args)
        args.func(args)
        capsys.readouterr()
        assert out_path.exists()
        text = out_path.read_text(encoding="utf-8")
        assert text.startswith("# bh-pathfinder audit")
        assert "## Critical" in text or "## High" in text
        mode = out_path.stat().st_mode & 0o777
        assert mode == 0o600, f"report file must be 0600, got {oct(mode)}"
    print("PASS: --report writes a private (0600) Markdown file, creating parent dirs")


if __name__ == "__main__":
    test_build_envelope_shape_and_types()
    test_finding_timestamp_not_overwritten_when_set()
    test_slugify()
    test_stats_to_shared()
    test_quickwins_to_shared()
    test_audit_findings_to_shared_flattens_rows()
    test_path_and_shortcut_to_shared()
    test_markdown_report_groups_by_severity_and_has_required_fields()
    test_markdown_report_empty_findings_does_not_crash()
    test_markdown_report_escapes_hostile_object_names()
    test_markdown_report_unknown_severity_goes_to_other()
    test_envelope_json_dump_survives_unserialisable_metadata()
    print("All non-capsys schema tests passed (run under pytest for the CLI end-to-end tests)")
