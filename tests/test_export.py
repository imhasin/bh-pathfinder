#!/usr/bin/env python3
"""Tests for the audit export paths: per-finding rows, CSV (formula-injection guard),
JSON, export directory and the self-contained HTML report (escaping)."""

from __future__ import annotations

import csv
import io
import json
import re
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from bh_pathfinder.export import csv_safe, finding_to_json, findings_to_csv, write_exports
from bh_pathfinder.graphmodel import BHGraph
from bh_pathfinder.html_report import render_html
from bh_pathfinder.misconfigs import run_audit

DOM = "S-1-5-21-1-2-3"
NOW = time.time()


def graph_with_old_computers(n: int = 3) -> BHGraph:
    g = BHGraph()
    g.domain_sid = DOM
    g.add_node(DOM, "Domain", "CORP.LOCAL", highvalue=True)
    for i in range(n):
        g.add_node(f"{DOM}-{2000 + i}", "Computer", f"OLD{i}.CORP.LOCAL", enabled=True,
                   props={"operatingsystem": "Windows Server 2003", "haslaps": False,
                          "lastlogontimestamp": NOW - 10 * 86400})
    return g


def test_rows_carry_relevant_columns():
    res = run_audit(graph_with_old_computers(3), now=NOW)
    f = next(x for x in res.findings if x.rule_id.startswith("OS-OBSOLETE-WINDOWSSERVER2003"))
    assert len(f.rows) == len(f.objects) == 3
    assert all(r["operating_system"] == "Windows Server 2003" for r in f.rows)
    assert {"name", "enabled", "domain_controller", "laps", "last_logon", "object_id"} <= set(f.rows[0])
    print("PASS: each affected object has a row with OS and other computer columns")


def test_csv_per_finding_and_formula_guard():
    assert csv_safe("=cmd|' /C calc'!A0").startswith("'=")
    assert csv_safe("+1") == "'+1" and csv_safe("@x") == "'@x" and csv_safe(True) == "true"
    g = graph_with_old_computers(2)
    g.add_node(f"{DOM}-3000", "Computer", "=EVIL.CORP.LOCAL", enabled=True,
               props={"operatingsystem": "Windows Server 2003"})
    res = run_audit(g, now=NOW)
    f = next(x for x in res.findings if x.rule_id.startswith("OS-OBSOLETE-WINDOWSSERVER2003"))
    rows = list(csv.DictReader(io.StringIO(findings_to_csv([f]))))
    assert len(rows) == 3 and rows[0]["rule_id"] == f.rule_id
    assert any(r["name"] == "'=EVIL.CORP.LOCAL" for r in rows), "formula-looking name must be neutralised"
    assert "operating_system" in rows[0]
    print("PASS: CSV has one row per object, columns, and neutralises formula-looking values")


def test_write_exports_and_json():
    res = run_audit(graph_with_old_computers(2), now=NOW)
    with tempfile.TemporaryDirectory() as d:
        files = write_exports(res, d, "csv")
        names = {p.name for p in files}
        assert "all-findings.csv" in names and any(n.endswith("OS-OBSOLETE-WINDOWSSERVER2003.csv") for n in names)
        files_j = write_exports(res, d, "json")
        combined = json.loads((Path(d) / "all-findings.json").read_text())
        assert isinstance(combined, list) and combined[0]["rows"]
    f = res.findings[0]
    assert json.loads(finding_to_json(f))["count"] == len(f.objects)
    print("PASS: export dir writes per-finding + combined files in csv and json")


def test_html_report_is_escaped_and_self_contained():
    g = graph_with_old_computers(1)
    g.add_node(f"{DOM}-3001", "Computer", "</script><img src=x onerror=alert(1)>.CORP.LOCAL", enabled=True,
               props={"operatingsystem": "Windows Server 2003"})
    res = run_audit(g, now=NOW)
    out = render_html(res)
    assert "<img src=x" not in out and "</script><img" not in out
    # exactly one embedded data block + one script block: payload can't terminate its tag early
    assert out.count("</script>") == 2
    payload = re.search(r'<script id="data" type="application/json">(.*?)</script>', out, re.S).group(1)
    data = json.loads(payload)
    assert any("</script>" in r["object"] for f in data["findings"] for r in f["rows"])
    assert "Content-Security-Policy" in out and "http://" not in out.replace("http-equiv", "")
    assert 'data-export="csv"' in out and "Export all (CSV)" in out
    print("PASS: HTML report escapes AD values, embeds safe JSON, has per-finding export buttons")


if __name__ == "__main__":
    test_rows_carry_relevant_columns()
    test_csv_per_finding_and_formula_guard()
    test_write_exports_and_json()
    test_html_report_is_escaped_and_self_contained()
    print("All export tests passed")
