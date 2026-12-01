"""
Export audit findings: one CSV (or JSON) per finding with the affected
objects and their relevant columns, plus a combined file. Mirrors what the
HTML report's per-finding export buttons produce.

Cells that start with a spreadsheet formula character (= + - @ tab CR) are
prefixed with a single quote: object names and attributes come straight out
of AD, so an attacker-controlled name must not turn into a formula when the
file is opened in Excel/LibreOffice.
"""

from __future__ import annotations

import csv
import io
import json
import re
from pathlib import Path

LEAD_COLUMNS = ("rule_id", "severity", "category", "title")
_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def csv_safe(value) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    text = str(value)
    if text.startswith(_FORMULA_START):
        return "'" + text
    return text


def _columns(rows: list[dict], lead: tuple[str, ...] = ()) -> list[str]:
    cols: list[str] = list(lead)
    for r in rows:
        for k in r:
            if k not in cols:
                cols.append(k)
    # object_id is useful but noisy: keep it last
    if "object_id" in cols:
        cols.remove("object_id")
        cols.append("object_id")
    return cols


def _flat_rows(findings) -> list[dict]:
    out = []
    for f in findings:
        for r in f.rows or [{"object": o} for o in f.objects]:
            out.append({"rule_id": f.rule_id, "severity": f.severity, "category": f.category,
                        "title": f.title, **r})
    return out


def findings_to_csv(findings, include_meta: bool = True) -> str:
    """CSV text for one or more findings (include_meta adds rule_id/severity/... columns)."""
    rows = _flat_rows(findings)
    cols = _columns(rows, LEAD_COLUMNS if include_meta else ())
    if not include_meta:
        cols = [c for c in cols if c not in LEAD_COLUMNS]
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(cols)
    for r in rows:
        w.writerow([csv_safe(r.get(c, "")) for c in cols])
    return buf.getvalue()


def finding_to_json(finding) -> str:
    return json.dumps({
        "rule_id": finding.rule_id, "severity": finding.severity, "category": finding.category,
        "title": finding.title, "detail": finding.detail, "fix": finding.fix, "refs": finding.refs,
        "count": len(finding.objects), "rows": finding.rows,
    }, indent=2, default=str)


def _slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", text).strip("_") or "finding"


def write_exports(result, out_dir: str, fmt: str = "csv", min_rank: int | None = None) -> list[Path]:
    """Write one file per finding plus a combined all-findings file into out_dir."""
    from .misconfigs import SEVERITY_RANK

    d = Path(out_dir)
    d.mkdir(parents=True, exist_ok=True)
    findings = [f for f in result.findings
                if min_rank is None or SEVERITY_RANK.get(f.severity, 9) <= min_rank]
    written: list[Path] = []
    for f in findings:
        path = d / f"{SEVERITY_RANK.get(f.severity, 9)}-{f.severity}_{_slug(f.rule_id)}.{fmt}"
        path.write_text(findings_to_csv([f]) if fmt == "csv" else finding_to_json(f), encoding="utf-8")
        written.append(path)
    combined = d / f"all-findings.{fmt}"
    if fmt == "csv":
        combined.write_text(findings_to_csv(findings), encoding="utf-8")
    else:
        combined.write_text(json.dumps([json.loads(finding_to_json(f)) for f in findings], indent=2),
                            encoding="utf-8")
    written.append(combined)
    return written
