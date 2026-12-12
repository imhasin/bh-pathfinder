"""
Shared finding-envelope schema (schema_version "1.0").

This is the same JSON shape used across several of imhasin's offline/recon
tools so their output can be piped or chained together (e.g. `tool-a --json
| jq '.findings[]' | tool-b --from-findings`). It intentionally does not
carry anything bh-pathfinder-specific in the top level: per-check detail
(rule IDs, PingCastle/Tenable references, raw rows for CSV export, ...)
stays inside each finding's `metadata`.

Top level:
    schema_version, tool, tool_version, target, generated_at, findings[]

Each finding:
    target, finding_type, severity, evidence, timestamp, description,
    recommendation, metadata

`severity` is always one of critical|high|medium|low|info (see
misconfigs.SEVERITIES) so a consumer can sort/filter without knowing which
tool produced the document.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from . import __version__

SCHEMA_VERSION = "1.0"
TOOL_NAME = "bh-pathfinder"

_SLUG_RE = re.compile(r"[^a-z0-9]+")


def slugify(text: str) -> str:
    """Lowercase, hyphen-separated slug for a finding_type suffix. Strips
    anything in parentheses (e.g. '(privileged!)') first since that's
    presentation, not identity."""
    text = re.sub(r"\([^)]*\)", "", text or "")
    slug = _SLUG_RE.sub("-", text.strip().lower()).strip("-")
    return slug or "finding"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class SharedFinding:
    target: str
    finding_type: str
    severity: str  # critical | high | medium | low | info
    evidence: Any = ""
    timestamp: str = ""
    description: str = ""
    recommendation: str = ""
    metadata: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "finding_type": self.finding_type,
            "severity": self.severity,
            "evidence": self.evidence,
            "timestamp": self.timestamp,
            "description": self.description,
            "recommendation": self.recommendation,
            "metadata": self.metadata,
        }


def build_envelope(target: str, findings: list[SharedFinding],
                    generated_at: str | None = None) -> dict:
    """Assemble the top-level envelope. Findings without their own
    `timestamp` are stamped with `generated_at`."""
    gen = generated_at or utc_now_iso()
    out_findings = []
    for f in findings:
        d = f.to_dict()
        if not d["timestamp"]:
            d["timestamp"] = gen
        out_findings.append(d)
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "tool_version": __version__,
        "target": target,
        "generated_at": gen,
        "findings": out_findings,
    }
