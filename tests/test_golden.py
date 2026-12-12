#!/usr/bin/env python3
"""Golden-file tests: the rendered audit / quick-wins / path output for the bundled
sample collection must not change by accident. Regenerate deliberately with

    UPDATE_GOLDEN=1 python -m pytest tests/test_golden.py
"""

from __future__ import annotations

import json
import os
import sys
from dataclasses import asdict
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from bh_pathfinder.ingest import load
from bh_pathfinder.misconfigs import run_audit
from bh_pathfinder.pathfinding import shortest_path_hops
from bh_pathfinder.quickwins import find_quick_wins
from bh_pathfinder.render import audit_to_json, render_audit, render_path, render_quick_wins

HERE = Path(__file__).parent
GOLDEN = HERE / "golden"
SAMPLE = HERE / "corp_local_sample.zip"
NOW = 1767225600.0  # 2026-01-01T00:00:00Z: ages in the output depend on "now"


def _check(name: str, actual: str) -> None:
    path = GOLDEN / name
    if os.environ.get("UPDATE_GOLDEN") == "1" or not path.exists():
        path.write_text(actual, encoding="utf-8")
        if os.environ.get("UPDATE_GOLDEN") != "1":
            pytest.fail(f"golden file {name} was missing and has been written; re-run")
    assert actual == path.read_text(encoding="utf-8"), f"{name} changed; UPDATE_GOLDEN=1 if intended"


@pytest.fixture(scope="module")
def graph():
    return load([str(SAMPLE)])


def test_audit_text_golden(graph):
    _check("audit.txt", render_audit(run_audit(graph, now=NOW), verbose=True))


def test_audit_json_golden(graph):
    _check("audit.json", json.dumps(audit_to_json(run_audit(graph, now=NOW)), indent=1, sort_keys=True) + "\n")


def test_quickwins_golden(graph):
    wins = find_quick_wins(graph)
    _check("quickwins.txt", render_quick_wins(wins))
    _check("quickwins.json", json.dumps([asdict(w) for w in wins], indent=1, sort_keys=True, default=str) + "\n")


def test_owned_path_golden(graph):
    assert graph.mark_owned("JDOE@CORP.LOCAL")
    res = shortest_path_hops(graph, graph.owned_nodes(), graph.find_da_like_nodes())
    assert res is not None and len(res.hops) == 5
    _check("path_jdoe.txt", render_path(graph, res, "Owned -> Domain Admins"))
