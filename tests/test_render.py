#!/usr/bin/env python3
"""Unit tests for render.py's flow line and colour handling."""

from __future__ import annotations

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from bh_pathfinder.colors import Painter, resolve_color_enabled
from bh_pathfinder.graphmodel import BHGraph
from bh_pathfinder.pathfinding import shortest_path_hops
from bh_pathfinder.render import render_flow_line, render_path, render_quick_wins
from bh_pathfinder.quickwins import QuickWin

ANSI_RE = re.compile(r"\033\[[0-9;]*m")


def _sample_graph() -> BHGraph:
    g = BHGraph()
    g.add_node("SRC", "User", "jdoe@x")
    g.add_node("MID", "Group", "helpdesk@x")
    g.add_node("DA", "Group", "DOMAIN ADMINS@x", highvalue=True)
    g.add_edge("SRC", "MID", "MemberOf")
    g.add_edge("MID", "DA", "GenericAll")
    g.mark_owned("jdoe")
    return g


def test_no_color_by_default():
    g = _sample_graph()
    res = shortest_path_hops(g, g.owned_nodes(), g.find_da_like_nodes())
    out = render_path(g, res, "Test path")  # no painter passed
    assert "\033[" not in out, "expected no ANSI codes when no painter is given"
    print("PASS: no painter -> plain text, no ANSI codes")


def test_color_enabled_produces_ansi_and_strips_clean():
    g = _sample_graph()
    res = shortest_path_hops(g, g.owned_nodes(), g.find_da_like_nodes())
    painter = Painter(enabled=True)
    out = render_path(g, res, "Test path", painter)
    assert "\033[" in out, "expected ANSI codes with colour enabled"
    stripped = ANSI_RE.sub("", out)
    assert "\033[" not in stripped
    # the underlying text content must be identical whether or not colour
    # is applied - colour should never change the words themselves.
    plain = render_path(g, res, "Test path")
    assert stripped == plain, "colour codes changed the text content"
    print("PASS: colour wraps text without altering it")


def test_flow_line_shows_full_chain():
    g = _sample_graph()
    res = shortest_path_hops(g, g.owned_nodes(), g.find_da_like_nodes())
    flow = render_flow_line(g, res)
    assert flow == "jdoe@x -[MemberOf]-> helpdesk@x -[GenericAll]-> DOMAIN ADMINS@x", flow
    print(f"PASS: flow line reads like a BloodHound chain: {flow}")


def test_quickwins_severity_coloring():
    wins = [
        QuickWin(title="t", severity="critical", target="x", detail="d", command="c"),
        QuickWin(title="t2", severity="medium", target="y", detail="d2", command="c2"),
    ]
    painter = Painter(enabled=True)
    out = render_quick_wins(wins, painter)
    assert "\033[1m\033[91m" in out, "expected bold bright-red for critical severity"
    assert "[MEDIUM]" in ANSI_RE.sub("", out)
    print("PASS: quick-win severities get distinct colour treatment")


def test_resolve_color_enabled_respects_no_color_env(monkeypatch=None):
    import os
    old = os.environ.get("NO_COLOR")
    os.environ["NO_COLOR"] = "1"
    try:
        assert resolve_color_enabled("auto") is False
        assert resolve_color_enabled("always") is True  # explicit override still wins
    finally:
        if old is None:
            os.environ.pop("NO_COLOR", None)
        else:
            os.environ["NO_COLOR"] = old
    print("PASS: NO_COLOR env var respected by 'auto', overridden by 'always'")


if __name__ == "__main__":
    test_no_color_by_default()
    test_color_enabled_produces_ansi_and_strips_clean()
    test_flow_line_shows_full_chain()
    test_quickwins_severity_coloring()
    test_resolve_color_enabled_respects_no_color_env()
    print("\nAll render unit tests passed.")
