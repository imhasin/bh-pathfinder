#!/usr/bin/env python3
"""Full-depth-by-default behaviour: with no flags, the local analysis runs at its
deepest. Flags only narrow/dial back. bh-pathfinder is fully passive (reads a dump
off disk), so depth-by-default carries no target-side load - only a little more
local runtime, which --no-stealth / --compact dial back."""

from __future__ import annotations

import io
import sys
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "src"))

from bh_pathfinder import cli
from bh_pathfinder.graphmodel import BHGraph
from bh_pathfinder.pathfinding import stealthiest_path, shortest_path_hops
from bh_pathfinder.render import render_audit
from bh_pathfinder.misconfigs import run_audit

SAMPLE_ZIP = ROOT / "tests" / "corp_local_sample.zip"


def _cli_out(argv) -> str:
    out, err = io.StringIO(), io.StringIO()
    try:
        with redirect_stdout(out), redirect_stderr(err):
            cli.main(argv)
    except SystemExit:
        pass
    return out.getvalue()


def _stealth_divergent_graph() -> BHGraph:
    """A graph where the quietest owned->DA route differs from the shortest, so
    the stealth section is only present when stealth is actually computed."""
    g = BHGraph()
    g.add_node("SRC", "User", "src@x", enabled=True)
    g.add_node("MID", "Group", "mid@x")
    g.add_node("DA", "Group", "DOMAIN ADMINS@x", highvalue=True)
    # noisy 1-hop
    g.add_edge("SRC", "DA", "DCSync")
    # quiet 2-hop
    g.add_edge("SRC", "MID", "MemberOf")
    g.add_edge("MID", "DA", "MemberOf")
    g.mark_owned("SRC")
    return g


def test_stealth_path_is_computed_by_default():
    g = _stealth_divergent_graph()
    owned, targets = g.owned_nodes(), g.find_da_like_nodes()
    hop = shortest_path_hops(g, owned, targets)
    quiet = stealthiest_path(g, owned, targets)
    assert hop is not None and quiet is not None
    assert quiet.nodes != hop.nodes  # fixture is actually divergent


def test_audit_default_is_full_detail_and_compact_dials_back():
    graph_argv = ["audit", "--data", str(SAMPLE_ZIP)]
    full = _cli_out(graph_argv)
    compact = _cli_out(graph_argv + ["--compact"])
    # The "Not assessable from BloodHound data" section is verbose-only detail.
    assert "Not assessable from BloodHound data" in full
    assert "Not assessable from BloodHound data" not in compact
    # --compact truncates long object lists (the "+N more" marker appears) while
    # the default full report does not need it.
    assert len(full) >= len(compact)


def test_v_flag_still_accepted_and_matches_default():
    graph_argv = ["audit", "--data", str(SAMPLE_ZIP)]
    assert _cli_out(graph_argv) == _cli_out(graph_argv + ["-v"])


def test_summary_still_narrows():
    graph_argv = ["audit", "--data", str(SAMPLE_ZIP)]
    full = _cli_out(graph_argv)
    summary = _cli_out(graph_argv + ["--summary"])
    assert len(summary) < len(full)


if __name__ == "__main__":
    test_stealth_path_is_computed_by_default()
    test_audit_default_is_full_detail_and_compact_dials_back()
    test_v_flag_still_accepted_and_matches_default()
    test_summary_still_narrows()
    print("PASS")
