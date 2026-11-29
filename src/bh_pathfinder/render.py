"""
Turn a PathResult / QuickWin list into human-readable sentences.
"""

from __future__ import annotations

from .explain import get_edge_info
from .graphmodel import BHGraph
from .pathfinding import PathResult
from .quickwins import QuickWin


def render_path(graph: BHGraph, result: PathResult, title: str) -> str:
    lines = [title, "=" * len(title), ""]
    lines.append(f"Start:  {graph.display(result.nodes[0])}")
    lines.append(f"End:    {graph.display(result.nodes[-1])}")
    lines.append(f"Length: {result.length} hop(s)"
                 + (f"  ({result.noisy_hop_count()} noisy)" if result.hops else ""))
    lines.append("")
    for i, hop in enumerate(result.hops, start=1):
        src_label = graph.display(hop.src)
        dst_label = graph.display(hop.dst)
        info = get_edge_info(hop.edge_type)
        lines.append(f"Hop {i}: [{hop.edge_type}] {src_label} -> {dst_label}")
        lines.append(f"  {info.sentence.format(source=src_label, target=dst_label, edge=hop.edge_type)}")
        lines.append(f"  How: {info.abuse.format(source=src_label, target=dst_label, edge=hop.edge_type)}")
        if info.noisy:
            lines.append("  Note: this hop is likely to be noticed (lockout/reset/alert-worthy).")
        lines.append("")
    if not result.hops:
        lines.append("(Owned object is already a direct member of the target - no hops needed.)")
        lines.append("")
    return "\n".join(lines)


def render_shortcut(graph: BHGraph, shortcut, main_result: PathResult) -> str:
    if shortcut is None:
        return ""
    info = get_edge_info(shortcut.edge_type)
    src_label = graph.display(shortcut.src)
    dst_label = graph.display(shortcut.dst)
    return (
        f"Bonus target: {src_label} (hop {main_result.nodes.index(shortcut.src)} on the path above) "
        f"ALSO has a direct [{shortcut.edge_type}] edge straight to {dst_label} - a second "
        f"high-value target reachable for free once you're that far along this path.\n"
        f"  {info.sentence.format(source=src_label, target=dst_label, edge=shortcut.edge_type)}\n"
        f"  How: {info.abuse.format(source=src_label, target=dst_label, edge=shortcut.edge_type)}\n"
    )


def render_quick_wins(wins: list[QuickWin]) -> str:
    if not wins:
        return "No quick wins found in this dataset."
    lines = ["Quick wins", "==========", ""]
    for w in wins:
        lines.append(f"[{w.severity.upper()}] {w.title} - {w.target}")
        lines.append(f"  {w.detail}")
        lines.append(f"  Try: {w.command}")
        lines.append("")
    return "\n".join(lines)
