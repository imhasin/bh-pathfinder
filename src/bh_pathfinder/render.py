"""
Turn a PathResult / QuickWin list into human-readable sentences, with
optional ANSI colour keyed to compromise severity (see colors.py) and a
BloodHound-GUI-style arrow chain summarising the whole path at a glance
before the per-hop breakdown.
"""

from __future__ import annotations

from .colors import Painter
from .explain import get_edge_info
from .graphmodel import BHGraph
from .pathfinding import PathResult
from .quickwins import QuickWin

_NOOP_PAINTER = Painter(enabled=False)


def _short_name(graph: BHGraph, nid: str) -> str:
    return graph.g.nodes.get(nid, {}).get("name", nid)


def render_flow_line(graph: BHGraph, result: PathResult, painter: Painter | None = None) -> str:
    """A single-line node-and-arrow chain, the same shape BloodHound's own
    graph view reads left-to-right: Node -[edge]-> Node -[edge]-> Node."""
    p = painter or _NOOP_PAINTER
    high_value = set(graph.find_da_like_nodes())
    owned = set(graph.owned_nodes())

    def colored_node(nid: str) -> str:
        data = graph.g.nodes.get(nid, {})
        return p.node(_short_name(graph, nid), data.get("type", "Base"),
                      owned=nid in owned, target=nid in high_value)

    pieces = [colored_node(result.nodes[0])]
    for hop in result.hops:
        cost = get_edge_info(hop.edge_type).cost
        pieces.append(f" {p.edge(f'-[{hop.edge_type}]->', cost)} ")
        pieces.append(colored_node(hop.dst))
    return "".join(pieces)


def render_path(graph: BHGraph, result: PathResult, title: str, painter: Painter | None = None) -> str:
    p = painter or _NOOP_PAINTER
    high_value = set(graph.find_da_like_nodes())
    owned = set(graph.owned_nodes())
    start, end = result.nodes[0], result.nodes[-1]

    lines = [title, "=" * len(title), ""]
    lines.append(f"Start:  {p.node(graph.display(start), graph.g.nodes.get(start, {}).get('type', 'Base'), owned=start in owned, target=start in high_value)}")
    lines.append(f"End:    {p.node(graph.display(end), graph.g.nodes.get(end, {}).get('type', 'Base'), owned=end in owned, target=end in high_value)}")
    lines.append(f"Length: {result.length} hop(s)"
                 + (f"  ({result.noisy_hop_count()} noisy)" if result.hops else ""))
    if result.hops:
        lines.append(f"Flow:   {render_flow_line(graph, result, p)}")
    lines.append("")
    for i, hop in enumerate(result.hops, start=1):
        src_label = graph.display(hop.src)
        dst_label = graph.display(hop.dst)
        info = get_edge_info(hop.edge_type)
        hop_header = f"Hop {i}: [{hop.edge_type}] {src_label} -> {dst_label}"
        lines.append(p.edge(hop_header, info.cost))
        lines.append(f"  {info.sentence.format(source=src_label, target=dst_label, edge=hop.edge_type)}")
        lines.append(f"  How: {info.abuse.format(source=src_label, target=dst_label, edge=hop.edge_type)}")
        if info.noisy:
            lines.append(p.wrap("  Note: this hop is likely to be noticed (lockout/reset/alert-worthy).",
                                 "bright_red", bold=True))
        lines.append("")
    if not result.hops:
        lines.append("(Owned object is already a direct member of the target - no hops needed.)")
        lines.append("")
    return "\n".join(lines)


def render_shortcut(graph: BHGraph, shortcut, main_result: PathResult, painter: Painter | None = None) -> str:
    if shortcut is None:
        return ""
    p = painter or _NOOP_PAINTER
    info = get_edge_info(shortcut.edge_type)
    src_label = graph.display(shortcut.src)
    dst_label = graph.display(shortcut.dst)
    header = (
        f"Bonus target: {src_label} (hop {main_result.nodes.index(shortcut.src)} on the path above) "
        f"ALSO has a direct [{shortcut.edge_type}] edge straight to {dst_label} - a second "
        f"high-value target reachable for free once you're that far along this path."
    )
    return (
        f"{p.wrap(header, 'bright_red', bold=True)}\n"
        f"  {info.sentence.format(source=src_label, target=dst_label, edge=shortcut.edge_type)}\n"
        f"  How: {info.abuse.format(source=src_label, target=dst_label, edge=shortcut.edge_type)}\n"
    )


def render_quick_wins(wins: list[QuickWin], painter: Painter | None = None) -> str:
    p = painter or _NOOP_PAINTER
    if not wins:
        return "No quick wins found in this dataset."
    lines = ["Quick wins", "==========", ""]
    for w in wins:
        header = f"[{w.severity.upper()}] {w.title} - {w.target}"
        lines.append(p.severity(header, w.severity))
        lines.append(f"  {w.detail}")
        lines.append(f"  Try: {w.command}")
        lines.append("")
    return "\n".join(lines)


# --- misconfiguration audit ------------------------------------------------

MAX_OBJECTS_COMPACT = 5


def render_audit(result, painter: Painter | None = None, *, verbose: bool = False,
                 summary_only: bool = False, min_severity: str = "info") -> str:
    from .misconfigs import OUT_OF_SCOPE, SEVERITIES, SEVERITY_RANK

    p = painter or _NOOP_PAINTER
    cutoff = SEVERITY_RANK.get(min_severity, len(SEVERITIES) - 1)
    findings = [f for f in result.findings if SEVERITY_RANK.get(f.severity, 9) <= cutoff]
    by_sev = {s: [f for f in findings if f.severity == s] for s in SEVERITIES}

    title = f"AD misconfiguration audit - {result.domain}"
    lines = [title, "=" * len(title), ""]
    counts = ", ".join(f"{n} {t.lower()}{'s' if n != 1 else ''}" for t, n in sorted(result.counts.items()))
    if counts:
        lines += [p.wrap(f"Data: {counts}", "grey"), ""]

    lines.append("Summary by severity")
    for s in SEVERITIES:
        if SEVERITY_RANK[s] > cutoff:
            continue
        fs = by_sev[s]
        n_obj = sum(len(f.objects) for f in fs)
        label = p.severity(f"{s.upper():<8}", s)
        lines.append(f"  {label} {len(fs):>3} finding(s)  {n_obj:>4} object(s)  {'#' * min(len(fs), 40)}")
    lines.append("")

    if not findings:
        lines.append("No misconfigurations found by the checks this data can support.")
    for s in SEVERITIES:
        fs = by_sev.get(s) or []
        if not fs:
            continue
        lines.append(p.severity(f"== {s.upper()} ({len(fs)}) ==", s))
        for f in fs:
            lines.append(p.severity(f"[{s.upper()}] {f.title} - {len(f.objects)} affected", s)
                         + p.wrap(f"  {f.rule_id}", "grey"))
            if summary_only:
                continue
            lines.append(f"  {f.detail}")
            shown = f.objects if verbose else f.objects[:MAX_OBJECTS_COMPACT]
            lines.extend(f"    - {o}" for o in shown)
            if len(shown) < len(f.objects):
                lines.append(f"    ... +{len(f.objects) - len(shown)} more (use -v to list all)")
            lines.append(f"  Fix: {f.fix}")
            if verbose and f.refs:
                lines.append(f"  Refs: {'; '.join(f.refs)}")
            lines.append("")
        if summary_only:
            lines.append("")

    if verbose:
        if result.skipped:
            lines.append("Skipped (data not present in this collection)")
            lines.extend(f"  - {what}: {why}" for what, why in result.skipped)
            lines.append("")
        lines.append("Not assessable from BloodHound data")
        lines.extend(f"  - {what}: {why}" for what, why in OUT_OF_SCOPE)
        lines.append("")
    return "\n".join(lines)


def audit_to_json(result) -> dict:
    from dataclasses import asdict
    from .misconfigs import SEVERITIES
    return {
        "domain": result.domain,
        "summary": {s: sum(1 for f in result.findings if f.severity == s) for s in SEVERITIES},
        "findings": [asdict(f) for f in result.findings],
        "skipped": [{"check": a, "reason": b} for a, b in result.skipped],
    }
