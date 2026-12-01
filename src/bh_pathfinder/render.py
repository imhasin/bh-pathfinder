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
from .misconfig import MisconfigFinding, SEVERITY_ORDER, risk_score, severity_counts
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


_SEVERITY_DISPLAY_ORDER = ["critical", "high", "medium", "low", "info"]


def render_misconfig_report(findings: list[MisconfigFinding], painter: Painter | None = None) -> str:
    """Grouped-by-severity misconfiguration report, the way PingCastle/
    Tenable/Purple Knight style reports read: a severity summary up top,
    then every finding bucketed under its severity (not its category -
    category is still shown per finding for context)."""
    p = painter or _NOOP_PAINTER
    title = "Active Directory misconfiguration audit"
    lines = [title, "=" * len(title), ""]

    if not findings:
        lines.append("No misconfigurations found by this audit.")
        return "\n".join(lines)

    counts = severity_counts(findings)
    score = risk_score(findings)
    lines.append("Summary by severity:")
    for sev in _SEVERITY_DISPLAY_ORDER:
        n = counts.get(sev, 0)
        if n == 0 and sev == "info":
            continue
        line = f"  {sev.upper():<8} {n}"
        lines.append(p.severity(line, sev) if n else line)
    lines.append(f"  Risk score: {score}  (own simple weighting - critical=10, high=5, "
                  "medium=2, low=1, info=0 per finding; not PingCastle's proprietary 0-100 formula)")
    lines.append("")

    for sev in _SEVERITY_DISPLAY_ORDER:
        sev_findings = [f for f in findings if f.severity == sev]
        if not sev_findings:
            continue
        header = f"----- {sev.upper()} ({len(sev_findings)}) -----"
        lines.append(p.severity(header, sev))
        lines.append("")
        for f in sev_findings:
            finding_header = f"[{f.rule_id}] {f.title} - {f.target}"
            lines.append(p.severity(finding_header, f.severity))
            lines.append(f"  Category: {f.category}")
            lines.append(f"  {f.detail}")
            lines.append(f"  Source: {f.source}")
            if f.remediation:
                lines.append(f"  Fix: {f.remediation}")
            lines.append("")

    return "\n".join(lines)
