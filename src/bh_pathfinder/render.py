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
from .schema import SharedFinding, slugify

_NOOP_PAINTER = Painter(enabled=False)


def _short_name(graph: BHGraph, nid: str) -> str:
    return graph.g.nodes.get(nid, {}).get("name", nid)


def render_flow_line(graph: BHGraph, result: PathResult, painter: Painter | None = None) -> str:
    """A single-line node-and-arrow chain, the same shape BloodHound's own
    graph view reads left-to-right: Node -[edge]-> Node -[edge]-> Node."""
    p = painter or _NOOP_PAINTER
    high_value = set(graph.find_path_targets())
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
    high_value = set(graph.find_path_targets())
    owned = set(graph.owned_nodes())
    start, end = result.nodes[0], result.nodes[-1]

    lines = [title, "=" * len(title), ""]
    lines.append(f"Start:  {p.node(graph.display(start), graph.g.nodes.get(start, {}).get('type', 'Base'), owned=start in owned, target=start in high_value)}")
    lines.append(f"End:    {p.node(graph.display(end), graph.g.nodes.get(end, {}).get('type', 'Base'), owned=end in owned, target=end in high_value)}")
    lines.append(f"Length: {result.length} hop(s)"
                 + (f"  ({result.noisy_hop_count()} noisy)" if result.hops else ""))
    if result.hops:
        lines.append(f"Flow:   {render_flow_line(graph, result, p)}")
    if graph.g.nodes.get(end, {}).get("type") == "Domain":
        last_edge = result.hops[-1].edge_type if result.hops else ""
        lines.append(p.wrap(
            f"Note:   this path ends on the domain object itself via [{last_edge}] - "
            "full domain takeover (DCSync-equivalent: dump every hash incl. krbtgt).",
            "bright_red", bold=True))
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


def render_control_reach(graph: BHGraph, reaches, painter: Painter | None = None,
                         max_show: int = 20) -> str:
    """Render the 'outbound control from owned' view: objects the owned set
    can take over directly, with the control chain and per-hop abuse."""
    p = painter or _NOOP_PAINTER
    if not reaches:
        return ""
    title = "Outbound control from owned objects"
    lines = [title, "=" * len(title), ""]
    lines.append("Objects your owned principals can take over by chaining group membership and "
                 "ACL control, even where the chain does not itself reach Domain Admins (useful "
                 "for ADCS enrol rights, RBCD and lateral pivots):")
    lines.append("")
    for r in reaches[:max_show]:
        tgt = p.node(graph.display(r.target), graph.g.nodes.get(r.target, {}).get("type", "Base"))
        lines.append(f" * {tgt}  ({r.length} hop{'s' if r.length != 1 else ''})")
        lines.append(f"     {render_flow_line(graph, r, p)}")
        for hop in r.hops:
            if hop.edge_type == "MemberOf":
                continue
            info = get_edge_info(hop.edge_type)
            lines.append(f"       [{hop.edge_type}] {info.abuse.format(source=_short_name(graph, hop.src), target=_short_name(graph, hop.dst), edge=hop.edge_type)}")
        lines.append("")
    if len(reaches) > max_show:
        lines.append(f"... and {len(reaches) - max_show} more controllable object(s) (use --json for the full set).")
        lines.append("")
    return "\n".join(lines)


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


# --- shared finding-envelope adapters --------------------------------------
# Convert each command's own result type into the shared schema.SharedFinding
# list used by --json / --report across every subcommand (see schema.py).

def stats_to_shared(graph: BHGraph, stats: dict, da_targets: list[str]) -> list[SharedFinding]:
    out = [SharedFinding(
        target=graph.domain_name() or "graph",
        finding_type="stats.summary",
        severity="info",
        evidence={"nodes": stats.get("nodes", 0), "edges": stats.get("edges", 0),
                  "owned": stats.get("owned", 0), "by_type": stats.get("by_type", {})},
        description="Ingested-graph summary (node/edge counts by type, owned objects).",
    )]
    for t in da_targets:
        out.append(SharedFinding(
            target=graph.display(t),
            finding_type="stats.highvalue-group",
            severity="info",
            evidence={"object_id": t},
            description="Domain/Enterprise-Admins-equivalent group found in this dataset.",
        ))
    return out


def quickwins_to_shared(wins: list[QuickWin]) -> list[SharedFinding]:
    out = []
    for w in wins:
        out.append(SharedFinding(
            target=w.target,
            finding_type=f"quickwin.{slugify(w.title)}",
            severity=w.severity,
            evidence=w.command,
            description=w.detail,
            metadata={"title": w.title},
        ))
    return out


def path_to_shared(graph: BHGraph, result: PathResult, finding_type: str, description: str) -> SharedFinding:
    hops_meta = [{
        "src": graph.display(h.src), "dst": graph.display(h.dst), "edge_type": h.edge_type,
        "noisy": get_edge_info(h.edge_type).noisy, "cost": get_edge_info(h.edge_type).cost,
    } for h in result.hops]
    target = graph.display(result.nodes[-1]) if result.nodes else ""
    return SharedFinding(
        target=target,
        finding_type=finding_type,
        severity="critical",
        evidence={"start": result.start_label, "end": target, "hops": result.length,
                  "noisy_hops": result.noisy_hop_count()},
        description=description,
        recommendation="Break the chain at its weakest or noisiest hop (see metadata.hops) rather "
                       "than only the final edge into the target group.",
        metadata={"mode": result.mode, "hops": hops_meta},
    )


def control_reach_to_shared(graph: BHGraph, reaches) -> list[SharedFinding]:
    out = []
    for r in reaches:
        hops_meta = [{"src": graph.display(h.src), "dst": graph.display(h.dst),
                      "edge_type": h.edge_type} for h in r.hops]
        out.append(SharedFinding(
            target=graph.display(r.target),
            finding_type="path.owned-control-reach",
            severity="high",
            evidence={"start": graph.display(r.start), "end": graph.display(r.target),
                      "hops": r.length},
            description=f"Owned principal {graph.display(r.start)} can take control of "
                        f"{graph.display(r.target)} via a {r.length}-hop ACL chain (does not "
                        "necessarily reach Domain Admins).",
            recommendation="Review and remove the ACL/membership edges that grant this control.",
            metadata={"hops": hops_meta},
        ))
    return out


def shortcut_to_shared(graph: BHGraph, shortcut, main_result: PathResult) -> SharedFinding:
    info = get_edge_info(shortcut.edge_type)
    src_label = graph.display(shortcut.src)
    dst_label = graph.display(shortcut.dst)
    return SharedFinding(
        target=dst_label,
        finding_type="path.bonus-target",
        severity="high",
        evidence={"via": src_label, "edge_type": shortcut.edge_type},
        description=f"{src_label} (already on the main path) also has a direct [{shortcut.edge_type}] "
                    f"edge straight to {dst_label} - a second high-value target reachable for free.",
        recommendation="Remove or restrict this edge in addition to fixing the main path's weakest link.",
        metadata={"noisy": info.noisy, "cost": info.cost},
    )


def audit_findings_to_shared(result) -> list[SharedFinding]:
    out = []
    for f in result.findings:
        slug = slugify(f.rule_id)
        rows = f.rows if f.rows else [{"object": o} for o in f.objects]
        for row in rows:
            target = str(row.get("object", f.title))
            evidence = {k: v for k, v in row.items() if k != "object"}
            out.append(SharedFinding(
                target=target,
                finding_type=f"misconfig.{slug}",
                severity=f.severity,
                evidence=evidence or target,
                description=f.detail,
                recommendation=f.fix,
                metadata={"rule_id": f.rule_id, "category": f.category, "refs": list(f.refs)},
            ))
    return out


# --- Markdown findings report (SysReptor/Obsidian-ready) -------------------

_SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


def _md_escape(value) -> str:
    """Flatten to a single line and neutralise characters that would break
    Markdown structure (headings/fences) or let attacker-controlled AD
    object names inject new structure into the report."""
    if value is None:
        return ""
    text = str(value)
    text = text.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    text = text.replace("`", "'")
    return text.strip()


def _format_evidence(evidence) -> str:
    if evidence is None or evidence == "":
        return "(none)"
    if isinstance(evidence, dict):
        parts = [f"{_md_escape(k)}={_md_escape(v)}" for k, v in evidence.items()]
        return "; ".join(parts) if parts else "(none)"
    if isinstance(evidence, (list, tuple)):
        return "; ".join(_md_escape(v) for v in evidence) or "(none)"
    return _md_escape(evidence)


def _finding_to_markdown(f: dict) -> list[str]:
    target = _md_escape(f.get("target"))
    ftype = _md_escape(f.get("finding_type"))
    out = [f"### {target or '(unnamed target)'} - {ftype}", ""]
    out.append(f"- **Severity:** {_md_escape(f.get('severity'))}")
    out.append(f"- **Target:** {target}")
    out.append(f"- **Evidence:** {_format_evidence(f.get('evidence'))}")
    if f.get("description"):
        out.append(f"- **Description:** {_md_escape(f.get('description'))}")
    if f.get("recommendation"):
        out.append(f"- **Recommendation:** {_md_escape(f.get('recommendation'))}")
    out.append("")
    return out


def render_markdown_report(envelope: dict, title: str) -> str:
    """Render a shared-schema envelope (see schema.build_envelope) as
    Markdown findings grouped by severity - one `###` heading per finding,
    pasteable straight into a SysReptor/Obsidian-style report section."""
    lines = [f"# {_md_escape(title)}", ""]
    lines.append(f"- Tool: {_md_escape(envelope.get('tool'))} {_md_escape(envelope.get('tool_version'))}")
    lines.append(f"- Target: {_md_escape(envelope.get('target'))}")
    lines.append(f"- Generated: {_md_escape(envelope.get('generated_at'))}")
    lines.append("")

    findings = envelope.get("findings") or []
    if not findings:
        lines.append("No findings.")
        return "\n".join(lines) + "\n"

    by_sev: dict[str, list[dict]] = {s: [] for s in _SEVERITY_ORDER}
    other: list[dict] = []
    for f in findings:
        if f.get("severity") in by_sev:
            by_sev[f["severity"]].append(f)
        else:
            other.append(f)

    for sev in _SEVERITY_ORDER:
        fs = by_sev[sev]
        if not fs:
            continue
        lines.append(f"## {sev.capitalize()} ({len(fs)})")
        lines.append("")
        for f in fs:
            lines.extend(_finding_to_markdown(f))
    if other:
        lines.append(f"## Other ({len(other)})")
        lines.append("")
        for f in other:
            lines.extend(_finding_to_markdown(f))
    return "\n".join(lines) + "\n"
