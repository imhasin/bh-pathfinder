from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from dataclasses import replace
from pathlib import Path

from .colors import Painter, resolve_color_enabled
from .graphmodel import BHGraph
from .ingest import load
from .pathfinding import control_reach_from_owned, find_shortcut, shortest_path_hops, stealthiest_path
from .misconfigs import SEVERITIES, SEVERITY_RANK, run_audit
from .quickwins import find_quick_wins
from .exposure import analyze as analyze_exposure
from .safeio import strip_control, write_private
from . import schema
from .render import (
    audit_findings_to_shared,
    control_reach_to_shared,
    path_to_shared,
    quickwins_to_shared,
    render_audit,
    render_control_reach,
    render_markdown_report,
    render_path,
    render_quick_wins,
    render_shortcut,
    shortcut_to_shared,
    stats_to_shared,
)


MAX_OWNED_FILE_BYTES = 4 * 1024 * 1024


def _load_owned(graph: BHGraph, owned_args: list[str] | None, owned_file: str | None) -> None:
    names: list[str] = []
    if owned_args:
        names.extend(owned_args)
    if owned_file:
        if not os.path.isfile(owned_file):
            print(f"error: --owned-file {strip_control(owned_file)} is not a regular file", file=sys.stderr)
            sys.exit(2)
        with open(owned_file, encoding="utf-8", errors="replace") as fh:
            text = fh.read(MAX_OWNED_FILE_BYTES + 1)
        if len(text) > MAX_OWNED_FILE_BYTES:
            print(f"error: --owned-file is over {MAX_OWNED_FILE_BYTES} bytes; expected one principal per line",
                  file=sys.stderr)
            sys.exit(2)
        names.extend(line.strip() for line in text.splitlines() if line.strip() and not line.startswith("#"))
    for n in names:
        if not graph.mark_owned(n):
            print(f"[!] warning: couldn't find a node matching owned principal '{strip_control(n)}'", file=sys.stderr)


def _maybe_persist_owned(graph: BHGraph, args) -> None:
    if not getattr(args, "persist_owned", False):
        return
    if not args.neo4j_uri:
        print("[!] warning: --persist-owned only applies with --neo4j-uri, ignoring", file=sys.stderr)
        return
    owned = graph.owned_nodes()
    if not owned:
        return
    from .neo4j_source import persist_owned_in_neo4j
    updated = persist_owned_in_neo4j(
        args.neo4j_uri, args.neo4j_user, args.neo4j_password, args.neo4j_database, owned,
    )
    print(f"[+] persisted owned=true on {updated} node(s) in neo4j", file=sys.stderr)


def _build_graph(args) -> BHGraph:
    graph = _load_graph(args)
    graph.extra_tier0_names = list(getattr(args, "tier0_name", None) or [])
    return graph


def _load_graph(args) -> BHGraph:
    if args.neo4j_uri:
        from .neo4j_source import fetch_graph_from_neo4j
        return fetch_graph_from_neo4j(args.neo4j_uri, args.neo4j_user, args.neo4j_password, args.neo4j_database)
    if not args.data:
        print("error: provide at least one --data zip/json/dir, or use --neo4j-uri", file=sys.stderr)
        sys.exit(2)
    try:
        return load(args.data)
    except (ValueError, OSError) as exc:
        print(f"error: {strip_control(str(exc))}", file=sys.stderr)
        sys.exit(2)


def _painter(args) -> Painter:
    return Painter(enabled=resolve_color_enabled(args.color))


def _target_label(args, graph: BHGraph) -> str:
    """Best-effort label for the envelope's top-level `target`: the live
    neo4j URI, else the domain name if the graph carries one, else the
    --data path(s) that were read."""
    if getattr(args, "neo4j_uri", None):
        return args.neo4j_uri
    domain = graph.domain_name()
    if domain:
        return domain
    if getattr(args, "data", None):
        return ",".join(args.data)
    return "unknown"


def _write_report(args, envelope: dict, title: str) -> None:
    path_str = getattr(args, "report", None)
    if not path_str:
        return
    path = Path(path_str)
    path.parent.mkdir(parents=True, exist_ok=True)
    write_private(path, render_markdown_report(envelope, title))
    print(f"[+] wrote Markdown report: {path_str}", file=sys.stderr)


def _maybe_print_json(args, envelope: dict) -> bool:
    """Print the shared-schema envelope if --json was passed. Returns True
    if it did (callers then skip the normal human-readable rendering)."""
    if getattr(args, "json", False):
        print(json.dumps(envelope, indent=2, default=str))
        return True
    return False


def cmd_stats(args) -> None:
    graph = _build_graph(args)
    _load_owned(graph, args.owned, args.owned_file)
    _maybe_persist_owned(graph, args)
    stats = graph.stats()
    da_targets = graph.find_da_like_nodes()

    if args.json or args.report:
        envelope = schema.build_envelope(_target_label(args, graph), stats_to_shared(graph, stats, da_targets))
        _write_report(args, envelope, "bh-pathfinder stats")
        if _maybe_print_json(args, envelope):
            return

    print(f"Nodes: {stats['nodes']}  Edges: {stats['edges']}  Owned: {stats['owned']}")
    for t, c in sorted(stats["by_type"].items()):
        print(f"  {t}: {c}")
    print(f"\nHigh-value (Domain/Enterprise Admins-equivalent) groups found: {len(da_targets)}")
    for t in da_targets:
        print(f"  - {graph.display(t)}")


def _goal(graph: BHGraph, res) -> str:
    # paths can end at a DC (taken over via admin rights, RBCD, delegation, LAPS ...)
    if graph.g.nodes.get(res.nodes[-1], {}).get("type") == "Computer":
        return "Tier 0 (domain controller takeover)"
    return "Domain Admins"


def cmd_paths(args) -> None:
    graph = _build_graph(args)
    _load_owned(graph, args.owned, args.owned_file)
    _maybe_persist_owned(graph, args)
    p = _painter(args)

    targets = graph.find_path_targets()
    if not targets:
        print("No Domain Admins / Enterprise Admins-equivalent group found in this dataset.", file=sys.stderr)
        sys.exit(1)

    all_nodes = [n for n in graph.g.nodes if n not in targets]
    owned = graph.owned_nodes()

    outputs = []
    shared_findings = []

    if not args.owned_only:
        res = shortest_path_hops(graph, all_nodes, targets)
        if res:
            outputs.append(render_path(graph, res, f"Shortest path to {_goal(graph, res)} (from any starting point)", p))
            shared_findings.append(path_to_shared(graph, res, "path.any-to-da",
                                                  "Shortest path to Domain Admins from any starting point."))
            shortcut = find_shortcut(graph, res, targets)
            if shortcut:
                outputs.append(render_shortcut(graph, shortcut, res, p))
                shared_findings.append(shortcut_to_shared(graph, shortcut, res))
        else:
            outputs.append("No path to Domain Admins found from any node in this dataset.")

    if owned:
        res = shortest_path_hops(graph, owned, targets)
        if res:
            outputs.append(render_path(graph, res, f"Shortest path to {_goal(graph, res)} FROM OWNED OBJECTS", p))
            shared_findings.append(path_to_shared(graph, res, "path.owned-to-da",
                                                  "Shortest path to Domain Admins from currently-owned objects."))
            shortcut = find_shortcut(graph, res, targets)
            if shortcut:
                outputs.append(render_shortcut(graph, shortcut, res, p))
                shared_findings.append(shortcut_to_shared(graph, shortcut, res))
            if not args.no_stealth:
                stealth_res = stealthiest_path(graph, owned, targets)
                if stealth_res and stealth_res.nodes != res.nodes:
                    outputs.append(render_path(
                        graph, stealth_res,
                        f"Quietest (risk-weighted) path to {_goal(graph, stealth_res)} from owned objects", p,
                    ))
                    shared_findings.append(path_to_shared(
                        graph, stealth_res, "path.owned-to-da-stealth",
                        "Quietest (risk-weighted) path to Domain Admins from owned objects.",
                    ))
            da_path_nodes = set(res.nodes)
        else:
            outputs.append("No path to Domain Admins found from any currently-owned object. "
                           "The foothold may still pivot via host-side loot (cached creds, "
                           "registry/SYSVOL, saved passwords) or ADCS, which BloodHound does not collect.")
            da_path_nodes = set()

        # "Outbound control from owned": control chains that need not reach DA.
        reaches = control_reach_from_owned(graph, owned, exclude=da_path_nodes | set(targets))
        if reaches:
            outputs.append(render_control_reach(graph, reaches, p))
            shared_findings.extend(control_reach_to_shared(graph, reaches))
        elif not da_path_nodes:
            outputs.append("No BloodHound-visible outbound control edges from the owned object(s) either - "
                           "the next hop almost certainly needs host-side loot or credential reuse.")
    elif not args.owned_only:
        outputs.append("\n(No owned objects marked - pass --owned <name> or --owned-file to also "
                        "compute a path from your compromised foothold(s).)")

    if args.json or args.report:
        envelope = schema.build_envelope(_target_label(args, graph), shared_findings)
        _write_report(args, envelope, "bh-pathfinder paths")
        if _maybe_print_json(args, envelope):
            return

    print(("\n" + "-" * 70 + "\n").join(outputs))


def cmd_quickwins(args) -> None:
    graph = _build_graph(args)
    _load_owned(graph, args.owned, args.owned_file)
    _maybe_persist_owned(graph, args)
    wins = find_quick_wins(graph)

    if args.json or args.report:
        envelope = schema.build_envelope(_target_label(args, graph), quickwins_to_shared(wins))
        _write_report(args, envelope, "bh-pathfinder quickwins")
        if _maybe_print_json(args, envelope):
            return

    print(render_quick_wins(wins, _painter(args)))


def _choke_src(graph: BHGraph, c) -> str:
    # a DC reached by RDP/WinRM/DCOM/SQL logon only: the route is a session on it
    return graph.display(c.src) + (" (logon access)" if c.via_logon else "")


def cmd_exposure(args) -> None:
    graph = _build_graph(args)
    rep = analyze_exposure(graph, top=args.top)
    if args.json or args.report:
        sev = "critical" if rep.exposure_pct >= 96 else "high" if rep.exposure_pct >= 81 else \
              "medium" if rep.exposure_pct >= 41 else "low"
        findings = [schema.SharedFinding(
            target=_target_label(args, graph), finding_type="exposure.tier0", severity=sev,
            evidence={"exposed": len(rep.exposed), "population": rep.population, "exposure_pct": rep.exposure_pct},
            description="Share of enabled, non-Tier-0 users and computers with an attack path into Tier 0.",
            metadata={"exposed_principals": [graph.display(n) for n in rep.exposed]},
        )]
        for c in rep.choke_points:
            findings.append(schema.SharedFinding(
                target=f"{_choke_src(graph, c)} -[{c.edge_type}]-> {graph.display(c.dst)}",
                finding_type="exposure.choke-point", severity="high" if c.principals_behind else "medium",
                evidence={"principals_behind": c.principals_behind},
                description="Edge into Tier 0; removing it can cut up to this many principals' paths.",
                metadata={"src": graph.display(c.src), "dst": graph.display(c.dst), "edge_type": c.edge_type,
                          "src_reached_by_logon_only": c.via_logon},
            ))
        envelope = schema.build_envelope(_target_label(args, graph), findings)
        _write_report(args, envelope, "bh-pathfinder exposure")
        if _maybe_print_json(args, envelope):
            return
    print(f"Tier 0 exposure: {len(rep.exposed)} of {rep.population} enabled non-Tier-0 users/computers "
          f"({rep.exposure_pct}%) have an attack path into Tier 0 ({len(rep.tier0)} Tier 0 objects).")
    if rep.choke_points:
        print("\nTop choke points (edges into Tier 0, by principals that can reach their source):")
        for c in rep.choke_points:
            print(f"  {c.principals_behind:>5}  {_choke_src(graph, c)} -[{c.edge_type}]-> {graph.display(c.dst)}")


def cmd_audit(args) -> None:
    graph = _build_graph(args)
    result = run_audit(graph)
    if args.html or args.export_dir:
        cutoff = SEVERITY_RANK[args.min_severity]
        shown = replace(result, findings=[f for f in result.findings if SEVERITY_RANK.get(f.severity, 9) <= cutoff])
        if args.html:
            from .html_report import render_html
            html_path = Path(args.html)
            html_path.parent.mkdir(parents=True, exist_ok=True)
            write_private(html_path, render_html(shown))
            print(f"[+] wrote HTML report: {args.html}", file=sys.stderr)
        if args.export_dir:
            from .export import write_exports
            files = write_exports(shown, args.export_dir, args.export_format)
            print(f"[+] wrote {len(files)} {args.export_format} file(s) to {args.export_dir}", file=sys.stderr)

    if args.json or args.report:
        envelope = schema.build_envelope(_target_label(args, graph), audit_findings_to_shared(result))
        _write_report(args, envelope, f"bh-pathfinder audit - {result.domain}")
        if _maybe_print_json(args, envelope):
            return

    verbose = args.verbose or not args.compact
    print(render_audit(result, _painter(args), verbose=verbose, summary_only=args.summary,
                       min_severity=args.min_severity))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bh-pathfinder",
        description="BloodHound quick-win hunter and Domain Admins path finder "
                    "for bloodhound-python / SharpHound(CE) / nxc bloodhound output. "
                    "Fully passive / zero wire-noise against the target AD environment: it only "
                    "ever reads an already-collected dump off disk, or queries a neo4j instance "
                    "(--neo4j-uri) - it never talks to a domain controller or any other target-side "
                    "host itself, so it's safe to run anytime during an engagement.",
    )
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--tier0-name", action="append", default=[], metavar="SUBSTR",
                        help="treat groups whose name contains SUBSTR as Tier 0 path targets (repeatable); "
                        "well-known Tier 0 is always matched by SID")
    common.add_argument("--data", action="append", metavar="PATH",
                         help="BloodHound collector .zip, a single .json, or a directory of .json "
                              "files. Repeatable to merge multiple collection runs.")
    common.add_argument("--neo4j-uri", help="Read live from neo4j instead of files, e.g. bolt://127.0.0.1:7687")
    common.add_argument("--neo4j-user", default="neo4j",
                        help="neo4j username (default: neo4j).")
    common.add_argument("--neo4j-password", default=None,
                        help="neo4j password. Prefer the NEO4J_PASSWORD env var or the interactive "
                             "prompt: a password on the command line is visible to other local users "
                             "via ps/proc and lands in shell history.")
    common.add_argument("--neo4j-database", default="neo4j",
                        help="neo4j database name (default: neo4j).")
    common.add_argument("--owned", action="append", metavar="NAME",
                         help="Mark a principal as owned/compromised (name or SID). Repeatable.")
    common.add_argument("--owned-file", metavar="FILE",
                         help="File with one owned principal name/SID per line.")
    common.add_argument("--persist-owned", action="store_true",
                         help="With --neo4j-uri: also write owned=true onto the matched nodes in "
                              "the live database (the same property BloodHound's GUI sets via "
                              "'Mark as Owned'), not just use them for this run.")
    common.add_argument("--color", choices=["auto", "always", "never"], default="auto",
                         help="Colour output by severity/edge-cost (green=free/passive, cyan=quiet, "
                              "yellow=active ACL/DCSync abuse, red=loud/high-impact). "
                              "'auto' (default) colours only when stdout is a terminal; respects NO_COLOR.")
    common.add_argument("--json", action="store_true",
                         help="Machine-readable output (stdout): the shared bh-pathfinder finding-envelope "
                              "schema (schema_version/tool/target/generated_at/findings[]), the same shape "
                              "used by imhasin's other recon tools so output can be piped between them.")
    common.add_argument("--report", metavar="FILE",
                         help="Write a Markdown findings report to FILE (one heading per finding, grouped "
                              "by severity: target/severity/evidence/recommendation) - pasteable into a "
                              "SysReptor/Obsidian-style report section. Built from the same --json schema.")

    sub = parser.add_subparsers(dest="command", required=True)

    p_stats = sub.add_parser("stats", parents=[common], help="Summarise the ingested graph.")
    p_stats.set_defaults(func=cmd_stats)

    p_paths = sub.add_parser("paths", parents=[common],
                              help="Find shortest path(s) to Domain Admins.")
    p_paths.add_argument("--owned-only", action="store_true",
                          help="Only compute the path from owned objects, skip the any-source path.")
    p_paths.add_argument("--no-stealth", action="store_true",
                          help="Skip the risk-weighted quietest path (owned-objects only). By default "
                               "both the shortest and the quietest owned-to-DA routes are computed.")
    p_paths.add_argument("--stealth", action="store_true", dest="stealth",
                          help=argparse.SUPPRESS)  # deprecated no-op: stealth is on by default now
    p_paths.set_defaults(func=cmd_paths)

    p_qw = sub.add_parser("quickwins", parents=[common],
                           help="Hunt for quick-win misconfigurations (Kerberoast/ASREPRoast/DCSync/etc).")
    p_qw.set_defaults(func=cmd_quickwins)

    p_exp = sub.add_parser("exposure", parents=[common],
                            help="Tier 0 exposure %% and the choke-point edges into Tier 0.")
    p_exp.add_argument("--top", type=int, default=10, help="choke points to list (default 10)")
    p_exp.set_defaults(func=cmd_exposure)

    p_audit = sub.add_parser("audit", parents=[common],
                             help="Audit for AD misconfigurations (PingCastle-style checks) from the "
                                  "collected data, grouped by severity with a summary.")
    p_audit.add_argument("-v", "--verbose", action="store_true",
                         help="Force the full report (every affected object, references, skipped "
                              "checks and what BloodHound can't assess). On by default; kept so "
                              "existing invocations still work and to override --compact.")
    p_audit.add_argument("--compact", action="store_true",
                         help="Dial the audit back: truncate each finding to the first few affected "
                              "objects and drop the references / skipped-checks / out-of-scope sections. "
                              "By default the full detail is shown.")
    p_audit.add_argument("--summary", action="store_true",
                         help="Only the severity counts and one line per finding.")
    p_audit.add_argument("--min-severity", choices=SEVERITIES, default="info",
                         help="Hide findings below this severity (default: info).")
    p_audit.add_argument("--html", metavar="FILE",
                         help="Also write a self-contained HTML report (severity tiles, filterable findings, "
                              "per-finding CSV/JSON export buttons).")
    p_audit.add_argument("--export-dir", metavar="DIR",
                         help="Also write one file per finding (affected objects + relevant columns) "
                              "plus all-findings, into DIR.")
    p_audit.add_argument("--export-format", choices=("csv", "json"), default="csv",
                         help="Format for --export-dir (default: csv).")
    p_audit.set_defaults(func=cmd_audit)

    return parser


def _resolve_neo4j_password(args) -> None:
    if not getattr(args, "neo4j_uri", None) or args.neo4j_password is not None:
        return
    env_pw = os.environ.get("NEO4J_PASSWORD")
    if env_pw is not None:
        args.neo4j_password = env_pw
    elif sys.stdin.isatty():
        args.neo4j_password = getpass.getpass(f"neo4j password for {args.neo4j_user}: ")
    else:
        args.neo4j_password = ""


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    _resolve_neo4j_password(args)
    from .neo4j_source import Neo4jSourceError
    try:
        args.func(args)
    except Neo4jSourceError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
