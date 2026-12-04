"""
Optional live-graph backend: read directly from the neo4j instance that
BloodHound (legacy or CE) already loaded your collector data into, instead
of re-parsing the zip/JSON yourself.

This is more reliable whenever it's available: neo4j already has
BloodHound's own derived edges (DCSync, transitive object control,
cross-domain trust edges, ADCS edges in CE) computed and indexed, so you
don't have to reimplement BloodHound's ingestion quirks - you just read
the graph it already built. Falls back to file ingestion when no neo4j
connection is given.

Requires the optional `neo4j` package: pip install bh-pathfinder[neo4j]
"""

from __future__ import annotations

from .graphmodel import BHGraph

# Edge kinds BloodHound CE's schema marks as traversable for attack-path
# purposes (ACL abuse, session/logon, delegation, group membership,
# credential-material edges). Kept in sync with explain.EDGE_INFO.
TRAVERSABLE_EDGE_KINDS = [
    "MemberOf", "AdminTo", "CanRDP", "CanPSRemote", "ExecuteDCOM", "SQLAdmin",
    "HasSession", "Owns", "GenericAll", "GenericWrite", "WriteOwner", "WriteDacl",
    "AllExtendedRights", "ForceChangePassword", "AddMember", "AddSelf",
    "AddAllowedToAct", "AllowedToAct", "AllowedToDelegate", "ReadLAPSPassword",
    "ReadGMSAPassword", "DCSync", "GetChanges", "GetChangesAll", "AddKeyCredentialLink",
    "WriteSPN", "WriteAccountRestrictions", "SyncLAPSPassword", "HasSIDHistory",
    "Contains", "GPLink", "TrustedBy", "SameForestTrust",
]


class Neo4jSourceError(RuntimeError):
    """A neo4j problem the user can act on (driver missing, server unreachable,
    bad URI, wrong credentials). The CLI prints it as one line instead of a
    traceback."""


def _driver_errors(neo4j) -> tuple:
    """The driver's own exception bases, plus the socket/URI errors it lets
    through. Looked up defensively so a stubbed module still works."""
    exc_mod = getattr(neo4j, "exceptions", None)
    found = []
    for name in ("Neo4jError", "DriverError"):
        cls = getattr(exc_mod, name, None)
        if isinstance(cls, type) and issubclass(cls, BaseException):
            found.append(cls)
    return tuple(found) + (ValueError, OSError)


def _short(exc: BaseException) -> str:
    first = (str(exc).strip().splitlines() or [type(exc).__name__])[0]
    return first[:300]


def _require_driver():
    try:
        import neo4j  # noqa: F401
    except ImportError as exc:
        raise Neo4jSourceError(
            "The 'neo4j' package is required for --neo4j mode. "
            "Install it with: pipx inject bh-pathfinder neo4j"
        ) from exc
    return neo4j


def fetch_graph_from_neo4j(uri: str, user: str, password: str, database: str = "neo4j") -> BHGraph:
    """Pull every node and every traversable-kind relationship out of a
    live BloodHound neo4j database into a BHGraph, so the same
    pathfinding/quickwin/explanation code works on both file-ingested and
    live data."""
    neo4j = _require_driver()
    try:
        return _fetch_graph(neo4j, uri, user, password, database)
    except _driver_errors(neo4j) as exc:
        raise Neo4jSourceError(f"could not read from neo4j at {uri}: {_short(exc)}") from exc


def _fetch_graph(neo4j, uri: str, user: str, password: str, database: str) -> BHGraph:
    graph = BHGraph()

    driver = neo4j.GraphDatabase.driver(uri, auth=(user, password))
    try:
        with driver.session(database=database) as session:
            node_result = session.run(
                "MATCH (n) WHERE n.objectid IS NOT NULL "
                "RETURN n.objectid AS oid, labels(n) AS labels, n.name AS name, "
                "n.enabled AS enabled, n.highvalue AS highvalue, n.admincount AS admincount, "
                "n.hasspn AS hasspn, n.dontreqpreauth AS dontreqpreauth, "
                "n.unconstraineddelegation AS unconstraineddelegation, "
                "n.pwdneverexpires AS pwdneverexpires, n.haslaps AS haslaps, "
                "n.isdc AS isdc, properties(n) AS raw"
            )
            for rec in node_result:
                labels = [l for l in (rec["labels"] or []) if l not in ("Base",)]
                node_type = labels[0] if labels else "Base"
                # full raw property map (pwdlastset, sidhistory, description, ...) so the
                # audit command has the same data it gets from file ingestion
                raw = rec.get("raw") if hasattr(rec, "get") else None
                props = dict(raw) if isinstance(raw, dict) else {}
                props.update({
                    "hasspn": rec["hasspn"],
                    "dontreqpreauth": rec["dontreqpreauth"],
                    "unconstraineddelegation": rec["unconstraineddelegation"],
                    "pwdneverexpires": rec["pwdneverexpires"],
                    "haslaps": rec["haslaps"],
                    "isdc": rec["isdc"],
                })
                graph.add_node(
                    rec["oid"], node_type, rec["name"] or rec["oid"],
                    enabled=rec["enabled"],
                    highvalue=bool(rec["highvalue"]),
                    admincount=bool(rec["admincount"]),
                    props={k: v for k, v in props.items() if v is not None},
                )
                if rec["unconstraineddelegation"] and isinstance(rec["oid"], str) and graph.g.has_node(rec["oid"].upper()):
                    graph.g.nodes[rec["oid"].upper()]["unconstrained_delegation"] = True

            kinds_literal = "[" + ", ".join(f"'{k}'" for k in TRAVERSABLE_EDGE_KINDS) + "]"
            edge_result = session.run(
                f"MATCH (a)-[r]->(b) WHERE type(r) IN {kinds_literal} "
                "AND a.objectid IS NOT NULL AND b.objectid IS NOT NULL "
                "RETURN a.objectid AS src, b.objectid AS dst, type(r) AS kind"
            )
            for rec in edge_result:
                graph.add_edge(rec["src"], rec["dst"], rec["kind"])
    finally:
        driver.close()

    graph.derive_dcsync()  # no-op when BloodHound already derived it

    return graph


def persist_owned_in_neo4j(
    uri: str, user: str, password: str, database: str, object_ids: list[str],
) -> int:
    """Write n.owned = true onto the given nodes in the live neo4j database,
    the same property BloodHound's own GUI sets when you click "Mark as
    Owned" on a node - so a foothold you tell bh-pathfinder about also
    shows up as owned back in the BloodHound UI, instead of only mattering
    for this one run. Returns how many nodes were actually matched/updated."""
    if not object_ids:
        return 0
    neo4j = _require_driver()
    try:
        return _persist_owned(neo4j, uri, user, password, database, object_ids)
    except _driver_errors(neo4j) as exc:
        raise Neo4jSourceError(f"could not write owned=true to neo4j at {uri}: {_short(exc)}") from exc


def _persist_owned(neo4j, uri: str, user: str, password: str, database: str,
                   object_ids: list[str]) -> int:
    driver = neo4j.GraphDatabase.driver(uri, auth=(user, password))
    try:
        with driver.session(database=database) as session:
            result = session.run(
                "UNWIND $oids AS oid "
                "MATCH (n {objectid: oid}) "
                "SET n.owned = true "
                "RETURN count(n) AS updated",
                oids=[oid.upper() for oid in object_ids],
            )
            record = result.single()
            return int(record["updated"]) if record else 0
    finally:
        driver.close()
