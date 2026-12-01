"""Load a file-ingested BHGraph into a live neo4j in the BloodHound CE schema,
so neo4j_source.fetch_graph_from_neo4j can be tested against a real server
(not a mock). Nodes get their type label + Base, an objectid, and the
boolean property flags the fetch query reads; edges get their kind as the
relationship type. This mirrors what BloodHound CE's own ingestion writes,
including derived edges (DCSync, etc.) that the file ingester already
materialised into the BHGraph.

DESTRUCTIVE: this wipes the target database (``MATCH (n) DETACH DELETE n``)
before loading. The test defaults (neo4j / bloodhoundpass on bolt://127.0.0.1:7687)
are exactly a default BloodHound CE install, so this must NEVER be pointed at a
database holding real engagement data. The wipe is therefore gated on an explicit
``BH_NEO4J_ALLOW_WIPE=1`` environment variable; the live tests skip themselves
unless it is set, and calling this function without it raises."""

from __future__ import annotations

import os

_FLAG_PROPS = ("hasspn", "dontreqpreauth", "unconstraineddelegation",
               "pwdneverexpires", "haslaps", "isdc")


def wipe_allowed() -> bool:
    return os.environ.get("BH_NEO4J_ALLOW_WIPE") == "1"


def _esc_label(s: str) -> str:
    # label / relationship type is interpolated inside backticks; a backtick in an
    # ingested type would otherwise break out of the quoting. Double it (neo4j's escape).
    return str(s).replace("`", "``")


def load_bhgraph_into_neo4j(graph, uri, user, password, database="neo4j"):
    import neo4j

    if not wipe_allowed():
        raise RuntimeError(
            "load_bhgraph_into_neo4j wipes the target database and refuses to run "
            "unless BH_NEO4J_ALLOW_WIPE=1 is set. Point it only at a throwaway neo4j, "
            "never at a database with real BloodHound engagement data."
        )

    driver = neo4j.GraphDatabase.driver(uri, auth=(user, password))
    try:
        with driver.session(database=database) as s:
            s.run("MATCH (n) DETACH DELETE n")
            for oid, data in graph.g.nodes(data=True):
                props = dict(data.get("props") or {})
                flags = {k: _coerce(props.get(k)) for k in _FLAG_PROPS}
                if data.get("unconstrained_delegation"):
                    flags["unconstraineddelegation"] = True
                ntype = data.get("type") or "Base"
                s.run(
                    f"CREATE (n:`{_esc_label(ntype)}`:Base) SET n = $p",
                    p={
                        "objectid": oid,
                        "name": data.get("name") or oid,
                        "enabled": data.get("enabled"),
                        "highvalue": bool(data.get("highvalue")),
                        "admincount": bool(data.get("admincount")),
                        **flags,
                        **{k: _scalar(v) for k, v in props.items() if k not in _FLAG_PROPS},
                    },
                )
            for src, dst, key, edata in graph.g.edges(keys=True, data=True):
                kind = edata.get("type") or key
                s.run(
                    f"MATCH (a {{objectid:$s}}), (b {{objectid:$d}}) CREATE (a)-[:`{_esc_label(kind)}`]->(b)",
                    s=src, d=dst,
                )
    finally:
        driver.close()


def _coerce(v):
    if v is None:
        return None
    if isinstance(v, bool):
        return v
    if isinstance(v, str):
        return v.lower() in ("true", "1", "yes")
    return bool(v)


def _scalar(v):
    # neo4j rejects dict/list-of-dict property values; keep only scalars + string lists
    if isinstance(v, (str, int, float, bool)) or v is None:
        return v
    if isinstance(v, (list, tuple)) and all(isinstance(x, (str, int, float, bool)) for x in v):
        return list(v)
    return str(v)
