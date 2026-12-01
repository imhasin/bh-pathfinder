"""Load a file-ingested BHGraph into a live neo4j in the BloodHound CE schema,
so neo4j_source.fetch_graph_from_neo4j can be tested against a real server
(not a mock). Nodes get their type label + Base, an objectid, and the
boolean property flags the fetch query reads; edges get their kind as the
relationship type. This mirrors what BloodHound CE's own ingestion writes,
including derived edges (DCSync, etc.) that the file ingester already
materialised into the BHGraph."""

from __future__ import annotations

_FLAG_PROPS = ("hasspn", "dontreqpreauth", "unconstraineddelegation",
               "pwdneverexpires", "haslaps", "isdc")


def load_bhgraph_into_neo4j(graph, uri, user, password, database="neo4j"):
    import neo4j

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
                    f"CREATE (n:`{ntype}`:Base) SET n = $p",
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
                    f"MATCH (a {{objectid:$s}}), (b {{objectid:$d}}) CREATE (a)-[:`{kind}`]->(b)",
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
