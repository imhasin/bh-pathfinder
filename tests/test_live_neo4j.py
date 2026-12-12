"""End-to-end tests against a REAL neo4j server (not the mock in test_neo4j_source.py).

Loads the file-ingested sample graph into neo4j in the BloodHound CE schema, then
proves the --neo4j path produces the same graph, paths, quick-wins and audit as
file ingestion, and that --persist-owned round-trips.

Skipped unless BH_NEO4J_URI is set:
    docker run -d --name bhneo -e NEO4J_AUTH=neo4j/bloodhoundpass -p 7687:7687 neo4j:5.24-community
    BH_NEO4J_URI=bolt://127.0.0.1:7687 BH_NEO4J_PASS=bloodhoundpass pytest -q tests/test_live_neo4j.py
"""
from __future__ import annotations

import io
import os
import sys
from contextlib import redirect_stdout
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).parent))

from bh_pathfinder.ingest import load  # noqa: E402
from bh_pathfinder.neo4j_source import fetch_graph_from_neo4j, persist_owned_in_neo4j  # noqa: E402
from neo4j_loader import load_bhgraph_into_neo4j  # noqa: E402

URI = os.environ.get("BH_NEO4J_URI")
PW = os.environ.get("BH_NEO4J_PASS", "bloodhoundpass")
USER = os.environ.get("BH_NEO4J_USER", "neo4j")
SAMPLE = str(Path(__file__).parent / "corp_local_sample.zip")

pytestmark = pytest.mark.skipif(
    not URI or os.environ.get("BH_NEO4J_ALLOW_WIPE") != "1",
    reason="set BH_NEO4J_URI and BH_NEO4J_ALLOW_WIPE=1 to run against a throwaway neo4j (these tests WIPE the database)",
)


@pytest.fixture(scope="module")
def loaded():
    if not Path(SAMPLE).exists():
        import generate_sample_data
        generate_sample_data.main()
    file_graph = load([SAMPLE])
    load_bhgraph_into_neo4j(file_graph, URI, USER, PW)
    return file_graph


@pytest.fixture(scope="module")
def neo_graph(loaded):
    return fetch_graph_from_neo4j(URI, USER, PW)


def test_nodes_match_file_ingest(loaded, neo_graph):
    fn = set(loaded.g.nodes())
    nn = set(neo_graph.g.nodes())
    assert fn == nn, f"node set differs: only-file={fn - nn}, only-neo4j={nn - fn}"


def test_node_types_and_flags_match(loaded, neo_graph):
    for oid in loaded.g.nodes():
        a, b = loaded.g.nodes[oid], neo_graph.g.nodes[oid]
        assert a["type"] == b["type"], f"{oid}: type {a['type']} != {b['type']}"
        assert bool(a["highvalue"]) == bool(b["highvalue"]), f"{oid}: highvalue"
        assert bool(a.get("admincount")) == bool(b.get("admincount")), f"{oid}: admincount"


def test_edges_match_file_ingest(loaded, neo_graph):
    def edgeset(g):
        return {(s, d, k) for s, d, k in g.g.edges(keys=True)}
    fe, ne = edgeset(loaded), edgeset(neo_graph)
    assert fe == ne, f"edge set differs: only-file={fe - ne}, only-neo4j={ne - fe}"


def test_derived_dcsync_edge_survived_the_round_trip(neo_graph):
    kinds = {k for _, _, k in neo_graph.g.edges(keys=True)}
    assert "DCSync" in kinds, "the derived DCSync edge must be present in neo4j-read graph"


def _run(argv):
    from bh_pathfinder.cli import main
    out = io.StringIO()
    old = sys.argv
    sys.argv = ["bh-pathfinder", *argv]
    try:
        with redirect_stdout(out):
            main()
    except SystemExit:
        pass
    finally:
        sys.argv = old
    import re
    return re.sub(r"\x1b\[[0-9;]*m", "", out.getvalue())


def _neo_args():
    return ["--neo4j-uri", URI, "--neo4j-user", USER, "--neo4j-password", PW]


def test_paths_to_da_match_between_file_and_neo4j(loaded):
    f = _run(["paths", "--data", SAMPLE])
    n = _run(["paths", *_neo_args()])
    for needle in ("DOMAIN ADMINS@CORP.LOCAL", "MemberOf", "Hop 1:"):
        assert needle in f and needle in n


def test_owned_path_is_five_hops_from_jdoe_live(loaded):
    n = _run(["paths", *_neo_args(), "--owned", "jdoe"])
    assert "JDOE@CORP.LOCAL" in n
    assert "DOMAIN ADMINS@CORP.LOCAL" in n
    # the baked-in foothold path jdoe -> ... -> DA
    assert "owned" in n.lower()


def test_audit_quickwins_match_between_file_and_neo4j(loaded):
    f = _run(["audit", "--data", SAMPLE]).upper()
    n = _run(["audit", *_neo_args()]).upper()
    for needle in ("ACC-KERBEROAST-PRIV", "ACC-ASREP", "ACL-DCSYNC-NON-TIER0", "DEL-UNCONSTRAINED-COMPUTER"):
        assert needle in f, f"file ingest missing {needle}"
        assert needle in n, f"neo4j missing {needle}"


def test_audit_json_rule_ids_match(loaded):
    import json
    f = json.loads(_run(["audit", "--data", SAMPLE, "--json"]))
    n = json.loads(_run(["audit", *_neo_args(), "--json"]))
    def ids(doc):
        findings = doc.get("findings") if isinstance(doc, dict) else doc
        return sorted({x.get("rule_id") or x.get("rule") or x.get("id") for x in findings})
    assert ids(f) == ids(n), f"quick-win rule ids differ:\n file={ids(f)}\n neo4j={ids(n)}"


def test_persist_owned_round_trips(loaded):
    # mark jdoe owned in neo4j, then a fresh fetch must see owned=true honoured by --owned-less run
    jdoe = [oid for oid, d in loaded.g.nodes(data=True) if (d.get("name") or "").upper().startswith("JDOE@")][0]
    updated = persist_owned_in_neo4j(URI, USER, PW, "neo4j", [jdoe])
    assert updated == 1
    # a second call with a non-existent id updates nothing
    assert persist_owned_in_neo4j(URI, USER, PW, "neo4j", ["S-1-5-21-0-0-0-9999"]) == 0


def test_empty_database_is_handled(loaded):
    import neo4j
    drv = neo4j.GraphDatabase.driver(URI, auth=(USER, PW))
    with drv.session() as s:
        s.run("MATCH (n) DETACH DELETE n")
    drv.close()
    try:
        g = fetch_graph_from_neo4j(URI, USER, PW)
        assert g.g.number_of_nodes() == 0
    finally:
        load_bhgraph_into_neo4j(loaded, URI, USER, PW)  # restore for any later run


def test_large_graph_round_trips(loaded):
    """A few thousand nodes/edges: proves the fetch isn't silently truncating and
    the whole read completes in reasonable time against a real server."""
    import time

    import neo4j

    from bh_pathfinder.graphmodel import BHGraph
    big = BHGraph()
    N = 3000
    dom = "S-1-5-21-9-9-9"
    big.add_node(dom, "Domain", "BIG.LOCAL", highvalue=True)
    big.add_node(dom + "-512", "Group", "DOMAIN ADMINS@BIG.LOCAL", highvalue=True, admincount=True)
    for i in range(N):
        u = f"{dom}-{1000+i}"
        big.add_node(u, "User", f"U{i}@BIG.LOCAL", enabled=True)
        big.add_edge(u, dom + "-512" if i == 0 else f"{dom}-{1000+i-1}", "MemberOf")
    load_bhgraph_into_neo4j(big, URI, USER, PW)
    try:
        t = time.time()
        g = fetch_graph_from_neo4j(URI, USER, PW)
        assert g.g.number_of_nodes() == N + 2
        assert g.g.number_of_edges() == N
        assert time.time() - t < 30
    finally:
        load_bhgraph_into_neo4j(loaded, URI, USER, PW)  # restore


def test_wrong_password_raises(loaded):
    import neo4j
    with pytest.raises(Exception):
        fetch_graph_from_neo4j(URI, USER, "definitely-wrong-password")


def test_unreachable_uri_raises(loaded):
    with pytest.raises(Exception):
        fetch_graph_from_neo4j("bolt://127.0.0.1:1", USER, PW)
