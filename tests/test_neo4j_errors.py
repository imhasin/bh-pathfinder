"""Unreachable / misconfigured neo4j must give a one-line error and exit 2,
never a driver traceback."""
import socket

import pytest

from bh_pathfinder import cli

neo4j = pytest.importorskip("neo4j")


def _closed_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.mark.parametrize("cmd", ["stats", "paths", "quickwins", "audit"])
def test_unreachable_neo4j_is_clean_error(cmd, capsys, monkeypatch):
    monkeypatch.setenv("NEO4J_PASSWORD", "x")
    uri = f"bolt://127.0.0.1:{_closed_port()}"
    with pytest.raises(SystemExit) as ei:
        cli.main([cmd, "--neo4j-uri", uri])
    assert ei.value.code == 2
    err = capsys.readouterr().err
    assert err.startswith("error: could not read from neo4j at " + uri)
    assert "Traceback" not in err
    assert err.count("\n") == 1


def test_bad_uri_scheme_is_clean_error(capsys, monkeypatch):
    monkeypatch.setenv("NEO4J_PASSWORD", "x")
    with pytest.raises(SystemExit) as ei:
        cli.main(["stats", "--neo4j-uri", "notaurl"])
    assert ei.value.code == 2
    err = capsys.readouterr().err
    assert "could not read from neo4j at notaurl" in err
    assert "Traceback" not in err


def test_password_never_in_error(capsys, monkeypatch):
    monkeypatch.setenv("NEO4J_PASSWORD", "S3cretNeo4jPw!")
    with pytest.raises(SystemExit):
        cli.main(["stats", "--neo4j-uri", f"bolt://127.0.0.1:{_closed_port()}"])
    assert "S3cretNeo4jPw!" not in capsys.readouterr().err
