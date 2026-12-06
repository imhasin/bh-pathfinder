import json
import os
import stat
import zipfile

import pytest

from bh_pathfinder import ingest
from bh_pathfinder.graphmodel import BHGraph
from bh_pathfinder.safeio import strip_control, write_private


def test_strip_control_removes_ansi():
    assert strip_control("evil\x1b[2J\x1b]0;pwn\x07name\n") == "evil[2J]0;pwnname\n"


def test_node_names_and_props_are_sanitised():
    g = BHGraph()
    g.add_node("S-1-5-21-1", "User", "BOB\x1b[31m@CORP", props={"description": "x\x1b[2Jy"})
    data = g.g.nodes["S-1-5-21-1"]
    assert "\x1b" not in data["name"]
    assert data["props"]["description"] == "x[2Jy"


def test_write_private_is_0600(tmp_path):
    p = write_private(tmp_path / "r.html", "hi")
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600


def test_oversized_zip_member_is_skipped(tmp_path, monkeypatch):
    monkeypatch.setattr(ingest, "MAX_JSON_BYTES", 100)
    monkeypatch.setattr(ingest, "MAX_ZIP_TOTAL_BYTES", 400)
    z = tmp_path / "bomb.zip"
    big = json.dumps({"meta": {"type": "users"}, "data": [{"x": "A" * 1000}]})
    with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("20240101_users.json", big)
    ingest.Ingestor().ingest_path(str(z))  # skipped with a warning, no crash


def test_zip_total_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(ingest, "MAX_JSON_BYTES", 100)
    monkeypatch.setattr(ingest, "MAX_ZIP_TOTAL_BYTES", 150)
    z = tmp_path / "many.zip"
    small = json.dumps({"meta": {"type": "users"}, "data": []}) + " " * 40
    with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as zf:
        for i in range(5):
            zf.writestr(f"{i}_users.json", small)
    with pytest.raises(ValueError):
        ingest.Ingestor().ingest_path(str(z))


def test_type_labels_and_nested_props_are_sanitised():
    from bh_pathfinder.graphmodel import BHGraph
    g = BHGraph()
    g.add_node("S-1-5-21-1-1", "User\x1b]0;x\x07", "u", props={"n": {"d": ["a\x1b[31m"]}})
    g.add_node("S-1-5-21-1-2", "Group", "g")
    g.add_edge("S-1-5-21-1-1", "S-1-5-21-1-2", "Member\x1bOf")
    assert "\x1b" not in g.g.nodes["S-1-5-21-1-1"]["type"]
    assert g.g.nodes["S-1-5-21-1-1"]["props"]["n"]["d"] == ["a[31m"]
    assert all("\x1b" not in k for _, _, k in g.g.edges(keys=True))
