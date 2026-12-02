#!/usr/bin/env python3
"""Crash-safety on hostile collector output. A BloodHound dump comes from the target
environment, so names, descriptions, field types and the files themselves are
attacker-influenced. Every case must end in a clean skip or a clean error, never a
traceback, a hang or unbounded memory."""

from __future__ import annotations

import copy
import io
import json
import os
import random
import sys
import time
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "src"))

from bh_pathfinder import cli, ingest
from bh_pathfinder.ingest import load
from bh_pathfinder.misconfigs import _CRED_IN_TEXT, run_audit
from bh_pathfinder.quickwins import find_quick_wins

pytestmark = pytest.mark.adversarial
SAMPLE_DIR = ROOT / "tests" / "sample_data"
DEEP = '{"data":' + "[" * 100_000 + "]" * 100_000 + "}"


def _cli(argv) -> int:
    out, err = io.StringIO(), io.StringIO()
    try:
        with redirect_stdout(out), redirect_stderr(err):
            cli.main(argv)
    except SystemExit as e:
        return int(e.code or 0)
    return 0


# ------------------------------------------------------------------ files
def _zip(path: Path, members: dict) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return path


@pytest.mark.parametrize("name,payload", [
    ("deep-nesting", DEEP),
    ("utf16-garbage", b"\xff\xfe\x00\xd8garbage"),
    ("truncated", '{"data": [{"ObjectIdentifier": "S-1'),
    ("not-an-object", "[1, 2, 3]"),
    ("data-is-string", '{"data": "abc", "meta": {"type": "users"}}'),
    ("meta-type-int", '{"data": [], "meta": {"type": 5}}'),
    ("empty", ""),
])
def test_hostile_zip_member_is_skipped(tmp_path, name, payload):
    z = _zip(tmp_path / "x.zip", {"20260101_users.json": payload})
    g = load([str(z)])
    assert g.g.number_of_nodes() == 0


@pytest.mark.parametrize("name,payload", [("deep-nesting", DEEP), ("binary", b"\x00\xff" * 100)])
def test_hostile_loose_json_is_skipped(tmp_path, name, payload):
    d = tmp_path / "dump"
    d.mkdir()
    (d / "users.json").write_bytes(payload.encode() if isinstance(payload, str) else payload)
    assert load([str(d)]).g.number_of_nodes() == 0


def test_zip_slip_names_are_never_extracted(tmp_path):
    member = json.dumps({"data": [], "meta": {"type": "users"}})
    z = _zip(tmp_path / "slip.zip", {"../../evil_users.json": member, "/abs/evil_users.json": member})
    load([str(z)])
    assert not (tmp_path.parent.parent / "evil_users.json").exists()


def test_not_a_zip_is_a_clean_error(tmp_path):
    bad = tmp_path / "dump.zip"
    bad.write_bytes(b"PK\x03\x04 not really a zip")
    assert _cli(["stats", "--data", str(bad)]) == 2
    assert _cli(["stats", "--data", str(tmp_path / "missing.zip")]) == 2


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="no symlinks")
def test_symlink_loop_and_device_files_are_skipped(tmp_path):
    d = tmp_path / "dump"
    d.mkdir()
    os.symlink("loop.json", d / "loop.json")  # points at itself
    os.symlink("/dev/zero", d / "zero_users.json")  # would never end
    (d / "dir_users.json").mkdir()  # a directory named like a json file
    t = time.monotonic()
    assert load([str(d)]).g.number_of_nodes() == 0
    assert time.monotonic() - t < 5


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no FIFOs")
def test_fifo_is_skipped_not_blocked_on(tmp_path):
    d = tmp_path / "dump"
    d.mkdir()
    os.mkfifo(d / "users.json")
    assert load([str(d)]).g.number_of_nodes() == 0


def test_owned_file_must_be_regular_and_bounded(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "MAX_OWNED_FILE_BYTES", 64)
    big = tmp_path / "owned.txt"
    big.write_text("A" * 200)
    assert _cli(["paths", "--data", str(SAMPLE_DIR), "--owned-file", str(big)]) == 2
    assert _cli(["paths", "--data", str(SAMPLE_DIR), "--owned-file", str(tmp_path)]) == 2


def test_hostile_filenames_do_not_reach_the_terminal(tmp_path, capsys):
    z = _zip(tmp_path / "x.zip", {"\x1b[2J\x1b]0;pwn\x07_users.json": DEEP})
    load([str(z)])
    assert "\x1b" not in capsys.readouterr().err


# ------------------------------------------------------------ field types
HOSTILE = [None, 0, -1, 1e308, True, "", [], {}, [None], [1], {"a": []}, "\x1b[31m", "a" * 5000,
           float("nan"), -10**20, "S-1-5-21-1111111111-2222222222-3333333333-512"]


def _paths(o, pre=()):
    if isinstance(o, dict):
        for k, v in o.items():
            yield pre + (k,)
            yield from _paths(v, pre + (k,))
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield pre + (i,)
            yield from _paths(v, pre + (i,))


def test_mutated_sample_never_crashes(tmp_path):
    """Seeded mutation fuzz: replace random fields of the real sample dump with hostile
    values of the wrong type, then run every subcommand. (Found 18 distinct crash sites
    before the ingest boundary was hardened.)"""
    base = {p.name: json.loads(p.read_text()) for p in SAMPLE_DIR.glob("*.json")}
    paths = {f: list(_paths(d)) for f, d in base.items()}
    rng = random.Random(1234)
    for i in range(int(os.environ.get("BHPF_FUZZ_ITERS", "60"))):
        data = copy.deepcopy(base)
        for _ in range(rng.randint(1, 6)):
            f = rng.choice(list(data))
            p = rng.choice(paths[f])
            o = data[f]
            try:
                for k in p[:-1]:
                    o = o[k]
                o[p[-1]] = copy.deepcopy(rng.choice(HOSTILE))
            except (KeyError, IndexError, TypeError):
                pass
        d = tmp_path / f"r{i}"
        d.mkdir()
        for f, v in data.items():
            (d / f).write_text(json.dumps(v))
        for argv in (["stats"], ["quickwins"], ["audit", "--json"], ["paths", "--owned", "JDOE@CORP.LOCAL"]):
            assert _cli([argv[0], "--data", str(d)] + argv[1:]) in (0, 1, 2)


def test_hostile_types_direct_payload():
    ing = ingest.Ingestor()
    for v in HOSTILE:
        for kind in ("users", "computers", "groups", "domains", "gpos", "ous", "containers"):
            obj = {"ObjectIdentifier": v, "Properties": v, "Aces": v, "Members": v, "PrimaryGroupSID": v,
                   "AllowedToDelegate": v, "LocalAdmins": v, "Sessions": v, "Links": v, "ChildObjects": v,
                   "Trusts": v}
            ing._ingest_payload({"data": [obj, v], "meta": {"type": kind}}, f"{kind}.json")
    ing._postprocess_dcsync()
    run_audit(ing.graph)
    find_quick_wins(ing.graph)


# ------------------------------------------------------------------ ReDoS
@pytest.mark.parametrize("text", ["pw:" * 200_000 + " x", "pw: " + "a" * 1_000_000,
                                  ("password: " + "a" * 60 + " ") * 20_000])
def test_description_regex_is_linear(text):
    t = time.monotonic()
    _CRED_IN_TEXT.search(text)
    assert time.monotonic() - t < 2


def test_corrupt_member_data_is_skipped(tmp_path):
    p = _zip(tmp_path / "c.zip", {"a_users.json": '{"data": []}' * 500,
                                  "b_groups.json": json.dumps({"data": [{"ObjectIdentifier": "S-1-5-21-1-2-3-512"}]})})
    raw = bytearray(p.read_bytes())
    start = 30 + len("a_users.json")  # first member's compressed data
    for i in range(start + 2, start + 20):
        raw[i] ^= 0xFF
    p.write_bytes(bytes(raw))
    g = load([str(p)])  # bad deflate stream / CRC: member skipped, the next one still read
    assert g.g.number_of_nodes() == 1
