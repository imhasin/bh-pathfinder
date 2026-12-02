#!/usr/bin/env python3
"""
Scale + accuracy benchmark for bh-pathfinder on seeded synthetic graphs.

    python bench/scale/run_scale.py                       # sizes 1k,5k,20k,50k users
    python bench/scale/run_scale.py --sizes 1000 --seeds 1,2,3

For each (size, seed): generate the dataset (generate.py), then in a fresh child
process ingest it, run the audit, quick wins and the owned -> Domain Admins path,
recording wall time per stage and peak RSS. Audit findings are scored against the
planted truth per rule (object level): precision, recall, F1, plus how many decoys
were wrongly flagged. Path correctness is checked against an independent
breadth-first search over the same graph.

Writes bench/scale/results/latest.{json,md}.
"""

from __future__ import annotations

import argparse
import json
import platform
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]

CHILD = r"""
import json, resource, sys, time
from collections import deque
sys.path.insert(0, sys.argv[1])
from bh_pathfinder.ingest import load
from bh_pathfinder.misconfigs import run_audit
from bh_pathfinder.quickwins import find_quick_wins
from bh_pathfinder.pathfinding import shortest_path_hops

data, now = sys.argv[2], float(sys.argv[3])
truth = json.load(open(data + "/truth.json"))
t = {}
s = time.perf_counter(); g = load([data]); t["ingest"] = time.perf_counter() - s
s = time.perf_counter(); audit = run_audit(g, now=now); t["audit"] = time.perf_counter() - s
s = time.perf_counter(); wins = find_quick_wins(g); t["quickwins"] = time.perf_counter() - s
owned, da = truth["owned"].upper(), truth["da_group"].upper()
s = time.perf_counter(); res = shortest_path_hops(g, [owned], [da]); t["path"] = time.perf_counter() - s

# independent reference: plain BFS over the same edges
def bfs(G, src, dst):
    seen, q = {src: 0}, deque([src])
    while q:
        n = q.popleft()
        if n == dst:
            return seen[n]
        for m in G.successors(n):
            if m not in seen:
                seen[m] = seen[n] + 1
                q.append(m)
    return None

ids_by_name = {}
for nid, d in g.g.nodes(data=True):
    ids_by_name.setdefault(str(d.get("name", "")).upper(), nid)
pred = {}
for f in audit.findings:
    got = set()
    for row in f.rows:
        oid = row.get("object_id") or ids_by_name.get(str(row.get("principal", "")).upper())
        if oid:
            got.add(oid.upper())
    pred.setdefault(f.rule_id, set()).update(got)
hops = len(res.hops) if res else None
print(json.dumps({
    "timings": t,
    "peak_rss_mb": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024,
    "nodes": g.g.number_of_nodes(), "edges": g.g.number_of_edges(),
    "pred": {k: sorted(v) for k, v in pred.items()},
    "path_hops": hops, "path_hops_bfs": bfs(g.g, owned, da),
    "quickwins": len(wins), "findings": len(audit.findings),
}))
"""


def prf(tp: int, fp: int, fn: int) -> dict:
    p = tp / (tp + fp) if tp + fp else 1.0
    r = tp / (tp + fn) if tp + fn else 1.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": round(p, 4), "recall": round(r, 4),
            "f1": round(2 * p * r / (p + r), 4) if p + r else 0.0}


def score(truth: dict, pred: dict) -> dict:
    out = {}
    for rule, expected in truth["rules"].items():
        exp = {x.upper() for x in expected}
        got = set(pred.get(rule, []))
        dec = {x.upper() for x in truth["decoys"].get(rule, [])}
        out[rule] = dict(prf(len(exp & got), len(got - exp), len(exp - got)),
                         decoys=len(dec), decoys_flagged=len(dec & got))
    return out


def run_one(size: int, seed: int, now: float, workdir: Path) -> dict:
    data = workdir / f"u{size}-s{seed}"
    s = time.perf_counter()
    subprocess.run([sys.executable, str(HERE / "generate.py"), "--users", str(size), "--seed", str(seed),
                    "--now", str(now), "--out", str(data)], check=True)
    gen = time.perf_counter() - s
    proc = subprocess.run([sys.executable, "-c", CHILD, str(REPO / "src"), str(data), str(now)],
                          capture_output=True, text=True, check=False, timeout=3600)
    if proc.returncode != 0:
        raise RuntimeError(f"child failed for size={size} seed={seed}:\n{proc.stderr[-2000:]}")
    r = json.loads(proc.stdout.strip().splitlines()[-1])
    truth = json.loads((data / "truth.json").read_text(encoding="utf-8"))
    r["rules"] = score(truth, r.pop("pred"))
    r.update(size=size, seed=seed, generate_seconds=round(gen, 2),
             json_mb=round(sum(p.stat().st_size for p in data.glob("*.json")) / 1e6, 1))
    return r


def aggregate(runs: list[dict]) -> dict:
    tot: dict[str, list[int]] = {}
    for r in runs:
        for rule, sc in r["rules"].items():
            c = tot.setdefault(rule, [0, 0, 0, 0, 0])
            c[0] += sc["tp"]; c[1] += sc["fp"]; c[2] += sc["fn"]; c[3] += sc["decoys"]; c[4] += sc["decoys_flagged"]
    per = {rule: dict(prf(*c[:3]), decoys=c[3], decoys_flagged=c[4]) for rule, c in sorted(tot.items())}
    all_c = [sum(c[i] for c in tot.values()) for i in range(5)]
    return {"per_rule": per, "overall": dict(prf(*all_c[:3]), decoys=all_c[3], decoys_flagged=all_c[4])}


def render(res: dict) -> str:
    o = res["accuracy"]["overall"]
    lines = [f"Corpus `scale-v1`, seeds {res['seeds']}, Python {res['host']['python']}, {res['host']['cpus']} CPUs.", "",
             f"**Overall (all scored rules, all runs): precision {o['precision']}, recall {o['recall']}, "
             f"F1 {o['f1']}; {o['decoys_flagged']}/{o['decoys']} decoys flagged.**", "",
             "| Users | Nodes | Edges | JSON MB | Ingest s | Audit s | Quick wins s | Path s | Peak RSS MB | Path hops (BFS) |",
             "|---|---|---|---|---|---|---|---|---|---|"]
    for r in res["runs"]:
        if r["seed"] != res["seeds"][0]:
            continue
        t = r["timings"]
        lines.append(f"| {r['size']:,} | {r['nodes']:,} | {r['edges']:,} | {r['json_mb']} | {t['ingest']:.2f} | "
                     f"{t['audit']:.2f} | {t['quickwins']:.2f} | {t['path']:.3f} | {r['peak_rss_mb']:.0f} | "
                     f"{r['path_hops']} ({r['path_hops_bfs']}) |")
    lines += ["", "| Rule | Precision | Recall | F1 | TP | FP | FN | Decoys flagged |", "|---|---|---|---|---|---|---|---|"]
    for rule, sc in res["accuracy"]["per_rule"].items():
        lines.append(f"| {rule} | {sc['precision']} | {sc['recall']} | {sc['f1']} | {sc['tp']} | {sc['fp']} | "
                     f"{sc['fn']} | {sc['decoys_flagged']}/{sc['decoys']} |")
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description="bh-pathfinder scale/accuracy benchmark")
    ap.add_argument("--sizes", default="1000,5000,20000,50000")
    ap.add_argument("--seeds", default="7")
    ap.add_argument("--now", type=float, default=1767225600.0, help="fixed epoch so runs are reproducible (2026-01-01)")
    ap.add_argument("--out", default=str(HERE / "results"))
    a = ap.parse_args()
    sizes = [int(x) for x in a.sizes.split(",") if x.strip()]
    seeds = [int(x) for x in a.seeds.split(",") if x.strip()]
    runs = []
    with tempfile.TemporaryDirectory(prefix="bhscale-") as tmp:
        for size in sizes:
            for seed in seeds:
                r = run_one(size, seed, a.now, Path(tmp))
                runs.append(r)
                t = r["timings"]
                print(f"[{size} users, seed {seed}] nodes={r['nodes']} ingest={t['ingest']:.2f}s audit={t['audit']:.2f}s "
                      f"rss={r['peak_rss_mb']:.0f}MB hops={r['path_hops']}/{r['path_hops_bfs']}", flush=True)
    res = {"corpus": "scale-v1", "seeds": seeds, "sizes": sizes, "now": a.now,
           "host": {"python": platform.python_version(), "platform": platform.platform(),
                    "cpus": __import__("os").cpu_count()},
           "runs": runs, "accuracy": aggregate(runs)}
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "latest.json").write_text(json.dumps(res, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    (out / "latest.md").write_text(render(res), encoding="utf-8")
    print(render(res))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
