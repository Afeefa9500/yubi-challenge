"""Reproducible benchmark. `python -m voxguard.benchmark --sizes 100 1000 --workers 1 --out results.json`
Everything reported is measured on the machine that runs it; nothing is extrapolated."""
from __future__ import annotations
import argparse, json, os, platform, statistics, tempfile, time, sqlite3
from collections import defaultdict
from .datagen import generate_calls, POLICIES
from .engine import AuditEngine
from .policies import DEFAULT_POLICIES
from .batch import process_batch
from .schema import parse_call
from .store import Store


def pct(xs, q):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, max(0, int(round(q / 100 * len(xs) + 0.5)) - 1))] if xs else None


def prf(tp, fp, fn):
    p = tp / (tp + fp) if tp + fp else None
    r = tp / (tp + fn) if tp + fn else None
    f = 2 * p * r / (p + r) if p and r else (0.0 if p is not None and r is not None else None)
    return {"precision": p, "recall": r, "f1": f, "tp": tp, "fp": fp, "fn": fn}


def accuracy(db, labels, slices):
    pred = defaultdict(set)
    c = sqlite3.connect(db)
    for cid, pid in c.execute("SELECT call_id, policy_id FROM findings"):
        pred[cid].add(pid)
    audited = {r[0] for r in c.execute("SELECT call_id FROM audits")}
    c.close()
    per = {p: [0, 0, 0] for p in POLICIES}
    sl = defaultdict(lambda: [0, 0, 0]); flag = [0, 0, 0]
    for cid in audited:
        L, P = labels[cid], pred.get(cid, set())
        for p in POLICIES:
            for tgt in (per[p], sl[slices[cid]]):
                tgt[0] += p in L and p in P; tgt[1] += p in P and p not in L; tgt[2] += p in L and p not in P
        flag[0] += bool(L and P); flag[1] += bool(P and not L); flag[2] += bool(L and not P)
    tot = [sum(v[i] for v in per.values()) for i in range(3)]
    return {"micro_policy_level": prf(*tot), "call_level_flagged_vs_clean": prf(*flag),
            "per_policy": {p: prf(*v) for p, v in per.items()},
            "per_slice": {s: prf(*v) for s, v in sorted(sl.items())}}


def run(size, workers, seed=7, chunk=200):
    tmp = tempfile.mkdtemp(prefix="voxguard_bench_"); db = os.path.join(tmp, "b.db")
    store = Store(db); store.seed_policies(DEFAULT_POLICIES); engine = AuditEngine(store.get_policies(True))
    labels, slices, calls = {}, {}, []
    for c, lab, sl in generate_calls(size, seed):
        labels[c["call_id"]] = lab; slices[c["call_id"]] = sl; calls.append(c)
    parsed = [parse_call(c) for c in calls[:min(size, 2000)]]          # engine-only, single thread, no DB
    t0 = time.perf_counter(); lat0 = [engine.audit(p).duration_ms for p in parsed]; eo = time.perf_counter() - t0
    t0 = time.perf_counter()
    s = process_batch(store, engine, calls, workers=workers, chunk_size=chunk)
    wall = time.perf_counter() - t0
    lat = s.pop("latencies_ms")
    return {"size": size, "workers": workers, "chunk_size": chunk, "seed": seed, "wall_seconds": round(wall, 3),
            "end_to_end_calls_per_sec": round(s["processed"] / wall, 1), "job": s,
            "engine_only_calls_per_sec_1thread": round(len(parsed) / eo, 1),
            "analysis_latency_ms": {"avg": round(statistics.fmean(lat), 4), "p50": round(pct(lat, 50), 4),
                                    "p95": round(pct(lat, 95), 4), "p99": round(pct(lat, 99), 4), "max": round(max(lat), 4)},
            "db_size_mb": round(os.path.getsize(db) / 1e6, 1), "accuracy": accuracy(db, labels, slices)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sizes", type=int, nargs="+", default=[100, 1000])
    ap.add_argument("--workers", type=int, default=1); ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--out", default="benchmarks/results.json")
    a = ap.parse_args()
    res = {"machine": {"python": platform.python_version(), "cpus": os.cpu_count(), "platform": platform.platform()}, "runs": []}
    if os.path.exists(a.out):
        res["runs"] = json.load(open(a.out)).get("runs", [])
    for n in a.sizes:
        r = run(n, a.workers, a.seed); res["runs"].append(r)
        print(f"N={n:>6} workers={a.workers} wall={r['wall_seconds']}s e2e={r['end_to_end_calls_per_sec']}/s "
              f"p50={r['analysis_latency_ms']['p50']}ms p99={r['analysis_latency_ms']['p99']}ms "
              f"F1(micro)={r['accuracy']['micro_policy_level']['f1']:.3f}", flush=True)
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    json.dump(res, open(a.out, "w"), indent=1)


if __name__ == "__main__":
    main()
