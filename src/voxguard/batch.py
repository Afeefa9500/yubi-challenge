"""Bounded concurrent batch processing with retries, idempotency and failure isolation."""
from __future__ import annotations
import sqlite3, time, uuid
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from itertools import islice
from .schema import SchemaError, parse_call


class TransientError(Exception):
    """Retryable analysis failure."""


def _analyze(engine, call, max_retries, backoff, hook):
    attempts = 0
    while True:
        attempts += 1
        try:
            if hook:
                hook(call)
            return engine.audit(call), attempts
        except TransientError:
            if attempts > max_retries:
                raise
            time.sleep(backoff * 2 ** (attempts - 1))


def process_batch(store, engine, raw_calls, *, workers=4, chunk_size=200, max_retries=3,
                  backoff=0.01, job_id=None, hook=None):
    """In-flight work is bounded by chunk_size; concurrency by `workers`. Each chunk commits atomically,
    so a failure loses at most one chunk, and resubmitting the batch is safe (duplicates are skipped)."""
    job_id = job_id or uuid.uuid4().hex
    store.create_job(job_id)
    counts, items, seen, lat = Counter(), [], set(), []
    total = 0
    try:
        with ThreadPoolExecutor(max_workers=workers) as ex:
            it = iter(raw_calls)
            while True:
                block = list(islice(it, chunk_size))
                if not block:
                    break
                total += len(block)
                prepared = []
                for raw in block:
                    try:
                        call = parse_call(raw)
                    except SchemaError as e:
                        counts["invalid"] += 1; items.append((e.call_id, "invalid", 0, str(e)[:500])); continue
                    if call.call_id in seen:
                        counts["duplicate"] += 1; items.append((call.call_id, "duplicate", 0, "duplicate within batch")); continue
                    seen.add(call.call_id); prepared.append(call)
                futs = [ex.submit(_analyze, engine, c, max_retries, backoff, hook) for c in prepared]
                ok = []
                for c, f in zip(prepared, futs):
                    try:
                        res, att = f.result(); ok.append((c, res))
                    except Exception as e:
                        counts["failed"] += 1; items.append((c.call_id, "failed", max_retries + 1, f"analysis: {e}"[:500]))
                for attempt in range(max_retries + 1):
                    try:
                        out = store.commit_results(ok)
                        break
                    except sqlite3.OperationalError as e:
                        if attempt == max_retries:
                            out = None; err = f"commit: {e}"
                        else:
                            time.sleep(backoff * 2 ** attempt)
                    except Exception as e:
                        out = None; err = f"commit: {e}"; break
                if out is None:                       # whole chunk rolled back
                    counts["failed"] += len(ok)
                    items += [(c.call_id, "failed", max_retries + 1, err[:500]) for c, _ in ok]
                else:
                    counts["processed"] += out["inserted"]
                    counts["duplicate"] += len(out["duplicate"])
                    counts["invalid"] += len(out["conflict"])
                    items += [(i, "duplicate", 0, "already ingested (same content)") for i in out["duplicate"]]
                    items += [(i, "invalid", 0, "call_id exists with different content") for i in out["conflict"]]
                    lat += [r.duration_ms for c, r in ok]
                store.update_job(job_id, total=total, processed=counts["processed"], duplicates=counts["duplicate"],
                                 invalid=counts["invalid"], failed=counts["failed"])
        status = "completed" if not counts["failed"] else "completed_with_errors"
    except BaseException:
        store.update_job(job_id, status="failed", finished_at=time.time()); raise
    store.add_job_items(job_id, items)
    store.update_job(job_id, status=status, finished_at=time.time())
    return {"job_id": job_id, "status": status, "total": total, **{k: counts[k] for k in
            ("processed", "duplicate", "invalid", "failed")}, "latencies_ms": lat}


def resume_job(store, engine, job_id, raw_calls, **kw):
    """Re-run only calls that failed in `job_id` (idempotent anyway)."""
    failed = {i["call_id"] for i in store.get_job(job_id)["items"] if i["status"] == "failed"}
    return process_batch(store, engine, (r for r in raw_calls if r.get("call_id") in failed), **kw)
