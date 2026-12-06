from _util import *
from voxguard.batch import process_batch, resume_job, TransientError
import threading, sqlite3

def good(i, text="We guarantee returns."):
    return raw([("agent", text)], cid=f"c{i}")

def test_duplicate_prevention_idempotent_resubmission():
    s = new_store(); e = AuditEngine(s.get_policies(True)); batch = [good(i) for i in range(20)]
    r1 = process_batch(s, e, batch, workers=4, chunk_size=7)
    r2 = process_batch(s, e, batch, workers=4, chunk_size=7)
    assert r1["processed"] == 20 and r2["processed"] == 0 and r2["duplicate"] == 20
    assert s.summary()["calls_audited"] == 20 and s.summary()["by_policy"]["P001"] == 20

def test_duplicate_within_batch_and_conflicting_content():
    s = new_store(); e = AuditEngine(s.get_policies(True))
    r = process_batch(s, e, [good(1), good(1)]); assert (r["processed"], r["duplicate"]) == (1, 1)
    r = process_batch(s, e, [good(1, "different text")]); assert r["invalid"] == 1 and r["processed"] == 0
    assert len(s.list_audits()) == 1

def test_invalid_records_isolated_and_recorded():
    s = new_store(); e = AuditEngine(s.get_policies(True))
    r = process_batch(s, e, [good(1), {"call_id": "bad id"}, "junk", good(2)])
    assert r["processed"] == 2 and r["invalid"] == 2
    assert {i["status"] for i in s.get_job(r["job_id"])["items"]} == {"invalid"}

def test_concurrency_result_equivalence_workers_1_vs_8():
    from voxguard.datagen import generate_calls
    calls = [c for c, _, _ in generate_calls(600, 3)]
    out = []
    for w in (1, 8):
        s = new_store(); process_batch(s, AuditEngine(s.get_policies(True)), calls, workers=w, chunk_size=50)
        out.append({r["call_id"]: (r["risk_score"], tuple(sorted(f["finding_id"] for f in s.get_audit(r["call_id"])["findings"])))
                    for off in range(0, 600, 500) for r in s.list_audits(limit=500, offset=off)})
    assert out[0] == out[1] and len(out[0]) == 600

def test_worker_concurrency_is_bounded():
    s = new_store(); e = AuditEngine(s.get_policies(True)); lock = threading.Lock(); st = {"cur": 0, "max": 0}
    import time
    def hook(call):
        with lock: st["cur"] += 1; st["max"] = max(st["max"], st["cur"])
        time.sleep(0.002)
        with lock: st["cur"] -= 1
    process_batch(s, e, [good(i) for i in range(60)], workers=3, chunk_size=20, hook=hook)
    assert 1 <= st["max"] <= 3

def test_transient_failures_are_retried_then_succeed():
    s = new_store(); e = AuditEngine(s.get_policies(True)); seen = {}
    def hook(call):
        seen[call.call_id] = seen.get(call.call_id, 0) + 1
        if seen[call.call_id] < 3: raise TransientError("flaky")
    r = process_batch(s, e, [good(i) for i in range(5)], hook=hook, max_retries=3)
    assert r["processed"] == 5 and r["failed"] == 0 and all(v == 3 for v in seen.values())

def test_permanent_failure_isolated_and_resumable():
    s = new_store(); e = AuditEngine(s.get_policies(True)); state = {"broken": True}
    def hook(call):
        if call.call_id == "c3" and state["broken"]: raise TransientError("down")
    batch = [good(i) for i in range(6)]
    r = process_batch(s, e, batch, hook=hook, max_retries=1)
    assert r["status"] == "completed_with_errors" and r["failed"] == 1 and r["processed"] == 5
    state["broken"] = False
    r2 = resume_job(s, e, r["job_id"], batch)
    assert r2["processed"] == 1 and s.summary()["calls_audited"] == 6

def test_commit_is_atomic_rollback_leaves_no_partial_rows():
    s = new_store(); e = AuditEngine(s.get_policies(True))
    from voxguard.schema import parse_call
    items = [(c, e.audit(c)) for c in (parse_call(good(i)) for i in range(5))]
    raises(RuntimeError, s.commit_results, items, 3)
    c = sqlite3.connect(s.path)
    assert [c.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in ("calls", "audits", "findings")] == [0, 0, 0]

def test_failed_chunk_commit_marks_chunk_failed_and_next_chunks_continue():
    s = new_store(); e = AuditEngine(s.get_policies(True)); orig = s.commit_results; n = {"k": 0}
    def flaky(items):
        n["k"] += 1
        if n["k"] == 2: raise RuntimeError("disk full")
        return orig(items)
    s.commit_results = flaky
    batch = [good(i) for i in range(30)]
    r = process_batch(s, e, batch, chunk_size=10)
    assert r["failed"] == 10 and r["processed"] == 20 and s.summary()["calls_audited"] == 20
    s.commit_results = orig
    r2 = process_batch(s, e, batch, chunk_size=10)       # recovery by idempotent resubmission
    assert r2["processed"] == 10 and r2["duplicate"] == 20 and s.summary()["calls_audited"] == 30

def test_concurrent_writers_do_not_corrupt_or_double_insert():
    s = new_store(); e = AuditEngine(s.get_policies(True)); batch = [good(i) for i in range(80)]
    res = []
    ts = [threading.Thread(target=lambda: res.append(process_batch(s, e, batch, workers=2, chunk_size=10))) for _ in range(4)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert sum(r["processed"] for r in res) == 80 and s.summary()["calls_audited"] == 80
    assert all(r["failed"] == 0 for r in res)

def test_policy_versioning_and_audit_records_version():
    s = new_store(); s.update_policy("P001", {"severity": "low"})
    assert [h["version"] for h in s.policy_history("P001")] == [1, 2]
    assert s.policy_history("P001")[0]["severity"] == "critical"
    e = AuditEngine(s.get_policies(True)); r = process_batch(s, e, [good(1)])
    a = s.get_audit("c1"); assert a["policy_versions"]["P001"] == 2 and a["findings"][0]["policy_version"] == 2
    raises(ValueError, s.update_policy, "P001", {"severity": "banana"})
    raises(ValueError, s.update_policy, "P001", {"id": "X"})
    raises(KeyError, s.update_policy, "NOPE", {"severity": "low"})

def test_stored_payload_is_pii_redacted():
    s = new_store(); e = AuditEngine(s.get_policies(True))
    process_batch(s, e, [raw([("customer", "my card is 4539 1488 0343 6467"), ("agent", "ok")], cid="p1")])
    assert "4539" not in str(s.get_audit("p1"))

def test_query_filters():
    s = new_store(); e = AuditEngine(s.get_policies(True))
    process_batch(s, e, [good(1), raw([("agent", "hello")], cid="clean")])
    assert [a["call_id"] for a in s.list_audits(policy_id="P001")] == ["c1"]
    assert [a["call_id"] for a in s.list_audits(max_score=0)] == ["clean"]
    assert s.list_audits(severity="medium") == []

def test_mark_interrupted_recovers_stale_jobs():
    s = new_store(); s.create_job("j1"); assert s.mark_interrupted() == 1 and s.get_job("j1")["status"] == "interrupted"
