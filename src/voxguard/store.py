"""SQLite persistence: calls (PII-redacted payload), policies, policy_versions, audits,
findings, jobs, job_items. One short-lived connection per operation; explicit transactions."""
from __future__ import annotations
import contextlib, copy, json, sqlite3, time
from .policies import SEVERITIES

SCHEMA = """
CREATE TABLE IF NOT EXISTS policies(policy_id TEXT PRIMARY KEY, current_version INTEGER NOT NULL, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS policy_versions(policy_id TEXT NOT NULL, version INTEGER NOT NULL, data TEXT NOT NULL,
  created_at REAL NOT NULL, PRIMARY KEY(policy_id, version));
CREATE TABLE IF NOT EXISTS calls(call_id TEXT PRIMARY KEY, content_hash TEXT NOT NULL, agent_id TEXT NOT NULL,
  payload TEXT NOT NULL, created_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS audits(audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
  call_id TEXT NOT NULL UNIQUE REFERENCES calls(call_id), risk_score REAL NOT NULL CHECK(risk_score BETWEEN 0 AND 100),
  band TEXT NOT NULL, policy_versions TEXT NOT NULL, explanation TEXT NOT NULL, duration_ms REAL NOT NULL, audited_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS findings(finding_id TEXT NOT NULL, audit_id INTEGER NOT NULL REFERENCES audits(audit_id),
  call_id TEXT NOT NULL, policy_id TEXT NOT NULL, policy_version INTEGER NOT NULL, severity TEXT NOT NULL,
  detection_method TEXT NOT NULL, confidence REAL NOT NULL, description TEXT NOT NULL, remediation TEXT NOT NULL,
  evidence TEXT NOT NULL, PRIMARY KEY(audit_id, finding_id));
CREATE INDEX IF NOT EXISTS ix_find_pol ON findings(policy_id); CREATE INDEX IF NOT EXISTS ix_find_call ON findings(call_id);
CREATE INDEX IF NOT EXISTS ix_aud_score ON audits(risk_score);
CREATE TABLE IF NOT EXISTS jobs(job_id TEXT PRIMARY KEY, status TEXT NOT NULL, total INTEGER NOT NULL DEFAULT 0,
  processed INTEGER NOT NULL DEFAULT 0, duplicates INTEGER NOT NULL DEFAULT 0, invalid INTEGER NOT NULL DEFAULT 0,
  failed INTEGER NOT NULL DEFAULT 0, created_at REAL NOT NULL, finished_at REAL);
CREATE TABLE IF NOT EXISTS job_items(job_id TEXT NOT NULL REFERENCES jobs(job_id), call_id TEXT, status TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0, error TEXT);
CREATE INDEX IF NOT EXISTS ix_items_job ON job_items(job_id);
"""
EDITABLE = {"name", "description", "severity", "enabled", "remediation", "rules", "params"}


class Store:
    def __init__(self, path: str):
        self.path = path
        with self._conn() as c:
            c.executescript(SCHEMA)

    def _conn(self):
        c = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL"); c.execute("PRAGMA synchronous=NORMAL")
        c.execute("PRAGMA foreign_keys=ON")
        return c

    @contextlib.contextmanager
    def tx(self):
        c = self._conn()
        try:
            c.execute("BEGIN IMMEDIATE")
            yield c
            c.execute("COMMIT")
        except BaseException:
            if c.in_transaction:
                c.execute("ROLLBACK")
            raise
        finally:
            c.close()

    # ---- policies ------------------------------------------------------
    def seed_policies(self, defaults):
        with self.tx() as c:
            for p in defaults:
                if c.execute("SELECT 1 FROM policies WHERE policy_id=?", (p["id"],)).fetchone():
                    continue
                d = dict(copy.deepcopy(p), version=1)
                s = json.dumps(d)
                c.execute("INSERT INTO policies VALUES(?,?,?)", (p["id"], 1, s))
                c.execute("INSERT INTO policy_versions VALUES(?,?,?,?)", (p["id"], 1, s, time.time()))

    def get_policies(self, enabled_only=False):
        with self._conn() as c:
            rows = c.execute("SELECT data FROM policies ORDER BY policy_id").fetchall()
        ps = [json.loads(r[0]) for r in rows]
        return [p for p in ps if p["enabled"]] if enabled_only else ps

    def update_policy(self, policy_id: str, changes: dict) -> dict:
        bad = set(changes) - EDITABLE
        if bad:
            raise ValueError(f"non-editable fields: {sorted(bad)}")
        if "severity" in changes and changes["severity"] not in SEVERITIES:
            raise ValueError(f"severity must be one of {SEVERITIES}")
        if "enabled" in changes and not isinstance(changes["enabled"], bool):
            raise ValueError("enabled must be boolean")
        with self.tx() as c:
            row = c.execute("SELECT data FROM policies WHERE policy_id=?", (policy_id,)).fetchone()
            if not row:
                raise KeyError(policy_id)
            d = json.loads(row[0]); d.update(changes); d["version"] += 1
            s = json.dumps(d)
            c.execute("UPDATE policies SET current_version=?, data=? WHERE policy_id=?", (d["version"], s, policy_id))
            c.execute("INSERT INTO policy_versions VALUES(?,?,?,?)", (policy_id, d["version"], s, time.time()))
        return d

    def policy_history(self, policy_id):
        with self._conn() as c:
            return [json.loads(r[0]) for r in c.execute(
                "SELECT data FROM policy_versions WHERE policy_id=? ORDER BY version", (policy_id,))]

    # ---- jobs ----------------------------------------------------------
    def create_job(self, job_id):
        with self.tx() as c:
            c.execute("INSERT INTO jobs(job_id,status,created_at) VALUES(?,?,?)", (job_id, "running", time.time()))

    def update_job(self, job_id, **kw):
        with self.tx() as c:
            sets = ",".join(f"{k}=?" for k in kw)
            c.execute(f"UPDATE jobs SET {sets} WHERE job_id=?", (*kw.values(), job_id))

    def add_job_items(self, job_id, items):
        if items:
            with self.tx() as c:
                c.executemany("INSERT INTO job_items VALUES(?,?,?,?,?)", [(job_id, *i) for i in items])

    def get_job(self, job_id):
        with self._conn() as c:
            j = c.execute("SELECT * FROM jobs WHERE job_id=?", (job_id,)).fetchone()
            if not j:
                return None
            items = c.execute("SELECT call_id,status,attempts,error FROM job_items WHERE job_id=?", (job_id,)).fetchall()
        return {**dict(j), "items": [dict(i) for i in items]}

    def mark_interrupted(self):
        """Failure recovery: jobs left 'running' by a crashed process become 'interrupted'.
        Re-submitting the same batch is idempotent (see commit_results)."""
        with self.tx() as c:
            return c.execute("UPDATE jobs SET status='interrupted', finished_at=? WHERE status='running'",
                             (time.time(),)).rowcount

    # ---- results (single atomic transaction per chunk) ---------------------
    def commit_results(self, items, _fail_after=None):
        out = {"inserted": 0, "duplicate": [], "conflict": []}
        with self.tx() as c:
            for n, (call, res) in enumerate(items):
                if _fail_after is not None and n >= _fail_after:
                    raise RuntimeError("injected failure")
                now = time.time()
                cur = c.execute("INSERT OR IGNORE INTO calls VALUES(?,?,?,?,?)",
                                (call.call_id, call.content_hash, call.agent_id,
                                 json.dumps(call.redacted_payload()), now))
                if cur.rowcount == 0:
                    h = c.execute("SELECT content_hash FROM calls WHERE call_id=?", (call.call_id,)).fetchone()[0]
                    (out["duplicate"] if h == call.content_hash else out["conflict"]).append(call.call_id)
                    continue
                aid = c.execute("INSERT INTO audits(call_id,risk_score,band,policy_versions,explanation,duration_ms,audited_at)"
                                " VALUES(?,?,?,?,?,?,?)",
                                (call.call_id, res.risk_score, res.band, json.dumps(res.policy_versions),
                                 json.dumps(res.explanation), res.duration_ms, now)).lastrowid
                c.executemany("INSERT INTO findings VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                              [(f["finding_id"], aid, call.call_id, f["policy_id"], f["policy_version"], f["severity"],
                                f["detection_method"], f["confidence"], f["description"], f["remediation"],
                                json.dumps(f["evidence"])) for f in res.findings])
                out["inserted"] += 1
        return out

    # ---- queries (used by the planned API) ------------------------------------
    def list_audits(self, *, min_score=None, max_score=None, policy_id=None, severity=None,
                    agent_id=None, limit=50, offset=0):
        q, a = ["SELECT a.call_id,a.risk_score,a.band,a.audited_at,c.agent_id FROM audits a JOIN calls c USING(call_id) WHERE 1=1"], []
        if min_score is not None: q.append("AND a.risk_score>=?"); a.append(min_score)
        if max_score is not None: q.append("AND a.risk_score<=?"); a.append(max_score)
        if agent_id: q.append("AND c.agent_id=?"); a.append(agent_id)
        if policy_id or severity:
            q.append("AND EXISTS(SELECT 1 FROM findings f WHERE f.call_id=a.call_id")
            if policy_id: q.append("AND f.policy_id=?"); a.append(policy_id)
            if severity: q.append("AND f.severity=?"); a.append(severity)
            q.append(")")
        q.append("ORDER BY a.risk_score DESC, a.call_id LIMIT ? OFFSET ?"); a += [min(max(limit, 1), 500), max(offset, 0)]
        with self._conn() as c:
            return [dict(r) for r in c.execute(" ".join(q), a)]

    def get_audit(self, call_id):
        with self._conn() as c:
            a = c.execute("SELECT * FROM audits WHERE call_id=?", (call_id,)).fetchone()
            if not a:
                return None
            call = c.execute("SELECT payload FROM calls WHERE call_id=?", (call_id,)).fetchone()[0]
            fs = c.execute("SELECT * FROM findings WHERE call_id=? ORDER BY policy_id,finding_id", (call_id,)).fetchall()
        d = dict(a); d["explanation"] = json.loads(d["explanation"]); d["policy_versions"] = json.loads(d["policy_versions"])
        d["call"] = json.loads(call)
        d["findings"] = [{**dict(f), "evidence": json.loads(f["evidence"])} for f in fs]
        return d

    def summary(self):
        with self._conn() as c:
            tot = c.execute("SELECT COUNT(*), COALESCE(AVG(risk_score),0) FROM audits").fetchone()
            return {"calls_audited": tot[0], "avg_risk_score": round(tot[1], 2),
                    "by_policy": {r[0]: r[1] for r in c.execute("SELECT policy_id,COUNT(*) FROM findings GROUP BY policy_id")},
                    "by_severity": {r[0]: r[1] for r in c.execute("SELECT severity,COUNT(*) FROM findings GROUP BY severity")},
                    "by_band": {r[0]: r[1] for r in c.execute("SELECT band,COUNT(*) FROM audits GROUP BY band")}}
