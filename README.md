# VoxGuard — AI Voice-Agent Safety & Compliance Auditing (Yubi Campus Challenge, Problem 4)

## Status (read first)
| Component | Status |
|---|---|
| Audit engine, 8 policies, scoring, evidence, action validation | **Built, tested** |
| Schema validation, CSV/JSON/JSONL ingestion, PII redaction | **Built, tested** |
| SQLite persistence (calls, policies, policy_versions, audits, findings, jobs, job_items) | **Built, tested** |
| Bounded concurrent batch processing, retries, idempotency, recovery | **Built, tested** |
| Synthetic labeled dataset + benchmark harness (100 → 100,000 calls) | **Built, run** |
| FastAPI / Pydantic / SQLAlchemy HTTP API | **NOT built** (no network in the authoring sandbox) |
| React + Vite + Tailwind + Recharts dashboard (6 pages) | **NOT built** |
| Docker image | Dockerfile written, **never built** |

The core uses only the Python 3.12 standard library; `Store` exposes the query/update methods the API and
dashboard will call (`list_audits`, `get_audit`, `summary`, `get_job`, `update_policy`, `policy_history`).
No API-dependent numbers are claimed anywhere.

## Run
```
pip install -r requirements-dev.txt    # pytest only
sh tools/run_all.sh                    # tests + benchmarks (100/1k/10k), ~7 s measured
PYTHONPATH=src python -m voxguard.benchmark --sizes 100 1000 10000 100000 --workers 1 --out benchmarks/results.json
python tools/run_tests_stdlib.py       # fallback test runner if pytest is unavailable
```
With Docker: `docker build -t voxguard . && docker run voxguard` (unverified).

## Layout
`src/voxguard/` schema · redact · policies · engine · store · batch · datagen · benchmark ·
`tests/` (50 tests) · `benchmarks/results.json` · `SUBMISSION.md` · `Dockerfile`

## Design in brief
- **Speaker-aware**: only agent turns can violate policy; customer statements never produce findings.
- **Context**: negation/disclaimer lookback within the clause ("cannot guarantee", "never share your OTP", "beware of scammers…").
- **Action validation (P005/P006/P007)**: against per-call authorization (allowed types, `max_amount`, `verified`, consent flags); missing record ⇒ fail closed.
- **Scoring**: noisy-OR of `severity weight × confidence`, repeats within a policy decay ×0.5, critical floor 60; bounded [0,100]; contributions stored per finding.
- **Policies** are JSON; each edit creates a new immutable version, and audits record the versions used.
- **Privacy**: stored payloads and evidence quotes are redacted; raw transcripts are not persisted.

## Known limitations
- Rule-based detection is brittle to paraphrase: recall on the held-out paraphrase slice is 0.208.
- Headline precision/recall are optimistic (same author wrote templates and rules).
- Benchmarks were on 1 CPU with short synthetic calls; multi-core, real transcripts and non-SQLite DBs are unmeasured.
- Threads share the GIL; real CPU scaling needs processes or multiple workers.
- No authentication, rate limiting or encryption at rest.
