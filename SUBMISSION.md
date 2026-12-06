# VoxGuard — Submission (Problem 4)

Candidate Name: Shaik Afeefa Azmi<br>
Institution & Roll Identifier: VIT-AP, 23BCE9557<br>
GitHub Repository Link: https://github.com/Afeefa9500/yubi-challenge

**Scope disclosure:** only the audit core is built and verified (stdlib Python, SQLite, 50 tests, benchmarks). The FastAPI/Pydantic/SQLAlchemy API, React dashboard and Docker image are **not built or verified** (the authoring sandbox had no network or Docker).

## 1. Problem Definition
Autonomous voice agents can make unauthorized promises, leak PII, solicit credentials or claim actions they never performed. Target: continuously audit ~100,000 calls/day (~1.2/s average) and emit explainable, evidence-backed findings.

## 2. Solution Approach
Deterministic, speaker-aware rules plus structured action validation. Eight configurable policies (P001–P008). Every finding carries policy ID/version, severity, evidence, detection method and remediation. Risk score is a bounded noisy-OR.

## 3. User Interface Design
**Not built.** Planned: Overview, Call Audit Explorer, Batch Upload, Policy Management, Analytics, System Health, backed by `Store.list_audits/get_audit/summary/get_job/update_policy`, which exist and are tested.

## 4. System Architecture & Technical Approach
`schema` (validation, CSV/JSON/JSONL) → `engine` (detectors, scoring) → `batch` (bounded thread pool, chunked atomic commits) → `store` (SQLite: calls, policies, policy_versions, audits, findings, jobs, job_items). Negation/disclaimer detection looks at the clause before a match. Customer turns never yield findings. P005 validates actions against per-call authorization (allowed types, amount cap, verification), failing closed. P007 compares claims to action records. Stored payloads and evidence are PII-redacted.

## 5. Invariants
Tested: score ∈ [0,100] and monotone in findings; every finding has evidence resolving to a real turn span/action; evidence is agent-only and contains no raw PII; audits are deterministic; `call_id`+content hash is idempotent; conflicting content under an existing ID is rejected; commits are atomic; findings reference configured policies; unauthorized actions always flag.

## 6. Concurrency & Edge Conditions
Concurrency bounded by `workers`; in-flight work by `chunk_size`. Transient errors retry with backoff; failed chunks roll back and are recorded; resubmission or `resume_job` recovers. Results are identical for 1 vs 8 workers; 4 concurrent submitters insert each call once. Tested edges: invalid rows, in-batch duplicates, curly apostrophes, 5,000-char pathological inputs, spoofed "agent:" text.

## 7. Empirical Benchmarks & Performance Metrics
1 CPU, Python 3.12.3, synthetic data, seed 7, 1 worker, SQLite on local disk (`benchmarks/results.json`):

| Calls | Wall s | Calls/s | P50 ms | P95 ms | P99 ms | Micro F1 |
|---|---|---|---|---|---|---|
| 100 | 0.03 | 3205 | 0.140 | 0.215 | 0.295 | 0.952 |
| 1,000 | 0.35 | 2882 | 0.165 | 0.328 | 0.435 | 0.966 |
| 10,000 | 3.97 | 2519 | 0.191 | 0.374 | 0.486 | 0.970 |
| 100,000 | 37.0 | 2705 | 0.163 | 0.323 | 0.442 | 0.968 |

Latency = per-call analysis time only. At 100k: precision 1.000, recall 0.939. **These are optimistic**: templates and rules share an author. On the held-out paraphrase slice recall is **0.208** (precision 1.0). 4 workers gave 2918/s vs 2519/s at 10k on a 1-CPU machine, a small gain, with p99 rising to 11.7 ms.

## 8. Trade-Off Analysis & Scalability Limits
Rules are fast, auditable and reproducible but brittle to paraphrase (see 0.208); an ML/LLM second pass is needed for recall. 100k calls took 37 s here, i.e. ~2,700/s measured, far above the 1.2/s average, but this was one machine with synthetic short calls; real transcripts, multi-CPU behaviour and a networked DB are unmeasured. SQLite has a single writer and 100k rows used 154 MB; PostgreSQL would be required for multi-node. Python threads share the GIL, so CPU scaling needs processes. Raw transcripts are not stored (redacted only), so re-auditing needs the source.

## 9. AI Assistance Audit Log
Claude (Anthropic) generated all code in one session. Actual problems:
1. Assumed `pip install` would work; no network, so FastAPI/Pydantic/SQLAlchemy/pytest/React could not be installed. Redesigned as a stdlib core and disclosed the gap.
2. Engine bug: negation filter suppressed "Don't be stupid" (P008). Found via generator disagreements; fixed with a per-rule `neg_ignore`; regression test added.
3. Generator label bug: P005+P007 combos mislabeled P007 (a successful refund made the claim true). The engine was right; the generator was fixed.
4. Left dead code in `datagen.py`; removed.
5. Tests passed first time, so I injected three faults; all were caught.
Human review is still needed for policy wording and all unbuilt parts.
