# SentinelOS Architecture

SentinelOS turns a failing CI workflow or production exception into a **review-ready pull request** with a minimal fix and a regression test that is proven **red before** and **green after** inside a disposable, isolated sandbox. SentinelOS never merges pull requests.

## System Topology

```text
GitHub / Sentry / Stripe webhooks ──► FastAPI API (Railway, stateless)
                                           │ HMAC verify → scrub → DB insert → 202
                                           ▼
                                    Supabase Postgres / SQLite
                                      + Redis (ARQ queue)
                                           │
                                           ▼
                                   ARQ worker (Railway)
                                     ├─ shallow checkout in /tmp (cleanup in finally)
                                     ├─ 4-stage pipeline
                                     ├─ LiteLLM SDK → hosted LLM / local Ollama
                                     ├─ burst-only sandbox (Docker / Daytona)
                                     └─ approval-gated worktree + GitHub App PR
                                           │
Browser (Vercel React/TS) ◄── REST + single-use WS ticket ──► API
```

### Locked-in stack

| Layer | Technology |
| --- | --- |
| Frontend | Vercel, React 18, TypeScript strict, Vite, Tailwind |
| Database | Supabase Postgres + `pgvector` (SQLite + `aiosqlite` for local offline mode) |
| Auth | Supabase Auth (GitHub OAuth) JWTs + backend API keys |
| Backend + worker | Railway, FastAPI, ARQ, Redis |
| Sandbox | Daytona (burst-only cloud) or hardened Docker (local) |
| LLM router | LiteLLM Python SDK in-process (NVIDIA NIM, Anthropic, Gemini, OpenAI, OpenRouter, Ollama) |
| Observability | Langfuse (scrubbed LLM traces) + Sentry (backend crashes) + structured JSON logs |
| Billing | Stripe subscriptions + plan quotas / usage ledger |
| Triggers | GitHub App + Sentry webhooks |

## Deterministic 4-Stage Pipeline

The worker executes `backend/app/pipeline/orchestrator.py` in a fixed state machine. Every transition persists a `timeline_events` row before the next stage starts.

1. **Ingest** (`stage_ingest.py`) — pure code, zero LLM calls. Scrubs secrets/PII, parses logs/stack traces, reads bounded read-only source context from the worker's shallow checkout, and produces a token-budgeted `EvidenceBundle`.
2. **Diagnose** (`stage_diagnose.py`) — one LiteLLM call returning a strict Pydantic `RootCauseHypothesis` (`summary`, `error_signature`, `target_files`, `fix_plan`, `confidence`, `evidence_refs`). Low confidence produces a triage outcome instead of a patch.
3. **Patch & Validate** (`stage_patch.py` + `sandbox.py`) — one LiteLLM call returning a strict `PatchProposal`. Guardrails reject forbidden paths (`.github/`, `.git/`, `.env*`, private keys, lockfiles), oversize diffs, invalid hunks, and malformed tests before any sandbox boots. The sandbox must prove three checks:
   - regression test **fails** before the patch (`red_before_pass=True`);
   - regression test **passes** after the patch (`green_after_pass=True`);
   - existing affected tests still **pass** (`existing_tests_pass=True`).

   Failures feed exact sandbox stderr into the next patch attempt (bounded by `MAX_PATCH_RETRIES`).
4. **Deliver & Learn** (`stage_deliver.py`, `worktree.py`, `github_app.py`) — validated attempts pause in `awaiting_approval`. A human approver submits `approved: true`, `patch_attempt_id`, and exact matching `diff_sha256` + `test_sha256`. The worker re-verifies in a sandbox, applies the exact diff in an isolated worktree on branch `sentinelos/fix-<short_id>`, pushes (never to `main`, never force-push), opens a PR, and records approval/feedback + incident memory.

LLM outputs use strict Pydantic parsing with **one repair retry**; a second failure raises `LLMSchemaError` and blocks the incident visibly (`blocked_invalid_json_count` in the benchmark harness).

## Backend Modules

- `backend/app/main.py`, `settings.py`, `db.py`, `models.py`, `schemas.py` — app factory, typed settings, async SQLAlchemy engine, 10 ORM models, strict API/LLM schemas.
- `backend/app/security.py` — Supabase JWT verification (HS256/JWKS), `X-API-Key` hashing/verification, role dependencies, single-use 30s WebSocket tickets (Redis + memory fallback), constant-time HMAC verification, secret/PII scrubber.
- `backend/app/services/llm_router.py` — scrubbed LiteLLM calls, fallback chain, bounded retries, Pydantic validation/repair, cost ledger writes, `zero_prompt_logging` metadata-only tracing.
- `backend/app/services/repository.py` — symlink-safe path containment, scoped `-c safe.directory=<checkout>` Git calls, worker-only shallow clones (`--depth=20 --filter=blob:none`, temp dir wiped in `finally:`).
- `backend/app/services/sandbox.py` — `SandboxRunner` protocol:
  - `HardenedDockerSandbox`: `--network=none`, read-only rootfs, tmpfs `/tmp`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, CPU/memory/PID limits, 60s timeout, cleanup in `finally:`.
  - `DaytonaSandbox`: creates only after patch generation, executes red→green, stops/deletes in `finally:`, 60s auto-stop, per-org concurrency cap.
- `backend/app/services/billing.py` — plan definitions, usage ledger aggregation, monthly quota enforcement before paid hosted LLM calls.
- `backend/app/api/` — health, incidents, analyze/apply-fix, ws replay, webhooks (GitHub/Sentry/Stripe), evolve, billing, organization, API keys.
- `backend/app/worker.py` — ARQ worker plus periodic sweep that re-enqueues `queued` incidents stuck longer than 60 seconds.

## Data Model

`organizations`, `memberships`, `repositories`, `incidents`, `timeline_events`, `patch_attempts`, `approvals`, `repo_memory`, `usage_ledger`, `api_keys`. SQLAlchemy types use portable JSON/vector variants: JSON + cosine/token overlap for SQLite, JSONB + `pgvector` on Postgres. Every tenant query filters by `org_id`.

## Security Boundaries and the 6 Hardening Guarantees

1. **Burst-only Daytona sandbox** — sandbox is never created during LLM inference; it boots after patch generation, stops/deletes in `finally:`, enforces hard timeout and per-org concurrency cap.
2. **DB-first webhook ingestion** — verify HMAC → scrub → insert with unique `(source, external_id)` → return `202` → enqueue; worker reconciliation sweep recovers stuck `queued` rows after 60s.
3. **Single-use cross-origin WS tickets** — browser obtains a 30s single-use ticket from `POST /incidents/{id}/ws-ticket` and connects with `?ticket=...`; raw JWTs are never placed in WebSocket query strings.
4. **Strict Supabase JWT verification** — validate signature, `exp`, `aud`, resolve `(org_id, role)` from memberships; all queries scoped by `org_id`; `SUPABASE_SERVICE_ROLE_KEY` stays backend-only.
5. **Stateless API / shallow worker clones** — API never clones repositories; workers shallow-clone into ephemeral temp directories and delete them unconditionally; Git safe-directory is scoped only per subprocess.
6. **Zero-leak tracing** — scrub secrets/PII before every LiteLLM call and every Langfuse trace; `zero_prompt_logging=true` sends metadata only (model, tokens, latency, USD cost, schema pass/fail).

Additional controls: investigation is read-only; applying/pushing requires exact diff/test SHA-256 match plus human approval; RBAC matrix is `viewer` (read) / `approver` (+ create incidents, apply-fix, evolve) / `admin` (+ organization settings, API keys); plan-tier `max_concurrent_sandboxes` cap is enforced on organization updates; PRs are never auto-merged.

## Dashboard

`frontend/` is a Vite React/TypeScript app with `RoiScorecard`, filterable `IncidentList`, `ReplayTimeline` (ticket-authenticated WS with REST fallback), `DiffEvidenceView` (diff + stack/commit evidence + red→green logs), `ApprovalPanel` (hash-verified approve/reject), and `Settings` (model/sandbox/provider status, `zero_prompt_logging`, quota bar). Supabase anon key and user JWT are used client-side; `service_role` is never exposed.

## Benchmark Harness

`eval/run_bench.py` loads `eval/sample_bugs.json` (real public bug fixtures with pre-fix base commits and expected source files), creates disposable shallow checkouts, runs the actual orchestrator with the configured LLM router and sandbox runner, and writes `eval/results_<timestamp>.json` with measured metrics. Missing LLM credentials or sandbox dependencies write an explicit `UNAVAILABLE`/`BLOCKED` result and exit non-zero; no results are fabricated.
