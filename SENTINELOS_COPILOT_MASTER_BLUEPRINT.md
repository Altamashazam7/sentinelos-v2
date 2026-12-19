# SENTINELOS — 10/10 MASTER BUILD BLUEPRINT (SCRATCH TO PRODUCTION)

> **How to use this file with GitHub Copilot in VS Code:**
> 1. Place this file at the root of an empty repository (or your existing `sentinelos` folder) as `SENTINELOS_COPILOT_MASTER_BLUEPRINT.md`.
> 2. Open **Copilot Chat (Agent Mode)** in VS Code.
> 3. Paste the **Kickoff Prompt** in Section 8.
> 4. Copilot must execute **one phase at a time**, run the verification command at the end of each phase, and wait for your green light before starting the next phase.

---

## 1. Role & Hard Engineering Rules for GitHub Copilot

You are a principal systems & AI engineer building **SentinelOS** from scratch into a reliable, production-grade, revenue-ready platform. Follow every rule below without exception:

1. **One phase at a time.** Never generate multiple phases in one shot. Finish the current phase, run its verification commands, summarize real test results, and stop.
2. **No fake success, no placeholders, no mocks in production paths.** Do not invent benchmark scores, fake PR URLs, or pretend a failed test passed. If an external credential (GitHub App, Sentry, Daytona, hosted LLM key) is missing, fail cleanly with explicit `UNAVAILABLE` / `BLOCKED` status.
3. **Safety & hardening are non-negotiable:**
   - Investigation is strictly **read-only**.
   - Applying/pushing patches is a **separate approval-gated action** requiring exact diff + test SHA-256 hash match and explicit human approval.
   - Never run LLM-generated code or tests directly on the host or inside the Railway API container—always run inside **Daytona** (cloud) or a **hardened Docker container** (local).
   - **Never hold a cloud sandbox open while waiting for an LLM call.** Generate patch first -> boot sandbox -> run red->green tests -> destroy/stop immediately (<45s target).
   - **Never clone repos inside the API process.** Worker-only shallow partial clones (`--depth=20 --filter=blob:none`) in scoped `/tmp` dirs, wiped in `finally:`.
   - Never weaken global Git config (`safe.directory` must be scoped per subprocess invocation only).
   - Never auto-merge pull requests.
   - Scrub secrets, API keys, bearer tokens, and PII **before** every LiteLLM call *and* before every Langfuse trace. Honor per-org `zero_prompt_logging=true`.
   - Keep Supabase `service_role` key strictly backend-only; never expose it to the frontend.
4. **Keep it lean.** Use a deterministic 4-stage pipeline (`Ingest -> Diagnose -> Patch & Validate -> Deliver & Learn`) rather than chatty, unverified multi-agent loops.
5. **Typed, tested, formatted.** Use Python 3.12+ type hints, Pydantic v2, `ruff`, `pytest`, and TypeScript strict mode. Every phase must add focused tests covering both happy paths and failure paths.
6. **Repository hygiene.** Never commit `.env`, private keys, tokens, or personal absolute paths (`/home/<user>`). Use environment variables and `.env.example`.

---

## 2. Product Definition & Locked-In 10/10 Stack

**Core Wedge:** *Connect GitHub + Sentry. When a failing CI workflow or production exception occurs, SentinelOS investigates the evidence, generates a minimal fix and a regression test that flips red -> green inside an isolated sandbox, and opens a review-ready pull request—never merging without human approval.*

**If confidence is low or sandbox validation fails:** Post a clean diagnostic triage comment (root cause + evidence + what failed) instead of a noisy PR.

**Secondary Module (optional):** Architecture evolution analysis (`POST /incident/evolve`) using repository inventory, Git history, and incident memory.

### Locked-In Production Stack

| Layer | Technology | Role & Rationale |
| :--- | :--- | :--- |
| **Frontend** | **Vercel** *(React 18 + TypeScript + Vite + Tailwind)* | Zero-config GitHub deploys, PR preview URLs, global CDN |
| **Database** | **Supabase** *(PostgreSQL + `pgvector` + RLS)* | Always-on Postgres for $25/mo Pro (SQLite for local offline mode); built-in `pgvector` for `repo_memory` |
| **Auth** | **Supabase Auth** *(GitHub OAuth)* | One-click GitHub login; FastAPI verifies JWTs (`sub`, `exp`, `aud`) and scopes every query by `org_id` |
| **Backend API + Worker** | **Railway** *(FastAPI + ARQ worker + Redis)* | One dashboard for API, async worker, and Redis with full WebSocket support; set hard spend cap on Day 1 |
| **Code Sandbox** | **Daytona** *(cloud)* + **Hardened Docker** *(local)* | Burst-only microVM/container isolation via `SandboxRunner` protocol ($200 free Daytona credit, no $150 Pro wall) |
| **LLM Router** | **LiteLLM Python SDK** *(in-process)* | 0% markup, no extra proxy server, routes between **NVIDIA NIM**, **Claude / Gemini / OpenAI**, and local **Ollama** (OpenRouter optional for quick model trials) |
| **Triggers & Git** | **GitHub App** + **Sentry** | Native CI failure + prod exception triggers, DB-first idempotent ingestion, PR feedback loop |
| **Billing** | **Stripe** | Team ($299/mo), Growth ($999/mo), Enterprise custom + usage overages |
| **Observability** | **Langfuse** *(LLM traces)* + **Sentry** *(app crashes)* | Token/cost/JSON-failure visibility with per-org `zero_prompt_logging` flag |
| **Dev Tooling** | **Linux / WSL2 + VS Code + Copilot + `uv` + `justfile` + `gh`** | Smooth one-command local workflow |

---

## 3. Target Directory Tree

```text
sentinelos/
├── .github/
│   ├── workflows/ci.yml
│   └── copilot-instructions.md
├── backend/
│   ├── pyproject.toml
│   ├── uv.lock
│   ├── .env.example
│   ├── Dockerfile
│   ├── Dockerfile.sandbox
│   ├── alembic.ini
│   ├── alembic/versions/
│   ├── app/
│   │   ├── __init__.py
│   │   ├── main.py
│   │   ├── settings.py
│   │   ├── db.py
│   │   ├── models.py              # SQLAlchemy ORM models
│   │   ├── schemas.py             # Pydantic request/response & LLM output schemas
│   │   ├── security.py            # Supabase JWT check, API keys, WS tickets, HMAC, secret/PII scrubber
│   │   ├── worker.py              # ARQ async worker + stuck-queued reconciliation sweep
│   │   ├── api/
│   │   │   ├── routes_health.py
│   │   │   ├── routes_incidents.py # Includes POST /incidents/{id}/ws-ticket
│   │   │   ├── routes_webhooks.py  # DB-first GitHub Actions, Sentry, Stripe
│   │   │   ├── routes_evolve.py
│   │   │   ├── routes_billing.py
│   │   │   └── routes_ws.py        # Ticket-authenticated WS /ws/incidents/replay
│   │   ├── services/
│   │   │   ├── llm_router.py       # LiteLLM SDK wrapper + scrubbing + repair-retry + cost ledger
│   │   │   ├── repository.py       # Allowlisted read-only git + shallow worker clones in /tmp
│   │   │   ├── worktree.py         # Isolated temp git worktree manager (wiped in finally)
│   │   │   ├── sandbox.py          # SandboxRunner + HardenedDockerSandbox + DaytonaSandbox (burst-only)
│   │   │   ├── memory.py           # Incident memory retrieval (SQLite / Supabase pgvector)
│   │   │   ├── github_app.py       # GitHub App JWT, PR creation, comment/review sync
│   │   │   ├── telemetry.py        # Structured JSON logs + scrubbed Langfuse hooks
│   │   │   └── billing.py          # Plan quotas & usage metering
│   │   └── pipeline/
│   │       ├── orchestrator.py     # Deterministic 4-stage state machine
│   │       ├── stage_ingest.py     # Pure-code evidence extraction
│   │       ├── stage_diagnose.py   # Root-cause hypothesis + confidence + target files
│   │       ├── stage_patch.py      # Minimal unified diff + regression test + guardrails
│   │       ├── stage_deliver.py    # Approval gate, apply-fix worktree, PR or triage comment
│   │       └── evolve.py           # Architecture risk & mini-RFC analyzer
│   └── tests/
│       ├── conftest.py
│       ├── test_health_and_db.py
│       ├── test_security_jwt_and_scrubber.py
│       ├── test_ws_tickets.py
│       ├── test_llm_router.py
│       ├── test_pipeline_ingest.py
│       ├── test_patch_guardrails.py
│       ├── test_sandbox_runners.py
│       ├── test_worktree_apply.py
│       ├── test_webhooks_dbfirst.py
│       └── test_billing_quotas.py
├── frontend/
│   ├── package.json
│   ├── vite.config.ts
│   ├── tsconfig.json
│   ├── vercel.json
│   └── src/
│       ├── main.tsx
│       ├── App.tsx
│       ├── lib/supabase.ts
│       ├── api/client.ts
│       ├── types/index.ts
│       ├── components/
│       │   ├── IncidentList.tsx
│       │   ├── ReplayTimeline.tsx
│       │   ├── DiffEvidenceView.tsx
│       │   ├── ApprovalPanel.tsx
│       │   └── RoiScorecard.tsx
│       └── pages/
│           ├── Dashboard.tsx
│           ├── IncidentDetail.tsx
│           └── Settings.tsx
├── eval/
│   ├── run_bench.py
│   └── sample_bugs.json
├── demo-repo/
│   ├── app.py
│   ├── test_app.py
│   └── setup_demo.py
├── docker-compose.yml
├── railway.toml
├── justfile
├── ARCHITECTURE.md
├── RUNBOOK.md
├── README.md
└── LICENSE
```

---

## 4. Core Data Models & Database Schema

Implement in `backend/app/models.py` (compatible with SQLite for local dev and Supabase PostgreSQL + `pgvector` for production):

1. **`organizations`**
   - `id` (UUID PK), `name`, `plan` (`free` | `team` | `growth` | `enterprise`), `stripe_customer_id`, `monthly_run_limit`, `max_concurrent_sandboxes` (int default 2), `zero_prompt_logging` (bool default `false`), `created_at`
2. **`memberships`** *(maps Supabase Auth users to orgs & roles)*
   - `id` (UUID PK), `org_id` (FK), `supabase_user_id` (text, indexed), `email` (text), `role` (`viewer` | `approver` | `admin`), `created_at`
3. **`repositories`**
   - `id` (UUID PK), `org_id` (FK), `full_name` (`owner/repo`), `default_branch`, `language` (`python` | `node` | `go`), `test_command`, `github_installation_id`, `active` (bool), `created_at`
4. **`incidents`**
   - `id` (UUID PK), `org_id` (FK), `repo_id` (FK nullable), `source` (`manual` | `github_actions` | `sentry` | `demo`), `external_id` (text, unique per `(source, external_id)` for DB-first idempotency), `title`, `status` (`queued` | `ingesting` | `diagnosing` | `patching` | `validating` | `awaiting_approval` | `triaged` | `applying` | `pr_opened` | `blocked` | `failed`), `severity`, `raw_payload_scrubbed` (JSON), `root_cause_json` (JSON nullable), `confidence` (float nullable), `pr_url` (nullable), `error_message` (nullable), `llm_cost_usd` (float default 0), `duration_ms` (int nullable), `enqueued_at` (nullable), `created_at`, `updated_at`
5. **`timeline_events`**
   - `id` (UUID PK), `incident_id` (FK), `stage`, `event_type` (`stage_start` | `stage_result` | `warning` | `error` | `approval`), `actor`, `message`, `payload_json` (JSON), `created_at`
6. **`patch_attempts`**
   - `id` (UUID PK), `incident_id` (FK), `attempt_number` (int), `target_files` (JSON list), `unified_diff` (text), `regression_test_path` (text), `regression_test_code` (text), `diff_sha256` (text), `test_sha256` (text), `files_changed` (int), `lines_changed` (int), `red_before_pass` (bool nullable), `green_after_pass` (bool nullable), `existing_tests_pass` (bool nullable), `sandbox_provider` (`docker` | `daytona`), `sandbox_duration_sec` (float nullable), `sandbox_stdout` (text), `sandbox_stderr` (text), `status` (`proposed` | `validated` | `rejected` | `blocked`), `block_reason` (text nullable), `created_at`
7. **`approvals`**
   - `id` (UUID PK), `incident_id` (FK), `patch_attempt_id` (FK), `approved_by` (text), `decision` (`approved` | `rejected`), `diff_sha256` (text), `test_sha256` (text), `reason` (text nullable), `created_at`
8. **`repo_memory`**
   - `id` (UUID PK), `repo_id` (FK nullable), `error_signature` (text, indexed), `root_cause_summary` (text), `patch_summary` (text), `outcome` (`merged` | `rejected` | `closed`), `feedback_reason` (text nullable), `embedding` (JSON float array on SQLite / `vector` on Supabase Postgres), `created_at`
9. **`usage_ledger`**
   - `id` (UUID PK), `org_id` (FK), `incident_id` (FK nullable), `event_type` (`llm_call` | `sandbox_run` | `verified_pr`), `provider`, `model`, `prompt_tokens`, `completion_tokens`, `cost_usd`, `billing_period` (`YYYY-MM`), `created_at`
10. **`api_keys`**
    - `id` (UUID PK), `org_id` (FK), `name`, `key_hash` (SHA-256), `role` (`viewer` | `approver` | `admin`), `revoked` (bool), `created_at`

---

## 5. The 6 Production Hardening Guarantees (Mandatory)

Copilot must explicitly enforce and test all six:

1. **Burst-Only Daytona Sandbox:** Never create or keep a Daytona sandbox alive during LLM inference. Generate patch + test completely -> spawn sandbox -> execute red->green tests -> stop/destroy immediately in `finally:` (hard 60s auto-stop, per-org concurrency cap).
2. **DB-First Webhook Ingestion:** `POST /webhooks/github` and `/webhooks/sentry` verify HMAC -> scrub secrets -> `INSERT` into Supabase/DB with unique `(source, external_id)` -> return `202 Accepted` -> enqueue ID to ARQ/Redis. Run a periodic sweep in `worker.py` that re-enqueues any `queued` incident stuck >60s.
3. **Single-Use Cross-Origin WS Tickets:** Browser connects from Vercel (`https://...`) to Railway (`wss://...`) using a short-lived ticket from `POST /incidents/{id}/ws-ticket` (valid 30s, single-use, stored in Redis or memory fallback) passed as `?ticket=...`. Never pass raw JWTs in WS query strings.
4. **Strict Supabase JWT Verification:** FastAPI verifies Bearer JWTs (`sub`, `exp`, `aud`, signature via `SUPABASE_JWT_SECRET` or JWKS) and resolves `(org_id, role)` from `memberships`. Every DB query filters strictly by `org_id`. `SUPABASE_SERVICE_ROLE_KEY` stays backend-only.
5. **Stateless API / Shallow Worker Clones:** API never clones repos. Worker uses `git clone --depth=20 --filter=blob:none` into an ephemeral `/tmp/sentinelos-<id>` directory and deletes it unconditionally in `finally:`.
6. **Zero-Leak Tracing:** Scrub secrets & PII before **both** LiteLLM and Langfuse. When `org.zero_prompt_logging=true`, send metadata only (model, tokens, latency, USD cost, schema pass/fail)—zero source code or prompt text.

---

## 6. Phase-by-Phase Execution Plan

### Phase 0 — Repo Bootstrap & Smooth Dev Tooling
**Create:**
- `backend/pyproject.toml` (`uv`, Python `>=3.12`; deps: `fastapi`, `uvicorn[standard]`, `pydantic`, `pydantic-settings`, `sqlalchemy[asyncio]`, `aiosqlite`, `asyncpg`, `alembic`, `httpx`, `litellm`, `arq`, `redis`, `PyJWT`, `python-dotenv`, `daytona-sdk` optional extra; dev: `pytest`, `pytest-asyncio`, `ruff`, `respx`)
- `backend/.env.example` (documented, zero real secrets)
- `justfile` (`just install`, `just dev`, `just worker`, `just test`, `just lint`, `just sandbox`, `just bench`, `just frontend`)
- `.pre-commit-config.yaml` (`ruff` check/format + `gitleaks`)
- `.github/copilot-instructions.md` (mirroring Section 1 + Section 5)
- `docker-compose.yml` (Redis + optional Postgres/pgvector + optional Ollama profile)
- `railway.toml`, `frontend/vercel.json`, `LICENSE` (MIT), `.gitignore`

**Verify:**
```bash
uv --version && ruff --version
just install
```

---

### Phase 1 — Settings, Database, Supabase JWT Auth, WS Tickets & Scrubber
**Create:**
- `backend/app/settings.py`: strongly typed `Settings` covering `SENTINELOS_ENV` (`local` | `prod`), `DATABASE_URL`, `REDIS_URL`, `SUPABASE_URL`, `SUPABASE_JWT_SECRET`, `SUPABASE_SERVICE_ROLE_KEY` (backend-only), `SENTINELOS_REPOSITORY_ROOT`, `SANDBOX_PROVIDER` (`docker` | `daytona`), `DAYTONA_API_KEY`, `SENTINELOS_DOCKER_IMAGE`, `LLM_MODEL` (LiteLLM model string, e.g., `ollama/qwen2.5-coder:7b`, `nvidia_nim/...`, `gemini/...`, `anthropic/...`), `LLM_FALLBACK_MODELS`, `LLM_API_KEY`, `MAX_DIFF_FILES` (3), `MAX_DIFF_LINES` (200), `MAX_PATCH_RETRIES` (2), `LANGFUSE_PUBLIC_KEY`, `LANGFUSE_SECRET_KEY`, `GITHUB_APP_ID`, `GITHUB_APP_PRIVATE_KEY`, `GITHUB_WEBHOOK_SECRET`, `SENTRY_WEBHOOK_SECRET`, `STRIPE_WEBHOOK_SECRET`, `SENTINELOS_AUTH_ENABLED`
- `backend/app/db.py`, `backend/app/models.py`, `backend/app/schemas.py`, Alembic initial migration
- `backend/app/security.py`:
  - Supabase JWT verifier + API key (`X-API-Key`) fallback + `org_id`/role dependency
  - Single-use 30-second WS ticket generator & consumer (Redis or thread-safe in-memory fallback)
  - HMAC-SHA256 webhook signature verifier (constant-time compare)
  - **Secret & PII Scrubber** (`scrub_text()` / `scrub_payload()`): redact AWS keys, GitHub tokens, OpenAI/Anthropic/Google/Stripe/Supabase keys, Bearer tokens, private key blocks, password query params, emails
- `backend/app/api/routes_health.py` (`GET /health` — never blocks on external LLM DNS/timeouts)
- `backend/app/main.py` (CORS scoped to `FRONTEND_ORIGINS`, lifespan DB init)
- Tests: `test_health_and_db.py`, `test_security_jwt_and_scrubber.py`, `test_ws_tickets.py`

**Verify:**
```bash
cd backend && uv run pytest -q tests/test_health_and_db.py tests/test_security_jwt_and_scrubber.py tests/test_ws_tickets.py
uv run ruff check .
```

---

### Phase 2 — LiteLLM SDK Router, Repair-Retry & Scrubbed Langfuse Tracing
**Create:**
- `backend/app/services/llm_router.py`:
  - In-process **LiteLLM Python SDK** wrapper (`complete_json(task, system_prompt, user_prompt, response_model, org, incident_id) -> LLMResult[T]`)
  - Supports **NVIDIA NIM, Claude, Gemini, OpenAI, OpenRouter, and local Ollama** via standard LiteLLM model strings + configured fallback chain
  - Scrubs secrets/PII **before** outbound call
  - Sets `turn_off_message_logging=True` when `org.zero_prompt_logging=True`
  - Bounded exponential backoff on transient/429/timeout errors
  - Strict Pydantic parsing with **1 repair-retry** on malformed JSON (passes validation error back); if still invalid, raises `LLMSchemaError` so pipeline blocks visibly
  - Writes tokens + USD cost to `usage_ledger`
- `backend/app/services/telemetry.py`: structured JSON logs + scrubbed Langfuse hook (respects `zero_prompt_logging`)
- Tests: `test_llm_router.py` (mocked LiteLLM testing success, fallback model, 429 retry, JSON repair->pass, JSON fail->`LLMSchemaError`, `zero_prompt_logging`, cost ledger write)

**Verify:**
```bash
cd backend && uv run pytest -q tests/test_llm_router.py
```

---

### Phase 3 — Read-Only Repo Service, Shallow Worker Clones & Memory
**Create:**
- `backend/app/services/repository.py`:
  - Strict path containment check (resolve symlinks, verify inside `SENTINELOS_REPOSITORY_ROOT`)
  - Scoped Git subprocess calls (`-c safe.directory=<exact_checkout_path>`)
  - Worker-only context manager `shallow_clone(repo_url, token, ref)` using `git clone --depth=20 --filter=blob:none` into `/tmp/sentinelos-<id>` with unconditional cleanup in `finally:`
  - Read-only helpers: `get_recent_commits()`, `get_diff()`, `read_file_snippet()`, `find_related_files()`, `get_dependency_manifest()`
- `backend/app/services/memory.py`: query/store `repo_memory` by `error_signature` similarity (cosine/token overlap on SQLite, `pgvector` on Supabase Postgres)
- `backend/app/pipeline/stage_ingest.py`: pure code (zero LLM calls) producing compact, token-budgeted `EvidenceBundle`
- Tests: `test_pipeline_ingest.py` (path-traversal/symlink escape rejection, secret scrubbing, truncation, shallow clone cleanup)

**Verify:**
```bash
cd backend && uv run pytest -q tests/test_pipeline_ingest.py
```

---

### Phase 4 — Deterministic 4-Stage Orchestrator, ARQ Worker & Reconciliation Sweep
**Create:**
- `backend/app/pipeline/stage_diagnose.py`: single LLM call returning `RootCauseHypothesis` (`summary`, `error_signature`, `target_files`, `fix_plan`, `confidence`, `evidence_refs`)
- `backend/app/pipeline/stage_patch.py`: generates minimal unified diff + regression test with strict guardrails (allowlisted paths, block `.github/` / `.env*` / lockfiles, cap `MAX_DIFF_FILES` & `MAX_DIFF_LINES`, valid hunk check, SHA-256 hashes)
- `backend/app/pipeline/orchestrator.py`: `ingest -> diagnose -> patch -> validate -> (awaiting_approval | triaged | blocked)` with persisted `timeline_events` and max `MAX_PATCH_RETRIES` feeding sandbox stderr back to `stage_patch`
- `backend/app/worker.py`: ARQ Redis worker + **60s stuck-`queued` reconciliation sweep**
- `backend/app/api/routes_incidents.py`: `POST /incidents` (DB-first `202`), `POST /incident/analyze`, `GET /incidents`, `GET /incidents/{id}`, `POST /incidents/{id}/ws-ticket`
- `backend/app/api/routes_ws.py`: `WS /ws/incidents/replay?ticket=...` (consumes single-use ticket, streams real persisted `timeline_events`, handles disconnects cleanly)
- Tests: `test_patch_guardrails.py`

**Verify:**
```bash
cd backend && uv run pytest -q tests/test_patch_guardrails.py
```

---

### Phase 5 — Burst-Only Sandbox Runners (Docker Local + Daytona Cloud)
**Create:**
- `backend/Dockerfile.sandbox`: minimal Python 3.12 non-root UID `10001` image with `pytest`
- `backend/app/services/sandbox.py`:
  - `SandboxRunner` protocol (`run_red_green(...) -> SandboxResult`)
  - `HardenedDockerSandbox` (local): `--network=none`, `--read-only` rootfs, limited `/tmp` tmpfs, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--cpus=1`, `--memory=512m`, `--pids-limit=64`, 60s timeout
  - `DaytonaSandbox` (cloud): **burst-only** (creates sandbox *only after* patch is generated, copies minimal files, runs red->green tests, stops & deletes in `finally:`, 60s hard auto-stop, checks org `max_concurrent_sandboxes`)
  - **Red -> Green Verification:**
    1. Regression test alone **FAILS** (`red_before_pass = True`)
    2. Patch + regression test **PASSES** (`green_after_pass = True`)
    3. Existing affected tests **PASS** (`existing_tests_pass = True`)
  - Language presets: Python (`pytest`), Node (`npm test` / `vitest`), Go (`go test ./...`)
- Tests: `test_sandbox_runners.py` (unit tests for both runners verifying unconditional teardown + concurrency cap + opt-in real Docker integration test)

**Verify:**
```bash
just sandbox
cd backend && uv run pytest -q tests/test_sandbox_runners.py
```

---

### Phase 6 — Approval-Gated Git Worktree Engine & GitHub App
**Create:**
- `backend/app/services/worktree.py`: temp isolated worktree on branch `sentinelos/fix-<short_id>`, applies exact approved diff + test, verifies `git diff --name-only`, wipes worktree in `finally:`
- `backend/app/services/github_app.py`: GitHub App JWT -> installation token (local `GITHUB_TOKEN` fallback only in `local`), PR creator (root cause + red->green output + cost + `diff_sha256`), triage commenter, PR merge/reject feedback sync to `repo_memory`
- `backend/app/pipeline/stage_deliver.py` + `POST /incident/apply-fix`: requires `approved: true`, `approver`, `patch_attempt_id`, exact matching `diff_sha256` & `test_sha256`; logs immutable `approvals` row; re-verifies sandbox; pushes branch (never `main`, never force-push); opens PR
- Tests: `test_worktree_apply.py` (local bare Git remote in `tmp_path`)

**Verify:**
```bash
cd backend && uv run pytest -q tests/test_worktree_apply.py
```

---

### Phase 7 — DB-First Webhooks (GitHub Actions, Sentry, Stripe) & Evolution Mode
**Create:**
- `backend/app/api/routes_webhooks.py`:
  - `POST /webhooks/github`: verify `X-Hub-Signature-256`, scrub, **DB-first insert** with idempotency on `(source, external_id)` -> `202` -> enqueue ARQ. Handles `workflow_run` failure + `pull_request`/`pull_request_review` feedback sync
  - `POST /webhooks/sentry`: verify `Sentry-Hook-Signature`, scrub, DB-first insert -> `202` -> enqueue ARQ
  - `POST /webhooks/stripe`: verify `Stripe-Signature`, update `organizations.plan` and `monthly_run_limit`
- `backend/app/pipeline/evolve.py` + `POST /incident/evolve`: architecture risks, refactoring mini-RFCs, cost notes
- Tests: `test_webhooks_dbfirst.py` (valid HMAC, invalid HMAC 401, duplicate idempotency, DB-persisted even when Redis enqueue fails, reconciliation sweep recovery)

**Verify:**
```bash
cd backend && uv run pytest -q tests/test_webhooks_dbfirst.py
```

---

### Phase 8 — Thin, High-Signal React/TypeScript Dashboard (Vercel-Ready)
**Create (`frontend/`):**
- Supabase Auth (GitHub OAuth login) in `src/lib/supabase.ts` — attaches Bearer JWT to REST calls; never holds `service_role`
- Components:
  1. **`RoiScorecard`**: Incidents, Verified PRs, Merged vs Rejected, Acceptance %, Median Time to PR, Avg Cost/Incident
  2. **`IncidentList`**: Filterable table with status/source badges, confidence, cost, age
  3. **`ReplayTimeline`**: Fetches short-lived WS ticket via `POST /incidents/{id}/ws-ticket`, streams `WS /ws/incidents/replay?ticket=...`, graceful reconnect + REST polling fallback
  4. **`DiffEvidenceView`**: Unified/side-by-side diff, stack trace + commit evidence, **Red-Before -> Green-After** logs
  5. **`ApprovalPanel`**: Exact `diff_sha256` & `test_sha256`, approver identity, **Approve & Open PR** vs **Reject (reason saved to `repo_memory`)**
  6. **`Settings`**: Connected LLM model, Sandbox provider (`docker`/`daytona`), `zero_prompt_logging` toggle, GitHub App/Sentry status, plan quota bar
- `frontend/vercel.json`: SPA rewrites

**Verify:**
```bash
cd frontend && npm ci && npm run build && npx tsc --noEmit
```

---

### Phase 9 — Billing, Plan Quotas & Role Enforcement
**Create:**
- `backend/app/services/billing.py`:
  - `free`: $0/mo, 1 repo, 10 runs/mo (OSS / BYOK / local Ollama)
  - `team`: $299/mo, 5 repos, 40 verified runs/mo ($6 overage)
  - `growth`: $999/mo, 20 repos, 150 verified runs/mo ($5 overage)
  - `enterprise`: custom, VPC/BYOC sandbox, SSO/RBAC, SLA
  - Enforces monthly quota before dispatching paid hosted LLM jobs
- `backend/app/api/routes_billing.py`: `GET /billing/usage`
- Role matrix: `viewer` (read-only), `approver` (+ `apply-fix`, `POST /incidents`), `admin` (+ API keys, settings, `zero_prompt_logging`)
- Tests: `test_billing_quotas.py`

**Verify:**
```bash
cd backend && uv run pytest -q tests/test_billing_quotas.py
```

---

### Phase 10 — Benchmark Harness, CI/CD, Deployment & Launch Kit
**Create:**
- `eval/run_bench.py` -> outputs `eval/results_<timestamp>.json` (`total_bugs`, `diagnosis_hit_rate`, `red_before_valid_rate`, `green_after_pass_rate`, `existing_tests_regression_rate`, `median_duration_sec`, `mean_cost_usd`, `blocked_invalid_json_count`)
- `demo-repo/` (`app.py`, `test_app.py`, `setup_demo.py`) — strictly disposable
- `.github/workflows/ci.yml`: `ruff`, `pytest`, frontend `tsc --noEmit` + `npm run build`, sandbox Docker build
- `backend/Dockerfile`, `railway.toml` (web + worker service commands), `ARCHITECTURE.md`, `RUNBOOK.md`, honest `README.md` (benchmark table marked `Not yet run` until real output exists)
- **Deploy Checklist:**
  1. Push frontend to **Vercel** (set `VITE_API_URL`, `VITE_SUPABASE_URL`, `VITE_SUPABASE_ANON_KEY`)
  2. Provision **Supabase** Postgres (`pgvector` enabled) + GitHub OAuth Auth *(upgrade to $25/mo Pro when live pilots begin so DB never pauses)*
  3. Deploy **Railway** API + ARQ worker + Redis (set hard spend cap on Day 1)
  4. Add **Daytona** API key + **LiteLLM** provider key (NVIDIA NIM / Gemini / Claude / OpenAI) + **Langfuse** keys + **Sentry** DSN
  5. Record one unedited **90-second live demo** (real failing test -> diff -> red->green sandbox -> real GitHub PR opened)

**Final Verification:**
```bash
just lint
just test
cd frontend && npm run build
docker build -f backend/Dockerfile.sandbox -t sentinel-os-sandbox:latest backend
```

---

## 7. API Contract Summary

| Method | Endpoint | Auth | Mode | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/health` | Public | Sync | Service health & integration status |
| `POST` | `/incidents` | `approver`+ | Async (`202`) | DB-first incident create & enqueue |
| `GET` | `/incidents` | `viewer`+ | Sync | Org-scoped paginated incident list |
| `GET` | `/incidents/{id}` | `viewer`+ | Sync | Full report, timeline, diffs, approvals |
| `POST` | `/incidents/{id}/ws-ticket` | `viewer`+ | Sync | Single-use 30s WebSocket auth ticket |
| `POST` | `/incident/analyze` | `approver`+ | Sync | Stateless log/trace/diff analysis |
| `POST` | `/incident/apply-fix` | `approver`+ | Sync/Async | Hash-verified worktree apply + PR |
| `POST` | `/incident/evolve` | `viewer`+ | Sync | Architecture risks & refactoring mini-RFCs |
| `WS` | `/ws/incidents/replay?ticket=...` | WS Ticket | Stream | Live cross-origin timeline stream |
| `POST` | `/webhooks/github` | HMAC | Async (`202`) | DB-first GitHub Actions + PR feedback |
| `POST` | `/webhooks/sentry` | HMAC | Async (`202`) | DB-first Sentry exception trigger |
| `POST` | `/webhooks/stripe` | HMAC | Sync | Plan/quota subscription sync |
| `GET` | `/billing/usage` | `viewer`+ | Sync | Monthly usage, cost & quota remaining |

---

## 8. Kickoff Prompt (Copy & Paste Into VS Code Copilot Agent Mode)

```text
Read SENTINELOS_COPILOT_MASTER_BLUEPRINT.md completely and follow all rules in Section 1 and Section 5 strictly.

Start with Phase 0 ONLY:
1. Create the repository scaffolding, backend/pyproject.toml (uv, Python 3.12+, including litellm, PyJWT, arq, redis, sqlalchemy[asyncio], aiosqlite, asyncpg, alembic, httpx, pydantic-settings), backend/.env.example, justfile, .pre-commit-config.yaml, .github/copilot-instructions.md, docker-compose.yml, railway.toml, frontend/vercel.json, .gitignore, and MIT LICENSE.
2. Do not start Phase 1 yet.
3. Run the Phase 0 verification commands and show me the exact output.
4. Wait for my confirmation before moving to Phase 1.
```