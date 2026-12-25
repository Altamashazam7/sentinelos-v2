# SentinelOS Runbook

## Local Development

### Prerequisites

- Python 3.12+ via [`uv`](https://docs.astral.sh/uv/)
- Node.js 20+ (Node 22 used in CI) for the frontend
- `just` task runner
- Git
- Docker Desktop / Docker Engine (for local hardened sandbox and optional Redis/Ollama compose services)

### One-time install

```bash
just install                  # uv sync --directory backend --all-extras
npm --prefix frontend install # frontend dashboard deps
cp backend/.env.example backend/.env
```

Edit `backend/.env` for your environment. Local offline defaults use SQLite (`sqlite+aiosqlite`), `SENTINELOS_ENV=local`, `SENTINELOS_AUTH_ENABLED=false` only in local mode, and `SANDBOX_PROVIDER=docker`. Never commit `.env` or real keys.

### Run

```bash
docker compose up -d redis          # ARQ queue (API can still serve health without it)
just dev                            # FastAPI on http://localhost:8000
just worker                         # ARQ worker + 60s stuck-queued sweep
just frontend                       # Vite dashboard on http://localhost:5173
```

Optional local services:

```bash
docker compose --profile postgres up -d   # Postgres 16 + pgvector
docker compose --profile ollama up -d     # local Ollama runtime
just sandbox                              # build sentinel-os-sandbox:latest
```

### Verify

```bash
uv run --directory backend ruff check .
uv run --directory backend ruff format --check .
uv run --directory backend pytest -q
cd frontend && npx tsc --noEmit && npm run build
```

### Demo repository

```bash
python demo-repo/setup_demo.py
```

Creates a disposable Git repository in a temporary directory (never inside the SentinelOS checkout by default) with a real failing `pytest` test. Run `pytest -q <printed-path>` to confirm the failure. Use the printed path for an `apply-fix` / demo workflow; delete it when done.

### Benchmark harness

```bash
just bench
# or
uv run --project backend python eval/run_bench.py --fixtures eval/sample_bugs.json --limit 2
```

Requirements: a configured LLM provider (`LLM_MODEL` plus `LLM_API_KEY` or provider-specific env var, or a reachable local Ollama) and an available sandbox (`docker` CLI with `sentinel-os-sandbox:latest` image, or `daytona` with `DAYTONA_API_KEY` and the optional `daytona` extra). If credentials/tools are missing, the harness writes an explicit `UNAVAILABLE`/`BLOCKED` JSON file and exits `2` — it never invents scores. Successful runs write `eval/results_<timestamp>.json`; that file is git-ignored. Each fixture runs in a disposable temp checkout cleaned in `finally:`.

## Environment Reference

Key settings live in `backend/.env.example`: `SENTINELOS_ENV`, `DATABASE_URL`, `REDIS_URL`, `FRONTEND_ORIGINS`, Supabase auth keys (`SUPABASE_URL`, `SUPABASE_JWT_SECRET`, backend-only `SUPABASE_SERVICE_ROLE_KEY`), `SENTINELOS_REPOSITORY_ROOT`, sandbox (`SANDBOX_PROVIDER`, `DAYTONA_API_KEY`, `SENTINELOS_DOCKER_IMAGE`), LLM (`LLM_MODEL`, `LLM_FALLBACK_MODELS`, `LLM_API_KEY`), patch guardrails (`MAX_DIFF_FILES`, `MAX_DIFF_LINES`, `MAX_PATCH_RETRIES`), observability (`LANGFUSE_*`, `SENTRY_DSN`), GitHub App, webhook secrets, and Stripe.

Production guard: `SENTINELOS_AUTH_ENABLED=false` is rejected when `SENTINELOS_ENV=prod`. `SUPABASE_SERVICE_ROLE_KEY` must remain backend-only.

## Deployment Checklist

1. **Supabase**: create project, enable Postgres + `pgvector`, enable GitHub OAuth Auth, configure RLS policies and seed organizations/memberships/repositories. Production migrations run automatically when the Railway API service deploys (`alembic upgrade head` via `python -m app.railway_api`); can also be run manually with `uv run --directory backend alembic upgrade head` and prod `DATABASE_URL`.
2. **Vercel**: import `frontend/`, set `VITE_API_URL`, `VITE_SUPABASE_URL`, `VITE_SUPABASE_ANON_KEY`. `frontend/vercel.json` provides SPA rewrites. Never set any `service_role` key in Vercel.
3. **Railway**: deploy `backend/Dockerfile`.
   - API service: start command from `railway.toml` (`python -m app.railway_api`, which runs `alembic upgrade head` then Uvicorn on `$PORT`), healthcheck `/health`.
   - Worker service: same image, override start command `arq app.worker.WorkerSettings`, no public domain, no healthcheck. Do not use the API wrapper here so worker replicas never run migrations.
   - Redis service: inject `REDIS_URL` into API and worker.
   - Set a hard workspace spend cap on Day 1.
   - Add required env vars (Supabase, LLM keys, sandbox provider/key, Langfuse, Sentry, GitHub App, webhook secrets, Stripe).
4. **GitHub App**: create app with repository contents/PR permissions and subscribe to workflow run + pull request events; set webhook URL to `https://<api>/webhooks/github`, configure `GITHUB_WEBHOOK_SECRET`, install on target repos.
5. **Sentry**: configure webhook URL `https://<api>/webhooks/sentry` and `SENTRY_WEBHOOK_SECRET`; optionally set `SENTRY_DSN` for backend crash reporting.
6. **Stripe**: create Team/Growth prices, set `STRIPE_SECRET_KEY`, `STRIPE_PRICE_TEAM`, `STRIPE_PRICE_GROWTH`, `STRIPE_WEBHOOK_SECRET`, point webhook to `https://<api>/webhooks/stripe`.
7. **Smoke checks**:
   - `GET /health` returns 200 quickly without blocking on external LLM DNS.
   - Trigger a test incident from the dashboard or API; confirm stages persist in timeline and WS replay works with a short-lived ticket.
   - Approve a validated patch with matching hashes; confirm branch/PR is created and never merged automatically.

## Operations & Troubleshooting

| Symptom | Check / Action |
| --- | --- |
| `queued` incidents stuck | Confirm Redis, API enqueue, and worker are running. Worker cron reconciles `queued` rows older than 60s. Check worker logs. |
| `/health` degraded | Inspect DB and integration status; health does not perform blocking LLM calls. Verify `DATABASE_URL`, network to Supabase, and secrets. |
| Incident `blocked` with JSON schema error | LLM returned invalid JSON twice (initial + one repair retry). Check provider/model output, Langfuse trace metadata, and incident error. Benchmark counts these in `blocked_invalid_json_count`. |
| Incident `blocked` with sandbox unavailable | Docker: daemon running and `sentinel-os-sandbox:latest` built (`just sandbox`). Daytona: `DAYTONA_API_KEY` set, `daytona-sdk` installed, concurrency cap not reached. |
| Incident `triaged` | Diagnosis confidence below threshold or sandbox red→green checks failed after retries; inspect timeline and sandbox stderr excerpts. |
| HTTP `402` quota exceeded | Organization reached plan run limit for billing period. Check `GET /billing/usage`; upgrade plan or wait for period reset. Free local-Ollama is exempt; enterprise is unlimited. |
| HTTP `403` role denied | RBAC: `viewer` read-only; `approver` adds incident create/apply-fix/evolve; `admin` adds org settings/API keys. Verify membership role. |
| HTTP `422` on org update | `max_concurrent_sandboxes` exceeds plan cap: free 1, team 3, growth 10, enterprise 50. |
| WS closes immediately | Tickets are single-use and expire in 30s. Request a fresh `POST /incidents/{id}/ws-ticket`; fallback to REST polling if Redis is down (memory store is per-process; production uses Redis). |
| Webhook duplicate/replay | HMAC failures return 401. Duplicate `(source, external_id)` returns idempotent `202` without duplicate incident. Stripe replay returns duplicate state without double applying. |
| Stuck or failed deploy | Check Railway build logs, verify `/health`, confirm non-root Dockerfile user and `PORT` binding. Roll back to previous image deploy if needed. |
| Secret leak suspicion | Rotate the affected key immediately, remove leaked logs/artifacts, and verify the scrubber/Langfuse `zero_prompt_logging` settings. Never paste secrets into issues or PRs. |

## 90-Second Unedited Demo Checklist

Record one continuous, unedited screen capture: real failing test → real generated diff → red→green sandbox logs → real GitHub PR opened. Never fake a PR URL or benchmark number.

- [ ] Start with a disposable demo repository from `python demo-repo/setup_demo.py` (or a real connected repo) and show `pytest -q <repo>` failing.
- [ ] Configure a real LLM provider and local Docker sandbox (`just sandbox`) or Daytona key; ensure `/health` is green and worker is running.
- [ ] Open the dashboard, incident detail, or API and start one incident with the failing test evidence.
- [ ] Show the persisted timeline moving through ingest → diagnose → patch → validate, including the real generated diff and sandbox red-before/green-after logs.
- [ ] Show `awaiting_approval` with `diff_sha256` and `test_sha256`, then approve as an approver with matching hashes.
- [ ] Show the created branch (`sentinelos/fix-...`) and real opened GitHub pull request URL in the browser; confirm SentinelOS did not merge it.
- [ ] Stop recording. The final cut must remain unedited and contain only real observed output.
