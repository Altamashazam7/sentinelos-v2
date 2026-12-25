# SentinelOS

**Connect GitHub + Sentry. When a failing CI workflow or production exception occurs, SentinelOS investigates the evidence, generates a minimal fix and a regression test that flips red → green inside an isolated sandbox, and opens a review-ready pull request — never merging without human approval.**

If confidence is low or sandbox validation fails, SentinelOS posts a clean diagnostic triage result (root cause + evidence + what failed) instead of a noisy PR.

## Quickstart

```bash
just install              # uv sync --directory backend --all-extras
cp backend/.env.example backend/.env
docker compose up -d redis
just sandbox              # build local hardened sandbox image
just dev                  # FastAPI API on http://localhost:8000
just worker               # ARQ worker + 60s reconciliation sweep
just frontend             # Vite dashboard on http://localhost:5173
```

Production (Railway API deploy) applies Alembic migrations automatically (`python -m app.railway_api` runs `alembic upgrade head` before Uvicorn); for manual/local Postgres runs: `uv run --directory backend alembic upgrade head`. Local SQLite initializes its schema automatically.

Useful commands:

```bash
just test                 # backend pytest
just lint                 # ruff check + format check
just bench                # benchmark harness → eval/results_<timestamp>.json
python demo-repo/setup_demo.py   # disposable demo repo with a real failing test
```

See [RUNBOOK.md](RUNBOOK.md) for local setup, environment variables, deployment, and troubleshooting. See [ARCHITECTURE.md](ARCHITECTURE.md) for the pipeline, data model, and security design.

## Locked-In Stack

| Layer | Technology |
| --- | --- |
| Frontend | Vercel, React 18, TypeScript strict, Vite, Tailwind |
| Database | Supabase Postgres + `pgvector` + RLS (SQLite + `aiosqlite` for local offline mode) |
| Auth | Supabase Auth (GitHub OAuth), strict JWT verification, backend API keys |
| API + Worker | Railway: FastAPI + ARQ + Redis |
| Sandbox | Daytona (burst-only cloud) + hardened Docker (local) |
| LLM Router | LiteLLM Python SDK in-process (NVIDIA NIM, Anthropic, Gemini, OpenAI, OpenRouter, Ollama) |
| Observability | Langfuse (scrubbed LLM traces) + Sentry (app crashes) + JSON logs |
| Billing | Stripe (Team $299/mo, Growth $999/mo, Enterprise custom, usage overages) |
| Triggers & Git | GitHub App + Sentry webhooks, approval-gated PRs |

## How It Works

A deterministic 4-stage worker pipeline replaces unverified chat loops:

1. **Ingest** — scrubs secrets/PII, extracts failing logs/stack traces, and builds a token-budgeted evidence bundle with zero LLM calls.
2. **Diagnose** — one strict-JSON LiteLLM call produces a root-cause hypothesis, target files, fix plan, and confidence score.
3. **Patch & Validate** — one strict-JSON LiteLLM call produces a minimal unified diff + regression test; guardrails reject forbidden paths, oversized diffs, and invalid hunks. A burst-only sandbox must prove:
   - regression test fails before the patch (red),
   - regression test passes after the patch (green),
   - existing affected tests still pass.

   Exact sandbox stderr feeds bounded repair retries. Invalid LLM JSON gets one repair retry, then blocks visibly.
4. **Deliver & Learn** — validated patches wait in `awaiting_approval`. Applying requires explicit human approval plus exact `diff_sha256` and `test_sha256` matches, re-verifies in a sandbox, applies in an isolated worktree, pushes a branch (`sentinelos/fix-...`, never `main`), and opens a GitHub PR — never auto-merged. Rejections and feedback are stored for incident memory.

## Security & Hardening Guarantees

1. **Burst-Only Daytona Sandbox** — sandbox is never kept alive during LLM inference; generate patch first → boot sandbox → execute red→green → destroy/stop in `finally:` (<45s target, 60s hard cap, per-org concurrency cap).
2. **DB-First Webhook Ingestion** — verify HMAC → scrub secrets → insert with unique `(source, external_id)` → `202 Accepted` → enqueue ARQ; periodic worker sweep re-enqueues `queued` incidents stuck >60s.
3. **Single-Use Cross-Origin WS Tickets** — browser fetches a 30s single-use ticket via `POST /incidents/{id}/ws-ticket` and connects to `WS /ws/incidents/replay?ticket=...`; raw JWTs never appear in query strings.
4. **Strict Supabase JWT Verification** — signatures, `exp`, and `aud` verified; `(org_id, role)` resolved from `memberships`; every DB query scoped by `org_id`; `SUPABASE_SERVICE_ROLE_KEY` stays backend-only.
5. **Stateless API / Shallow Worker Clones** — API never clones repos; worker uses `git clone --depth=20 --filter=blob:none` in disposable temp dirs deleted unconditionally in `finally:`; Git `safe.directory` is scoped per subprocess only.
6. **Zero-Leak Tracing** — secrets/PII scrubbed before both LiteLLM calls and Langfuse traces; `org.zero_prompt_logging=true` traces metadata only (model, tokens, latency, USD cost, schema pass/fail).

Additional controls: read-only investigation, approval-gated push requiring exact diff/test SHA-256 match, secret/PII scrubber (cloud keys, bearer tokens, private keys, password params, emails), role matrix `viewer` / `approver` / `admin`, plan-tier sandbox concurrency caps (free 1, team 3, growth 10, enterprise 50). Missing credentials or sandboxes fail cleanly with `UNAVAILABLE`/`BLOCKED` — never fake success.

## Benchmark

Benchmark results are reported **only** from real runs of `eval/run_bench.py` against public bug fixtures. No numbers are estimated or hardcoded. Missing LLM credentials or sandbox dependencies fail cleanly as `UNAVAILABLE`/`BLOCKED`.

```bash
just bench
# writes eval/results_<timestamp>.json
```

### Measured live results (`daytona` sandbox, `gemini/gemini-flash-lite-latest`)

| Metric | `pallets/flask#1528` (1 fixture) | `flask#1528` + `httpx#3441` (2 fixtures) |
| --- | --- | --- |
| Result file | `eval/results_20261220T140520Z.json` | `eval/results_20261220T141351Z.json` |
| Total bugs | 1 | 2 |
| Diagnosis hit rate | 1.0 | 0.5 |
| Red-before valid rate | 1.0 | 0.0 |
| Green-after pass rate | 0.0 | 0.0 |
| Existing tests regression rate | 0.0 | 0.0 |
| Median duration (sec) | 193.75 | 62.15 |
| Mean cost (USD) | $0.014641 | $0.004953 |
| Blocked invalid JSON count | 0 | 1 |

**Honest note:** these are real, unedited runs using the free-tier `gemini/gemini-flash-lite-latest` model (DeepSeek returned HTTP 402 zero balance; `gemini-4-neon` returned HTTP 429 free-tier rate limit). Neither run produced a green verified patch: the first was blocked at patch generation on an invalid unified diff after repair retries, and the second blocked one fixture on invalid JSON and triaged the other below the 0.50 confidence threshold. Stronger coding models are recommended for a higher `green_after_pass_rate`.

**Live deployment:** dashboard at [https://sentinelos-v2.vercel.app](https://sentinelos-v2.vercel.app) · API health at [https://sentinelos-v2-production.up.railway.app/health](https://sentinelos-v2-production.up.railway.app/health).

Sample fixtures in `eval/sample_bugs.json` are real public bugs with pre-fix base commits and expected source files (`pallets/flask#1528`, `encode/httpx#3441`). The harness clones each fixture into a disposable temp checkout, runs the real orchestrator, records measured metrics, and deletes the checkout in `finally:`. It never mutates this repository.

## 90-Second Live Demo Checklist

Record **one unedited, continuous 90-second capture** showing real behavior:

- [ ] Show a real failing test (`python demo-repo/setup_demo.py`, then `pytest -q <tmp-repo>`).
- [ ] Configure a real LLM provider + Docker (`just sandbox`) or Daytona key; confirm `/health` and worker are running.
- [ ] Trigger an incident from the dashboard or API with the failing test evidence.
- [ ] Show the live/persisted timeline: ingest → diagnose → patch → validate, with the real diff and red-before/green-after sandbox logs.
- [ ] Show `awaiting_approval` with exact `diff_sha256` + `test_sha256`, approve it, and let the worker apply + push the branch.
- [ ] Open the **real GitHub PR URL** in the browser and confirm it is open, review-ready, and not merged.
- [ ] Do not edit or cut the recording; never substitute a placeholder PR URL.

## Repository Layout

```text
backend/         FastAPI API, ARQ worker, orchestrator/stages, services, tests, Dockerfiles, Alembic
frontend/        React 18 + TypeScript + Vite dashboard (Vercel-ready)
eval/            run_bench.py + real public bug fixtures
demo-repo/       Disposable broken FastAPI/Python demo (setup_demo.py creates temp Git repo)
.github/         CI workflow (backend lint+tests, Docker sandbox integration, frontend build)
```

## License

MIT — see [LICENSE](LICENSE).
