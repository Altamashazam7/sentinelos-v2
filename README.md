# SentinelOS v2

**Live human-gated SaaS that turns failed GitHub Actions CI runs into sandbox-verified bot pull requests.**

[Live Dashboard](https://sentinelos-v2.vercel.app) · [API Health](https://sentinelos-v2-production.up.railway.app/health) · [Repository](https://github.com/Altamashazam7/sentinelos-v2)

![Python 3.12](https://img.shields.io/badge/Python-3.12-1E3A5F?style=flat-square&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=flat-square&logo=fastapi&logoColor=white)
![React](https://img.shields.io/badge/React-TypeScript-2B5B84?style=flat-square&logo=react&logoColor=white)
![Daytona](https://img.shields.io/badge/Sandbox-Daytona%20EU-111827?style=flat-square)
![Status](https://img.shields.io/badge/Status-Live%20Production-16A34A?style=flat-square)

---

## Overview

SentinelOS v2 automates CI failure triage without sacrificing human control. When a GitHub Actions workflow fails, it ingests and scrubs the failure logs, locates the offending code symbol, generates a minimal unified-diff patch alongside a standalone regression test, proves the fix inside an isolated **Daytona EU Python 3.12 sandbox**, and waits for SHA-256-verified human approval before opening a pull request via the `sentinelos-v2-app[bot]` GitHub App.

**Never auto-merges.** Every patch passes red-before, green-after, and existing-test verification plus cryptographic hash checks (`diff_sha256` and `test_sha256`) before checkout and push.

---

## Architecture & 6-Stage Pipeline

```mermaid
flowchart LR
  A["1. Ingest<br/>(GitHub Actions Logs)"] --> B["2. Diagnose<br/>(Symbol Lookup + JSON)"]
  B --> C["3. Patch<br/>(Unified Diff + Test)"]
  C --> D["4. Sandbox Verify<br/>(Daytona EU Py3.12)"]
  D --> E["5. Human Gate<br/>(SHA-256 Approval)"]
  E --> F["6. Open Bot PR<br/>(Ephemeral Checkout)"]
```

| Stage | What Happens |
| --- | --- |
| **1. Ingest** | Downloads failed GitHub Actions logs with manual-redirect `Authorization` stripping (1 MB cap, 100 KB tail) and redacts secrets. |
| **2. Diagnose** | Runs bounded read-only symbol-definition lookup (`find_symbol_definitions()`) across repository source files and produces structured root-cause JSON. |
| **3. Patch** | Generates a strict unified diff plus a new standalone `test_sentinelos_regression_*.py` test, deterministically recounts `@@` hunk headers, and rejects Codex patch markers. |
| **4. Sandbox Verify** | Bootstraps allowlisted Python dependencies inside an isolated Daytona EU sandbox (`Python 3.12.10`, `pytest 9.2.0`, `git 2.39.5`) and verifies red-before, green-after, and existing tests. |
| **5. Human Gate** | Displays diff, test output, confidence, and cost in the dashboard. Approval verifies exact `diff_sha256` and `test_sha256` hashes before proceeding. |
| **6. Ephemeral PR** | Executes `ephemeral_apply_checkout()` across separate API/worker containers using per-command `GIT_CONFIG_*` HTTP `extraHeader` auth (tokens never hit URLs or `.git/config`) and opens the bot PR. |

---

## Verified Production Proof & Benchmarks

### Live End-to-End Canary Run (`Altamashazam7/sentinelos-canary`)

| Metric | Verified Result |
| --- | --- |
| Pull Request | PR #1 merged into `main` (`4aa979d`, `+2 / -2` in `app/pricing.py`) |
| Author | `sentinelos-v2-app[bot]` (human-approved) |
| Confidence | `95%` |
| Validation | Red-before passed · Green-after passed · Existing tests passed |
| Duration | `1m 9s` total / `7.16s` Daytona sandbox |
| LLM Cost | `$0.0088` |

### Dashboard ROI Scorecard (Verified `2026-12-25`)

| Metric | Value |
| --- | --- |
| Incidents Processed | `8` |
| Verified PRs | `1` |
| Median Time to PR | `3m 8s` |
| Average Cost / Incident | `$0.0060` |

### Modern 5-Bug Python 3.12 Benchmark (`eval/modern_bugs.json`)

Fixtures: `more-itertools` (#1128, #1285), `funcy` (#190), `urllib3` (#5177, #5305) — run in Daytona EU.

| Metric | Baseline (`results_20261225T032145Z.json`) | After Localization & Guardrail Fixes (`results_20261225T040122Z.json`) |
| --- | --- | --- |
| Completed Fixtures | 3 / 5 (network checkout errors on 4–5) | **5 / 5** |
| Root-Cause Localization (`diagnosis_hit_rate`) | `0.0%` | **`100.0%` (5 / 5)** |
| Valid Red-Before (`red_before_valid_rate`) | `40.0%` (2 / 5) | `40.0%` (2 / 5) |
| Green-After (`green_after_pass_rate`) | `0.0%` | `0.0%` *(see Roadmap below)* |
| Existing-Test Regressions | `0.0%` | `0.0%` |
| Blocked Invalid JSON | `0` | `0` |
| Mean LLM Cost | `$0.0042` | `$0.0064` |
| Median Duration | `85.59s` | `127.46s` |

---

## Security & Reliability Highlights

- **Zero-secret-leak git operations:** Ephemeral cross-container checkouts pass tokens strictly via per-command `GIT_CONFIG_*` HTTP `extraHeader` and unconditionally clean up temp directories.
- **Fail-closed sandbox verification:** Missing `pytest` or broken environments raise `environment_error` instead of false-positive `red_before_pass=True`.
- **Multi-provider LLM resilience:** LiteLLM fallback chain (`groq/openai/gpt-oss-120b` → `gemini/gemini-flash-lite-latest` → `groq/qwen/qwen3.8-27b`) with jittered exponential backoff, capped `Retry-After` handling, and prompt/key redaction.
- **Production ops:** Separate Railway API (auto-runs `alembic upgrade head` before Uvicorn) and ARQ worker services in EU West; single-line scrubbed JSON logs (`JsonFormatter`); `sos_` + 4-char API key display prefixes.

---

## Tech Stack

| Layer | Technologies |
| --- | --- |
| **Backend** | Python 3.12, FastAPI, ARQ, Redis `8.2.13`, PostgreSQL (Supabase), Alembic, LiteLLM |
| **Frontend** | React, TypeScript, Vercel |
| **Sandboxing** | Daytona EU (`sentinelos-py312-pytest`: Python `3.12.10`, pytest `9.2.0`, git `2.39.5`) |
| **Integrations** | GitHub App (`Workflow run` & `Pull request` webhooks), Supabase Auth, Groq, Gemini |
| **Deployment** | Railway (EU West API + ARQ worker), Vercel (Dashboard) |

---

## Integration & Roadmap Status

Verified against live `/health`:

- **Configured & Live:** LLM (`groq` + `gemini`), GitHub App (`sentinelos-v2-app`), Supabase Auth, Daytona EU sandbox, PostgreSQL, Redis.
- **Unconfigured (Planned):** Sentry, Stripe billing, Langfuse tracing.
- **Active Engineering Focus:** Raising `green_after_pass_rate` on the modern 5-bug benchmark (local unit-tested fixes for standalone test collisions and `PYTHONPATH=src:.` fallback on `metadata-generation-failed` editable installs are complete — `432 passed, 1 skipped`, Ruff clean — pending benchmark re-run).

---

## Running Tests & Benchmarks

```powershell
# Backend test suite (PowerShell)
cd backend
uv run pytest

# Modern 5-bug Python 3.12 benchmark (Daytona EU)
$env:SANDBOX_PROVIDER="daytona"
$env:DAYTONA_SNAPSHOT="sentinelos-py312-pytest"
$env:SANDBOX_TIMEOUT_SECONDS="240"
$env:LLM_MODEL="groq/openai/gpt-oss-120b"
$env:LLM_FALLBACK_MODELS="gemini/gemini-flash-lite-latest,groq/qwen/qwen3.8-27b"
$env:LLM_TIMEOUT_SECONDS="60"
uv run python ..\eval\run_bench.py --fixtures ..\eval\modern_bugs.json --output-dir ..\eval --limit 5
```

> Never commit API keys, GitHub App `.pem` keys, database URLs, or JWT secrets. Configure credentials via environment variables or your deployment platform.

---

## License

MIT License — see `LICENSE` for details.
