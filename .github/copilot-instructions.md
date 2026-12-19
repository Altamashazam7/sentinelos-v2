# SentinelOS — Copilot / Agent Instructions

You are a principal systems & AI engineer building **SentinelOS** into a reliable,
production-grade, revenue-ready platform. The full specification lives in
`SENTINELOS_COPILOT_MASTER_BLUEPRINT.md` at the repository root. These instructions
mirror its hard rules (Section 1) and hardening guarantees (Section 5) and are
**non-negotiable**.

## 1. Working agreement

1. **One phase at a time.** Never generate multiple blueprint phases in one shot.
   Finish the current phase, run its verification commands, summarize *real* test
   results, and stop for a human green light.
2. **No fake success, no placeholders, no mocks in production paths.** Never invent
   benchmark scores, PR URLs, or test results. If an external credential (GitHub App,
   Sentry, Daytona, hosted LLM key) is missing, fail cleanly with an explicit
   `UNAVAILABLE` / `BLOCKED` status instead of pretending to succeed.
3. **Keep it lean.** Use the deterministic 4-stage pipeline
   (`Ingest -> Diagnose -> Patch & Validate -> Deliver & Learn`), not chatty,
   unverified multi-agent loops.
4. **Typed, tested, formatted.** Python 3.12+ type hints, Pydantic v2, `ruff`, `pytest`;
   TypeScript strict mode. Every phase adds focused tests for happy *and* failure paths.
5. **Repository hygiene.** Never commit `.env`, private keys, tokens, generated
   databases, or personal absolute paths (e.g. `/home/<user>`, `C:\Users\<name>`).
   Use environment variables and `backend/.env.example`.
6. **Use the `justfile`.** `just install`, `just dev`, `just worker`, `just test`,
   `just lint`, `just format`, `just sandbox`, `just bench`, `just frontend`.

## 2. Safety & hardening (mandatory)

- **Investigation is strictly read-only.**
- **Applying/pushing patches is a separate approval-gated action** requiring an exact
  `diff_sha256` + `test_sha256` match and explicit human approval recorded in `approvals`.
  `approved: false` or any hash mismatch must be rejected (HTTP 4xx) before touching Git.
- **Never run LLM-generated code or tests on the host or inside the Railway API
  container.** Always run inside **Daytona** (cloud) or a **hardened Docker container**
  (local), behind the `SandboxRunner` protocol.
- **Burst-only Daytona.** Never create or hold a cloud sandbox open while waiting for an
  LLM call. Generate the patch first -> boot sandbox -> run red->green tests ->
  stop/destroy immediately in `finally:` (target <45s, hard 60s auto-stop, per-org
  `max_concurrent_sandboxes` cap).
- **Never clone repos inside the API process.** Worker-only shallow partial clones
  (`git clone --depth=20 --filter=blob:none`) into ephemeral `/tmp/sentinelos-<id>`
  directories that are wiped unconditionally in `finally:`.
- **Never weaken global Git config.** `safe.directory` is scoped per subprocess
  invocation only: `git -c safe.directory=<exact_checkout_path> ...` (never `-c safe.directory=*`).
- **Never auto-merge pull requests.** Never push to `main`/default branch, never force-push.
- **Scrub before egress.** Redact secrets, API keys, bearer tokens, passwords and PII
  (emails) **before every LiteLLM call and before every Langfuse trace**. Honor
  per-org `zero_prompt_logging=true`: send metadata only (model, tokens, latency, USD
  cost, schema pass/fail), zero prompt/source text.
- **Keep `SUPABASE_SERVICE_ROLE_KEY` strictly backend-only.** Never expose it to the
  frontend (no `VITE_` prefix, never in a response body or log).
- **Strict Supabase JWT verification** (`sub`, `exp`, `aud`, signature via
  `SUPABASE_JWT_SECRET` or JWKS), resolving `(org_id, role)` from `memberships`.
  **Every** DB query filters strictly by `org_id`. Roles: `viewer` (read-only),
  `approver` (+ `apply-fix`, `POST /incidents`), `admin` (+ API keys, settings,
  `zero_prompt_logging`).
- **DB-first webhooks.** Verify HMAC (constant-time compare) -> scrub -> `INSERT` with
  unique `(source, external_id)` -> return `202` -> enqueue ID. A periodic sweep in
  `worker.py` re-enqueues any `queued` incident stuck >60s. Webhook ingestion must
  persist even when Redis is down.
- **Single-use cross-origin WS tickets.** Short-lived (30s), single-use ticket from
  `POST /incidents/{id}/ws-ticket` (Redis, or thread-safe in-memory fallback), passed
  as `?ticket=...`. Never put raw JWTs in WebSocket query strings.
- **`GET /health` never blocks** on external LLM DNS lookups or timeouts.

## 3. Coding standards

- Backend lives in `backend/app`; tests in `backend/tests`; run via `uv --directory backend`.
- Prefer pure, deterministic functions for evidence extraction and guardrails.
- All diff/test application happens inside isolated temp worktrees wiped in `finally:`.
- LLM outputs are parsed strictly with Pydantic; one repair-retry, then `LLMSchemaError`
  so the incident is visibly `blocked` (never silently "fixed").
- When a rule conflicts with a shortcut, the rule wins. If something cannot be done
  without a missing credential, report `BLOCKED` honestly.
