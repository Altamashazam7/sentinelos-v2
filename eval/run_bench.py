"""SentinelOS benchmark harness (Phase 10).

Runs the real SentinelOS pipeline against a configurable JSON list of public bug
fixtures. Every fixture is materialized into a disposable temporary Git checkout,
processed through the deterministic orchestrator with the configured LLM router
and sandbox runner, and deleted in ``finally:``. The main SentinelOS checkout is
never mutated.

Output is written to ``eval/results_<timestamp>.json``. All metrics are computed
from observed persisted rows; nothing is hardcoded or approximated. Missing
credentials or unavailable sandbox dependencies fail closed with an explicit
``UNAVAILABLE`` or ``BLOCKED`` result instead of fabricating numbers.

Usage::

    uv run --project backend python eval/run_bench.py
    uv run --project backend python eval/run_bench.py --fixtures eval/sample_bugs.json --limit 2
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

BACKEND_DIR = Path(__file__).resolve().parent.parent / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from sqlalchemy import select  # noqa: E402
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker  # noqa: E402

from app import models  # noqa: E402, F401  (registers ORM tables)
from app.db import Base, build_engine  # noqa: E402
from app.models import (  # noqa: E402
    Incident,
    IncidentSource,
    IncidentStatus,
    Organization,
    PatchAttempt,
    Plan,
    Repository,
)
from app.pipeline.orchestrator import run_incident  # noqa: E402
from app.security import scrub_payload, scrub_text  # noqa: E402
from app.services.llm_router import LLMRouter  # noqa: E402
from app.services.sandbox import (  # noqa: E402
    SandboxRunner,
    SandboxUnavailableError,
    create_sandbox_runner,
)
from app.settings import Settings, get_settings  # noqa: E402

STATUS_COMPLETED = "completed"
STATUS_UNAVAILABLE = "UNAVAILABLE"
STATUS_BLOCKED = "BLOCKED"

FIXTURE_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")
REPO_FULL_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
COMMIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")
SUPPORTED_LANGUAGES = frozenset({"python", "node", "go"})

PROVIDER_API_KEY_ENV: dict[str, tuple[str, ...]] = {
    "openai": ("OPENAI_API_KEY",),
    "anthropic": ("ANTHROPIC_API_KEY",),
    "gemini": ("GEMINI_API_KEY", "GOOGLE_API_KEY"),
    "nvidia_nim": ("NVIDIA_NIM_API_KEY",),
    "openrouter": ("OPENROUTER_API_KEY",),
    "groq": ("GROQ_API_KEY",),
    "mistral": ("MISTRAL_API_KEY",),
    "cohere": ("COHERE_API_KEY",),
    "deepseek": ("DEEPSEEK_API_KEY",),
}

INVALID_JSON_BLOCK_MARKERS: tuple[str, ...] = (
    "after repair retry",
    "failed RootCauseHypothesis validation",
    "failed PatchProposal validation",
    "LLMSchemaError",
)

METRIC_DEFINITIONS: dict[str, str] = {
    "total_bugs": "Number of fixtures attempted.",
    "diagnosis_hit_rate": (
        "Bugs whose persisted root_cause_json.target_files overlaps the fixture's "
        "expected_files, divided by total_bugs."
    ),
    "red_before_valid_rate": (
        "Bugs with at least one patch attempt where red_before_pass is true "
        "(the regression test failed before the patch), divided by total_bugs."
    ),
    "green_after_pass_rate": (
        "Bugs with at least one patch attempt where green_after_pass is true "
        "(the regression test passed after the patch), divided by total_bugs."
    ),
    "existing_tests_regression_rate": (
        "Bugs with at least one patch attempt where existing_tests_pass is false "
        "(existing tests regressed), divided by total_bugs. Lower is better."
    ),
    "median_duration_sec": (
        "Median end-to-end wall-clock seconds per bug, from disposable checkout "
        "through pipeline completion."
    ),
    "mean_cost_usd": "Mean persisted incident.llm_cost_usd per bug.",
    "blocked_invalid_json_count": (
        "Bugs blocked because strict JSON schema validation failed after the repair retry."
    ),
}

CHECKOUT_TIMEOUT_SECONDS = 240.0
GIT_TIMEOUT_SECONDS = 120.0


class BenchmarkConfigError(ValueError):
    """Raised when the fixture file or CLI configuration is invalid."""


class BenchmarkCheckoutError(RuntimeError):
    """Raised when a disposable fixture checkout cannot be materialized."""


@dataclass(frozen=True, slots=True)
class BugFixture:
    """One validated benchmark fixture."""

    id: str
    title: str
    repo_url: str
    full_name: str
    base_commit: str
    language: str
    expected_files: tuple[str, ...]
    logs: str
    error_message: str
    test_command: str | None = None
    stack_trace: str | None = None
    diff: str | None = None
    issue_url: str | None = None
    fix_pr_url: str | None = None
    fix_commit: str | None = None


@dataclass(frozen=True, slots=True)
class PreflightResult:
    """Result of checking external credentials/tools before any fixture runs."""

    status: str
    reasons: tuple[str, ...]

    @property
    def ok(self) -> bool:
        return not self.reasons


# ===========================================================================
# Fixture loading / validation
# ===========================================================================
def _require_non_empty_string(item: Mapping[str, Any], key: str, fixture_id: str) -> str:
    value = item.get(key)
    if not isinstance(value, str) or not value.strip():
        raise BenchmarkConfigError(f"Fixture '{fixture_id}' requires non-empty string field '{key}'")
    return value.strip()


def _optional_string(item: Mapping[str, Any], key: str, fixture_id: str) -> str | None:
    value = item.get(key)
    if value is None:
        return None
    if not isinstance(value, str):
        raise BenchmarkConfigError(f"Fixture '{fixture_id}' field '{key}' must be a string or null")
    cleaned = value.strip()
    return cleaned or None


def parse_fixture(item: Mapping[str, Any], *, index: int) -> BugFixture:
    """Validate and coerce one fixture mapping."""

    if not isinstance(item, Mapping):
        raise BenchmarkConfigError(f"Fixture at index {index} must be a JSON object")
    raw_id = item.get("id")
    if not isinstance(raw_id, str) or not FIXTURE_ID_RE.match(raw_id.strip()):
        raise BenchmarkConfigError(f"Fixture at index {index} has an invalid 'id'")
    fixture_id = raw_id.strip()

    repo_url = _require_non_empty_string(item, "repo_url", fixture_id)
    if not repo_url.startswith("https://") or any(ch.isspace() for ch in repo_url):
        raise BenchmarkConfigError(
            f"Fixture '{fixture_id}' repo_url must be an https:// URL without whitespace"
        )
    full_name = _require_non_empty_string(item, "full_name", fixture_id)
    if not REPO_FULL_NAME_RE.match(full_name):
        raise BenchmarkConfigError(f"Fixture '{fixture_id}' full_name must be 'owner/repo'")

    base_commit = _require_non_empty_string(item, "base_commit", fixture_id)
    if not COMMIT_SHA_RE.match(base_commit):
        raise BenchmarkConfigError(f"Fixture '{fixture_id}' base_commit must be a Git SHA")

    language = _require_non_empty_string(item, "language", fixture_id).lower()
    if language not in SUPPORTED_LANGUAGES:
        raise BenchmarkConfigError(
            f"Fixture '{fixture_id}' language must be one of {sorted(SUPPORTED_LANGUAGES)}"
        )

    expected_files_raw = item.get("expected_files")
    if not isinstance(expected_files_raw, list) or not expected_files_raw:
        raise BenchmarkConfigError(
            f"Fixture '{fixture_id}' requires a non-empty 'expected_files' list"
        )
    expected_files: list[str] = []
    for raw_path in expected_files_raw:
        if not isinstance(raw_path, str) or not raw_path.strip():
            raise BenchmarkConfigError(
                f"Fixture '{fixture_id}' expected_files entries must be non-empty strings"
            )
        expected_files.append(raw_path.strip())

    title = _require_non_empty_string(item, "title", fixture_id)
    logs = _require_non_empty_string(item, "logs", fixture_id)
    error_message = _require_non_empty_string(item, "error_message", fixture_id)
    test_command = _optional_string(item, "test_command", fixture_id)
    fix_commit = _optional_string(item, "fix_commit", fixture_id)
    if fix_commit is not None and not COMMIT_SHA_RE.match(fix_commit):
        raise BenchmarkConfigError(f"Fixture '{fixture_id}' fix_commit must be a Git SHA")

    return BugFixture(
        id=fixture_id,
        title=title,
        repo_url=repo_url,
        full_name=full_name,
        base_commit=base_commit,
        language=language,
        expected_files=tuple(expected_files),
        logs=logs,
        error_message=error_message,
        test_command=test_command,
        stack_trace=_optional_string(item, "stack_trace", fixture_id),
        diff=_optional_string(item, "diff", fixture_id),
        issue_url=_optional_string(item, "issue_url", fixture_id),
        fix_pr_url=_optional_string(item, "fix_pr_url", fixture_id),
        fix_commit=fix_commit,
    )


def load_fixtures(path: str | Path) -> list[BugFixture]:
    """Load and validate the fixture list from ``path``."""

    fixture_path = Path(path)
    try:
        raw = json.loads(fixture_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise BenchmarkConfigError(f"Unable to read fixtures file {fixture_path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise BenchmarkConfigError(f"Fixtures file {fixture_path} is not valid JSON: {exc}") from exc
    if not isinstance(raw, list) or not raw:
        raise BenchmarkConfigError("Fixtures file must contain a non-empty JSON list")

    fixtures: list[BugFixture] = []
    seen_ids: set[str] = set()
    for index, item in enumerate(raw):
        fixture = parse_fixture(item, index=index)
        if fixture.id in seen_ids:
            raise BenchmarkConfigError(f"Duplicate fixture id '{fixture.id}'")
        seen_ids.add(fixture.id)
        fixtures.append(fixture)
    return fixtures


# ===========================================================================
# Preflight (fail cleanly as UNAVAILABLE / BLOCKED)
# ===========================================================================
def _provider_for_model(model: str) -> str:
    clean = model.strip()
    if "/" in clean:
        return clean.split("/", 1)[0].strip().lower() or "unknown"
    return "openai"


def _model_has_credentials(
    model: str, settings: Settings, env: Mapping[str, str] | None = None
) -> bool:
    provider = _provider_for_model(model)
    if provider == "ollama":
        return True
    if settings.llm_api_key.get_secret_value().strip():
        return True
    active_env = env if env is not None else os.environ
    names = PROVIDER_API_KEY_ENV.get(
        provider, (f"{provider.upper().replace('-', '_')}_API_KEY",)
    )
    return any((active_env.get(name) or "").strip() for name in names)


def _probe_command(args: Sequence[str], timeout_seconds: float) -> tuple[int, str]:
    try:
        completed = subprocess.run(
            list(args),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return 1, f"{type(exc).__name__}: {exc}"
    return completed.returncode, (completed.stderr or completed.stdout or "").strip()


async def _ollama_reachable(env: Mapping[str, str]) -> tuple[bool, str]:
    base_url = (
        (env.get("OLLAMA_API_BASE") or env.get("OLLAMA_HOST") or "http://127.0.0.1:11434")
        .strip()
        .rstrip("/")
    )
    if not base_url.startswith(("http://", "https://")):
        base_url = f"http://{base_url}"

    import httpx

    try:
        async with httpx.AsyncClient(timeout=2.0) as client:
            response = await client.get(f"{base_url}/api/tags")
        if response.status_code != 200:
            return False, f"HTTP {response.status_code}"
        return True, base_url
    except Exception as exc:  # noqa: BLE001 - preflight must fail cleanly, never crash
        return False, scrub_text(f"{type(exc).__name__}: {exc}")[:300]


async def preflight_check(
    settings: Settings, env: Mapping[str, str] | None = None
) -> PreflightResult:
    """Verify LLM credentials, sandbox availability and Git before running bugs."""

    active_env = env if env is not None else os.environ
    models = settings.llm_model_chain
    if not models:
        return PreflightResult(
            status=STATUS_BLOCKED,
            reasons=("No LLM model is configured (set LLM_MODEL in the environment).",),
        )

    reasons: list[str] = []

    if shutil.which("git") is None:
        reasons.append("Git CLI is UNAVAILABLE: install git and ensure it is on PATH.")

    usable_models = [model for model in models if _model_has_credentials(model, settings, active_env)]
    if not usable_models:
        missing_providers = sorted({_provider_for_model(model) for model in models})
        reasons.append(
            "LLM credentials are UNAVAILABLE for configured model(s) "
            f"{', '.join(models)}: set LLM_API_KEY or a provider key "
            f"(providers required: {', '.join(missing_providers)})."
        )
    else:
        hosted_usable = [
            model for model in usable_models if _provider_for_model(model) != "ollama"
        ]
        ollama_usable = [model for model in usable_models if _provider_for_model(model) == "ollama"]
        if ollama_usable and not hosted_usable:
            reachable, detail = await _ollama_reachable(active_env)
            if not reachable:
                reasons.append(
                    f"Local Ollama runtime is UNAVAILABLE at {detail}: start it with "
                    "`docker compose --profile ollama up -d` or configure a hosted model."
                )

    provider = (settings.sandbox_provider or "").strip().lower()
    if provider == "docker":
        if shutil.which("docker") is None:
            reasons.append("Docker sandbox is UNAVAILABLE: docker CLI is not on PATH.")
        else:
            image = (settings.sentinelos_docker_image or "sentinel-os-sandbox:latest").strip()
            returncode, detail = await asyncio.to_thread(
                _probe_command, ["docker", "image", "inspect", image], 15.0
            )
            if returncode != 0:
                reasons.append(
                    f"Docker sandbox image '{image}' is UNAVAILABLE: "
                    f"{scrub_text(detail)[:300] or 'docker image inspect failed'}. "
                    "Build it with `just sandbox`."
                )
    elif provider == "daytona":
        if not settings.daytona_api_key.get_secret_value().strip():
            reasons.append("Daytona sandbox is UNAVAILABLE: DAYTONA_API_KEY is not configured.")
        else:
            try:
                import daytona_sdk  # noqa: F401
            except ImportError:
                reasons.append(
                    "Daytona sandbox is UNAVAILABLE: daytona-sdk is not installed "
                    "(install the 'daytona' extra)."
                )
    else:
        reasons.append(f"Sandbox provider is UNAVAILABLE: unsupported value {provider!r}.")

    if reasons:
        return PreflightResult(status=STATUS_UNAVAILABLE, reasons=tuple(reasons))
    return PreflightResult(status="ready", reasons=())


# ===========================================================================
# Disposable Git checkout
# ===========================================================================
def _git_environment() -> dict[str, str]:
    env = os.environ.copy()
    for key in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_ASKPASS"):
        env.pop(key, None)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GCM_INTERACTIVE"] = "Never"
    return env


def _run_git(args: Sequence[str], cwd: Path, timeout_seconds: float) -> subprocess.CompletedProcess[str]:
    command = [
        "git",
        "-c",
        f"safe.directory={cwd.resolve().as_posix()}",
        *args,
    ]
    return subprocess.run(
        command,
        cwd=str(cwd),
        env=_git_environment(),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_seconds,
        check=False,
    )


def _checked_git(args: Sequence[str], cwd: Path, timeout_seconds: float) -> str:
    try:
        completed = _run_git(args, cwd, timeout_seconds)
    except (OSError, subprocess.SubprocessError) as exc:
        raise BenchmarkCheckoutError(
            f"git {args[0]} could not start: {type(exc).__name__}: {scrub_text(str(exc))}"
        ) from exc
    if completed.returncode != 0:
        detail = scrub_text((completed.stderr or completed.stdout or "").strip())[:1000]
        raise BenchmarkCheckoutError(
            f"git {args[0]} failed with exit code {completed.returncode}: {detail}"
        )
    return (completed.stdout or "").strip()


def materialize_fixture_checkout(fixture: BugFixture, checkout_dir: Path) -> Path:
    """Create a disposable shallow checkout at the fixture's exact base commit."""

    checkout_dir.mkdir(parents=True, exist_ok=True)
    _checked_git(["init", "-q"], checkout_dir, 30.0)
    _checked_git(["remote", "add", "origin", fixture.repo_url], checkout_dir, 30.0)
    _checked_git(
        [
            "-c",
            "protocol.version=2",
            "fetch",
            "--depth=20",
            "--filter=blob:none",
            "origin",
            fixture.base_commit,
        ],
        checkout_dir,
        CHECKOUT_TIMEOUT_SECONDS,
    )
    _checked_git(["checkout", "-q", "--detach", "FETCH_HEAD"], checkout_dir, GIT_TIMEOUT_SECONDS)
    head = _checked_git(["rev-parse", "HEAD"], checkout_dir, 30.0).lower()
    if not head.startswith(fixture.base_commit.lower()) and not fixture.base_commit.lower().startswith(
        head
    ):
        raise BenchmarkCheckoutError(
            f"checkout HEAD {head} does not match fixture base_commit {fixture.base_commit}"
        )
    return checkout_dir


# ===========================================================================
# Persistence + pipeline execution
# ===========================================================================
def _normalize_repo_path(value: object) -> str:
    text = str(value).strip().replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    return text.casefold()


def _is_invalid_json_block(error_message: str | None) -> bool:
    message = error_message or ""
    return any(marker in message for marker in INVALID_JSON_BLOCK_MARKERS)


async def _seed_incident(
    session_factory: async_sessionmaker[AsyncSession],
    fixture: BugFixture,
) -> Any:
    payload: dict[str, Any] = {
        "logs": fixture.logs,
        "error_message": fixture.error_message,
    }
    if fixture.stack_trace:
        payload["stack_trace"] = fixture.stack_trace
    if fixture.diff:
        payload["diff"] = fixture.diff
    scrubbed_payload = scrub_payload(payload)

    async with session_factory() as session:
        org = Organization(
            name=f"SentinelOS Bench ({fixture.id})"[:255],
            plan=Plan.ENTERPRISE.value,
            monthly_run_limit=100_000,
            max_concurrent_sandboxes=50,
            zero_prompt_logging=False,
        )
        session.add(org)
        await session.flush()

        repo = Repository(
            org_id=org.id,
            full_name=fixture.full_name,
            default_branch="main",
            language=fixture.language,
            test_command=fixture.test_command,
            active=True,
        )
        session.add(repo)
        await session.flush()

        incident = Incident(
            org_id=org.id,
            repo_id=repo.id,
            source=IncidentSource.MANUAL.value,
            external_id=f"bench:{fixture.id}",
            title=fixture.title[:512],
            status=IncidentStatus.QUEUED.value,
            raw_payload_scrubbed=scrubbed_payload,
        )
        session.add(incident)
        await session.commit()
        return incident.id


async def _read_incident_result(
    session_factory: async_sessionmaker[AsyncSession], incident_id: Any
) -> tuple[Incident, list[PatchAttempt]]:
    async with session_factory() as session:
        incident = await session.get(Incident, incident_id)
        if incident is None:
            raise RuntimeError(f"Seeded incident {incident_id} disappeared")
        attempts = list(
            (
                await session.scalars(
                    select(PatchAttempt)
                    .where(PatchAttempt.incident_id == incident_id)
                    .order_by(PatchAttempt.attempt_number.asc())
                )
            ).all()
        )
        # Read ORM values while the session is open.
        session.expunge(incident)
        for attempt in attempts:
            session.expunge(attempt)
        return incident, attempts


def _empty_fixture_result(fixture: BugFixture, *, started: float, error: str) -> dict[str, Any]:
    return {
        "id": fixture.id,
        "title": fixture.title,
        "repo": fixture.full_name,
        "base_commit": fixture.base_commit,
        "status": "error",
        "incident_status": None,
        "error": error,
        "confidence": None,
        "diagnosis_hit": False,
        "red_before_valid": False,
        "green_after_pass": False,
        "existing_tests_regressed": False,
        "blocked_invalid_json": False,
        "duration_sec": round(max(0.0, time.perf_counter() - started), 6),
        "cost_usd": 0.0,
        "attempts": [],
    }


async def run_one_fixture(
    fixture: BugFixture,
    *,
    settings: Settings,
    session_factory: async_sessionmaker[AsyncSession],
    router: LLMRouter,
    sandbox_runner: SandboxRunner,
) -> dict[str, Any]:
    """Run one fixture in an isolated temp checkout and return measured observations."""

    started = time.perf_counter()
    work_dir: Path | None = None
    try:
        work_dir = Path(
            await asyncio.to_thread(
                tempfile.mkdtemp, prefix=f"sentinelos-bench-{fixture.id[:32]}-"
            )
        )
        checkout = await asyncio.to_thread(materialize_fixture_checkout, fixture, work_dir)
        incident_id = await _seed_incident(session_factory, fixture)
        run_result = await run_incident(
            incident_id,
            checkout=checkout,
            repository_root=checkout,
            sandbox_runner=sandbox_runner,
            router=router,
            session_factory=session_factory,
            settings=settings,
        )
        incident, attempts = await _read_incident_result(session_factory, incident_id)

        root_cause = incident.root_cause_json if isinstance(incident.root_cause_json, dict) else {}
        raw_targets = root_cause.get("target_files")
        target_files = (
            [str(item) for item in raw_targets] if isinstance(raw_targets, list) else []
        )
        expected = {_normalize_repo_path(path) for path in fixture.expected_files}
        claimed = {_normalize_repo_path(path) for path in target_files}
        diagnosis_hit = bool(expected & claimed)

        red_before_valid = any(attempt.red_before_pass is True for attempt in attempts)
        green_after_pass = any(attempt.green_after_pass is True for attempt in attempts)
        existing_tests_regressed = any(attempt.existing_tests_pass is False for attempt in attempts)
        blocked_invalid_json = (
            incident.status == IncidentStatus.BLOCKED.value
            and _is_invalid_json_block(incident.error_message)
        )

        attempt_rows: list[dict[str, Any]] = []
        for attempt in attempts:
            attempt_rows.append(
                {
                    "attempt_number": attempt.attempt_number,
                    "status": attempt.status,
                    "target_files": list(attempt.target_files or []),
                    "regression_test_path": attempt.regression_test_path,
                    "diff_sha256": attempt.diff_sha256,
                    "test_sha256": attempt.test_sha256,
                    "files_changed": attempt.files_changed,
                    "lines_changed": attempt.lines_changed,
                    "red_before_pass": attempt.red_before_pass,
                    "green_after_pass": attempt.green_after_pass,
                    "existing_tests_pass": attempt.existing_tests_pass,
                    "sandbox_provider": attempt.sandbox_provider,
                    "sandbox_duration_sec": attempt.sandbox_duration_sec,
                    "block_reason": (
                        scrub_text(attempt.block_reason)[:500] if attempt.block_reason else None
                    ),
                }
            )

        return {
            "id": fixture.id,
            "title": fixture.title,
            "repo": fixture.full_name,
            "base_commit": fixture.base_commit,
            "status": "completed",
            "incident_status": incident.status,
            "run_stage": run_result.stage,
            "run_reason": scrub_text(run_result.reason)[:500] if run_result.reason else None,
            "error": (
                scrub_text(incident.error_message)[:500] if incident.error_message else None
            ),
            "confidence": incident.confidence,
            "diagnosis_hit": diagnosis_hit,
            "expected_files": list(fixture.expected_files),
            "diagnosed_target_files": target_files,
            "red_before_valid": red_before_valid,
            "green_after_pass": green_after_pass,
            "existing_tests_regressed": existing_tests_regressed,
            "blocked_invalid_json": blocked_invalid_json,
            "duration_sec": round(max(0.0, time.perf_counter() - started), 6),
            "pipeline_duration_sec": (
                round(incident.duration_ms / 1000.0, 6) if incident.duration_ms is not None else None
            ),
            "cost_usd": float(incident.llm_cost_usd or 0.0),
            "attempts": attempt_rows,
        }
    except Exception as exc:  # noqa: BLE001 - record failed fixtures honestly, keep cleanup
        return _empty_fixture_result(
            fixture,
            started=started,
            error=scrub_text(f"{type(exc).__name__}: {exc}")[:1000],
        )
    finally:
        if work_dir is not None:
            await asyncio.to_thread(shutil.rmtree, work_dir, True)


# ===========================================================================
# Metrics
# ===========================================================================
def compute_metrics(results: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Compute the exact required benchmark metrics from per-fixture results."""

    total = len(results)
    if total == 0:
        return {
            "total_bugs": 0,
            "diagnosis_hit_rate": None,
            "red_before_valid_rate": None,
            "green_after_pass_rate": None,
            "existing_tests_regression_rate": None,
            "median_duration_sec": None,
            "mean_cost_usd": None,
            "blocked_invalid_json_count": 0,
        }

    diagnosis_hits = sum(1 for item in results if item.get("diagnosis_hit") is True)
    red_before = sum(1 for item in results if item.get("red_before_valid") is True)
    green_after = sum(1 for item in results if item.get("green_after_pass") is True)
    regressions = sum(1 for item in results if item.get("existing_tests_regressed") is True)
    blocked_invalid = sum(1 for item in results if item.get("blocked_invalid_json") is True)
    durations = [float(item.get("duration_sec") or 0.0) for item in results]
    costs = [float(item.get("cost_usd") or 0.0) for item in results]

    return {
        "total_bugs": total,
        "diagnosis_hit_rate": round(diagnosis_hits / total, 6),
        "red_before_valid_rate": round(red_before / total, 6),
        "green_after_pass_rate": round(green_after / total, 6),
        "existing_tests_regression_rate": round(regressions / total, 6),
        "median_duration_sec": round(float(statistics.median(durations)), 6),
        "mean_cost_usd": round(sum(costs) / total, 6),
        "blocked_invalid_json_count": blocked_invalid,
    }


def _write_result_file(path: Path, payload: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=False) + "\n",
        encoding="utf-8",
    )


def _unavailable_payload(
    *,
    status: str,
    reasons: Sequence[str],
    timestamp: str,
    fixture_path: Path,
    settings: Settings,
    total_fixture_count: int,
) -> dict[str, Any]:
    return {
        "status": status,
        "reasons": list(reasons),
        "timestamp": timestamp,
        "fixture_file": fixture_path.name,
        "fixture_count": total_fixture_count,
        "sandbox_provider": settings.sandbox_provider,
        "sandbox_timeout_seconds": settings.sandbox_timeout_seconds,
        "models": settings.llm_model_chain,
        "total_bugs": None,
        "diagnosis_hit_rate": None,
        "red_before_valid_rate": None,
        "green_after_pass_rate": None,
        "existing_tests_regression_rate": None,
        "median_duration_sec": None,
        "mean_cost_usd": None,
        "blocked_invalid_json_count": None,
        "metric_definitions": METRIC_DEFINITIONS,
        "results": [],
    }


# ===========================================================================
# CLI
# ===========================================================================
def _build_parser() -> argparse.ArgumentParser:
    eval_dir = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(
        description="Run SentinelOS against real public bug fixtures and write measured metrics."
    )
    parser.add_argument(
        "--fixtures",
        type=Path,
        default=eval_dir / "sample_bugs.json",
        help="Path to the JSON fixture list (default: eval/sample_bugs.json).",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=eval_dir,
        help="Directory for results_<timestamp>.json (default: eval/).",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Optional maximum number of fixtures to run.",
    )
    return parser


async def _run_cli(args: argparse.Namespace) -> int:
    if args.limit is not None and args.limit < 1:
        print("error: --limit must be >= 1", file=sys.stderr)
        return 2

    fixture_path: Path = args.fixtures
    try:
        fixtures = load_fixtures(fixture_path)
    except BenchmarkConfigError as exc:
        print(f"BLOCKED: {exc}", file=sys.stderr)
        return 2
    if args.limit is not None:
        fixtures = fixtures[: args.limit]

    timestamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    output_path = args.output_dir / f"results_{timestamp}.json"
    base_settings = get_settings()

    try:
        preflight = await preflight_check(base_settings)
    except Exception as exc:  # noqa: BLE001 - preflight failures are reported cleanly
        preflight = PreflightResult(
            status=STATUS_UNAVAILABLE,
            reasons=(scrub_text(f"Preflight failed: {type(exc).__name__}: {exc}")[:500],),
        )

    if not preflight.ok:
        payload = _unavailable_payload(
            status=preflight.status,
            reasons=preflight.reasons,
            timestamp=timestamp,
            fixture_path=fixture_path,
            settings=base_settings,
            total_fixture_count=len(fixtures),
        )
        _write_result_file(output_path, payload)
        print(f"{preflight.status}: benchmark not run", file=sys.stderr)
        for reason in preflight.reasons:
            print(f"  - {reason}", file=sys.stderr)
        print(f"Result written to {output_path}", file=sys.stderr)
        return 2

    try:
        sandbox_runner = create_sandbox_runner(
            settings=base_settings,
            timeout_seconds=base_settings.sandbox_timeout_seconds,
        )
    except SandboxUnavailableError as exc:
        payload = _unavailable_payload(
            status=STATUS_UNAVAILABLE,
            reasons=(scrub_text(str(exc))[:500],),
            timestamp=timestamp,
            fixture_path=fixture_path,
            settings=base_settings,
            total_fixture_count=len(fixtures),
        )
        _write_result_file(output_path, payload)
        print(f"UNAVAILABLE: {exc}", file=sys.stderr)
        print(f"Result written to {output_path}", file=sys.stderr)
        return 2

    work_root = Path(
        await asyncio.to_thread(tempfile.mkdtemp, prefix="sentinelos-bench-run-")
    )
    engine = None
    results: list[dict[str, Any]] = []
    run_started = time.perf_counter()
    try:
        db_path = (work_root / "benchmark.sqlite3").as_posix()
        run_settings = base_settings.model_copy(
            update={"database_url": f"sqlite+aiosqlite:///{db_path}"}
        )
        engine = build_engine(run_settings.database_url)
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
        session_factory = async_sessionmaker(engine, expire_on_commit=False, autoflush=False)
        router = LLMRouter(settings=run_settings, session_factory=session_factory)

        for index, fixture in enumerate(fixtures, start=1):
            print(f"[{index}/{len(fixtures)}] {fixture.id} ({fixture.full_name})", flush=True)
            result = await run_one_fixture(
                fixture,
                settings=run_settings,
                session_factory=session_factory,
                router=router,
                sandbox_runner=sandbox_runner,
            )
            results.append(result)
            print(
                f"    status={result['status']} incident={result['incident_status']} "
                f"diagnosis_hit={result['diagnosis_hit']} "
                f"red={result['red_before_valid']} green={result['green_after_pass']} "
                f"cost_usd={result['cost_usd']:.6f} duration_sec={result['duration_sec']:.3f}",
                flush=True,
            )
    finally:
        if engine is not None:
            await engine.dispose()
        await asyncio.to_thread(shutil.rmtree, work_root, True)

    metrics = compute_metrics(results)
    payload: dict[str, Any] = {
        "status": STATUS_COMPLETED,
        "timestamp": timestamp,
        "fixture_file": fixture_path.name,
        "sandbox_provider": base_settings.sandbox_provider,
        "sandbox_timeout_seconds": base_settings.sandbox_timeout_seconds,
        "models": base_settings.llm_model_chain,
        **metrics,
        "run_wall_seconds": round(max(0.0, time.perf_counter() - run_started), 3),
        "metric_definitions": METRIC_DEFINITIONS,
        "results": results,
    }
    _write_result_file(output_path, payload)
    print(
        "Completed benchmark: "
        + ", ".join(f"{key}={metrics[key]}" for key in METRIC_DEFINITIONS),
        flush=True,
    )
    print(f"Result written to {output_path}", flush=True)
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        return asyncio.run(_run_cli(args))
    except KeyboardInterrupt:
        print("Interrupted; benchmark did not complete.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
