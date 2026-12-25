"""Deterministic 4-stage incident orchestrator.

State machine::

    ingest -> diagnose -> patch -> validate -> (awaiting_approval | triaged | blocked)

Properties enforced here:

* Every stage transition persists a timestamped :class:`TimelineEvent` and commits
  before the next stage starts, so a crash never loses progress.
* Guardrails run **before** any sandbox is created; invalid or forbidden patches
  block the incident without invoking the runner.
* The sandbox runner is injected via a small protocol. When no runner is available
  the incident is explicitly ``blocked`` — the orchestrator never fabricates a
  passing result.
* Validation failures feed the exact sandbox ``stderr`` back into the next patch
  generation attempt, up to ``MAX_PATCH_RETRIES`` retries.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol
from uuid import UUID

from sqlalchemy import and_, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db import get_session_factory
from app.models import (
    Incident,
    IncidentSource,
    IncidentStatus,
    Organization,
    PatchAttempt,
    PatchStatus,
    Repository,
    SandboxProvider,
    TimelineEvent,
    TimelineEventType,
    utcnow,
)
from app.pipeline.stage_diagnose import diagnose
from app.pipeline.stage_ingest import EvidenceBundle, build_evidence_bundle
from app.pipeline.stage_patch import (
    PatchGenerationResult,
    ValidatedPatch,
    build_invalid_diff_retry_feedback,
    build_regression_test_collision_retry_feedback,
    collect_source_context,
    generate_patch,
    is_invalid_diff_failure,
    is_regression_test_collision_failure,
)
from app.schemas import RootCauseHypothesis
from app.security import scrub_payload, scrub_text
from app.services.billing import QuotaExceededError, enforce_monthly_quota
from app.services.github_app import GitHubAppClient
from app.services.llm_router import LLMError, LLMRouter
from app.services.memory import MemoryMatch, query_similar_memories
from app.services.output import format_failure_excerpt, truncate_output
from app.services.telemetry import log_event
from app.settings import Settings, get_settings

MIN_PATCH_CONFIDENCE = 0.5
MAX_MEMORY_MATCHES = 5
MAX_TIMELINE_MESSAGE_CHARS = 4000
MAX_ERROR_MESSAGE_CHARS = 2000


# ===========================================================================
# Sandbox runner contract (real Docker/Daytona runners arrive in Phase 5)
# ===========================================================================
@dataclass(frozen=True, slots=True)
class SandboxRunRequest:
    """Everything a sandbox runner needs to verify red -> green."""

    incident_id: UUID
    attempt_number: int
    checkout: Path
    unified_diff: str
    regression_test_path: str
    regression_test_code: str
    diff_sha256: str
    test_sha256: str
    language: str = "python"
    test_command: str | None = None
    org_id: UUID | None = None
    max_concurrent_sandboxes: int = 2
    # Explicit per-request override; ``None`` lets the runner use its configured
    # ``sandbox_timeout_seconds`` setting.
    timeout_seconds: float | None = None


@dataclass(frozen=True, slots=True)
class SandboxRunResult:
    """Observed sandbox verification outcome (never assumed)."""

    red_before_pass: bool | None
    green_after_pass: bool | None
    existing_tests_pass: bool | None
    stdout: str = ""
    stderr: str = ""
    duration_sec: float = 0.0
    provider: SandboxProvider | str = SandboxProvider.DOCKER
    environment_error: str | None = None

    @property
    def validated(self) -> bool:
        return (
            self.red_before_pass is True
            and self.green_after_pass is True
            and self.existing_tests_pass is True
        )


class SandboxUnavailableError(RuntimeError):
    """Raised by a runner when the sandbox provider is unconfigured/unreachable."""


class SandboxRunner(Protocol):
    async def run_red_green(self, request: SandboxRunRequest) -> SandboxRunResult: ...


# ===========================================================================
# Result models and errors
# ===========================================================================
@dataclass(frozen=True, slots=True)
class IncidentRunResult:
    incident_id: UUID
    status: IncidentStatus
    stage: str
    attempts: int = 0
    confidence: float | None = None
    patch_attempt_id: UUID | None = None
    reason: str | None = None


class IncidentNotFoundError(LookupError):
    """The requested incident does not exist."""


# ===========================================================================
# Small DB helpers
# ===========================================================================
async def _transition(
    session: AsyncSession,
    incident: Incident,
    status: IncidentStatus,
    *,
    stage: str,
    event_type: TimelineEventType,
    message: str,
    payload: dict[str, Any] | None = None,
    actor: str = "orchestrator",
) -> TimelineEvent:
    """Update incident status, append a scrubbed timeline event and commit."""

    incident.status = status.value
    incident.updated_at = utcnow()
    event = TimelineEvent(
        incident_id=incident.id,
        stage=stage,
        event_type=event_type.value,
        actor=actor,
        message=scrub_text(message)[:MAX_TIMELINE_MESSAGE_CHARS],
        payload_json=scrub_payload(payload) if payload is not None else None,
        created_at=utcnow(),
    )
    session.add(event)
    await session.flush()
    await session.commit()
    return event


async def _load_context(
    session: AsyncSession, incident_id: UUID
) -> tuple[Incident, Organization, Repository | None] | None:
    stmt = (
        select(Incident, Organization, Repository)
        .join(Organization, Incident.org_id == Organization.id)
        .outerjoin(
            Repository,
            and_(Repository.id == Incident.repo_id, Repository.org_id == Incident.org_id),
        )
        .where(Incident.id == incident_id)
    )
    row = (await session.execute(stmt)).first()
    if row is None:
        return None
    return row[0], row[1], row[2]


def _payload_text(payload: dict[str, Any] | None, *keys: str) -> str | None:
    if not isinstance(payload, dict):
        return None
    for key in keys:
        value = payload.get(key)
        if isinstance(value, str) and value.strip():
            return value
    return None


def _add_cost(incident: Incident, cost: object) -> float:
    try:
        amount = float(cost)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        amount = 0.0
    if amount < 0:
        amount = 0.0
    incident.llm_cost_usd = float(incident.llm_cost_usd or 0.0) + amount
    return float(incident.llm_cost_usd)


def _elapsed_ms(started: float) -> int:
    return max(0, int((time.perf_counter() - started) * 1000))


def _coerce_provider(provider: object, fallback: str) -> str:
    try:
        return SandboxProvider(str(provider)).value
    except ValueError:
        return fallback


def _incident_source_payload(incident: Incident) -> tuple[str, str | None, str | None, str | None]:
    payload = (
        incident.raw_payload_scrubbed if isinstance(incident.raw_payload_scrubbed, dict) else None
    )
    logs = (
        _payload_text(
            payload,
            "logs",
            "log",
            "output",
            "error_summary",
            "error_message",
            "message",
            "failing_test",
        )
        or ""
    )
    stack_trace = _payload_text(payload, "stack_trace", "stacktrace", "traceback")
    diff = _payload_text(payload, "diff")
    error_message = _payload_text(payload, "error_message", "error", "exception", "message")
    return logs, stack_trace, diff, error_message


def _payload_mapping(payload: Mapping[str, Any], key: str) -> Mapping[str, Any]:
    value = payload.get(key)
    return value if isinstance(value, Mapping) else {}


def _github_log_target(
    incident: Incident, repository: Repository | None
) -> tuple[tuple[str, int, int | None] | None, str | None]:
    """Resolve (repo_full_name, run_id, installation_id) for GitHub Actions logs."""

    if incident.source != IncidentSource.GITHUB_ACTIONS.value:
        return None, "not a GitHub Actions incident"
    payload = (
        incident.raw_payload_scrubbed if isinstance(incident.raw_payload_scrubbed, Mapping) else {}
    )
    run_id: int | None = None
    candidates = (
        payload.get("run_id"),
        _payload_mapping(payload, "webhook").get("run_id"),
        _payload_mapping(payload, "workflow_run").get("id"),
        incident.external_id,
    )
    for candidate in candidates:
        if isinstance(candidate, bool):
            continue
        if isinstance(candidate, int) and candidate > 0:
            run_id = candidate
            break
        if isinstance(candidate, str) and candidate.strip().isdigit():
            parsed = int(candidate.strip())
            if parsed > 0:
                run_id = parsed
                break
    if run_id is None:
        return None, "missing run_id"

    full_name: str | None = repository.full_name if repository is not None else None
    if not isinstance(full_name, str) or not full_name.strip():
        nested = _payload_mapping(payload, "repository").get("full_name")
        fallback = payload.get("full_name")
        candidate_name = nested if isinstance(nested, str) else fallback
        full_name = candidate_name if isinstance(candidate_name, str) else None
    if not isinstance(full_name, str) or not full_name.strip():
        return None, "missing repository full_name"

    installation_id: int | None = (
        repository.github_installation_id if repository is not None else None
    )
    if installation_id is None:
        raw_installation = _payload_mapping(payload, "installation").get("id")
        if isinstance(raw_installation, int) and not isinstance(raw_installation, bool):
            installation_id = raw_installation
    return (full_name.strip(), run_id, installation_id), None


def _github_logs_configured(settings: Settings) -> bool:
    app_id = (settings.github_app_id or "").strip()
    private_key = settings.github_app_private_key.get_secret_value().strip()
    if app_id and private_key:
        return True
    return settings.sentinelos_env == "local" and bool(
        settings.github_token.get_secret_value().strip()
    )


def _github_log_error_reason(exc: Exception) -> str:
    """Scrub and bound a GitHub log-fetch failure for timeline/warning surfaces."""

    message = scrub_text(str(exc)).strip()
    if not message:
        message = type(exc).__name__
    return message[:500]


async def _fetch_github_actions_logs(
    incident: Incident,
    repository: Repository | None,
    *,
    settings: Settings,
    github_client: GitHubAppClient | None,
) -> tuple[str, str | None]:
    """Best-effort fetch of failed job logs; failures never crash ingestion.

    Returns ``(logs, error)`` where ``error`` is a scrubbed, safe-to-persist reason
    whenever logs could not be fetched.
    """

    target, target_error = _github_log_target(incident, repository)
    if target is None:
        return "", target_error
    if not _github_logs_configured(settings):
        return "", "GitHub App credentials are not configured"
    full_name, run_id, installation_id = target
    client = github_client if github_client is not None else GitHubAppClient(settings)
    owns_client = github_client is None
    try:
        logs = await client.fetch_failed_workflow_run_logs(
            repo_full_name=full_name,
            run_id=run_id,
            installation_id=installation_id,
        )
        if not logs.strip():
            return "", "failed job logs were empty"
        return logs, None
    except Exception as exc:
        reason = _github_log_error_reason(exc)
        log_event(
            "github_actions_log_fetch_failed",
            level=logging.WARNING,
            incident_id=str(incident.id),
            repo_full_name=scrub_text(full_name)[:200],
            run_id=run_id,
            error_type=type(exc).__name__,
            reason=reason,
        )
        return "", reason
    finally:
        if owns_client:
            await client.aclose()


def _store_fetched_github_logs(incident: Incident, fetched_logs: str) -> None:
    """Persist scrubbed fetched job logs into the incident's evidence payload."""

    if not isinstance(fetched_logs, str) or not fetched_logs.strip():
        return
    payload = (
        dict(incident.raw_payload_scrubbed)
        if isinstance(incident.raw_payload_scrubbed, Mapping)
        else {}
    )
    payload["logs"] = scrub_text(fetched_logs)
    scrubbed = scrub_payload(payload)
    incident.raw_payload_scrubbed = scrubbed if isinstance(scrubbed, dict) else payload


# ===========================================================================
# Orchestrator
# ===========================================================================
async def run_incident(
    incident_id: UUID,
    *,
    checkout: str | Path | None = None,
    checkout_error: str | None = None,
    repository_root: str | Path | None = None,
    sandbox_runner: SandboxRunner | None = None,
    router: LLMRouter | None = None,
    github_client: GitHubAppClient | None = None,
    session_factory: async_sessionmaker[AsyncSession] | None = None,
    settings: Settings | None = None,
) -> IncidentRunResult:
    """Run the deterministic pipeline for one persisted incident.

    ``checkout`` is the worker-only local checkout (already cloned/cloned by the
    caller). When omitted, ingestion/diagnosis still run from the persisted payload
    but patch validation blocks cleanly because guardrails require a checkout.
    """

    if not isinstance(incident_id, UUID):
        raise ValueError("incident_id must be a UUID")
    active_settings = settings or get_settings()
    factory = session_factory or get_session_factory()
    try:
        return await _run_pipeline(
            incident_id,
            checkout=checkout,
            checkout_error=checkout_error,
            repository_root=repository_root,
            sandbox_runner=sandbox_runner,
            router=router,
            github_client=github_client,
            factory=factory,
            settings=active_settings,
        )
    except IncidentNotFoundError:
        raise
    except Exception as exc:
        reason = f"{type(exc).__name__}: {scrub_text(str(exc))}"[:MAX_ERROR_MESSAGE_CHARS]
        await _mark_failed(factory, incident_id, reason)
        return IncidentRunResult(
            incident_id=incident_id,
            status=IncidentStatus.FAILED,
            stage="pipeline",
            reason=reason,
        )


async def _mark_failed(
    factory: async_sessionmaker[AsyncSession], incident_id: UUID, reason: str
) -> None:
    try:
        async with factory() as session:
            context = await _load_context(session, incident_id)
            if context is None:
                return
            incident = context[0]
            if incident.status in {
                IncidentStatus.PR_OPENED.value,
                IncidentStatus.BLOCKED.value,
                IncidentStatus.TRIAGED.value,
                IncidentStatus.AWAITING_APPROVAL.value,
            }:
                return
            incident.error_message = scrub_text(reason)[:MAX_ERROR_MESSAGE_CHARS]
            await _transition(
                session,
                incident,
                IncidentStatus.FAILED,
                stage="pipeline",
                event_type=TimelineEventType.ERROR,
                message=f"Pipeline failed: {reason}",
                payload={"reason": reason},
            )
    except Exception:  # pragma: no cover - best-effort failure recording
        return


async def _run_pipeline(
    incident_id: UUID,
    *,
    checkout: str | Path | None,
    checkout_error: str | None,
    repository_root: str | Path | None,
    sandbox_runner: SandboxRunner | None,
    router: LLMRouter | None,
    github_client: GitHubAppClient | None,
    factory: async_sessionmaker[AsyncSession],
    settings: Settings,
) -> IncidentRunResult:
    started = time.perf_counter()
    async with factory() as session:
        context = await _load_context(session, incident_id)
        if context is None:
            raise IncidentNotFoundError(f"Incident {incident_id} was not found")
        incident, org, repository = context

        if incident.status in {
            IncidentStatus.AWAITING_APPROVAL.value,
            IncidentStatus.TRIAGED.value,
            IncidentStatus.APPLYING.value,
            IncidentStatus.PR_OPENED.value,
            IncidentStatus.BLOCKED.value,
            IncidentStatus.FAILED.value,
        }:
            return IncidentRunResult(
                incident_id=incident.id,
                status=IncidentStatus(incident.status),
                stage="skipped",
                confidence=incident.confidence,
                reason="incident already reached a terminal or approval state",
            )

        if checkout_error:
            return await _block(
                session,
                incident,
                stage="ingest",
                reason=f"Repository checkout failed: {scrub_text(checkout_error)}",
                started=started,
            )

        checkout_path = Path(checkout) if checkout is not None else None
        effective_root = repository_root if repository_root is not None else checkout_path
        active_router = router if router is not None else LLMRouter(session_factory=factory)

        # ---------------------------------------------------------------
        # Stage 1: ingest (pure code, zero LLM calls)
        # ---------------------------------------------------------------
        await _transition(
            session,
            incident,
            IncidentStatus.INGESTING,
            stage="ingest",
            event_type=TimelineEventType.STAGE_START,
            message="Ingest started: building scrubbed evidence bundle",
        )
        fetched_github_logs, github_logs_error = await _fetch_github_actions_logs(
            incident,
            repository,
            settings=settings,
            github_client=github_client,
        )
        if fetched_github_logs:
            _store_fetched_github_logs(incident, fetched_github_logs)
        logs, stack_trace, diff, error_message = _incident_source_payload(incident)
        evidence: EvidenceBundle = build_evidence_bundle(
            title=incident.title,
            source=incident.source,
            logs=logs,
            stack_trace=stack_trace,
            diff=diff,
            error_message=error_message,
            raw_payload=incident.raw_payload_scrubbed,
            checkout=checkout_path,
            repository_root=effective_root,
        )
        ingest_payload: dict[str, Any] = {
            "estimated_tokens": evidence.estimated_tokens,
            "truncated": evidence.truncated,
            "stack_frames": len(evidence.stack_frames),
            "failing_tests": len(evidence.failing_tests),
            "related_files": len(evidence.related_files),
            "recent_commits": len(evidence.recent_commits),
            "github_actions_logs_fetched": bool(fetched_github_logs),
        }
        if not fetched_github_logs:
            ingest_payload["github_actions_logs_error"] = scrub_text(
                github_logs_error or "unknown error"
            )[:500]
        await _transition(
            session,
            incident,
            IncidentStatus.INGESTING,
            stage="ingest",
            event_type=TimelineEventType.STAGE_RESULT,
            message="Ingest completed: evidence bundle built",
            payload=ingest_payload,
        )

        # ---------------------------------------------------------------
        # Stage 2: diagnose (single LLM call + top-K repo memories)
        # ---------------------------------------------------------------
        try:
            await enforce_monthly_quota(session, org, settings=settings)
        except QuotaExceededError as exc:
            reason = f"Monthly quota exceeded before LLM dispatch: {exc}"
            incident.error_message = scrub_text(reason)[:MAX_ERROR_MESSAGE_CHARS]
            return await _block(
                session,
                incident,
                stage="diagnose",
                reason=reason,
                started=started,
                payload={
                    "code": exc.code,
                    "plan": exc.plan.value,
                    "billing_period": exc.billing_period,
                    "runs_used": exc.runs_used,
                    "monthly_run_limit": exc.monthly_run_limit,
                },
            )

        await _transition(
            session,
            incident,
            IncidentStatus.DIAGNOSING,
            stage="diagnose",
            event_type=TimelineEventType.STAGE_START,
            message="Diagnose started: requesting root-cause hypothesis",
        )
        memory_matches: list[MemoryMatch] = []
        if repository is not None:
            query_signature = evidence.error_message or evidence.title
            try:
                memory_matches = await query_similar_memories(
                    session,
                    repo_id=repository.id,
                    error_signature=query_signature,
                    limit=MAX_MEMORY_MATCHES,
                )
            except Exception:
                memory_matches = []

        try:
            diagnosis = await diagnose(
                evidence,
                org=org,
                incident_id=incident.id,
                router=active_router,
                memory_matches=memory_matches,
            )
        except LLMError as exc:
            _add_cost(incident, getattr(exc, "cost_usd", 0.0))
            return await _block(
                session,
                incident,
                stage="diagnose",
                reason=f"Diagnosis blocked: {exc}",
                started=started,
            )

        hypothesis: RootCauseHypothesis = diagnosis.hypothesis
        _add_cost(incident, diagnosis.llm.cost_usd)
        incident.root_cause_json = hypothesis.model_dump()
        incident.confidence = float(hypothesis.confidence)
        await _transition(
            session,
            incident,
            IncidentStatus.DIAGNOSING,
            stage="diagnose",
            event_type=TimelineEventType.STAGE_RESULT,
            message=f"Diagnose completed: {hypothesis.summary[:300]}",
            payload={
                "error_signature": hypothesis.error_signature,
                "target_files": list(hypothesis.target_files),
                "confidence": hypothesis.confidence,
                "model": diagnosis.llm.model,
                "provider": diagnosis.llm.provider,
                "cost_usd": diagnosis.llm.cost_usd,
                "memory_matches": len(memory_matches),
            },
        )

        if hypothesis.confidence < MIN_PATCH_CONFIDENCE:
            reason = (
                f"Diagnosis confidence {hypothesis.confidence:.2f} is below "
                f"threshold {MIN_PATCH_CONFIDENCE:.2f}; triaged without patch"
            )
            incident.error_message = reason
            incident.duration_ms = _elapsed_ms(started)
            await _transition(
                session,
                incident,
                IncidentStatus.TRIAGED,
                stage="diagnose",
                event_type=TimelineEventType.STAGE_RESULT,
                message=reason,
                payload={
                    "outcome": IncidentStatus.TRIAGED.value,
                    "confidence": hypothesis.confidence,
                    "root_cause": hypothesis.summary,
                    "evidence_refs": list(hypothesis.evidence_refs),
                },
            )
            return IncidentRunResult(
                incident_id=incident.id,
                status=IncidentStatus.TRIAGED,
                stage="diagnose",
                confidence=hypothesis.confidence,
                reason=reason,
            )

        # ---------------------------------------------------------------
        # Stage 3 + 4: patch -> validate (with bounded stderr-feedback retries)
        # ---------------------------------------------------------------
        if checkout_path is None:
            return await _block(
                session,
                incident,
                stage="patch",
                reason="Repository checkout unavailable; cannot generate or validate a patch",
                started=started,
                confidence=hypothesis.confidence,
            )

        source_context = collect_source_context(
            checkout_path,
            paths=[
                *hypothesis.target_files,
                *evidence.related_files,
            ],
            repository_root=effective_root,
        )

        max_attempts = 1 + max(0, int(settings.max_patch_retries))
        previous_failure: str | None = None
        attempts_made = 0

        await _transition(
            session,
            incident,
            IncidentStatus.PATCHING,
            stage="patch",
            event_type=TimelineEventType.STAGE_START,
            message="Patch generation started",
        )

        for attempt_number in range(1, max_attempts + 1):
            attempts_made = attempt_number
            try:
                generation: PatchGenerationResult = await generate_patch(
                    evidence=evidence,
                    diagnosis=hypothesis,
                    checkout=checkout_path,
                    org=org,
                    incident_id=incident.id,
                    router=active_router,
                    attempt_number=attempt_number,
                    max_diff_files=settings.max_diff_files,
                    max_diff_lines=settings.max_diff_lines,
                    source_context=source_context,
                    previous_failure=previous_failure,
                    repository_root=effective_root,
                )
            except LLMError as exc:
                _add_cost(incident, getattr(exc, "cost_usd", 0.0))
                return await _block(
                    session,
                    incident,
                    stage="patch",
                    reason=f"Patch generation blocked: {exc}",
                    started=started,
                    attempts=attempts_made,
                    confidence=hypothesis.confidence,
                )
            _add_cost(incident, generation.llm.cost_usd)

            if generation.failure is not None or generation.patch is None:
                failure = generation.failure
                reason = failure.reason if failure is not None else "patch validation failed"
                blocked_row = None
                if failure is not None:
                    blocked_row = PatchAttempt(
                        incident_id=incident.id,
                        attempt_number=attempt_number,
                        target_files=list(failure.target_files),
                        unified_diff=failure.unified_diff,
                        regression_test_path=failure.regression_test_path,
                        regression_test_code=failure.regression_test_code,
                        diff_sha256=failure.diff_sha256,
                        test_sha256=failure.test_sha256,
                        files_changed=failure.files_changed,
                        lines_changed=failure.lines_changed,
                        status=PatchStatus.BLOCKED.value,
                        block_reason=failure.reason,
                    )
                    session.add(blocked_row)
                    await session.flush()
                if (
                    failure is not None
                    and is_invalid_diff_failure(failure)
                    and attempt_number < max_attempts
                ):
                    previous_failure = build_invalid_diff_retry_feedback(failure.reason)
                    await _transition(
                        session,
                        incident,
                        IncidentStatus.PATCHING,
                        stage="patch",
                        event_type=TimelineEventType.WARNING,
                        message=(
                            f"Patch attempt {attempt_number} failed unified diff syntax "
                            f"validation; retrying ({attempt_number + 1}/{max_attempts})"
                        ),
                        payload={
                            "attempt_number": attempt_number,
                            "patch_attempt_id": (
                                str(blocked_row.id) if blocked_row is not None else None
                            ),
                            "reason": failure.reason,
                            "diff_sha256": failure.diff_sha256,
                        },
                    )
                    continue
                if (
                    failure is not None
                    and is_regression_test_collision_failure(failure)
                    and attempt_number < max_attempts
                ):
                    previous_failure = build_regression_test_collision_retry_feedback(
                        failure.reason
                    )
                    await _transition(
                        session,
                        incident,
                        IncidentStatus.PATCHING,
                        stage="patch",
                        event_type=TimelineEventType.WARNING,
                        message=(
                            f"Patch attempt {attempt_number} reused an existing regression "
                            f"test file; retrying ({attempt_number + 1}/{max_attempts})"
                        ),
                        payload={
                            "attempt_number": attempt_number,
                            "patch_attempt_id": (
                                str(blocked_row.id) if blocked_row is not None else None
                            ),
                            "reason": failure.reason,
                            "diff_sha256": failure.diff_sha256,
                            "test_sha256": failure.test_sha256,
                            "regression_test_path": failure.regression_test_path,
                        },
                    )
                    continue
                return await _block(
                    session,
                    incident,
                    stage="patch",
                    reason=reason,
                    started=started,
                    attempts=attempts_made,
                    confidence=hypothesis.confidence,
                    patch_attempt_id=blocked_row.id if blocked_row is not None else None,
                    payload={
                        "attempt_number": attempt_number,
                        "files_changed": failure.files_changed if failure is not None else 0,
                        "lines_changed": failure.lines_changed if failure is not None else 0,
                        "diff_sha256": failure.diff_sha256 if failure is not None else None,
                    },
                )

            validated: ValidatedPatch = generation.patch
            attempt_row = PatchAttempt(
                incident_id=incident.id,
                attempt_number=attempt_number,
                target_files=list(validated.target_files),
                unified_diff=validated.unified_diff,
                regression_test_path=validated.regression_test_path,
                regression_test_code=validated.regression_test_code,
                diff_sha256=validated.diff_sha256,
                test_sha256=validated.test_sha256,
                files_changed=validated.files_changed,
                lines_changed=validated.lines_changed,
                status=PatchStatus.PROPOSED.value,
            )
            session.add(attempt_row)
            await session.flush()

            await _transition(
                session,
                incident,
                IncidentStatus.VALIDATING,
                stage="validate",
                event_type=TimelineEventType.STAGE_START,
                message=f"Sandbox validation started for patch attempt {attempt_number}",
                payload={
                    "attempt_number": attempt_number,
                    "patch_attempt_id": str(attempt_row.id),
                    "diff_sha256": validated.diff_sha256,
                    "test_sha256": validated.test_sha256,
                    "files_changed": validated.files_changed,
                    "lines_changed": validated.lines_changed,
                },
            )

            if sandbox_runner is None:
                attempt_row.status = PatchStatus.BLOCKED.value
                attempt_row.block_reason = "sandbox runner unavailable"
                return await _block(
                    session,
                    incident,
                    stage="validate",
                    reason="Sandbox runner unavailable; refusing to fake validation",
                    started=started,
                    attempts=attempts_made,
                    confidence=hypothesis.confidence,
                    patch_attempt_id=attempt_row.id,
                )

            request = SandboxRunRequest(
                incident_id=incident.id,
                attempt_number=attempt_number,
                checkout=checkout_path,
                unified_diff=validated.unified_diff,
                regression_test_path=validated.regression_test_path,
                regression_test_code=validated.regression_test_code,
                diff_sha256=validated.diff_sha256,
                test_sha256=validated.test_sha256,
                language=repository.language if repository is not None else "python",
                test_command=repository.test_command if repository is not None else None,
                org_id=org.id,
                max_concurrent_sandboxes=max(1, int(org.max_concurrent_sandboxes or 2)),
                timeout_seconds=settings.sandbox_timeout_seconds,
            )
            try:
                sandbox_result = await sandbox_runner.run_red_green(request)
            except SandboxUnavailableError as exc:
                attempt_row.status = PatchStatus.BLOCKED.value
                attempt_row.block_reason = scrub_text(str(exc))[:1000] or "sandbox unavailable"
                return await _block(
                    session,
                    incident,
                    stage="validate",
                    reason=f"Sandbox unavailable: {exc}",
                    started=started,
                    attempts=attempts_made,
                    confidence=hypothesis.confidence,
                    patch_attempt_id=attempt_row.id,
                )
            except Exception as exc:
                attempt_row.status = PatchStatus.BLOCKED.value
                attempt_row.block_reason = f"Sandbox execution error: {type(exc).__name__}"
                return await _block(
                    session,
                    incident,
                    stage="validate",
                    reason=f"Sandbox execution error: {type(exc).__name__}: {exc}",
                    started=started,
                    attempts=attempts_made,
                    confidence=hypothesis.confidence,
                    patch_attempt_id=attempt_row.id,
                )

            attempt_row.red_before_pass = sandbox_result.red_before_pass
            attempt_row.green_after_pass = sandbox_result.green_after_pass
            attempt_row.existing_tests_pass = sandbox_result.existing_tests_pass
            attempt_row.sandbox_provider = _coerce_provider(
                sandbox_result.provider, settings.sandbox_provider
            )
            try:
                attempt_row.sandbox_duration_sec = max(0.0, float(sandbox_result.duration_sec))
            except (TypeError, ValueError):
                attempt_row.sandbox_duration_sec = 0.0
            attempt_row.sandbox_stdout = truncate_output(
                scrub_text(truncate_output(sandbox_result.stdout or ""))
            )
            attempt_row.sandbox_stderr = truncate_output(
                scrub_text(truncate_output(sandbox_result.stderr or ""))
            )

            if sandbox_result.environment_error:
                environment_reason = (
                    f"Sandbox environment error: {sandbox_result.environment_error}"
                )
                attempt_row.status = PatchStatus.BLOCKED.value
                attempt_row.block_reason = (
                    format_failure_excerpt(scrub_text(environment_reason), max_bytes=1000)
                    or scrub_text(environment_reason)[:1000]
                )
                return await _block(
                    session,
                    incident,
                    stage="validate",
                    reason=environment_reason,
                    started=started,
                    attempts=attempts_made,
                    confidence=hypothesis.confidence,
                    patch_attempt_id=attempt_row.id,
                    payload={
                        "environment_error": sandbox_result.environment_error,
                        "attempt_number": attempt_number,
                        "red_before_pass": sandbox_result.red_before_pass,
                        "green_after_pass": sandbox_result.green_after_pass,
                        "existing_tests_pass": sandbox_result.existing_tests_pass,
                        "sandbox_provider": attempt_row.sandbox_provider,
                        "stderr_excerpt": format_failure_excerpt(
                            sandbox_result.stderr or "", max_bytes=2000
                        ),
                    },
                )

            if sandbox_result.validated:
                attempt_row.status = PatchStatus.VALIDATED.value
                attempt_row.block_reason = None
                incident.error_message = None
                incident.duration_ms = _elapsed_ms(started)
                await _transition(
                    session,
                    incident,
                    IncidentStatus.AWAITING_APPROVAL,
                    stage="validate",
                    event_type=TimelineEventType.STAGE_RESULT,
                    message=(
                        "Sandbox validation passed: red-before failed, green-after passed, "
                        "existing tests passed"
                    ),
                    payload={
                        "outcome": IncidentStatus.AWAITING_APPROVAL.value,
                        "attempt_number": attempt_number,
                        "patch_attempt_id": str(attempt_row.id),
                        "diff_sha256": validated.diff_sha256,
                        "test_sha256": validated.test_sha256,
                        "sandbox_provider": attempt_row.sandbox_provider,
                        "sandbox_duration_sec": attempt_row.sandbox_duration_sec,
                    },
                )
                return IncidentRunResult(
                    incident_id=incident.id,
                    status=IncidentStatus.AWAITING_APPROVAL,
                    stage="validate",
                    attempts=attempts_made,
                    confidence=hypothesis.confidence,
                    patch_attempt_id=attempt_row.id,
                )

            attempt_row.status = PatchStatus.REJECTED.value
            raw_failure_text = scrub_text(sandbox_result.stderr or "")
            failure_summary = format_failure_excerpt(raw_failure_text, max_bytes=1000)
            if not failure_summary.strip() and (sandbox_result.stdout or "").strip():
                failure_summary = format_failure_excerpt(
                    scrub_text(sandbox_result.stdout), max_bytes=1000
                )
            failure_summary = (
                failure_summary.strip() or "sandbox verification did not satisfy red->green checks"
            )
            attempt_row.block_reason = failure_summary
            # Exact stderr is forwarded into the next patch prompt (router scrubs egress).
            previous_failure = sandbox_result.stderr or sandbox_result.stdout or failure_summary

            if attempt_number < max_attempts:
                await _transition(
                    session,
                    incident,
                    IncidentStatus.PATCHING,
                    stage="patch",
                    event_type=TimelineEventType.WARNING,
                    message=(
                        f"Patch attempt {attempt_number} failed sandbox validation; "
                        f"retrying ({attempt_number + 1}/{max_attempts})"
                    ),
                    payload={
                        "attempt_number": attempt_number,
                        "patch_attempt_id": str(attempt_row.id),
                        "red_before_pass": sandbox_result.red_before_pass,
                        "green_after_pass": sandbox_result.green_after_pass,
                        "existing_tests_pass": sandbox_result.existing_tests_pass,
                        "stderr_excerpt": format_failure_excerpt(
                            sandbox_result.stderr or "", max_bytes=2000
                        ),
                    },
                )
                continue

            reason = f"Sandbox validation failed after {attempt_number} attempt(s); triaged"
            incident.error_message = reason
            incident.duration_ms = _elapsed_ms(started)
            await _transition(
                session,
                incident,
                IncidentStatus.TRIAGED,
                stage="validate",
                event_type=TimelineEventType.STAGE_RESULT,
                message=reason,
                payload={
                    "outcome": IncidentStatus.TRIAGED.value,
                    "attempt_number": attempt_number,
                    "patch_attempt_id": str(attempt_row.id),
                    "red_before_pass": sandbox_result.red_before_pass,
                    "green_after_pass": sandbox_result.green_after_pass,
                    "existing_tests_pass": sandbox_result.existing_tests_pass,
                    "stderr_excerpt": format_failure_excerpt(
                        sandbox_result.stderr or "", max_bytes=2000
                    ),
                },
            )
            return IncidentRunResult(
                incident_id=incident.id,
                status=IncidentStatus.TRIAGED,
                stage="validate",
                attempts=attempts_made,
                confidence=hypothesis.confidence,
                patch_attempt_id=attempt_row.id,
                reason=reason,
            )

        # pragma: no cover - loop always returns on the final attempt
        return await _block(
            session,
            incident,
            stage="validate",
            reason="Patch retry loop exhausted unexpectedly",
            started=started,
            attempts=attempts_made,
            confidence=hypothesis.confidence,
        )


async def _block(
    session: AsyncSession,
    incident: Incident,
    *,
    stage: str,
    reason: str,
    started: float,
    attempts: int = 0,
    confidence: float | None = None,
    patch_attempt_id: UUID | None = None,
    payload: dict[str, Any] | None = None,
) -> IncidentRunResult:
    scrubbed_reason = scrub_text(reason)[:MAX_ERROR_MESSAGE_CHARS]
    incident.error_message = scrubbed_reason
    incident.duration_ms = _elapsed_ms(started)
    event_payload: dict[str, Any] = {"reason": scrubbed_reason}
    if payload:
        event_payload.update(payload)
    await _transition(
        session,
        incident,
        IncidentStatus.BLOCKED,
        stage=stage,
        event_type=TimelineEventType.ERROR,
        message=f"Blocked: {scrubbed_reason}",
        payload=event_payload,
    )
    return IncidentRunResult(
        incident_id=incident.id,
        status=IncidentStatus.BLOCKED,
        stage=stage,
        attempts=attempts,
        confidence=confidence if confidence is not None else incident.confidence,
        patch_attempt_id=patch_attempt_id,
        reason=scrubbed_reason,
    )


__all__: Sequence[str] = (
    "IncidentNotFoundError",
    "IncidentRunResult",
    "MIN_PATCH_CONFIDENCE",
    "SandboxRunRequest",
    "SandboxRunResult",
    "SandboxRunner",
    "SandboxUnavailableError",
    "run_incident",
)
