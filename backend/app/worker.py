"""ARQ Redis worker entrypoints and stuck-queued reconciliation sweep.

* ``process_incident`` runs the deterministic orchestrator for one incident.
  Worker-only shallow clones are created in scoped temp dirs and wiped in
  ``finally`` (never inside the API process).
* ``reconcile_stuck_incidents`` runs periodically (and at worker startup) to
  re-enqueue ``queued`` incidents that have not been claimed for >60 seconds,
  which recovers DB-first incidents whose initial Redis enqueue failed.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from arq import cron
from arq.connections import RedisSettings, create_pool
from sqlalchemy import and_, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db import dispose_db, get_session_factory
from app.models import Incident, IncidentStatus, Repository
from app.pipeline.orchestrator import (
    SandboxRunner,
    SandboxUnavailableError,
    run_incident,
)
from app.security import scrub_text
from app.services.repository import RepositoryError, shallow_clone
from app.services.sandbox import UnavailableSandboxRunner, create_sandbox_runner
from app.services.telemetry import configure_json_logging, log_event
from app.settings import Settings, get_settings

JOB_PROCESS_INCIDENT = "process_incident"
STUCK_QUEUE_THRESHOLD_SECONDS = 60
MAX_STUCK_BATCH = 100
MAX_WORKER_ERROR_CHARS = 1200

SessionFactory = async_sessionmaker[AsyncSession]


# ===========================================================================
# Redis / ARQ helpers
# ===========================================================================
def build_redis_settings(settings: Settings) -> RedisSettings:
    """Build ARQ connection settings from ``REDIS_URL`` (fast failure defaults)."""

    redis_url = (settings.redis_url or "").strip()
    if not redis_url:
        return RedisSettings()
    try:
        return replace(RedisSettings.from_dsn(redis_url), conn_timeout=1.0, conn_retries=0)
    except Exception:
        return RedisSettings()


async def enqueue_incident(
    incident_id: UUID,
    *,
    settings: Settings | None = None,
    job_id: str | None = None,
) -> bool:
    """Best-effort enqueue of ``process_incident``; never raises.

    Returns ``False`` when Redis is unconfigured or unreachable so callers can
    still return ``202 Accepted`` after the DB-first insert. The periodic sweep
    recovers any incident that was never enqueued.
    """

    if not isinstance(incident_id, UUID):
        raise ValueError("incident_id must be a UUID")
    active_settings = settings or get_settings()
    redis_url = (active_settings.redis_url or "").strip()
    if not redis_url:
        return False
    pool = None
    try:
        # ``arq.connections.create_pool`` is an async factory; await it so the
        # connection pool is actually created before enqueueing.
        pool = await create_pool(build_redis_settings(active_settings), retry=0)
        resolved_job_id = job_id or f"incident:{incident_id}:{time.time_ns()}"
        job = await pool.enqueue_job(
            JOB_PROCESS_INCIDENT,
            str(incident_id),
            _job_id=resolved_job_id,
        )
        return job is not None
    except Exception as exc:
        log_event(
            "enqueue_failed",
            level=logging.WARNING,
            incident_id=str(incident_id),
            error_type=type(exc).__name__,
            error=scrub_text(str(exc))[:MAX_WORKER_ERROR_CHARS],
        )
        return False
    finally:
        if pool is not None:
            try:
                await pool.aclose()
            except Exception as exc:
                log_event(
                    "enqueue_pool_close_failed",
                    level=logging.WARNING,
                    incident_id=str(incident_id),
                    error_type=type(exc).__name__,
                    error=scrub_text(str(exc))[:MAX_WORKER_ERROR_CHARS],
                )


# ===========================================================================
# Stuck-queued reconciliation
# ===========================================================================
async def find_stuck_queued_incidents(
    session: AsyncSession,
    *,
    now: datetime | None = None,
    threshold_seconds: int = STUCK_QUEUE_THRESHOLD_SECONDS,
    limit: int = MAX_STUCK_BATCH,
) -> list[UUID]:
    """Return IDs of ``queued`` incidents unclaimed for more than the threshold."""

    if threshold_seconds < 0:
        raise ValueError("threshold_seconds must be >= 0")
    if limit < 1:
        raise ValueError("limit must be >= 1")
    current = now if now is not None else datetime.now(UTC)
    cutoff = current - timedelta(seconds=threshold_seconds)
    stmt = (
        select(Incident.id)
        .where(
            Incident.status == IncidentStatus.QUEUED.value,
            func.coalesce(Incident.enqueued_at, Incident.created_at) < cutoff,
        )
        .order_by(
            func.coalesce(Incident.enqueued_at, Incident.created_at).asc(),
            Incident.id.asc(),
        )
        .limit(limit)
    )
    result = await session.execute(stmt)
    return [row for row in result.scalars().all()]


async def reconcile_stuck_incidents(
    ctx: dict[str, Any] | None = None,
    *,
    session_factory: SessionFactory | None = None,
    enqueue_fn: Callable[[UUID], Any] | None = None,
    now: datetime | None = None,
    threshold_seconds: int = STUCK_QUEUE_THRESHOLD_SECONDS,
) -> int:
    """Re-enqueue ``queued`` incidents stuck >60s using an atomic DB claim.

    Each incident is claimed by atomically stamping ``enqueued_at`` only while it
    is still ``queued`` and stale, so concurrent workers never double-enqueue the
    same sweep cycle. If Redis enqueue fails the claim is cleared so the next
    sweep retries immediately.
    """

    del ctx  # ARQ passes the worker context; this sweep needs nothing from it.
    if threshold_seconds < 0:
        raise ValueError("threshold_seconds must be >= 0")
    factory = session_factory or get_session_factory()
    enqueue = enqueue_fn or enqueue_incident
    current = now if now is not None else datetime.now(UTC)
    cutoff = current - timedelta(seconds=threshold_seconds)

    requeued = 0
    async with factory() as session:
        stuck_ids = await find_stuck_queued_incidents(
            session,
            now=current,
            threshold_seconds=threshold_seconds,
        )
        for incident_id in stuck_ids:
            claim = await session.execute(
                update(Incident)
                .where(
                    Incident.id == incident_id,
                    Incident.status == IncidentStatus.QUEUED.value,
                    func.coalesce(Incident.enqueued_at, Incident.created_at) < cutoff,
                )
                .values(enqueued_at=current)
            )
            await session.commit()
            if (getattr(claim, "rowcount", 0) or 0) != 1:
                continue
            try:
                enqueued = bool(await enqueue(incident_id))
            except Exception as exc:
                enqueued = False
                log_event(
                    "incident_requeue_error",
                    level=logging.WARNING,
                    incident_id=str(incident_id),
                    error_type=type(exc).__name__,
                    error=scrub_text(str(exc))[:MAX_WORKER_ERROR_CHARS],
                )
            if enqueued:
                requeued += 1
                log_event("incident_requeued", incident_id=str(incident_id))
            else:
                await session.execute(
                    update(Incident)
                    .where(
                        Incident.id == incident_id,
                        Incident.status == IncidentStatus.QUEUED.value,
                    )
                    .values(enqueued_at=None)
                )
                await session.commit()
                log_event(
                    "incident_requeue_failed",
                    level=logging.WARNING,
                    incident_id=str(incident_id),
                )
    return requeued


# ===========================================================================
# Worker job
# ===========================================================================
async def _load_repository_for_incident(
    session: AsyncSession, incident_id: UUID
) -> Repository | None:
    stmt = (
        select(Incident, Repository)
        .outerjoin(
            Repository,
            and_(Repository.id == Incident.repo_id, Repository.org_id == Incident.org_id),
        )
        .where(Incident.id == incident_id)
    )
    row = (await session.execute(stmt)).first()
    if row is None:
        return None
    return row[1]


def _clone_url(repository: Repository) -> str:
    return f"https://github.com/{repository.full_name}.git"


def _clone_token(settings: Settings) -> str | None:
    # Local-only fallback. Production uses the GitHub App installation token (Phase 6).
    if settings.sentinelos_env != "local":
        return None
    token = settings.github_token.get_secret_value().strip()
    return token or None


async def process_incident(ctx: dict[str, Any] | None, incident_id: str) -> dict[str, Any]:
    """ARQ job: run the orchestrator for one incident ID."""

    context = ctx if isinstance(ctx, dict) else {}
    settings: Settings = context.get("settings") or get_settings()
    factory: SessionFactory = context.get("session_factory") or get_session_factory()
    sandbox_runner: SandboxRunner | None = context.get("sandbox_runner")
    router = context.get("llm_router")
    if sandbox_runner is None:
        try:
            sandbox_runner = create_sandbox_runner(settings)
        except SandboxUnavailableError as exc:
            sandbox_runner = UnavailableSandboxRunner(str(exc))

    try:
        uid = UUID(str(incident_id))
    except (ValueError, TypeError):
        log_event("worker_invalid_incident_id", level=logging.ERROR)
        return {"status": "invalid_incident_id"}

    repository: Repository | None = None
    try:
        async with factory() as session:
            repository = await _load_repository_for_incident(session, uid)
    except Exception as exc:
        log_event(
            "worker_incident_lookup_failed",
            level=logging.ERROR,
            incident_id=str(uid),
            error_type=type(exc).__name__,
        )
        return {"status": "lookup_failed"}

    if repository is None:
        result = await run_incident(
            uid,
            checkout=None,
            sandbox_runner=sandbox_runner,
            router=router,
            session_factory=factory,
            settings=settings,
        )
    else:
        try:
            async with shallow_clone(
                _clone_url(repository),
                token=_clone_token(settings),
                ref=repository.default_branch,
            ) as checkout:
                result = await run_incident(
                    uid,
                    checkout=checkout,
                    repository_root=checkout,
                    sandbox_runner=sandbox_runner,
                    router=router,
                    session_factory=factory,
                    settings=settings,
                )
        except RepositoryError as exc:
            result = await run_incident(
                uid,
                checkout=None,
                checkout_error=scrub_text(str(exc))[:MAX_WORKER_ERROR_CHARS],
                sandbox_runner=sandbox_runner,
                router=router,
                session_factory=factory,
                settings=settings,
            )

    return {
        "incident_id": str(result.incident_id),
        "status": result.status.value,
        "stage": result.stage,
        "attempts": result.attempts,
        "patch_attempt_id": str(result.patch_attempt_id) if result.patch_attempt_id else None,
        "reason": result.reason,
    }


# ===========================================================================
# ARQ WorkerSettings
# ===========================================================================
async def _on_startup(_ctx: dict[str, Any]) -> None:
    configure_json_logging("INFO")
    log_event("worker_started")


async def _on_shutdown(_ctx: dict[str, Any]) -> None:
    await dispose_db()
    log_event("worker_stopped")


class WorkerSettings:
    """ARQ worker configuration (``arq app.worker.WorkerSettings``)."""

    functions = [process_incident]
    cron_jobs = [
        cron(
            reconcile_stuck_incidents,
            name="reconcile_stuck_queued",
            second={0, 30},
            run_at_startup=True,
            unique=True,
            timeout=60,
            max_tries=1,
        )
    ]
    redis_settings = build_redis_settings(get_settings())
    on_startup = staticmethod(_on_startup)
    on_shutdown = staticmethod(_on_shutdown)
    max_jobs = 10
    job_timeout = 300
    keep_result = 3600
