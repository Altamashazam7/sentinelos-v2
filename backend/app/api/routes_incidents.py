"""Incident API routes: DB-first creation, listing, detail, WS tickets, analyze."""

from __future__ import annotations

import logging
from datetime import UTC
from statistics import median
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_db
from app.models import (
    Approval,
    Incident,
    IncidentSource,
    IncidentStatus,
    MemoryOutcome,
    Organization,
    PatchAttempt,
    RepoMemory,
    Repository,
    TimelineEvent,
    TimelineEventType,
    utcnow,
)
from app.pipeline.orchestrator import SandboxUnavailableError
from app.pipeline.stage_deliver import (
    DeliveryConflictError,
    DeliveryNotFoundError,
    DeliveryUnavailableError,
    deliver_patch,
)
from app.pipeline.stage_diagnose import MAX_MEMORY_MATCHES, diagnose
from app.pipeline.stage_ingest import build_evidence_bundle
from app.schemas import (
    ApplyFixRequest,
    ApplyFixResponse,
    ApprovalOut,
    IncidentAccepted,
    IncidentAnalyzeRequest,
    IncidentAnalyzeResponse,
    IncidentCreate,
    IncidentDetail,
    IncidentListResponse,
    IncidentStats,
    IncidentSummary,
    PatchAttemptOut,
    TimelineEventOut,
    WsTicketResponse,
)
from app.security import (
    Principal,
    get_ws_ticket_store,
    require_approver,
    require_viewer,
    scrub_payload,
    scrub_text,
)
from app.services.billing import QuotaExceededError, enforce_monthly_quota
from app.services.github_app import GitHubAppClient
from app.services.llm_router import LLMError, LLMRouter
from app.services.memory import query_similar_memories
from app.services.sandbox import UnavailableSandboxRunner, create_sandbox_runner
from app.services.telemetry import log_event
from app.settings import Settings, get_settings
from app.worker import enqueue_incident as default_enqueue_incident

router = APIRouter(tags=["incidents"])

DbSession = Annotated[AsyncSession, Depends(get_db)]
ViewerPrincipal = Annotated[Principal, Depends(require_viewer)]
ApproverPrincipal = Annotated[Principal, Depends(require_approver)]


async def _enqueue_for_request(request: Request, incident_id: UUID) -> bool:
    """Enqueue outside the DB transaction; failures never fail the 202 response."""

    enqueuer = getattr(request.app.state, "enqueue_incident", None) or default_enqueue_incident
    try:
        return bool(await enqueuer(incident_id))
    except Exception as exc:
        log_event(
            "request_enqueue_failed",
            level=logging.WARNING,
            incident_id=str(incident_id),
            error_type=type(exc).__name__,
            error=scrub_text(str(exc))[:500],
        )
        return False


def _app_settings(request: Request) -> Settings | None:
    settings = getattr(request.app.state, "settings", None)
    return settings if isinstance(settings, Settings) else None


def _llm_router(request: Request) -> LLMRouter:
    injected = getattr(request.app.state, "llm_router", None)
    return injected if injected is not None else LLMRouter()


def _quota_http_error(exc: QuotaExceededError) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_402_PAYMENT_REQUIRED,
        detail=f"QUOTA_EXCEEDED: {scrub_text(str(exc))[:500]}",
    )


async def _enforce_request_quota(
    request: Request,
    db: AsyncSession,
    org: Organization,
) -> None:
    try:
        await enforce_monthly_quota(db, org, settings=_app_settings(request))
    except QuotaExceededError as exc:
        raise _quota_http_error(exc) from exc


async def _find_incident(db: AsyncSession, incident_id: UUID, org_id: UUID) -> Incident:
    stmt = select(Incident).where(Incident.id == incident_id, Incident.org_id == org_id)
    incident = (await db.execute(stmt)).scalar_one_or_none()
    if incident is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    return incident


@router.post(
    "/incidents",
    status_code=status.HTTP_202_ACCEPTED,
    response_model=IncidentAccepted,
)
async def create_incident(
    payload: IncidentCreate,
    request: Request,
    db: DbSession,
    principal: ApproverPrincipal,
) -> IncidentAccepted:
    """DB-first incident insertion followed by best-effort ARQ enqueue.

    The row is committed with status ``queued`` before Redis is contacted; a
    failed enqueue still returns ``202`` and the worker's 60s sweep recovers it.
    """

    external_id = payload.external_id.strip() if payload.external_id else None
    if payload.source in {IncidentSource.GITHUB_ACTIONS, IncidentSource.SENTRY} and not external_id:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"external_id is required for source '{payload.source.value}'",
        )

    org = await db.get(Organization, principal.org_id)
    if org is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found")
    await _enforce_request_quota(request, db, org)

    if payload.repo_id is not None:
        repo_stmt = select(Repository).where(
            Repository.id == payload.repo_id,
            Repository.org_id == principal.org_id,
        )
        if (await db.execute(repo_stmt)).scalar_one_or_none() is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Repository not found for this organization",
            )

    # Idempotency on (source, external_id): return the existing incident for the
    # same org; never disclose an incident belonging to another organization.
    if external_id is not None:
        existing_stmt = select(Incident).where(
            Incident.source == payload.source.value,
            Incident.external_id == external_id,
        )
        existing = (await db.execute(existing_stmt)).scalar_one_or_none()
        if existing is not None:
            if existing.org_id != principal.org_id:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="external_id is already in use",
                )
            enqueued = existing.enqueued_at is not None
            if existing.status == IncidentStatus.QUEUED.value and existing.enqueued_at is None:
                enqueued = await _enqueue_for_request(request, existing.id)
                if enqueued:
                    existing.enqueued_at = utcnow()
                    await db.commit()
                    await db.refresh(existing)
            return IncidentAccepted(
                incident_id=existing.id,
                status=IncidentStatus(existing.status),
                enqueued=enqueued,
            )

    scrubbed_payload = (
        scrub_payload(payload.raw_payload) if payload.raw_payload is not None else None
    )
    incident = Incident(
        org_id=principal.org_id,
        repo_id=payload.repo_id,
        source=payload.source.value,
        external_id=external_id,
        title=scrub_text(payload.title)[:512],
        status=IncidentStatus.QUEUED.value,
        severity=payload.severity,
        raw_payload_scrubbed=scrubbed_payload,
    )
    db.add(incident)
    try:
        await db.flush()
        db.add(
            TimelineEvent(
                incident_id=incident.id,
                stage="queue",
                event_type=TimelineEventType.STAGE_START.value,
                actor=principal.actor,
                message="Incident accepted and queued",
                payload_json={"source": payload.source.value},
                created_at=utcnow(),
            )
        )
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        if external_id is None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Incident could not be persisted due to a conflict",
            ) from exc
        existing = (
            await db.execute(
                select(Incident).where(
                    Incident.source == payload.source.value,
                    Incident.external_id == external_id,
                )
            )
        ).scalar_one_or_none()
        if existing is None or existing.org_id != principal.org_id:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="external_id is already in use",
            ) from exc
        return IncidentAccepted(
            incident_id=existing.id,
            status=IncidentStatus(existing.status),
            enqueued=existing.enqueued_at is not None,
        )

    await db.refresh(incident)
    enqueued = await _enqueue_for_request(request, incident.id)
    if enqueued:
        incident.enqueued_at = utcnow()
        await db.commit()
        await db.refresh(incident)

    return IncidentAccepted(
        incident_id=incident.id,
        status=IncidentStatus(incident.status),
        enqueued=enqueued,
    )


@router.post("/incident/analyze", response_model=IncidentAnalyzeResponse)
async def analyze_incident(
    payload: IncidentAnalyzeRequest,
    request: Request,
    db: DbSession,
    principal: ApproverPrincipal,
) -> IncidentAnalyzeResponse:
    """Stateless log/trace/diff analysis: one LLM diagnosis, zero DB writes."""

    org = (
        await db.execute(select(Organization).where(Organization.id == principal.org_id))
    ).scalar_one_or_none()
    if org is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found")
    await _enforce_request_quota(request, db, org)

    repository: Repository | None = None
    if payload.repo_id is not None:
        repository = (
            await db.execute(
                select(Repository).where(
                    Repository.id == payload.repo_id,
                    Repository.org_id == principal.org_id,
                )
            )
        ).scalar_one_or_none()
        if repository is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Repository not found for this organization",
            )

    evidence = build_evidence_bundle(
        title=payload.title or "Stateless incident analysis",
        source="manual",
        logs=payload.logs,
        stack_trace=payload.stack_trace,
        diff=payload.diff,
        error_message=payload.error_message,
        checkout=None,
    )

    memory_matches = []
    if repository is not None:
        try:
            memory_matches = await query_similar_memories(
                db,
                repo_id=repository.id,
                error_signature=evidence.error_message or evidence.title,
                limit=MAX_MEMORY_MATCHES,
            )
        except Exception:
            memory_matches = []

    try:
        result = await diagnose(
            evidence,
            org=org,
            incident_id=None,
            router=_llm_router(request),
            memory_matches=memory_matches,
        )
    except LLMError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"UNAVAILABLE: {scrub_text(str(exc))[:500]}",
        ) from exc

    return IncidentAnalyzeResponse(
        hypothesis=result.hypothesis,
        provider=result.llm.provider,
        model=result.llm.model,
        cost_usd=result.llm.cost_usd,
        latency_ms=result.llm.latency_ms,
        evidence_estimated_tokens=evidence.estimated_tokens,
        memory_matches=len(result.memory_matches),
    )


def _sandbox_runner_for_request(request: Request, settings: Settings):
    injected = getattr(request.app.state, "sandbox_runner", None)
    if injected is not None:
        return injected
    try:
        return create_sandbox_runner(settings)
    except SandboxUnavailableError as exc:
        return UnavailableSandboxRunner(str(exc))


@router.get("/incidents", response_model=IncidentListResponse)
async def list_incidents(
    db: DbSession,
    principal: ViewerPrincipal,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
    status_filter: Annotated[IncidentStatus | None, Query(alias="status")] = None,
    source_filter: Annotated[IncidentSource | None, Query(alias="source")] = None,
) -> IncidentListResponse:
    filters = [Incident.org_id == principal.org_id]
    if status_filter is not None:
        filters.append(Incident.status == status_filter.value)
    if source_filter is not None:
        filters.append(Incident.source == source_filter.value)

    total = (
        await db.execute(select(func.count()).select_from(Incident).where(*filters))
    ).scalar_one()
    stmt = (
        select(Incident)
        .where(*filters)
        .order_by(Incident.created_at.desc(), Incident.id.desc())
        .limit(limit)
        .offset(offset)
    )
    rows = (await db.execute(stmt)).scalars().all()
    return IncidentListResponse(
        items=[IncidentSummary.model_validate(row) for row in rows],
        total=int(total),
        limit=limit,
        offset=offset,
    )


@router.get("/incidents/stats", response_model=IncidentStats)
async def get_incident_stats(
    db: DbSession,
    principal: ViewerPrincipal,
) -> IncidentStats:
    """Return org-scoped ROI aggregates computed from persisted incidents/memories."""

    total_incidents, avg_cost_raw = (
        await db.execute(
            select(
                func.count(Incident.id),
                func.coalesce(func.avg(Incident.llm_cost_usd), 0.0),
            ).where(Incident.org_id == principal.org_id)
        )
    ).one()

    verified_prs_opened = (
        await db.execute(
            select(func.count(Incident.id)).where(
                Incident.org_id == principal.org_id,
                or_(
                    Incident.status == IncidentStatus.PR_OPENED.value,
                    Incident.pr_url.is_not(None),
                ),
            )
        )
    ).scalar_one()

    pr_time_rows = (
        await db.execute(
            select(Incident.created_at, Incident.updated_at).where(
                Incident.org_id == principal.org_id,
                or_(
                    Incident.status == IncidentStatus.PR_OPENED.value,
                    Incident.pr_url.is_not(None),
                ),
            )
        )
    ).all()
    durations: list[float] = []
    for created_at, updated_at in pr_time_rows:
        if created_at is None or updated_at is None:
            continue
        created = created_at if created_at.tzinfo else created_at.replace(tzinfo=UTC)
        updated = updated_at if updated_at.tzinfo else updated_at.replace(tzinfo=UTC)
        durations.append(max(0.0, (updated - created).total_seconds()))
    median_time_to_pr_sec = round(float(median(durations)), 2) if durations else 0.0

    outcome_rows = (
        await db.execute(
            select(RepoMemory.outcome, func.count(RepoMemory.id))
            .join(Repository, RepoMemory.repo_id == Repository.id)
            .where(Repository.org_id == principal.org_id)
            .group_by(RepoMemory.outcome)
        )
    ).all()
    outcomes = {str(outcome): int(count) for outcome, count in outcome_rows}
    prs_merged = outcomes.get(MemoryOutcome.MERGED.value, 0)
    prs_rejected = outcomes.get(MemoryOutcome.REJECTED.value, 0) + outcomes.get(
        MemoryOutcome.CLOSED.value, 0
    )
    decided = prs_merged + prs_rejected
    acceptance_rate_pct = round((prs_merged / decided) * 100.0, 2) if decided else 0.0

    return IncidentStats(
        total_incidents=int(total_incidents or 0),
        verified_prs_opened=int(verified_prs_opened or 0),
        prs_merged=prs_merged,
        prs_rejected=prs_rejected,
        acceptance_rate_pct=acceptance_rate_pct,
        median_time_to_pr_sec=median_time_to_pr_sec,
        avg_cost_usd=round(float(avg_cost_raw or 0.0), 6),
    )


@router.post("/incident/apply-fix", response_model=ApplyFixResponse)
async def apply_fix(
    payload: ApplyFixRequest,
    request: Request,
    db: DbSession,
    principal: ApproverPrincipal,
) -> ApplyFixResponse:
    """Hash-verified approval/rejection of a validated patch attempt.

    Approval requires exact ``diff_sha256`` + ``test_sha256`` matches, applies
    the patch in an isolated temporary worktree, re-verifies red->green in a
    sandbox, pushes the ``sentinelos/fix-*`` branch without force and opens a
    review-ready PR (never auto-merged). Rejection records an immutable audit
    row and stores feedback in ``repo_memory``.
    """

    incident_id = (
        await db.execute(
            select(Incident.id)
            .join(PatchAttempt, PatchAttempt.incident_id == Incident.id)
            .where(
                PatchAttempt.id == payload.patch_attempt_id,
                Incident.org_id == principal.org_id,
            )
        )
    ).scalar_one_or_none()
    if incident_id is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Patch attempt not found for this organization",
        )

    settings = _app_settings(request) or get_settings()
    injected_client = getattr(request.app.state, "github_client", None)
    github_client = injected_client if injected_client is not None else GitHubAppClient(settings)
    owns_client = injected_client is None
    source_checkout = getattr(request.app.state, "delivery_checkout", None)
    remote_url = getattr(request.app.state, "delivery_remote_url", None)
    sandbox_runner = _sandbox_runner_for_request(request, settings)
    try:
        result = await deliver_patch(
            db,
            incident_id=incident_id,
            org_id=principal.org_id,
            approved=payload.approved,
            approver=payload.approver,
            patch_attempt_id=payload.patch_attempt_id,
            diff_sha256=payload.diff_sha256,
            test_sha256=payload.test_sha256,
            reason=payload.reason,
            actor=getattr(principal, "actor", None) or payload.approver,
            source_checkout=source_checkout,
            remote_url=remote_url,
            sandbox_runner=sandbox_runner,
            github_client=github_client,
            settings=settings,
        )
    except DeliveryNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=scrub_text(str(exc))[:500],
        ) from exc
    except DeliveryConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=scrub_text(str(exc))[:1000],
        ) from exc
    except DeliveryUnavailableError as exc:
        detail = scrub_text(str(exc))
        if not detail.upper().startswith("UNAVAILABLE"):
            detail = f"UNAVAILABLE: {detail}"
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=detail[:1000],
        ) from exc
    finally:
        if owns_client:
            await github_client.aclose()

    return ApplyFixResponse(
        incident_id=result.incident_id,
        patch_attempt_id=result.patch_attempt_id,
        approval_id=result.approval_id,
        decision=result.decision,
        status=result.status,
        pr_url=result.pr_url,
        branch=result.branch,
        commit_sha=result.commit_sha,
        message=result.message,
    )


@router.get("/incidents/{incident_id}", response_model=IncidentDetail)
async def get_incident(
    incident_id: UUID,
    db: DbSession,
    principal: ViewerPrincipal,
) -> IncidentDetail:
    incident = await _find_incident(db, incident_id, principal.org_id)

    events = (
        (
            await db.execute(
                select(TimelineEvent)
                .where(TimelineEvent.incident_id == incident.id)
                .order_by(TimelineEvent.created_at.asc(), TimelineEvent.id.asc())
            )
        )
        .scalars()
        .all()
    )
    patches = (
        (
            await db.execute(
                select(PatchAttempt)
                .where(PatchAttempt.incident_id == incident.id)
                .order_by(PatchAttempt.attempt_number.asc(), PatchAttempt.created_at.asc())
            )
        )
        .scalars()
        .all()
    )
    approvals = (
        (
            await db.execute(
                select(Approval)
                .where(Approval.incident_id == incident.id)
                .order_by(Approval.created_at.asc(), Approval.id.asc())
            )
        )
        .scalars()
        .all()
    )

    summary = IncidentSummary.model_validate(incident)
    return IncidentDetail(
        **summary.model_dump(),
        raw_payload_scrubbed=incident.raw_payload_scrubbed,
        root_cause_json=incident.root_cause_json,
        timeline=[TimelineEventOut.model_validate(event) for event in events],
        patch_attempts=[PatchAttemptOut.model_validate(patch) for patch in patches],
        approvals=[ApprovalOut.model_validate(approval) for approval in approvals],
    )


@router.post("/incidents/{incident_id}/ws-ticket", response_model=WsTicketResponse)
async def create_ws_ticket(
    incident_id: UUID,
    request: Request,
    db: DbSession,
    principal: ViewerPrincipal,
) -> WsTicketResponse:
    """Issue a single-use 30s WebSocket ticket scoped to this incident + org."""

    incident = await _find_incident(db, incident_id, principal.org_id)
    store = get_ws_ticket_store(_app_settings(request))
    grant = await store.issue(incident_id=incident.id, principal=principal)
    return WsTicketResponse(
        ticket=grant.ticket,
        expires_in=grant.expires_in,
        incident_id=incident.id,
    )
