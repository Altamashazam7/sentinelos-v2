"""DB-first webhook ingestion for GitHub Actions, Sentry and Stripe.

Hardening guarantees enforced here:

* Every webhook verifies its HMAC signature in constant time before parsing or
  writing anything (``401`` on missing/invalid signatures).
* GitHub and Sentry incidents are persisted and committed in ``queued`` state
  **before** Redis/ARQ is contacted. Unique ``(source, external_id)`` idempotency
  returns ``202`` on duplicates without double-enqueueing. A failed enqueue still
  returns ``202`` and leaves the row ``queued`` for the worker reconciliation sweep.
* All stored webhook payloads pass through the secret/PII scrubber first.
* Stripe plan sync fails cleanly as ``503 UNAVAILABLE`` when the webhook secret is
  not configured and updates organization plan/quotas only for verified events.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_db
from app.models import (
    Incident,
    IncidentSource,
    IncidentStatus,
    Organization,
    Plan,
    Repository,
    TimelineEvent,
    TimelineEventType,
    utcnow,
)
from app.schemas import WebhookAccepted
from app.security import (
    scrub_payload,
    scrub_text,
    verify_hmac_signature,
    verify_stripe_signature,
)
from app.services.billing import PLAN_DEFINITIONS
from app.services.github_app import sync_pull_request_feedback
from app.services.telemetry import log_event
from app.settings import Settings, get_settings
from app.worker import enqueue_incident as default_enqueue_incident

router = APIRouter(tags=["webhooks"])

DbSession = Annotated[AsyncSession, Depends(get_db)]

MAX_TITLE_CHARS = 512
MAX_SEVERITY_CHARS = 32
MAX_EXTERNAL_ID_CHARS = 255
MAX_STACK_TRACE_CHARS = 16_000
MAX_REASON_CHARS = 2_000

PLAN_MONTHLY_RUN_LIMITS: dict[Plan, int] = {
    plan: (
        definition.included_runs
        if definition.included_runs is not None
        else 1000  # Enterprise default unless metadata overrides monthly_run_limit.
    )
    for plan, definition in PLAN_DEFINITIONS.items()
}
_STRIPE_SUBSCRIPTION_EVENTS: frozenset[str] = frozenset(
    {
        "customer.subscription.created",
        "customer.subscription.updated",
        "customer.subscription.deleted",
        "customer.subscription.paused",
        "customer.subscription.resumed",
        "checkout.session.completed",
    }
)
_ERROR_SIGNATURE_RE = re.compile(r"(?im)(?:\*\*)?error[ _]signature(?:\*\*)?\s*:\s*`?([^`\n]+)`?")


# ===========================================================================
# Request / response helpers
# ===========================================================================
def _app_settings(request: Request) -> Settings:
    settings = getattr(request.app.state, "settings", None)
    if isinstance(settings, Settings):
        return settings
    return get_settings()


async def _enqueue_for_request(request: Request, incident_id: UUID) -> bool:
    """Best-effort enqueue after the DB commit; never fails the 202 response."""

    enqueuer = getattr(request.app.state, "enqueue_incident", None) or default_enqueue_incident
    try:
        return bool(await enqueuer(incident_id))
    except Exception as exc:
        log_event(
            "webhook_enqueue_failed",
            level=logging.WARNING,
            incident_id=str(incident_id),
            error_type=type(exc).__name__,
            error=scrub_text(str(exc))[:500],
        )
        return False


def _invalid_signature() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Webhook signature is missing or invalid",
    )


def _bad_json() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail="Webhook body must be a JSON object",
    )


async def _read_json_object(request: Request) -> tuple[bytes, dict[str, Any]]:
    body = await request.body()
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise _bad_json() from exc
    if not isinstance(payload, dict):
        raise _bad_json()
    return body, payload


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _clean_text(value: Any, *, limit: int) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return scrub_text(value).strip()[:limit]
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)[:limit]
    return ""


def _fallback_external_id(source: str, body: bytes) -> str:
    digest = hashlib.sha256(source.encode("utf-8") + b":" + body).hexdigest()
    return f"{source}-{digest[:48]}"[:MAX_EXTERNAL_ID_CHARS]


# ===========================================================================
# Repository / org resolution
# ===========================================================================
async def _repo_by_full_name(
    db: AsyncSession,
    full_name: Any,
    *,
    installation_id: Any = None,
) -> Repository | None:
    if not isinstance(full_name, str) or not full_name.strip():
        return None
    normalized = full_name.strip()
    rows = list(
        (
            await db.execute(
                select(Repository).where(func.lower(Repository.full_name) == normalized.lower())
            )
        )
        .scalars()
        .all()
    )
    if not rows:
        return None
    if isinstance(installation_id, int) and not isinstance(installation_id, bool):
        exact = [row for row in rows if row.github_installation_id == installation_id]
        if len(exact) == 1:
            return exact[0]
        if exact:
            return None
        if len(rows) == 1:
            return rows[0]
        return None
    if len(rows) == 1:
        return rows[0]
    return None


async def _repo_by_name_suffix(db: AsyncSession, slug: str) -> Repository | None:
    cleaned = slug.strip().lower().strip("/")
    if not cleaned or "/" in cleaned:
        return await _repo_by_full_name(db, slug)
    rows = list(
        (
            await db.execute(
                select(Repository).where(func.lower(Repository.full_name).like(f"%/{cleaned}"))
            )
        )
        .scalars()
        .all()
    )
    if len(rows) == 1:
        return rows[0]
    return None


async def _single_active_repository(db: AsyncSession) -> Repository | None:
    rows = list(
        (await db.execute(select(Repository).where(Repository.active.is_(True)).limit(2)))
        .scalars()
        .all()
    )
    return rows[0] if len(rows) == 1 else None


async def _single_organization(db: AsyncSession) -> Organization | None:
    rows = list((await db.execute(select(Organization).limit(2))).scalars().all())
    return rows[0] if len(rows) == 1 else None


def _github_repo_identity(payload: dict[str, Any]) -> tuple[str | None, int | None]:
    repository = _as_dict(payload.get("repository"))
    full_name = repository.get("full_name")
    if not isinstance(full_name, str):
        full_name = payload.get("full_name") if isinstance(payload.get("full_name"), str) else None
    installation = _as_dict(payload.get("installation"))
    installation_id = installation.get("id")
    if not isinstance(installation_id, int) or isinstance(installation_id, bool):
        installation_id = None
    return full_name, installation_id


def _sentry_identity(payload: dict[str, Any]) -> tuple[list[str], list[str]]:
    """Collect explicit repository full names and project slugs from a Sentry webhook."""

    full_names: list[str] = []
    slugs: list[str] = []
    containers = [payload, _as_dict(payload.get("data")), _as_dict(payload.get("event"))]
    for container in containers:
        if not container:
            continue
        for key in ("repo_full_name", "repository", "repo"):
            value = container.get(key)
            if isinstance(value, str) and value.strip():
                full_names.append(value.strip())
            elif isinstance(value, dict):
                nested_name = value.get("full_name") or value.get("name")
                if isinstance(nested_name, str) and nested_name.strip():
                    if "/" in nested_name:
                        full_names.append(nested_name.strip())
                    else:
                        slugs.append(nested_name.strip())
        project = container.get("project")
        if isinstance(project, dict):
            for key in ("slug", "name", "repository"):
                value = project.get(key)
                if isinstance(value, str) and value.strip():
                    if "/" in value:
                        full_names.append(value.strip())
                    else:
                        slugs.append(value.strip())
        elif isinstance(project, str) and project.strip():
            slugs.append(project.strip())
    return full_names, slugs


async def _resolve_sentry_repository(
    db: AsyncSession, payload: dict[str, Any]
) -> Repository | None:
    full_names, slugs = _sentry_identity(payload)
    for full_name in full_names:
        repo = await _repo_by_full_name(db, full_name)
        if repo is not None:
            return repo
    for slug in slugs:
        repo = await _repo_by_name_suffix(db, slug)
        if repo is not None:
            return repo
    return await _single_active_repository(db)


# ===========================================================================
# DB-first incident ingestion
# ===========================================================================
async def _find_existing_incident(
    db: AsyncSession, *, source: IncidentSource, external_id: str
) -> Incident | None:
    return (
        await db.execute(
            select(Incident).where(
                Incident.source == source.value,
                Incident.external_id == external_id,
            )
        )
    ).scalar_one_or_none()


async def _ingest_queued_incident(
    request: Request,
    db: AsyncSession,
    *,
    source: IncidentSource,
    external_id: str,
    repository: Repository | None,
    title: str,
    severity: str | None,
    raw_payload: dict[str, Any],
    detail: str,
) -> WebhookAccepted:
    clean_external_id = scrub_text(external_id).strip()[:MAX_EXTERNAL_ID_CHARS]
    if not clean_external_id:
        raise _bad_json()

    existing = await _find_existing_incident(db, source=source, external_id=clean_external_id)
    if existing is not None:
        return WebhookAccepted(
            status="duplicate",
            incident_id=existing.id,
            duplicate=True,
            enqueued=False,
            detail="Duplicate webhook event ignored",
        )

    org_id: UUID | None
    repo_id: UUID | None
    if repository is not None:
        org_id = repository.org_id
        repo_id = repository.id
    else:
        org = await _single_organization(db)
        if org is None:
            return WebhookAccepted(
                status="ignored",
                detail="No matching repository or organization is configured",
            )
        org_id = org.id
        repo_id = None

    clean_title = _clean_text(title, limit=MAX_TITLE_CHARS) or f"{source.value} incident"
    clean_severity = _clean_text(severity, limit=MAX_SEVERITY_CHARS) or None
    scrubbed_payload = scrub_payload(raw_payload)
    if not isinstance(scrubbed_payload, dict):
        scrubbed_payload = {"payload": scrubbed_payload}

    incident = Incident(
        org_id=org_id,
        repo_id=repo_id,
        source=source.value,
        external_id=clean_external_id,
        title=clean_title,
        status=IncidentStatus.QUEUED.value,
        severity=clean_severity,
        raw_payload_scrubbed=scrubbed_payload,
        created_at=utcnow(),
        updated_at=utcnow(),
    )
    db.add(incident)
    try:
        await db.flush()
        db.add(
            TimelineEvent(
                incident_id=incident.id,
                stage="queue",
                event_type=TimelineEventType.STAGE_START.value,
                actor="webhook",
                message="Incident persisted from verified webhook and queued",
                payload_json={
                    "source": source.value,
                    "external_id": clean_external_id,
                    "detail": scrub_text(detail)[:500],
                },
                created_at=utcnow(),
            )
        )
        await db.commit()
    except IntegrityError:
        await db.rollback()
        duplicate = await _find_existing_incident(db, source=source, external_id=clean_external_id)
        if duplicate is not None:
            return WebhookAccepted(
                status="duplicate",
                incident_id=duplicate.id,
                duplicate=True,
                enqueued=False,
                detail="Duplicate webhook event ignored",
            )
        raise

    await db.refresh(incident)
    # The commit above is DB-first: even if this best-effort enqueue fails, the
    # incident stays queued for the worker's stuck-queued reconciliation sweep.
    enqueued = await _enqueue_for_request(request, incident.id)
    if enqueued:
        incident.enqueued_at = utcnow()
        await db.commit()
        await db.refresh(incident)
    return WebhookAccepted(
        status="accepted",
        incident_id=incident.id,
        enqueued=enqueued,
        detail=detail,
    )


# ===========================================================================
# GitHub webhook
# ===========================================================================
def _infer_github_event(request: Request, payload: dict[str, Any]) -> str:
    header = (request.headers.get("x-github-event") or "").strip().lower()
    if header:
        return header
    if "workflow_run" in payload:
        return "workflow_run"
    if "pull_request_review" in payload:
        return "pull_request_review"
    if "pull_request" in payload:
        return "pull_request"
    return ""


def _build_github_failure_payload(
    payload: dict[str, Any],
    *,
    delivery_id: str | None,
    run_id: str,
    workflow_name: str,
    branch: str,
    conclusion: str,
) -> dict[str, Any]:
    scrubbed = scrub_payload(payload)
    raw: dict[str, Any] = scrubbed if isinstance(scrubbed, dict) else {"payload": scrubbed}
    raw["error_message"] = scrub_text(
        f"GitHub Actions workflow '{workflow_name or 'workflow'}' concluded "
        f"{conclusion or 'failure'} on branch '{branch or 'unknown'}' (run {run_id})"
    )
    raw["webhook"] = scrub_payload(
        {
            "provider": "github",
            "event": "workflow_run",
            "delivery_id": delivery_id,
            "run_id": run_id,
        }
    )
    return raw


async def _handle_github_failure(
    request: Request,
    db: AsyncSession,
    payload: dict[str, Any],
    *,
    delivery_id: str | None,
    body: bytes,
) -> WebhookAccepted:
    workflow_run = _as_dict(payload.get("workflow_run"))
    if payload.get("action") != "completed":
        return WebhookAccepted(status="ignored", detail="workflow_run is not completed")
    conclusion = workflow_run.get("conclusion") or payload.get("conclusion")
    if conclusion != "failure":
        return WebhookAccepted(status="ignored", detail="workflow_run conclusion is not failure")
    run_id_value = (
        workflow_run.get("id") or payload.get("workflow_run_id") or payload.get("id") or delivery_id
    )
    external_id = (
        str(run_id_value).strip()
        if run_id_value is not None and str(run_id_value).strip()
        else _fallback_external_id(IncidentSource.GITHUB_ACTIONS.value, body)
    )
    full_name, installation_id = _github_repo_identity(payload)
    repository = await _repo_by_full_name(db, full_name, installation_id=installation_id)
    workflow_name = _clean_text(
        workflow_run.get("name")
        or _as_dict(payload.get("workflow")).get("name")
        or payload.get("workflow_name")
        or "CI workflow",
        limit=200,
    )
    branch = _clean_text(
        workflow_run.get("head_branch") or payload.get("branch") or "unknown", limit=200
    )
    title = _clean_text(
        f"CI failure: {workflow_name} on {branch}",
        limit=MAX_TITLE_CHARS,
    )
    raw_payload = _build_github_failure_payload(
        payload,
        delivery_id=delivery_id,
        run_id=external_id,
        workflow_name=workflow_name,
        branch=branch,
        conclusion=str(conclusion),
    )
    return await _ingest_queued_incident(
        request,
        db,
        source=IncidentSource.GITHUB_ACTIONS,
        external_id=external_id,
        repository=repository,
        title=title,
        severity="high",
        raw_payload=raw_payload,
        detail="GitHub Actions workflow_run failure queued",
    )


def _incident_feedback_fields(
    incident: Incident | None, pr: dict[str, Any]
) -> tuple[str, str, str]:
    number = pr.get("number")
    title = _clean_text(pr.get("title"), limit=300)
    patch_summary = (
        f"PR #{number}: {title}"[:500]
        if number is not None and title
        else (title or "Pull request update")
    )
    if incident is not None and isinstance(incident.root_cause_json, dict):
        root = incident.root_cause_json
        signature = str(root.get("error_signature") or "").strip()
        summary = str(root.get("summary") or "").strip()
        if signature or summary:
            return (
                signature or incident.title,
                summary or incident.title,
                patch_summary,
            )
    body = pr.get("body") if isinstance(pr.get("body"), str) else ""
    match = _ERROR_SIGNATURE_RE.search(body)
    signature = match.group(1).strip() if match else ""
    if not signature:
        signature = title or (f"PR #{number}" if number is not None else "pull request feedback")
    summary = title or "Pull request feedback"
    return signature, summary, patch_summary


async def _handle_github_feedback(
    db: AsyncSession,
    event: str,
    payload: dict[str, Any],
    *,
    delivery_id: str | None,
) -> WebhookAccepted:
    full_name, installation_id = _github_repo_identity(payload)
    repository = await _repo_by_full_name(db, full_name, installation_id=installation_id)
    if repository is None:
        return WebhookAccepted(
            status="ignored", detail="Repository is not configured for this organization"
        )
    pr = _as_dict(payload.get("pull_request"))
    pr_url = pr.get("html_url") if isinstance(pr.get("html_url"), str) else None
    incident = None
    if pr_url:
        incident = (
            await db.execute(
                select(Incident)
                .where(
                    Incident.repo_id == repository.id,
                    Incident.pr_url == pr_url,
                )
                .order_by(Incident.updated_at.desc())
                .limit(1)
            )
        ).scalar_one_or_none()
    signature, summary, patch_summary = _incident_feedback_fields(incident, pr)

    if event == "pull_request":
        action = str(payload.get("action") or "").strip().lower()
        merged = bool(pr.get("merged"))
        state = str(pr.get("state") or "").strip().lower()
        if action not in {"closed", "merged"} and state != "closed":
            return WebhookAccepted(status="ignored", detail="pull_request action ignored")
        memory = await sync_pull_request_feedback(
            db,
            repo_id=repository.id,
            error_signature=signature,
            root_cause_summary=summary,
            patch_summary=patch_summary,
            merged=merged,
            state=state or ("closed" if action in {"closed", "merged"} else None),
            action=action or ("merged" if merged else "closed"),
            reason=None if merged else "Pull request closed without merge",
        )
        memory_id = memory.id
        await db.commit()
        return WebhookAccepted(
            status="updated",
            detail=f"Pull request feedback synced to repo_memory ({memory_id})",
        )

    if event == "pull_request_review":
        review = _as_dict(payload.get("review"))
        action = str(payload.get("action") or "submitted").strip().lower()
        review_state = str(review.get("state") or "").strip().lower()
        if review_state != "changes_requested" and action != "changes_requested":
            return WebhookAccepted(status="ignored", detail="review state ignored")
        reason = _clean_text(
            review.get("body") or "Changes requested in review",
            limit=MAX_REASON_CHARS,
        )
        memory = await sync_pull_request_feedback(
            db,
            repo_id=repository.id,
            error_signature=signature,
            root_cause_summary=summary,
            patch_summary=patch_summary,
            action="review",
            review_state="changes_requested",
            reason=reason,
        )
        memory_id = memory.id
        await db.commit()
        return WebhookAccepted(
            status="updated",
            detail=(
                "Review rejection feedback synced to repo_memory "
                f"({memory_id}, delivery={delivery_id or 'n/a'})"
            ),
        )

    return WebhookAccepted(status="ignored", detail=f"Unsupported event '{event}'")


@router.post(
    "/webhooks/github",
    status_code=status.HTTP_202_ACCEPTED,
    response_model=WebhookAccepted,
)
async def github_webhook(request: Request, db: DbSession) -> WebhookAccepted:
    """Verify ``X-Hub-Signature-256`` then ingest workflow failures / PR feedback."""

    settings = _app_settings(request)
    body = await request.body()
    secret = settings.github_webhook_secret.get_secret_value().strip()
    signature = request.headers.get("x-hub-signature-256")
    if not secret or not verify_hmac_signature(secret, body, signature, prefix="sha256="):
        raise _invalid_signature()
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise _bad_json() from exc
    if not isinstance(payload, dict):
        raise _bad_json()

    event = _infer_github_event(request, payload)
    delivery_id = (request.headers.get("x-github-delivery") or "").strip() or None
    if event == "ping":
        return WebhookAccepted(status="ignored", detail="GitHub ping acknowledged")
    if event == "workflow_run":
        return await _handle_github_failure(
            request, db, payload, delivery_id=delivery_id, body=body
        )
    if event in {"pull_request", "pull_request_review"}:
        return await _handle_github_feedback(db, event, payload, delivery_id=delivery_id)
    return WebhookAccepted(status="ignored", detail=f"Unsupported GitHub event '{event}'")


# ===========================================================================
# Sentry webhook
# ===========================================================================
def _extract_sentry_event(payload: dict[str, Any]) -> dict[str, Any]:
    data = _as_dict(payload.get("data"))
    event = _as_dict(data.get("event"))
    if event:
        return event
    top_event = payload.get("event")
    if isinstance(top_event, dict):
        return top_event
    return payload


def _extract_sentry_exception(
    payload: dict[str, Any], event: dict[str, Any]
) -> tuple[str, str, list[dict[str, Any]]]:
    """Return ``(exception_type, exception_value, frames)`` from Sentry payloads."""

    exception = event.get("exception")
    if exception is None:
        exception = payload.get("exception")
    values: list[Any]
    if isinstance(exception, dict) and isinstance(exception.get("values"), list):
        values = exception["values"]
    elif isinstance(exception, list):
        values = exception
    elif isinstance(exception, dict):
        values = [exception]
    else:
        values = []

    exc_type = ""
    exc_value = ""
    frames: list[dict[str, Any]] = []
    for value in values:
        if not isinstance(value, dict):
            continue
        current_type = value.get("type") or value.get("exc_type")
        current_value = value.get("value") or value.get("message")
        if isinstance(current_type, str) and current_type.strip():
            exc_type = current_type.strip()
        if isinstance(current_value, str) and current_value.strip():
            exc_value = current_value.strip()
        stacktrace = value.get("stacktrace")
        if isinstance(stacktrace, dict) and isinstance(stacktrace.get("frames"), list):
            frames = [frame for frame in stacktrace["frames"] if isinstance(frame, dict)]
        if not str(exc_type or exc_value).strip() and isinstance(value.get("message"), str):
            exc_value = value["message"].strip()

    if not exc_type and not exc_value:
        error_value = payload.get("error") or event.get("message") or payload.get("message")
        if isinstance(error_value, str):
            exc_value = error_value.strip()
        elif isinstance(error_value, dict):
            exc_type = str(error_value.get("type") or "").strip()
            exc_value = str(error_value.get("value") or "").strip()
    return exc_type, exc_value, frames


def _format_sentry_frames(frames: list[dict[str, Any]]) -> list[str]:
    rendered: list[str] = []
    for frame in frames[:100]:
        filename = frame.get("filename") or frame.get("abs_path") or frame.get("module")
        function = frame.get("function") or frame.get("symbol")
        lineno = frame.get("lineno") or frame.get("line") or frame.get("colno")
        parts = [f"File {filename or 'unknown'}"]
        if lineno is not None:
            parts.append(f"line {lineno}")
        if function:
            parts.append(f"in {function}")
        line = _clean_text(", ".join(parts), limit=500)
        context_line = _clean_text(frame.get("context_line"), limit=500)
        if context_line:
            line = f"{line}\n  {context_line}"
        rendered.append(line)
    return rendered


def _extract_sentry_release(payload: dict[str, Any], event: dict[str, Any]) -> str | None:
    for container in (event, payload, _as_dict(payload.get("data"))):
        release = container.get("release")
        if isinstance(release, str) and release.strip():
            return _clean_text(release, limit=255)
        if isinstance(release, dict):
            version = release.get("version") or release.get("tag")
            if isinstance(version, str) and version.strip():
                return _clean_text(version, limit=255)
        tags = container.get("tags")
        if isinstance(tags, dict):
            tag = tags.get("release")
            if isinstance(tag, str) and tag.strip():
                return _clean_text(tag, limit=255)
        elif isinstance(tags, list):
            for tag in tags:
                if isinstance(tag, dict) and tag.get("key") == "release":
                    value = tag.get("value")
                    if isinstance(value, str) and value.strip():
                        return _clean_text(value, limit=255)
    return None


def _extract_sentry_event_id(
    payload: dict[str, Any],
    event: dict[str, Any],
    *,
    body: bytes,
) -> str:
    for value in (
        event.get("event_id"),
        event.get("id"),
        payload.get("event_id"),
        payload.get("id"),
        _as_dict(payload.get("data")).get("event_id"),
    ):
        if value is not None and str(value).strip():
            return str(value).strip()[:MAX_EXTERNAL_ID_CHARS]
    return _fallback_external_id(IncidentSource.SENTRY.value, body)


@router.post(
    "/webhooks/sentry",
    status_code=status.HTTP_202_ACCEPTED,
    response_model=WebhookAccepted,
)
async def sentry_webhook(request: Request, db: DbSession) -> WebhookAccepted:
    """Verify ``Sentry-Hook-Signature`` then scrub and ingest a production exception."""

    settings = _app_settings(request)
    body = await request.body()
    secret = settings.sentry_webhook_secret.get_secret_value().strip()
    signature = request.headers.get("sentry-hook-signature")
    if not secret or not verify_hmac_signature(secret, body, signature):
        raise _invalid_signature()
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise _bad_json() from exc
    if not isinstance(payload, dict):
        raise _bad_json()

    event = _extract_sentry_event(payload)
    exc_type, exc_value, frames = _extract_sentry_exception(payload, event)
    exception_summary = _clean_text(
        f"{exc_type}: {exc_value}".strip(": ").strip() or "Sentry exception",
        limit=1_000,
    )
    stack_trace = "\n".join(_format_sentry_frames(frames))[:MAX_STACK_TRACE_CHARS]
    release = _extract_sentry_release(payload, event)
    external_id = _extract_sentry_event_id(payload, event, body=body)

    scrubbed = scrub_payload(payload)
    raw_payload: dict[str, Any] = scrubbed if isinstance(scrubbed, dict) else {"payload": scrubbed}
    raw_payload["provider"] = "sentry"
    raw_payload["event_id"] = external_id
    raw_payload["exception"] = exception_summary
    raw_payload["error_message"] = exception_summary
    raw_payload["stack_trace"] = stack_trace
    raw_payload["frames"] = scrub_payload(frames[:100])
    if release:
        raw_payload["release"] = release
    raw_payload["webhook"] = scrub_payload(
        {
            "provider": "sentry",
            "event_id": external_id,
            "release": release,
            "action": payload.get("action"),
        }
    )

    repository = await _resolve_sentry_repository(db, payload)
    repo_label = repository.full_name if repository is not None else "unmapped repository"
    title = _clean_text(
        f"Sentry {release or 'event'} failure in {repo_label}: {exc_type or 'Exception'}",
        limit=MAX_TITLE_CHARS,
    )
    severity = _clean_text(
        event.get("level") or payload.get("level") or "error",
        limit=MAX_SEVERITY_CHARS,
    )
    return await _ingest_queued_incident(
        request,
        db,
        source=IncidentSource.SENTRY,
        external_id=external_id,
        repository=repository,
        title=title,
        severity=severity or "error",
        raw_payload=raw_payload,
        detail="Sentry exception queued",
    )


# ===========================================================================
# Stripe webhook (plan / quota sync)
# ===========================================================================
def _stripe_metadata(*objects: Any) -> dict[str, Any]:
    merged: dict[str, Any] = {}
    for obj in objects:
        if isinstance(obj, dict):
            metadata = obj.get("metadata")
            if isinstance(metadata, dict):
                for key, value in metadata.items():
                    if key not in merged:
                        merged[str(key)] = value
    return merged


def _price_plan_candidates(obj: dict[str, Any]) -> list[str]:
    candidates: list[str] = []
    for key in ("plan", "price", "product"):
        value = obj.get(key)
        if isinstance(value, str):
            candidates.append(value)
        elif isinstance(value, dict):
            metadata = value.get("metadata")
            if isinstance(metadata, dict) and isinstance(metadata.get("plan"), str):
                candidates.append(metadata["plan"])
            for nested_key in ("id", "lookup_key", "nickname", "name"):
                nested = value.get(nested_key)
                if isinstance(nested, str):
                    candidates.append(nested)
    items = obj.get("items")
    if isinstance(items, dict):
        for item in _as_list(items.get("data")):
            if not isinstance(item, dict):
                continue
            price = item.get("price")
            if isinstance(price, dict):
                metadata = price.get("metadata")
                if isinstance(metadata, dict) and isinstance(metadata.get("plan"), str):
                    candidates.append(metadata["plan"])
                for nested_key in ("id", "lookup_key", "nickname"):
                    nested = price.get(nested_key)
                    if isinstance(nested, str):
                        candidates.append(nested)
            plan = item.get("plan")
            if isinstance(plan, dict):
                for nested_key in ("id", "nickname"):
                    nested = plan.get(nested_key)
                    if isinstance(nested, str):
                        candidates.append(nested)
            elif isinstance(plan, str):
                candidates.append(plan)
    return candidates


def _resolve_stripe_plan(event_type: str, obj: dict[str, Any], settings: Settings) -> Plan:
    normalized_event = event_type.strip().lower()
    status_value = str(obj.get("status") or "").strip().lower()
    if normalized_event == "customer.subscription.deleted" or status_value in {
        "canceled",
        "unpaid",
        "incomplete_expired",
    }:
        return Plan.FREE

    metadata = _stripe_metadata(obj, _as_dict(obj.get("subscription_details")))
    candidates: list[str] = []
    if isinstance(metadata.get("plan"), str):
        candidates.append(metadata["plan"])
    candidates.extend(_price_plan_candidates(obj))
    team_price = settings.stripe_price_team.strip()
    growth_price = settings.stripe_price_growth.strip()
    for candidate in candidates:
        raw = candidate.strip()
        if not raw:
            continue
        if team_price and raw == team_price:
            return Plan.TEAM
        if growth_price and raw == growth_price:
            return Plan.GROWTH
        lowered = raw.lower()
        if lowered in {plan.value for plan in Plan}:
            return Plan(lowered)
        if "enterprise" in lowered:
            return Plan.ENTERPRISE
        if "growth" in lowered:
            return Plan.GROWTH
        if "team" in lowered:
            return Plan.TEAM
    return Plan.FREE


def _stripe_monthly_limit(plan: Plan, metadata: dict[str, Any]) -> int:
    if plan is Plan.ENTERPRISE:
        raw = metadata.get("monthly_run_limit")
        if raw is not None and not isinstance(raw, bool):
            try:
                parsed = int(str(raw).strip())
            except ValueError:
                parsed = 0
            if parsed > 0:
                return parsed
    return PLAN_MONTHLY_RUN_LIMITS[plan]


async def _resolve_stripe_organization(
    db: AsyncSession, payload: dict[str, Any], obj: dict[str, Any]
) -> Organization | None:
    metadata = _stripe_metadata(obj, payload)
    for candidate in (
        metadata.get("org_id"),
        obj.get("client_reference_id"),
        payload.get("org_id"),
    ):
        if isinstance(candidate, str) and candidate.strip():
            try:
                org_id = UUID(candidate.strip())
            except ValueError:
                continue
            organization = (
                await db.execute(select(Organization).where(Organization.id == org_id))
            ).scalar_one_or_none()
            if organization is not None:
                return organization

    customer = obj.get("customer") or payload.get("customer")
    if isinstance(customer, dict):
        customer = customer.get("id")
    if isinstance(customer, str) and customer.strip():
        return (
            await db.execute(
                select(Organization).where(Organization.stripe_customer_id == customer.strip())
            )
        ).scalar_one_or_none()
    return None


@router.post(
    "/webhooks/stripe",
    status_code=status.HTTP_202_ACCEPTED,
    response_model=WebhookAccepted,
)
async def stripe_webhook(request: Request, db: DbSession) -> WebhookAccepted:
    """Verify ``Stripe-Signature`` and sync organization plan / monthly quota."""

    settings = _app_settings(request)
    secret = settings.stripe_webhook_secret.get_secret_value().strip()
    if not secret:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="UNAVAILABLE: STRIPE_WEBHOOK_SECRET is not configured",
        )
    body = await request.body()
    signature_header = request.headers.get("stripe-signature")
    if not verify_stripe_signature(secret, body, signature_header):
        raise _invalid_signature()
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise _bad_json() from exc
    if not isinstance(payload, dict):
        raise _bad_json()

    event_type = str(payload.get("type") or "").strip()
    if event_type not in _STRIPE_SUBSCRIPTION_EVENTS:
        return WebhookAccepted(status="ignored", detail=f"Unsupported Stripe event '{event_type}'")
    obj = _as_dict(_as_dict(payload.get("data")).get("object"))
    organization = await _resolve_stripe_organization(db, payload, obj)
    if organization is None:
        return WebhookAccepted(status="ignored", detail="No organization matches this Stripe event")

    plan = _resolve_stripe_plan(event_type, obj, settings)
    metadata = _stripe_metadata(obj, payload)
    limit = _stripe_monthly_limit(plan, metadata)
    customer = obj.get("customer") or payload.get("customer")
    if isinstance(customer, dict):
        customer = customer.get("id")
    customer_id = customer.strip()[:255] if isinstance(customer, str) and customer.strip() else None

    # Idempotent plan sync: replaying the same Stripe event (or an older event
    # describing the already-applied state) is a no-op with no duplicate write.
    already_synced = (
        organization.plan == plan.value
        and organization.monthly_run_limit == limit
        and (customer_id is None or organization.stripe_customer_id == customer_id)
    )
    if already_synced:
        return WebhookAccepted(
            status="duplicate",
            detail=(
                f"Organization plan already synced to {plan.value} (monthly_run_limit={limit})"
            ),
        )

    organization.plan = plan.value
    organization.monthly_run_limit = limit
    if customer_id is not None:
        organization.stripe_customer_id = customer_id
    await db.commit()
    return WebhookAccepted(
        status="updated",
        detail=f"Organization plan synced to {plan.value} (monthly_run_limit={limit})",
    )
