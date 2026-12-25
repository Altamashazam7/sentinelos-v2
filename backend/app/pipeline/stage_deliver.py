"""Pipeline stage 4: approval-gated delivery (worktree -> sandbox -> PR).

The delivery stage is the only place where a validated patch can lead to a
remote branch and pull request. It enforces every approval invariant:

* ``approved`` must be explicitly ``True`` for delivery; ``False`` records an
  immutable rejection, marks the patch rejected and stores feedback in
  ``repo_memory``.
* The request's ``diff_sha256`` and ``test_sha256`` must match the stored
  ``PatchAttempt`` hashes **and** the stored patch/test bytes must hash to those
  values, so neither the client nor the database can drift silently.
* Delivery uses a temporary isolated worktree (the source checkout is never
  modified), applies the exact patch only after ``git apply --check``, verifies
  the changed files against ``target_files + regression_test_path``,
  re-verifies red->green in a sandbox, commits on ``sentinelos/fix-<id>`` and
  pushes without force. When no local checkout exists on the API host, a fresh
  ephemeral shallow clone is created on demand with a GitHub App installation
  token and removed unconditionally in ``finally``.
* Pull requests are created with scrubbed Markdown evidence and are never
  merged automatically.
"""

from __future__ import annotations

import contextlib
import re
from collections.abc import AsyncIterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import (
    Approval,
    ApprovalDecision,
    Incident,
    IncidentStatus,
    MemoryOutcome,
    Organization,
    PatchAttempt,
    PatchStatus,
    Repository,
    TimelineEvent,
    TimelineEventType,
    utcnow,
)
from app.pipeline.orchestrator import SandboxRunner, SandboxRunRequest, SandboxUnavailableError
from app.pipeline.stage_patch import sha256_text
from app.schemas import SHA256_HEX_PATTERN
from app.security import scrub_payload, scrub_text
from app.services.github_app import (
    GitHubAppClient,
    GitHubError,
    GitHubUnavailableError,
    GitHubValidationError,
    build_pr_body,
)
from app.services.memory import store_memory
from app.services.repository import _sanitize_git_text, ephemeral_apply_checkout
from app.services.worktree import (
    IsolatedWorktree,
    WorktreeApplyError,
    WorktreeError,
    WorktreePathError,
    WorktreePushError,
    WorktreeVerificationError,
    isolated_worktree,
)
from app.settings import Settings, get_settings

MAX_ERROR_MESSAGE_CHARS = 2000
MAX_TIMELINE_MESSAGE_CHARS = 4000
MAX_PR_TITLE_CHARS = 256
MIN_APPROVER_CHARS = 1


# ===========================================================================
# Typed results and errors
# ===========================================================================
@dataclass(frozen=True, slots=True)
class DeliveryDecisionResult:
    incident_id: UUID
    patch_attempt_id: UUID
    approval_id: UUID
    decision: ApprovalDecision
    status: IncidentStatus
    pr_url: str | None = None
    branch: str | None = None
    commit_sha: str | None = None
    message: str | None = None


class DeliveryError(RuntimeError):
    """Base class for delivery-stage failures (messages are scrubbed)."""


class DeliveryNotFoundError(DeliveryError, LookupError):
    """Incident or patch attempt was not found in the caller's organization."""


class DeliveryConflictError(DeliveryError, ValueError):
    """The approval request violated an invariant or failed verification."""


class DeliveryUnavailableError(DeliveryError):
    """A required credential/checkout/sandbox/GitHub dependency is UNAVAILABLE."""


def _scrub_error(message: str) -> str:
    return scrub_text(message or "").strip()[:MAX_ERROR_MESSAGE_CHARS]


def _is_sha256(value: str) -> bool:
    return isinstance(value, str) and re.fullmatch(SHA256_HEX_PATTERN, value) is not None


def _memory_fields(incident: Incident) -> tuple[str, str]:
    root = incident.root_cause_json if isinstance(incident.root_cause_json, dict) else {}
    signature = str(root.get("error_signature") or "").strip() or incident.title.strip()
    summary = str(root.get("summary") or "").strip() or incident.title.strip()
    return signature or "unknown-error-signature", summary or "No root cause summary recorded"


def _evidence_refs(incident: Incident) -> list[str]:
    root = incident.root_cause_json if isinstance(incident.root_cause_json, dict) else {}
    refs = root.get("evidence_refs")
    if isinstance(refs, (str, bytes)) or not isinstance(refs, Sequence):
        return []
    return [str(item) for item in refs if str(item).strip()]


def _summary_patch_summary(patch: PatchAttempt) -> str:
    files = [str(item) for item in (patch.target_files or []) if str(item).strip()]
    if files:
        return f"Patch attempt #{patch.attempt_number} touching {', '.join(files)}"
    return f"Patch attempt #{patch.attempt_number}"


def _timeline(
    session: AsyncSession,
    *,
    incident_id: UUID,
    stage: str,
    event_type: TimelineEventType,
    actor: str,
    message: str,
    payload: dict[str, Any] | None = None,
) -> TimelineEvent:
    event = TimelineEvent(
        incident_id=incident_id,
        stage=stage,
        event_type=event_type.value,
        actor=(actor or "system")[:128],
        message=scrub_text(message)[:MAX_TIMELINE_MESSAGE_CHARS],
        payload_json=scrub_payload(payload) if payload is not None else None,
        created_at=utcnow(),
    )
    session.add(event)
    return event


def _validate_request(
    *,
    approved: bool,
    approver: str,
    diff_sha256: str,
    test_sha256: str,
    patch: PatchAttempt,
) -> None:
    if not isinstance(approved, bool):
        raise DeliveryConflictError("approved must be an explicit boolean")
    if not isinstance(approver, str) or len(approver.strip()) < MIN_APPROVER_CHARS:
        raise DeliveryConflictError("approver must not be blank")
    if not _is_sha256(diff_sha256) or not _is_sha256(test_sha256):
        raise DeliveryConflictError("diff_sha256 and test_sha256 must be 64 lowercase hex chars")
    if diff_sha256 != patch.diff_sha256 or test_sha256 != patch.test_sha256:
        raise DeliveryConflictError("approval hashes do not match the stored patch attempt")
    recomputed_diff = sha256_text(patch.unified_diff or "")
    recomputed_test = sha256_text(patch.regression_test_code or "")
    if recomputed_diff != patch.diff_sha256 or recomputed_test != patch.test_sha256:
        raise DeliveryConflictError("stored patch content does not match its recorded hashes")
    if not patch.regression_test_path or not patch.regression_test_code:
        raise DeliveryConflictError("patch attempt has no regression test")
    if not patch.target_files:
        raise DeliveryConflictError("patch attempt has no target files")


def _find_local_checkout(
    *,
    repository: Repository,
    settings: Settings,
    source_checkout: str | Path | None,
) -> Path | None:
    full_name = (repository.full_name or "").strip()
    if source_checkout is not None:
        candidate = Path(source_checkout).expanduser()
    else:
        if not full_name:
            return None
        candidate = Path(settings.sentinelos_repository_root).expanduser() / Path(
            *full_name.split("/")
        )
    try:
        resolved = candidate.resolve(strict=True)
    except OSError:
        return None
    if not resolved.is_dir():
        return None
    return resolved


def _ephemeral_clone_url(repository: Repository, remote_url: str | None) -> str:
    full_name = (repository.full_name or "").strip()
    override = (remote_url or "").strip()
    if override:
        return override
    return f"https://github.com/{full_name}.git"


async def _resolve_installation_id_for_delivery(
    *,
    repository: Repository,
    github_client: GitHubAppClient,
) -> int | None:
    installation_id = repository.github_installation_id
    if installation_id is not None:
        return installation_id
    resolver = getattr(github_client, "resolve_repository_installation_id", None)
    if resolver is None:
        return None
    try:
        resolved = await resolver(repository.full_name)
    except GitHubUnavailableError:
        # Let get_installation_token decide: local-only fallback can still work
        # in SENTINELOS_ENV=local, otherwise it fails cleanly as UNAVAILABLE.
        return None
    except Exception as exc:
        raise DeliveryUnavailableError(
            f"UNAVAILABLE: GitHub App installation lookup failed: {_scrub_error(str(exc))}"
        ) from exc
    if isinstance(resolved, bool) or not isinstance(resolved, int) or resolved <= 0:
        raise DeliveryUnavailableError(
            "UNAVAILABLE: GitHub App installation lookup returned an invalid id"
        )
    return resolved


def _incident_base_commit(incident: Incident) -> str | None:
    """Return a full base-commit SHA when the incident payload pins one."""

    candidates: list[Any] = [getattr(incident, "base_commit", None)]
    payload = incident.raw_payload_scrubbed
    if isinstance(payload, dict):
        candidates.extend([payload.get("base_commit"), payload.get("base_sha")])
        pull_request = payload.get("pull_request")
        if isinstance(pull_request, dict):
            base = pull_request.get("base")
            if isinstance(base, dict):
                candidates.append(base.get("sha"))
        webhook = payload.get("webhook")
        if isinstance(webhook, dict):
            candidates.append(webhook.get("base_commit"))
    for candidate in candidates:
        if not isinstance(candidate, str):
            continue
        cleaned = candidate.strip().lower()
        if re.fullmatch(r"[0-9a-f]{40,64}", cleaned):
            return cleaned
    return None


@contextlib.asynccontextmanager
async def _delivery_checkout(
    *,
    repository: Repository,
    settings: Settings,
    source_checkout: str | Path | None,
    remote_url: str | None,
    github_client: GitHubAppClient,
    base_commit: str | None,
) -> AsyncIterator[tuple[Path, int | None]]:
    local_checkout = _find_local_checkout(
        repository=repository,
        settings=settings,
        source_checkout=source_checkout,
    )
    if local_checkout is not None:
        yield local_checkout, repository.github_installation_id
        return

    full_name = (repository.full_name or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", full_name):
        raise DeliveryUnavailableError(
            "UNAVAILABLE: repository full_name is invalid for ephemeral checkout"
        )
    installation_id = await _resolve_installation_id_for_delivery(
        repository=repository,
        github_client=github_client,
    )
    clone_url = _ephemeral_clone_url(repository, remote_url)
    token: str | None = None
    try:
        token = await github_client.get_installation_token(
            repo_full_name=full_name,
            installation_id=installation_id,
            permissions={"contents": "read"},
        )
    except Exception as exc:
        raise DeliveryUnavailableError(
            "UNAVAILABLE: GitHub App credentials unavailable for ephemeral checkout: "
            f"{_scrub_error(str(exc))}"
        ) from exc
    if not isinstance(token, str) or not token.strip():
        raise DeliveryUnavailableError(
            "UNAVAILABLE: GitHub App credentials unavailable for ephemeral checkout"
        )
    checkout_kwargs: dict[str, Any] = {
        "token": token,
        "ref": repository.default_branch or "main",
    }
    if base_commit is not None:
        checkout_kwargs["commit"] = base_commit
    checkout_cm = ephemeral_apply_checkout(clone_url, **checkout_kwargs)
    try:
        checkout_path = await checkout_cm.__aenter__()
    except Exception as exc:
        detail = _scrub_error(_sanitize_git_text(str(exc), (token,)))
        raise DeliveryUnavailableError(
            f"UNAVAILABLE: ephemeral repository checkout failed: {detail}"
        ) from exc
    try:
        yield checkout_path, installation_id
    finally:
        with contextlib.suppress(Exception):
            await checkout_cm.__aexit__(None, None, None)


async def _verify_in_sandbox(
    *,
    runner: SandboxRunner,
    incident: Incident,
    repository: Repository,
    organization: Organization,
    patch: PatchAttempt,
    baseline_checkout: Path,
) -> Any:
    """Re-verify the exact patch + test in the sandbox against the baseline checkout."""

    request = SandboxRunRequest(
        incident_id=incident.id,
        attempt_number=patch.attempt_number,
        checkout=baseline_checkout,
        unified_diff=patch.unified_diff,
        regression_test_path=patch.regression_test_path or "",
        regression_test_code=patch.regression_test_code or "",
        diff_sha256=patch.diff_sha256,
        test_sha256=patch.test_sha256,
        language=repository.language,
        test_command=repository.test_command,
        org_id=incident.org_id,
        max_concurrent_sandboxes=organization.max_concurrent_sandboxes,
    )
    try:
        result = await runner.run_red_green(request)
    except SandboxUnavailableError as exc:
        raise DeliveryUnavailableError(f"UNAVAILABLE: {_scrub_error(str(exc))}") from exc
    if not result.validated:
        stdout_excerpt = scrub_text((result.stdout or "").strip())[-1500:]
        stderr_excerpt = scrub_text((result.stderr or "").strip())[-1500:]
        detail = stderr_excerpt or stdout_excerpt or "red->green verification failed"
        raise DeliveryConflictError(
            "BLOCKED: sandbox re-verification failed "
            f"(red_before={result.red_before_pass}, green_after={result.green_after_pass}, "
            f"existing={result.existing_tests_pass}): {detail[:800]}"
        )
    return result


async def _mark_delivery_blocked(
    session: AsyncSession,
    *,
    incident_id: UUID,
    actor: str,
    message: str,
    payload: dict[str, Any] | None = None,
) -> None:
    """Persist a blocked failure state after a delivery exception (best effort)."""

    with contextlib.suppress(Exception):
        await session.rollback()
    try:
        incident = (
            await session.execute(select(Incident).where(Incident.id == incident_id))
        ).scalar_one_or_none()
        if incident is None:
            return
        cleaned = _scrub_error(message)
        incident.status = IncidentStatus.BLOCKED.value
        incident.error_message = cleaned
        incident.updated_at = utcnow()
        _timeline(
            session,
            incident_id=incident.id,
            stage="deliver",
            event_type=TimelineEventType.ERROR,
            actor=actor,
            message=cleaned,
            payload=payload,
        )
        await session.commit()
    except Exception:
        with contextlib.suppress(Exception):
            await session.rollback()


def _normalize_delivery_exception(exc: Exception) -> DeliveryError:
    if isinstance(exc, DeliveryError):
        return exc
    if isinstance(exc, WorktreePathError | WorktreeApplyError | WorktreeVerificationError):
        return DeliveryConflictError(f"BLOCKED: {_scrub_error(str(exc))}")
    if isinstance(exc, WorktreePushError):
        return DeliveryUnavailableError(f"UNAVAILABLE: {_scrub_error(str(exc))}")
    if isinstance(exc, GitHubUnavailableError):
        return DeliveryUnavailableError(f"UNAVAILABLE: {_scrub_error(str(exc))}")
    if isinstance(exc, GitHubValidationError):
        return DeliveryConflictError(f"BLOCKED: {_scrub_error(str(exc))}")
    if isinstance(exc, GitHubError):
        return DeliveryConflictError(f"BLOCKED: {_scrub_error(str(exc))}")
    if isinstance(exc, WorktreeError):
        return DeliveryConflictError(f"BLOCKED: {_scrub_error(str(exc))}")
    return DeliveryConflictError(
        f"BLOCKED: delivery failed ({type(exc).__name__}): {_scrub_error(str(exc))}"
    )


async def _push_and_open_pr(
    *,
    worktree: IsolatedWorktree,
    incident: Incident,
    repository: Repository,
    patch: PatchAttempt,
    sandbox_result: Any,
    github_client: GitHubAppClient,
    remote_url: str | None,
    installation_id: int | None,
) -> tuple[str, str, str]:
    """Commit, push the fix branch without force, and open the review PR."""

    commit_title = scrub_text(f"fix: {incident.title}").strip()[:MAX_PR_TITLE_CHARS]
    if not commit_title:
        commit_title = "fix: SentinelOS verified patch"
    commit_sha = await worktree.commit(commit_title)

    origin = (remote_url or "").strip() or await worktree.origin_url()
    if not origin:
        raise DeliveryUnavailableError(
            "UNAVAILABLE: repository remote origin is not configured for pushing"
        )
    push_secrets: tuple[str, ...] = ()
    push_token: str | None = None
    scheme = urlsplit(origin).scheme.lower()
    if scheme in {"http", "https"}:
        push_token = await github_client.get_installation_token(
            repo_full_name=repository.full_name,
            installation_id=installation_id,
        )
        push_secrets = (push_token,)
    await worktree.push(remote_url=origin, secrets=push_secrets, auth_token=push_token)

    root = incident.root_cause_json if isinstance(incident.root_cause_json, dict) else {}
    error_signature = str(root.get("error_signature") or "").strip() or None
    root_cause = str(root.get("summary") or "").strip() or "No root cause summary recorded"
    provider = getattr(sandbox_result, "provider", None)
    provider_text = getattr(provider, "value", provider) or None
    body = build_pr_body(
        incident_title=incident.title,
        root_cause=root_cause,
        error_signature=error_signature,
        evidence_refs=_evidence_refs(incident),
        target_files=[str(item) for item in (patch.target_files or [])],
        regression_test_path=patch.regression_test_path,
        red_before_pass=sandbox_result.red_before_pass,
        green_after_pass=sandbox_result.green_after_pass,
        existing_tests_pass=sandbox_result.existing_tests_pass,
        sandbox_provider=str(provider_text) if provider_text is not None else None,
        sandbox_duration_sec=getattr(sandbox_result, "duration_sec", None),
        cost_usd=float(incident.llm_cost_usd or 0.0),
        diff_sha256=patch.diff_sha256,
        test_sha256=patch.test_sha256,
        stderr_excerpt=scrub_text(getattr(sandbox_result, "stderr", "") or "") or None,
    )
    pr = await github_client.create_pull_request(
        repo_full_name=repository.full_name,
        head_branch=worktree.branch,
        base_branch=repository.default_branch,
        title=commit_title,
        body=body,
        installation_id=installation_id,
    )
    return commit_sha, pr.html_url, worktree.branch


# ===========================================================================
# Public delivery entrypoint
# ===========================================================================
async def deliver_patch(
    session: AsyncSession,
    *,
    incident_id: UUID,
    org_id: UUID,
    approved: bool,
    approver: str,
    patch_attempt_id: UUID,
    diff_sha256: str,
    test_sha256: str,
    reason: str | None = None,
    actor: str | None = None,
    source_checkout: str | Path | None = None,
    remote_url: str | None = None,
    sandbox_runner: SandboxRunner | None = None,
    github_client: GitHubAppClient | None = None,
    settings: Settings | None = None,
) -> DeliveryDecisionResult:
    """Process a human approval or rejection for one patch attempt.

    The route passes org-scoped ids; direct callers must supply the same
    ``org_id`` as the incident so cross-organization access is impossible.
    """

    active_settings = settings or get_settings()
    actor_name = (actor or approver or "system").strip()

    row = (
        await session.execute(
            select(Incident, Organization, Repository)
            .join(Organization, Incident.org_id == Organization.id)
            .outerjoin(
                Repository,
                (Repository.id == Incident.repo_id) & (Repository.org_id == Incident.org_id),
            )
            .where(Incident.id == incident_id, Incident.org_id == org_id)
        )
    ).first()
    if row is None:
        raise DeliveryNotFoundError("Incident not found")
    incident, organization, repository = row
    patch = (
        await session.execute(
            select(PatchAttempt).where(
                PatchAttempt.id == patch_attempt_id,
                PatchAttempt.incident_id == incident.id,
            )
        )
    ).scalar_one_or_none()
    if patch is None:
        raise DeliveryNotFoundError("Patch attempt not found for this incident")

    _validate_request(
        approved=approved,
        approver=approver,
        diff_sha256=diff_sha256,
        test_sha256=test_sha256,
        patch=patch,
    )

    if incident.status != IncidentStatus.AWAITING_APPROVAL.value:
        raise DeliveryConflictError(
            f"incident is not awaiting approval (current status: {incident.status})"
        )
    if patch.status != PatchStatus.VALIDATED.value:
        raise DeliveryConflictError(
            f"patch attempt is not validated (current status: {patch.status})"
        )

    clean_approver = approver.strip()[:255]
    clean_reason = scrub_text(reason).strip()[:2000] if reason else None

    if approved is False:
        if repository is None:
            raise DeliveryConflictError("incident is not linked to a repository")
        if incident.repo_id is None:
            raise DeliveryConflictError("incident is not linked to a repository")
        error_signature, root_cause_summary = _memory_fields(incident)
        incident_id_value = incident.id
        patch_id_value = patch.id
        patch_attempt_number = patch.attempt_number
        rejection_message = (
            f"Rejected by {clean_approver}" + (f": {clean_reason}" if clean_reason else "")
        )[:MAX_ERROR_MESSAGE_CHARS]
        # Atomic conditional transition: only one concurrent decision can claim
        # the incident while it is still awaiting approval.
        transition = await session.execute(
            update(Incident)
            .where(
                Incident.id == incident_id_value,
                Incident.org_id == org_id,
                Incident.status == IncidentStatus.AWAITING_APPROVAL.value,
            )
            .values(
                status=IncidentStatus.TRIAGED.value,
                error_message=rejection_message,
                updated_at=utcnow(),
            )
            .execution_options(synchronize_session=False)
        )
        if (getattr(transition, "rowcount", 0) or 0) != 1:
            await session.rollback()
            raise DeliveryConflictError(
                "incident is no longer awaiting approval (concurrent decision)"
            )
        approval = Approval(
            incident_id=incident_id_value,
            patch_attempt_id=patch_id_value,
            approved_by=clean_approver,
            decision=ApprovalDecision.REJECTED.value,
            diff_sha256=patch.diff_sha256,
            test_sha256=patch.test_sha256,
            reason=clean_reason,
            created_at=utcnow(),
        )
        session.add(approval)
        patch.status = PatchStatus.REJECTED.value
        patch.block_reason = clean_reason or f"Rejected by {clean_approver}"
        _timeline(
            session,
            incident_id=incident_id_value,
            stage="approval",
            event_type=TimelineEventType.APPROVAL,
            actor=clean_approver,
            message=(
                f"Patch attempt {patch_attempt_number} rejected by {clean_approver}"
                + (f": {clean_reason}" if clean_reason else "")
            ),
            payload={
                "decision": ApprovalDecision.REJECTED.value,
                "patch_attempt_id": str(patch_id_value),
                "diff_sha256": patch.diff_sha256,
                "test_sha256": patch.test_sha256,
                "reason": clean_reason,
            },
        )
        await store_memory(
            session,
            repo_id=repository.id,
            error_signature=error_signature,
            root_cause_summary=root_cause_summary,
            patch_summary=(
                f"Patch attempt #{patch_attempt_number}: "
                + ", ".join(str(item) for item in (patch.target_files or []))
            ).strip(": "),
            outcome=MemoryOutcome.REJECTED,
            feedback_reason=clean_reason or f"Rejected by {clean_approver}",
        )
        await session.flush()
        approval_id = approval.id
        await session.commit()
        return DeliveryDecisionResult(
            incident_id=incident_id_value,
            patch_attempt_id=patch_id_value,
            approval_id=approval_id,
            decision=ApprovalDecision.REJECTED,
            status=IncidentStatus.TRIAGED,
            message="Patch rejected; feedback stored in repo_memory",
        )

    # ---- Approval path ----------------------------------------------------
    if repository is None:
        raise DeliveryConflictError("incident is not linked to a repository")
    if sandbox_runner is None:
        raise DeliveryUnavailableError("UNAVAILABLE: sandbox runner is not configured")
    if github_client is None:
        raise DeliveryUnavailableError("UNAVAILABLE: GitHub App client is not configured")
    incident_base_commit = _incident_base_commit(incident)
    worktree_base_ref = incident_base_commit or (repository.default_branch or "main")

    # Capture primitives before the status transition commit expires ORM state.
    incident_id_value = incident.id
    patch_id_value = patch.id
    attempt_number = patch.attempt_number
    target_files = [str(item) for item in (patch.target_files or [])]
    unified_diff = patch.unified_diff
    regression_test_path = patch.regression_test_path or ""
    regression_test_code = patch.regression_test_code or ""
    stored_diff_sha = patch.diff_sha256
    stored_test_sha = patch.test_sha256

    async with _delivery_checkout(
        repository=repository,
        settings=active_settings,
        source_checkout=source_checkout,
        remote_url=remote_url,
        github_client=github_client,
        base_commit=incident_base_commit,
    ) as (checkout_path, installation_id):
        # Atomic awaiting_approval -> applying transition. The conditional UPDATE is
        # the single claim: if two approval requests race, exactly one matches a row
        # and the loser gets 409 without pushing or opening a PR.
        transition = await session.execute(
            update(Incident)
            .where(
                Incident.id == incident_id_value,
                Incident.org_id == org_id,
                Incident.status == IncidentStatus.AWAITING_APPROVAL.value,
            )
            .values(status=IncidentStatus.APPLYING.value, updated_at=utcnow())
            .execution_options(synchronize_session=False)
        )
        if (getattr(transition, "rowcount", 0) or 0) != 1:
            await session.rollback()
            raise DeliveryConflictError(
                "incident is no longer awaiting approval (concurrent decision)"
            )
        _timeline(
            session,
            incident_id=incident_id_value,
            stage="deliver",
            event_type=TimelineEventType.STAGE_START,
            actor=actor_name[:128],
            message=f"Applying approved patch attempt {attempt_number} in isolated worktree",
            payload={
                "patch_attempt_id": str(patch_id_value),
                "approved_by": clean_approver,
                "diff_sha256": stored_diff_sha,
                "test_sha256": stored_test_sha,
            },
        )
        await session.commit()
        # Re-hydrate expired ORM instances for sessions with expire_on_commit=True.
        await session.refresh(incident)
        await session.refresh(organization)
        await session.refresh(repository)
        await session.refresh(patch)

        commit_sha: str | None = None
        pr_url: str | None = None
        branch: str | None = None
        sandbox_result: Any = None
        try:
            async with isolated_worktree(
                checkout_path,
                short_id=incident_id_value.hex[:12],
                base_ref=worktree_base_ref,
            ) as worktree:
                changed = await worktree.apply_patch(
                    unified_diff=unified_diff,
                    regression_test_path=regression_test_path,
                    regression_test_code=regression_test_code,
                    target_files=target_files,
                    regression_test_sha256=stored_test_sha,
                )
                del changed  # verified against target_files + regression test inside apply_patch
                sandbox_result = await _verify_in_sandbox(
                    runner=sandbox_runner,
                    incident=incident,
                    repository=repository,
                    organization=organization,
                    patch=patch,
                    baseline_checkout=checkout_path,
                )
                commit_sha, pr_url, branch = await _push_and_open_pr(
                    worktree=worktree,
                    incident=incident,
                    repository=repository,
                    patch=patch,
                    sandbox_result=sandbox_result,
                    github_client=github_client,
                    remote_url=remote_url,
                    installation_id=installation_id,
                )
        except Exception as exc:
            mapped = _normalize_delivery_exception(exc)
            await _mark_delivery_blocked(
                session,
                incident_id=incident_id_value,
                actor=actor_name[:128],
                message=str(mapped),
                payload={
                    "patch_attempt_id": str(patch_id_value),
                    "decision": ApprovalDecision.APPROVED.value,
                    "diff_sha256": stored_diff_sha,
                    "test_sha256": stored_test_sha,
                },
            )
            if mapped is exc:
                raise
            raise mapped from exc

        # Persist the successful delivery atomically.
        if commit_sha is None or pr_url is None or branch is None:  # pragma: no cover - defensive
            await _mark_delivery_blocked(
                session,
                incident_id=incident_id_value,
                actor=actor_name[:128],
                message="BLOCKED: delivery completed without commit/PR details",
            )
            raise DeliveryConflictError("delivery completed without commit/PR details")
        fresh_incident = await session.get(Incident, incident_id_value)
        fresh_patch = await session.get(PatchAttempt, patch_id_value)
        if fresh_incident is None or fresh_patch is None:  # pragma: no cover - defensive
            await _mark_delivery_blocked(
                session,
                incident_id=incident_id_value,
                actor=actor_name[:128],
                message="BLOCKED: incident or patch attempt disappeared during delivery",
            )
            raise DeliveryConflictError("incident or patch attempt disappeared during delivery")

        approval = Approval(
            incident_id=incident_id_value,
            patch_attempt_id=patch_id_value,
            approved_by=clean_approver,
            decision=ApprovalDecision.APPROVED.value,
            diff_sha256=stored_diff_sha,
            test_sha256=stored_test_sha,
            reason=clean_reason,
            created_at=utcnow(),
        )
        session.add(approval)
        provider_value = getattr(sandbox_result, "provider", None)
        fresh_patch.red_before_pass = getattr(sandbox_result, "red_before_pass", True)
        fresh_patch.green_after_pass = getattr(sandbox_result, "green_after_pass", True)
        fresh_patch.existing_tests_pass = getattr(sandbox_result, "existing_tests_pass", True)
        fresh_patch.sandbox_provider = str(getattr(provider_value, "value", provider_value) or "")
        try:
            fresh_patch.sandbox_duration_sec = max(
                0.0, float(getattr(sandbox_result, "duration_sec", 0.0) or 0.0)
            )
        except (TypeError, ValueError):
            fresh_patch.sandbox_duration_sec = 0.0
        fresh_patch.sandbox_stdout = scrub_text(getattr(sandbox_result, "stdout", "") or "")[
            :20_000
        ]
        fresh_patch.sandbox_stderr = scrub_text(getattr(sandbox_result, "stderr", "") or "")[
            :20_000
        ]
        fresh_incident.status = IncidentStatus.PR_OPENED.value
        fresh_incident.pr_url = pr_url[:1024]
        fresh_incident.error_message = None
        fresh_incident.updated_at = utcnow()
        _timeline(
            session,
            incident_id=incident_id_value,
            stage="deliver",
            event_type=TimelineEventType.APPROVAL,
            actor=clean_approver,
            message=f"Approved patch pushed on {branch} and pull request opened",
            payload={
                "decision": ApprovalDecision.APPROVED.value,
                "patch_attempt_id": str(patch_id_value),
                "approved_by": clean_approver,
                "diff_sha256": stored_diff_sha,
                "test_sha256": stored_test_sha,
                "branch": branch,
                "commit_sha": commit_sha,
                "pr_url": pr_url,
            },
        )
        await session.flush()
        approval_id = approval.id
        await session.commit()
        return DeliveryDecisionResult(
            incident_id=incident_id_value,
            patch_attempt_id=patch_id_value,
            approval_id=approval_id,
            decision=ApprovalDecision.APPROVED,
            status=IncidentStatus.PR_OPENED,
            pr_url=pr_url,
            branch=branch,
            commit_sha=commit_sha,
            message="Patch applied, re-verified, pushed and pull request opened",
        )


__all__: Sequence[str] = (
    "DeliveryConflictError",
    "DeliveryDecisionResult",
    "DeliveryError",
    "DeliveryNotFoundError",
    "DeliveryUnavailableError",
    "deliver_patch",
)
