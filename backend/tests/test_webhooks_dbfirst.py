"""Phase 7 tests: DB-first webhooks, feedback sync, race guard and evolve mode.

Coverage:

* GitHub / Sentry / Stripe HMAC verification (missing and invalid -> 401).
* Stripe missing webhook secret -> clean ``503 UNAVAILABLE``.
* Duplicate webhook idempotency on ``(source, external_id)`` without double enqueue.
* DB-first persistence when Redis/ARQ enqueue fails, recovered by the stuck-queued sweep.
* GitHub PR merge / review rejection feedback synced into ``repo_memory``.
* Atomic ``apply-fix`` double-click race: exactly one success, one ``409``, one PR.
* ``POST /incident/evolve`` happy path (scrubbed context, risk cap) and unavailable paths.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import subprocess
import time
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db import get_db
from app.main import create_app
from app.models import (
    Approval,
    Incident,
    IncidentStatus,
    MemoryOutcome,
    Organization,
    PatchAttempt,
    PatchStatus,
    Plan,
    RepoMemory,
    Repository,
    SandboxProvider,
)
from app.pipeline.orchestrator import SandboxRunResult
from app.pipeline.stage_patch import sha256_text
from app.schemas import (
    ArchitectureRisk,
    EvolveReport,
    RefactoringRFC,
)
from app.security import sign_hmac_sha256
from app.services.github_app import PullRequestResult
from app.services.llm_router import LLMResult, LLMUnavailableError
from app.services.memory import store_memory
from app.settings import get_settings
from app.worker import reconcile_stuck_incidents

SECRET_TOKEN = "ghp_" + "Q" * 36
GITHUB_SECRET = "github-webhook-secret-value"
SENTRY_SECRET = "sentry-webhook-secret-value"
STRIPE_SECRET = "whsec_test_secret_value_1234567890"


# ===========================================================================
# App / settings / seeding helpers
# ===========================================================================
def _configure_env(
    monkeypatch: pytest.MonkeyPatch,
    *,
    auth_enabled: bool = False,
    **values: str,
) -> None:
    monkeypatch.setenv("SENTINELOS_ENV", "local")
    monkeypatch.setenv("SENTINELOS_AUTH_ENABLED", "true" if auth_enabled else "false")
    monkeypatch.setenv("REDIS_URL", "")
    for key, value in values.items():
        monkeypatch.setenv(key, value)
    get_settings.cache_clear()


def _build_test_app(
    session_factory: async_sessionmaker[AsyncSession],
) -> Any:
    app = create_app(get_settings())

    async def _override_get_db() -> AsyncIterator[AsyncSession]:
        async with session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_get_db
    return app


async def _seed_org_repo(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    org_name: str = "Acme",
    full_name: str = "acme/payments",
) -> tuple[UUID, UUID]:
    async with session_factory() as session:
        org = Organization(name=org_name, plan=Plan.FREE.value, monthly_run_limit=10)
        session.add(org)
        await session.flush()
        repo = Repository(
            org_id=org.id,
            full_name=full_name,
            default_branch="main",
            language="python",
            test_command="pytest -q",
            github_installation_id=77,
            active=True,
        )
        session.add(repo)
        await session.commit()
        return org.id, repo.id


async def _fetch_incidents(
    session_factory: async_sessionmaker[AsyncSession],
) -> list[Incident]:
    async with session_factory() as session:
        return list((await session.execute(select(Incident))).scalars().all())


def _github_signature(body: bytes, secret: str = GITHUB_SECRET) -> str:
    return sign_hmac_sha256(secret, body, prefix="sha256=")


def _sentry_signature(body: bytes, secret: str = SENTRY_SECRET) -> str:
    return sign_hmac_sha256(secret, body)


def _stripe_signature(body: bytes, secret: str = STRIPE_SECRET) -> str:
    timestamp = int(time.time())
    signed = f"{timestamp}.".encode() + body
    digest = hmac.new(secret.encode(), signed, hashlib.sha256).hexdigest()
    return f"t={timestamp},v1={digest}"


def _github_failure_payload(run_id: int = 4242) -> dict[str, Any]:
    return {
        "action": "completed",
        "workflow_run": {
            "id": run_id,
            "name": "CI",
            "head_branch": "main",
            "conclusion": "failure",
            "logs": f"fatal: token={SECRET_TOKEN}",
        },
        "repository": {"full_name": "acme/payments"},
        "installation": {"id": 77},
    }


def _sentry_payload(event_id: str = "sentry-evt-1") -> dict[str, Any]:
    return {
        "action": "created",
        "repo_full_name": "acme/payments",
        "data": {
            "event": {
                "event_id": event_id,
                "level": "error",
                "release": {"version": "v1.2.3"},
                "exception": {
                    "values": [
                        {
                            "type": "ValueError",
                            "value": f"bad config token={SECRET_TOKEN}",
                            "stacktrace": {
                                "frames": [
                                    {
                                        "filename": "app/payments.py",
                                        "function": "charge",
                                        "lineno": 42,
                                        "context_line": f"raise ValueError('{SECRET_TOKEN}')",
                                    }
                                ]
                            },
                        }
                    ]
                },
            }
        },
    }


# ===========================================================================
# GitHub webhook
# ===========================================================================
async def test_github_webhook_hmac_and_duplicate_idempotency(
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _configure_env(monkeypatch, GITHUB_WEBHOOK_SECRET=GITHUB_SECRET)
    org_id, repo_id = await _seed_org_repo(session_factory)
    app = _build_test_app(session_factory)
    enqueue_calls: list[UUID] = []

    async def fake_enqueue(incident_id: UUID) -> bool:
        enqueue_calls.append(incident_id)
        return True

    app.state.enqueue_incident = fake_enqueue
    payload = _github_failure_payload()
    body = json.dumps(payload).encode()

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        missing = await client.post(
            "/webhooks/github",
            content=body,
            headers={"X-GitHub-Event": "workflow_run", "Content-Type": "application/json"},
        )
        invalid = await client.post(
            "/webhooks/github",
            content=body,
            headers={
                "X-GitHub-Event": "workflow_run",
                "X-Hub-Signature-256": "sha256=" + "0" * 64,
                "Content-Type": "application/json",
            },
        )
        accepted = await client.post(
            "/webhooks/github",
            content=body,
            headers={
                "X-GitHub-Event": "workflow_run",
                "X-GitHub-Delivery": "delivery-1",
                "X-Hub-Signature-256": _github_signature(body),
                "Content-Type": "application/json",
            },
        )
        duplicate = await client.post(
            "/webhooks/github",
            content=body,
            headers={
                "X-GitHub-Event": "workflow_run",
                "X-GitHub-Delivery": "delivery-1",
                "X-Hub-Signature-256": _github_signature(body),
                "Content-Type": "application/json",
            },
        )

    assert missing.status_code == 401
    assert invalid.status_code == 401
    assert accepted.status_code == 202
    accepted_body = accepted.json()
    assert accepted_body["status"] == "accepted"
    assert accepted_body["enqueued"] is True
    assert duplicate.status_code == 202
    duplicate_body = duplicate.json()
    assert duplicate_body["status"] == "duplicate"
    assert duplicate_body["duplicate"] is True
    assert duplicate_body["enqueued"] is False
    assert duplicate_body["incident_id"] == accepted_body["incident_id"]

    incidents = await _fetch_incidents(session_factory)
    assert len(incidents) == 1
    incident = incidents[0]
    assert incident.id == UUID(accepted_body["incident_id"])
    assert incident.org_id == org_id
    assert incident.repo_id == repo_id
    assert incident.source == "github_actions"
    assert incident.external_id == "4242"
    assert incident.status == IncidentStatus.QUEUED.value
    assert incident.enqueued_at is not None
    assert "CI failure" in incident.title
    raw_json = json.dumps(incident.raw_payload_scrubbed)
    assert SECRET_TOKEN not in raw_json
    assert "[REDACTED" in raw_json
    assert enqueue_calls == [incident.id]


async def test_github_webhook_db_first_when_enqueue_fails_and_sweep_recovers(
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _configure_env(monkeypatch, GITHUB_WEBHOOK_SECRET=GITHUB_SECRET)
    await _seed_org_repo(session_factory)
    app = _build_test_app(session_factory)

    async def failing_enqueue(incident_id: UUID) -> bool:
        del incident_id
        return False

    app.state.enqueue_incident = failing_enqueue
    body = json.dumps(_github_failure_payload(run_id=9001)).encode()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post(
            "/webhooks/github",
            content=body,
            headers={
                "X-GitHub-Event": "workflow_run",
                "X-Hub-Signature-256": _github_signature(body),
                "Content-Type": "application/json",
            },
        )

    assert response.status_code == 202
    assert response.json()["enqueued"] is False
    incident_id = UUID(response.json()["incident_id"])
    incidents = await _fetch_incidents(session_factory)
    assert len(incidents) == 1
    assert incidents[0].id == incident_id
    assert incidents[0].status == IncidentStatus.QUEUED.value
    assert incidents[0].enqueued_at is None

    requeued: list[UUID] = []

    async def recording_enqueue(target_id: UUID) -> bool:
        requeued.append(target_id)
        return True

    recovered = await reconcile_stuck_incidents(
        session_factory=session_factory,
        enqueue_fn=recording_enqueue,
        now=datetime.now(UTC) + timedelta(seconds=120),
        threshold_seconds=60,
    )
    assert recovered == 1
    assert requeued == [incident_id]
    async with session_factory() as session:
        refreshed = await session.get(Incident, incident_id)
        assert refreshed is not None
        assert refreshed.enqueued_at is not None


# ===========================================================================
# Sentry webhook
# ===========================================================================
async def test_sentry_webhook_hmac_extracts_exception_frames_and_release(
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _configure_env(monkeypatch, SENTRY_WEBHOOK_SECRET=SENTRY_SECRET)
    await _seed_org_repo(session_factory)
    app = _build_test_app(session_factory)
    enqueue_calls: list[UUID] = []

    async def fake_enqueue(incident_id: UUID) -> bool:
        enqueue_calls.append(incident_id)
        return True

    app.state.enqueue_incident = fake_enqueue
    body = json.dumps(_sentry_payload()).encode()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        missing = await client.post(
            "/webhooks/sentry",
            content=body,
            headers={"Content-Type": "application/json"},
        )
        invalid = await client.post(
            "/webhooks/sentry",
            content=body,
            headers={
                "Sentry-Hook-Signature": "0" * 64,
                "Content-Type": "application/json",
            },
        )
        accepted = await client.post(
            "/webhooks/sentry",
            content=body,
            headers={
                "Sentry-Hook-Signature": _sentry_signature(body),
                "Content-Type": "application/json",
            },
        )
        duplicate = await client.post(
            "/webhooks/sentry",
            content=body,
            headers={
                "Sentry-Hook-Signature": _sentry_signature(body),
                "Content-Type": "application/json",
            },
        )

    assert missing.status_code == 401
    assert invalid.status_code == 401
    assert accepted.status_code == 202
    assert accepted.json()["status"] == "accepted"
    assert accepted.json()["enqueued"] is True
    assert duplicate.status_code == 202
    assert duplicate.json()["status"] == "duplicate"
    assert duplicate.json()["enqueued"] is False
    assert len(enqueue_calls) == 1

    incidents = await _fetch_incidents(session_factory)
    assert len(incidents) == 1
    incident = incidents[0]
    assert incident.source == "sentry"
    assert incident.external_id == "sentry-evt-1"
    assert incident.status == IncidentStatus.QUEUED.value
    assert "v1.2.3" in incident.title
    raw = incident.raw_payload_scrubbed
    assert raw is not None
    assert "ValueError" in raw["exception"]
    assert raw["release"] == "v1.2.3"
    assert "app/payments.py" in raw["stack_trace"]
    assert raw["webhook"]["event_id"] == "sentry-evt-1"
    serialized = json.dumps(raw)
    assert SECRET_TOKEN not in serialized
    assert "[REDACTED" in serialized


# ===========================================================================
# Stripe webhook
# ===========================================================================
async def test_stripe_webhook_missing_secret_hmac_and_plan_sync(
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    org_id, _repo_id = await _seed_org_repo(session_factory)
    event = {
        "type": "customer.subscription.updated",
        "data": {
            "object": {
                "customer": "cus_123",
                "status": "active",
                "metadata": {"org_id": str(org_id), "plan": "growth"},
            }
        },
    }
    body = json.dumps(event).encode()

    # Missing secret fails cleanly without processing.
    _configure_env(monkeypatch, STRIPE_WEBHOOK_SECRET="")
    app = _build_test_app(session_factory)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        unavailable = await client.post(
            "/webhooks/stripe",
            content=body,
            headers={
                "Stripe-Signature": _stripe_signature(body),
                "Content-Type": "application/json",
            },
        )
    assert unavailable.status_code == 503
    assert "UNAVAILABLE" in unavailable.json()["detail"]

    _configure_env(monkeypatch, STRIPE_WEBHOOK_SECRET=STRIPE_SECRET)
    app = _build_test_app(session_factory)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        missing = await client.post(
            "/webhooks/stripe",
            content=body,
            headers={"Content-Type": "application/json"},
        )
        invalid = await client.post(
            "/webhooks/stripe",
            content=body,
            headers={
                "Stripe-Signature": "t=1,v1=" + "0" * 64,
                "Content-Type": "application/json",
            },
        )
        updated = await client.post(
            "/webhooks/stripe",
            content=body,
            headers={
                "Stripe-Signature": _stripe_signature(body),
                "Content-Type": "application/json",
            },
        )
    assert missing.status_code == 401
    assert invalid.status_code == 401
    assert updated.status_code == 202
    assert updated.json()["status"] == "updated"

    async with session_factory() as session:
        org = await session.get(Organization, org_id)
        assert org is not None
        assert org.plan == Plan.GROWTH.value
        assert org.monthly_run_limit == 150
        assert org.stripe_customer_id == "cus_123"

    # Subscription deletion downgrades to free with the free monthly limit.
    deleted = {
        "type": "customer.subscription.deleted",
        "data": {"object": {"customer": "cus_123", "metadata": {"org_id": str(org_id)}}},
    }
    deleted_body = json.dumps(deleted).encode()
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        downgraded = await client.post(
            "/webhooks/stripe",
            content=deleted_body,
            headers={
                "Stripe-Signature": _stripe_signature(deleted_body),
                "Content-Type": "application/json",
            },
        )
    assert downgraded.status_code == 202
    async with session_factory() as session:
        org = await session.get(Organization, org_id)
        assert org is not None
        assert org.plan == Plan.FREE.value
        assert org.monthly_run_limit == 10


# ===========================================================================
# PR feedback -> repo_memory
# ===========================================================================
async def test_github_pr_merge_and_review_feedback_updates_repo_memory(
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _configure_env(monkeypatch, GITHUB_WEBHOOK_SECRET=GITHUB_SECRET)
    org_id, repo_id = await _seed_org_repo(session_factory)
    pr_url = "https://github.com/acme/payments/pull/17"
    async with session_factory() as session:
        incident = Incident(
            org_id=org_id,
            repo_id=repo_id,
            source="manual",
            title="add() subtracts instead of adding",
            status=IncidentStatus.PR_OPENED.value,
            pr_url=pr_url,
            root_cause_json={
                "summary": "add() subtracts instead of adding operands",
                "error_signature": "AssertionError: add(2, 3) != 5",
            },
        )
        session.add(incident)
        await session.commit()
    app = _build_test_app(session_factory)
    transport = httpx.ASGITransport(app=app)

    merged_payload = {
        "action": "closed",
        "repository": {"full_name": "acme/payments"},
        "installation": {"id": 77},
        "pull_request": {
            "number": 17,
            "title": "fix: add() subtracts instead of adding",
            "html_url": pr_url,
            "state": "closed",
            "merged": True,
        },
    }
    review_payload = {
        "action": "submitted",
        "repository": {"full_name": "acme/payments"},
        "installation": {"id": 77},
        "pull_request": {
            "number": 17,
            "title": "fix: add() subtracts instead of adding",
            "html_url": pr_url,
            "state": "open",
            "merged": False,
        },
        "review": {
            "state": "changes_requested",
            "body": f"Please add more tests; token={SECRET_TOKEN}",
        },
    }

    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        for event, payload in (
            ("pull_request", merged_payload),
            ("pull_request_review", review_payload),
        ):
            body = json.dumps(payload).encode()
            response = await client.post(
                "/webhooks/github",
                content=body,
                headers={
                    "X-GitHub-Event": event,
                    "X-Hub-Signature-256": _github_signature(body),
                    "Content-Type": "application/json",
                },
            )
            assert response.status_code == 202
            assert response.json()["status"] == "updated"

    async with session_factory() as session:
        memories = list(
            (
                await session.execute(
                    select(RepoMemory)
                    .where(RepoMemory.repo_id == repo_id)
                    .order_by(RepoMemory.created_at.asc())
                )
            )
            .scalars()
            .all()
        )
    assert len(memories) == 2
    outcomes = {memory.outcome for memory in memories}
    assert outcomes == {MemoryOutcome.MERGED.value, MemoryOutcome.REJECTED.value}
    assert all(memory.error_signature == "AssertionError: add(2, 3) != 5" for memory in memories)
    review_memory = next(
        memory for memory in memories if memory.outcome == MemoryOutcome.REJECTED.value
    )
    assert review_memory.feedback_reason is not None
    assert "Please add more tests" in review_memory.feedback_reason
    assert SECRET_TOKEN not in review_memory.feedback_reason
    assert "[REDACTED" in review_memory.feedback_reason


# ===========================================================================
# Atomic apply-fix race guard (real local bare Git remote)
# ===========================================================================
BASELINE_APP = "def add(a, b):\n    return a - b\n"
FIX_DIFF = (
    "--- a/app.py\n"
    "+++ b/app.py\n"
    "@@ -1,2 +1,2 @@\n"
    " def add(a, b):\n"
    "-    return a - b\n"
    "+    return a + b\n"
)
REGRESSION_TEST_PATH = "tests/test_regression.py"
REGRESSION_TEST_CODE = (
    "from app import add\n\n\ndef test_add_regression():\n    assert add(2, 3) == 5\n"
)


def _git_env(tmp_path: Path) -> dict[str, str]:
    config = tmp_path / "gitconfig"
    if not config.exists():
        config.write_text(
            "[user]\n"
            "\tname = SentinelOS Test\n"
            "\temail = sentinelos-test@example.invalid\n"
            "[core]\n"
            "\tautocrlf = false\n"
            "[init]\n"
            "\tdefaultBranch = main\n",
            encoding="utf-8",
        )
    env = os.environ.copy()
    env.update(
        {
            "GIT_CONFIG_GLOBAL": str(config),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_AUTHOR_NAME": "SentinelOS Test",
            "GIT_AUTHOR_EMAIL": "sentinelos-test@example.invalid",
            "GIT_COMMITTER_NAME": "SentinelOS Test",
            "GIT_COMMITTER_EMAIL": "sentinelos-test@example.invalid",
        }
    )
    return env


def _git(cwd: Path, *args: str, env: dict[str, str]) -> str:
    completed = subprocess.run(  # noqa: S603
        ["git", *args],  # noqa: S607
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    return completed.stdout


def _make_local_repo(tmp_path: Path) -> tuple[Path, dict[str, str]]:
    env = _git_env(tmp_path)
    remote = tmp_path / "remote.git"
    seed = tmp_path / "seed"
    checkout = tmp_path / "checkout"
    subprocess.run(  # noqa: S603
        ["git", "init", "--bare", str(remote)],  # noqa: S607
        cwd=str(tmp_path),
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    seed.mkdir()
    (seed / "tests").mkdir()
    (seed / "app.py").write_text(BASELINE_APP, encoding="utf-8", newline="\n")
    (seed / "tests" / "test_app.py").write_text(
        "from app import add\n\n\ndef test_add_existing():\n    assert add(2, 2) == 4\n",
        encoding="utf-8",
        newline="\n",
    )
    subprocess.run(  # noqa: S603
        ["git", "init", str(seed)],  # noqa: S607
        cwd=str(seed),
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    _git(seed, "add", ".", env=env)
    _git(seed, "commit", "-m", "initial commit", env=env)
    _git(seed, "remote", "add", "origin", str(remote), env=env)
    _git(seed, "push", "-u", "origin", "main", env=env)
    _git(remote, "symbolic-ref", "HEAD", "refs/heads/main", env=env)
    subprocess.run(  # noqa: S603
        ["git", "clone", str(remote), str(checkout)],  # noqa: S607
        cwd=str(tmp_path),
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    return checkout, env


class _SlowSandboxRunner:
    def __init__(self) -> None:
        self.requests: list[Any] = []

    async def run_red_green(self, request: Any) -> SandboxRunResult:
        self.requests.append(request)
        await asyncio.sleep(0.15)
        return SandboxRunResult(
            red_before_pass=True,
            green_after_pass=True,
            existing_tests_pass=True,
            stdout="red failed as expected; green passed; existing passed",
            stderr="",
            duration_sec=0.15,
            provider=SandboxProvider.DOCKER,
        )


class _FakeGitHubClient:
    def __init__(self) -> None:
        self.pr_calls: list[dict[str, Any]] = []

    async def create_pull_request(self, **kwargs: Any) -> PullRequestResult:
        self.pr_calls.append(kwargs)
        return PullRequestResult(
            html_url="https://github.com/acme/payments/pull/17",
            number=17,
            api_url="https://api.github.com/repos/acme/payments/pulls/17",
            state="open",
        )

    async def get_installation_token(self, **kwargs: Any) -> str:
        del kwargs
        raise AssertionError("local bare remote should not request an installation token")


async def _seed_delivery(
    session_factory: async_sessionmaker[AsyncSession],
) -> tuple[UUID, UUID, UUID, UUID, str, str]:
    diff_sha = sha256_text(FIX_DIFF)
    test_sha = sha256_text(REGRESSION_TEST_CODE)
    async with session_factory() as session:
        org = Organization(name="Acme", plan=Plan.TEAM.value, max_concurrent_sandboxes=2)
        session.add(org)
        await session.flush()
        repo = Repository(
            org_id=org.id,
            full_name="acme/payments",
            default_branch="main",
            language="python",
            test_command="pytest -q",
        )
        session.add(repo)
        await session.flush()
        incident = Incident(
            org_id=org.id,
            repo_id=repo.id,
            source="manual",
            title="add() subtracts instead of adding",
            status=IncidentStatus.AWAITING_APPROVAL.value,
            confidence=0.91,
            root_cause_json={
                "summary": "add() subtracts instead of adding operands",
                "error_signature": "AssertionError: add(2, 3) != 5",
                "evidence_refs": ["app.py:2"],
            },
        )
        session.add(incident)
        await session.flush()
        patch = PatchAttempt(
            incident_id=incident.id,
            attempt_number=1,
            target_files=["app.py"],
            unified_diff=FIX_DIFF,
            regression_test_path=REGRESSION_TEST_PATH,
            regression_test_code=REGRESSION_TEST_CODE,
            diff_sha256=diff_sha,
            test_sha256=test_sha,
            files_changed=1,
            lines_changed=2,
            red_before_pass=True,
            green_after_pass=True,
            existing_tests_pass=True,
            sandbox_provider="docker",
            sandbox_duration_sec=1.1,
            status=PatchStatus.VALIDATED.value,
        )
        session.add(patch)
        await session.commit()
        return org.id, repo.id, incident.id, patch.id, diff_sha, test_sha


async def test_apply_fix_double_click_race_returns_409_and_only_one_pr(
    tmp_path: Path,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _configure_env(monkeypatch)
    checkout, _env = _make_local_repo(tmp_path)
    _org_id, _repo_id, incident_id, patch_id, diff_sha, test_sha = await _seed_delivery(
        session_factory
    )
    runner = _SlowSandboxRunner()
    github = _FakeGitHubClient()
    app = _build_test_app(session_factory)
    app.state.delivery_checkout = str(checkout)
    app.state.sandbox_runner = runner
    app.state.github_client = github
    payload = {
        "approved": True,
        "approver": "approver@acme.test",
        "patch_attempt_id": str(patch_id),
        "diff_sha256": diff_sha,
        "test_sha256": test_sha,
        "reason": "LGTM",
    }
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        responses = await asyncio.gather(
            client.post("/incident/apply-fix", json=payload),
            client.post("/incident/apply-fix", json=payload),
        )

    codes = sorted(response.status_code for response in responses)
    assert codes == [200, 409]
    conflict = next(response for response in responses if response.status_code == 409)
    assert "awaiting approval" in conflict.json()["detail"]
    assert len(github.pr_calls) == 1
    assert len(runner.requests) == 1
    async with session_factory() as session:
        incident = await session.get(Incident, incident_id)
        assert incident is not None
        assert incident.status == IncidentStatus.PR_OPENED.value
        approvals = list(
            (await session.execute(select(Approval).where(Approval.incident_id == incident_id)))
            .scalars()
            .all()
        )
    assert len(approvals) == 1
    assert approvals[0].decision == "approved"


# ===========================================================================
# Evolution mode (POST /incident/evolve)
# ===========================================================================
class _CapturingEvolveRouter:
    def __init__(
        self,
        report: EvolveReport | None = None,
        error: Exception | None = None,
    ) -> None:
        self._report = report
        self._error = error
        self.calls: list[dict[str, Any]] = []

    async def complete_json(
        self,
        task: str,
        system_prompt: str,
        user_prompt: str,
        response_model: Any,
        org: Organization,
        incident_id: UUID | None = None,
    ) -> LLMResult[Any]:
        self.calls.append(
            {
                "task": task,
                "system_prompt": system_prompt,
                "user_prompt": user_prompt,
                "response_model": response_model,
                "org_id": org.id,
                "incident_id": incident_id,
            }
        )
        if self._error is not None:
            raise self._error
        assert self._report is not None
        return LLMResult(
            data=self._report,
            task=task,
            provider="ollama",
            model="ollama/qwen2.5-coder:7b",
            prompt_tokens=120,
            completion_tokens=60,
            cost_usd=0.0,
            latency_ms=12,
            attempts=1,
            schema_attempts=1,
            repaired=False,
            used_fallback=False,
        )


def _sample_evolve_report() -> EvolveReport:
    return EvolveReport(
        summary="Payments module needs tighter boundaries and recurring error handling.",
        architecture_risks=[
            ArchitectureRisk(
                title="Monolithic payment handler",
                severity="high",
                summary="app/payments.py keeps accumulating churn.",
                evidence_refs=["app/payments.py"],
            ),
            ArchitectureRisk(
                title="No retry budget",
                severity="medium",
                summary="Recurring ValueError incidents repeat in memory.",
                evidence_refs=["repo_memory:ValueError"],
            ),
        ],
        mini_rfcs=[
            RefactoringRFC(
                title="Split payment validation from capture",
                rationale="Reduce churn and isolate validation failures.",
                proposed_change="Extract validation helpers and add focused tests.",
                risk="low",
                estimated_effort="M",
            )
        ],
        cost_notes=["Reducing repeated failures cuts sandbox minutes."],
    )


def _make_evolve_checkout(tmp_path: Path) -> Path:
    env = _git_env(tmp_path)
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    (checkout / "app").mkdir()
    (checkout / "app" / "payments.py").write_text(
        "def charge(amount):\n    return 1 / amount\n", encoding="utf-8", newline="\n"
    )
    (checkout / "pyproject.toml").write_text(
        '[project]\nname = "demo"\nversion = "0.1.0"\n', encoding="utf-8", newline="\n"
    )
    subprocess.run(  # noqa: S603
        ["git", "init", str(checkout)],  # noqa: S607
        cwd=str(checkout),
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    _git(checkout, "add", ".", env=env)
    _git(checkout, "commit", "-m", "add payment charge handler", env=env)
    return checkout


async def test_post_incident_evolve_happy_path_scrubs_context_and_caps_risks(
    tmp_path: Path,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _configure_env(monkeypatch)
    checkout = _make_evolve_checkout(tmp_path)
    org_id, repo_id = await _seed_org_repo(session_factory)
    async with session_factory() as session:
        for reason in (
            f"Rejected: leaking token={SECRET_TOKEN}",
            "Rejected: regression test too weak",
        ):
            await store_memory(
                session,
                repo_id=repo_id,
                error_signature="ValueError: division by zero in charge",
                root_cause_summary="charge() divides by zero for empty amount",
                patch_summary="Guard zero amount before division",
                outcome=MemoryOutcome.REJECTED,
                feedback_reason=reason,
            )
        await session.commit()

    router = _CapturingEvolveRouter(report=_sample_evolve_report())
    app = _build_test_app(session_factory)
    app.state.evolve_checkout = str(checkout)
    app.state.evolve_repository_root = str(tmp_path)
    app.state.llm_router = router
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post(
            "/incident/evolve",
            json={
                "repo_id": str(repo_id),
                "focus": f"review architecture token={SECRET_TOKEN}",
                "max_risks": 1,
            },
        )

    assert response.status_code == 200
    body = response.json()
    assert body["summary"].startswith("Payments module")
    assert len(body["architecture_risks"]) == 1
    assert body["architecture_risks"][0]["title"] == "Monolithic payment handler"
    assert body["mini_rfcs"][0]["title"] == "Split payment validation from capture"
    assert body["cost_notes"] == ["Reducing repeated failures cuts sandbox minutes."]

    assert len(router.calls) == 1
    call = router.calls[0]
    assert call["task"] == "evolve"
    assert call["response_model"] is EvolveReport
    assert call["org_id"] == org_id
    assert call["incident_id"] is None
    prompt = call["user_prompt"]
    assert SECRET_TOKEN not in prompt
    assert "[REDACTED" in prompt
    assert "app/payments.py" in prompt
    assert "add payment charge handler" in prompt
    assert "ValueError: division by zero in charge" in prompt
    assert "recurring_failures" in prompt


async def test_post_incident_evolve_returns_unavailable_for_llm_and_missing_checkout(
    tmp_path: Path,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _configure_env(monkeypatch)
    coverage_checkout = _make_evolve_checkout(tmp_path)
    _org_id, repo_id = await _seed_org_repo(session_factory)

    # LLM unavailable -> clean 503 UNAVAILABLE.
    router = _CapturingEvolveRouter(error=LLMUnavailableError("all providers down"))
    app = _build_test_app(session_factory)
    app.state.evolve_checkout = str(coverage_checkout)
    app.state.evolve_repository_root = str(tmp_path)
    app.state.llm_router = router
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        unavailable = await client.post(
            "/incident/evolve",
            json={"repo_id": str(repo_id)},
        )
    assert unavailable.status_code == 503
    assert unavailable.json()["detail"].startswith("UNAVAILABLE")
    assert len(router.calls) == 1

    # Missing repository checkout -> 503 UNAVAILABLE and no LLM call.
    unused_router = _CapturingEvolveRouter(report=_sample_evolve_report())
    app2 = _build_test_app(session_factory)
    app2.state.evolve_checkout = str(tmp_path / "does-not-exist")
    app2.state.evolve_repository_root = str(tmp_path)
    app2.state.llm_router = unused_router
    transport2 = httpx.ASGITransport(app=app2)
    async with httpx.AsyncClient(transport=transport2, base_url="http://test") as client2:
        missing = await client2.post(
            "/incident/evolve",
            json={"repo_id": str(repo_id)},
        )
    assert missing.status_code == 503
    assert missing.json()["detail"].startswith("UNAVAILABLE")
    assert unused_router.calls == []
