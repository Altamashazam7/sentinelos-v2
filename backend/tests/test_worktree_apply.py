"""Phase 6 tests: isolated worktree engine, approval-gated apply-fix and GitHub App.

Coverage includes:

* approved valid fix: worktree apply -> sandbox re-verify -> branch push -> PR open
* rejection (`approved=False`): immutable approval row + ``repo_memory`` feedback
* hash mismatch and tampered stored patch rejected without side effects
* dirty/unexpected patch changes rejected before commit/push
* ``git apply --check`` failures leave no partial patch
* worktree cleanup on exceptions (directories, branches and git metadata)
* ``GITHUB_TOKEN`` fallback blocked in production
* PR/triage body secret scrubbing before truncation/posting
* GitHub App RS256 JWT installation-token exchange and PR creation
* PR merge/close/review feedback synced into ``repo_memory``
"""

from __future__ import annotations

import base64
import json
import logging
import os
import subprocess
import tempfile
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from uuid import UUID

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db import get_db
from app.main import create_app
from app.models import (
    Approval,
    ApprovalDecision,
    Incident,
    IncidentStatus,
    MemoryOutcome,
    Organization,
    PatchAttempt,
    PatchStatus,
    RepoMemory,
    Repository,
    SandboxProvider,
    TimelineEvent,
)
from app.pipeline.orchestrator import SandboxRunResult
from app.pipeline.stage_deliver import (
    DeliveryConflictError,
    deliver_patch,
)
from app.pipeline.stage_patch import sha256_text
from app.schemas import ApplyFixRequest
from app.services.github_app import (
    GitHubAppClient,
    GitHubUnavailableError,
    PullRequestResult,
    build_github_app_jwt,
    build_pr_body,
    build_triage_comment,
    post_triage_if_needed,
    sync_pull_request_feedback,
)
from app.services.repository import GitCommandError, ephemeral_apply_checkout
from app.services.worktree import (
    WorktreeApplyError,
    WorktreePushError,
    isolated_worktree,
)
from app.settings import get_settings

BASELINE_APP = "def add(a, b):\n    return a - b\n"
FIXED_APP = "def add(a, b):\n    return a + b\n"
REGRESSION_TEST_PATH = "tests/test_regression.py"
REGRESSION_TEST_CODE = (
    "from app import add\n\n\ndef test_add_regression():\n    assert add(2, 3) == 5\n"
)
FIX_DIFF = (
    "--- a/app.py\n"
    "+++ b/app.py\n"
    "@@ -1,2 +1,2 @@\n"
    " def add(a, b):\n"
    "-    return a - b\n"
    "+    return a + b\n"
)
EXTRA_FILE_DIFF = (
    FIX_DIFF
    + "diff --git a/extra.py b/extra.py\n"
    + "new file mode 100644\n"
    + "--- /dev/null\n"
    + "+++ b/extra.py\n"
    + "@@ -0,0 +1 @@\n"
    + "+UNEXPECTED = True\n"
)
PARTIAL_INVALID_DIFF = (
    FIX_DIFF + "--- a/missing.py\n"
    "+++ b/missing.py\n"
    "@@ -1,2 +1,2 @@\n"
    " def missing():\n"
    "-    return 1\n"
    "+    return 2\n"
)
SECRET_TOKEN = "ghp_" + "Q" * 36


# ===========================================================================
# Local Git / filesystem helpers
# ===========================================================================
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


@dataclass(frozen=True, slots=True)
class LocalRepo:
    remote: Path
    checkout: Path
    initial_head: str
    env: dict[str, str]


def _make_local_repo(
    tmp_path: Path,
    *,
    extra_files: dict[str, str] | None = None,
) -> LocalRepo:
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
    for relative_path, content in (extra_files or {}).items():
        target = seed.joinpath(*relative_path.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8", newline="\n")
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
    initial_head = _git(seed, "rev-parse", "HEAD", env=env).strip()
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
    return LocalRepo(remote=remote, checkout=checkout, initial_head=initial_head, env=env)


def _git_branch_exists(repo: Path, branch: str, env: dict[str, str]) -> bool:
    completed = subprocess.run(  # noqa: S603
        ["git", "rev-parse", "--verify", f"refs/heads/{branch}"],  # noqa: S607
        cwd=str(repo),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    return completed.returncode == 0


# ===========================================================================
# Fake collaborators (test-only; production paths use real modules)
# ===========================================================================
@dataclass
class FakeSandboxRunner:
    result: SandboxRunResult | None = None
    requests: list[Any] = field(default_factory=list)

    async def run_red_green(self, request: Any) -> SandboxRunResult:
        self.requests.append(request)
        if self.result is not None:
            return self.result
        return SandboxRunResult(
            red_before_pass=True,
            green_after_pass=True,
            existing_tests_pass=True,
            stdout="red failed as expected; green passed; existing passed",
            stderr="",
            duration_sec=1.5,
            provider=SandboxProvider.DOCKER,
        )


class FakeGitHubClient:
    def __init__(self) -> None:
        self.pr_calls: list[dict[str, Any]] = []
        self.token_calls: list[dict[str, Any]] = []

    async def create_pull_request(self, **kwargs: Any) -> PullRequestResult:
        self.pr_calls.append(kwargs)
        return PullRequestResult(
            html_url="https://github.com/acme/payments/pull/17",
            number=17,
            api_url="https://api.github.com/repos/acme/payments/pulls/17",
            state="open",
        )

    async def get_installation_token(self, **kwargs: Any) -> str:
        self.token_calls.append(kwargs)
        raise AssertionError("local bare remote should not request an installation token")


class FakeEphemeralGitHubClient(FakeGitHubClient):
    """Fake GitHub client that can provision a clone token on demand."""

    def __init__(
        self,
        *,
        token: str = "ghs_" + "E" * 36,
        installation_id: int = 4242,
        token_error: Exception | None = None,
    ) -> None:
        super().__init__()
        self.token = token
        self.installation_id = installation_id
        self.token_error = token_error
        self.resolve_calls: list[str] = []

    async def resolve_repository_installation_id(self, repo_full_name: str) -> int:
        self.resolve_calls.append(repo_full_name)
        return self.installation_id

    async def get_installation_token(self, **kwargs: Any) -> str:
        self.token_calls.append(kwargs)
        if self.token_error is not None:
            raise self.token_error
        return self.token


class RecordingSandboxRunner(FakeSandboxRunner):
    """Captures the baseline checkout used for sandbox re-verification."""

    def __init__(self) -> None:
        super().__init__()
        self.baselines: list[Path] = []
        self.configs: list[str] = []

    async def run_red_green(self, request: Any) -> SandboxRunResult:
        baseline = Path(request.checkout)
        self.baselines.append(baseline)
        self.configs.append((baseline / ".git" / "config").read_text(encoding="utf-8"))
        return await super().run_red_green(request)


# ===========================================================================
# Database seeding / fetch helpers
# ===========================================================================
async def _seed_delivery(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    diff: str = FIX_DIFF,
    target_files: list[str] | None = None,
    root_cause: dict[str, Any] | None = None,
    title: str = "add() subtracts instead of adding",
    status: str = IncidentStatus.AWAITING_APPROVAL.value,
) -> tuple[UUID, UUID, UUID, UUID, str, str]:
    diff_sha = sha256_text(diff)
    test_sha = sha256_text(REGRESSION_TEST_CODE)
    async with session_factory() as session:
        org = Organization(name="Acme", plan="team", max_concurrent_sandboxes=2)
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
            title=title,
            status=status,
            confidence=0.91,
            llm_cost_usd=0.0123,
            root_cause_json=root_cause
            or {
                "summary": "add() subtracts instead of adding operands",
                "error_signature": "AssertionError: add(2, 3) != 5",
                "evidence_refs": ["app.py:2", "logs: assertion failed"],
            },
        )
        session.add(incident)
        await session.flush()
        patch = PatchAttempt(
            incident_id=incident.id,
            attempt_number=1,
            target_files=target_files if target_files is not None else ["app.py"],
            unified_diff=diff,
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


async def _fetch_incident(
    session_factory: async_sessionmaker[AsyncSession], incident_id: UUID
) -> Incident:
    async with session_factory() as session:
        return (
            await session.execute(select(Incident).where(Incident.id == incident_id))
        ).scalar_one()


async def _fetch_patch(
    session_factory: async_sessionmaker[AsyncSession], patch_id: UUID
) -> PatchAttempt:
    async with session_factory() as session:
        return (
            await session.execute(select(PatchAttempt).where(PatchAttempt.id == patch_id))
        ).scalar_one()


async def _fetch_approvals(
    session_factory: async_sessionmaker[AsyncSession], incident_id: UUID
) -> list[Approval]:
    async with session_factory() as session:
        return list(
            (await session.execute(select(Approval).where(Approval.incident_id == incident_id)))
            .scalars()
            .all()
        )


async def _fetch_memories(
    session_factory: async_sessionmaker[AsyncSession], repo_id: UUID
) -> list[RepoMemory]:
    async with session_factory() as session:
        return list(
            (await session.execute(select(RepoMemory).where(RepoMemory.repo_id == repo_id)))
            .scalars()
            .all()
        )


async def _fetch_timeline(
    session_factory: async_sessionmaker[AsyncSession], incident_id: UUID
) -> list[TimelineEvent]:
    async with session_factory() as session:
        return list(
            (
                await session.execute(
                    select(TimelineEvent).where(TimelineEvent.incident_id == incident_id)
                )
            )
            .scalars()
            .all()
        )


def _configure_local_bypass(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENTINELOS_ENV", "local")
    monkeypatch.setenv("SENTINELOS_AUTH_ENABLED", "false")
    monkeypatch.setenv("REDIS_URL", "")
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


def _apply_payload(
    patch_id: UUID,
    diff_sha: str,
    test_sha: str,
    *,
    approved: bool = True,
    approver: str = "approver@acme.test",
    reason: str | None = None,
) -> dict[str, Any]:
    return {
        "approved": approved,
        "approver": approver,
        "patch_attempt_id": str(patch_id),
        "diff_sha256": diff_sha,
        "test_sha256": test_sha,
        "reason": reason,
    }


# ===========================================================================
# Direct delivery success + approval-gated behavior
# ===========================================================================
async def test_approved_fix_applies_in_worktree_reverifies_pushes_branch_and_opens_pr(
    tmp_path: Path,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    repo = _make_local_repo(tmp_path)
    org_id, repo_id, incident_id, patch_id, diff_sha, test_sha = await _seed_delivery(
        session_factory
    )
    runner = FakeSandboxRunner()
    github = FakeGitHubClient()
    async with session_factory() as session:
        result = await deliver_patch(
            session,
            incident_id=incident_id,
            org_id=org_id,
            approved=True,
            approver="approver@acme.test",
            patch_attempt_id=patch_id,
            diff_sha256=diff_sha,
            test_sha256=test_sha,
            reason="Looks good",
            source_checkout=repo.checkout,
            sandbox_runner=runner,  # type: ignore[arg-type]
            github_client=github,  # type: ignore[arg-type]
            settings=get_settings(),
        )

    assert result.decision is ApprovalDecision.APPROVED
    assert result.status is IncidentStatus.PR_OPENED
    assert result.pr_url == "https://github.com/acme/payments/pull/17"
    assert result.branch is not None and result.branch.startswith("sentinelos/fix-")
    assert result.commit_sha is not None and len(result.commit_sha) in {40, 64}

    # Sandbox re-verification ran exactly once against the unpatched baseline.
    assert len(runner.requests) == 1
    sandbox_request = runner.requests[0]
    assert sandbox_request.checkout.resolve() == repo.checkout.resolve()
    assert sandbox_request.unified_diff == FIX_DIFF
    assert sandbox_request.diff_sha256 == diff_sha
    assert sandbox_request.test_sha256 == test_sha
    assert sandbox_request.regression_test_path == REGRESSION_TEST_PATH

    # PR was created from the pushed fix branch to main; never auto-merged.
    assert len(github.pr_calls) == 1
    pr_call = github.pr_calls[0]
    assert pr_call["repo_full_name"] == "acme/payments"
    assert pr_call["head_branch"] == result.branch
    assert pr_call["base_branch"] == "main"
    assert diff_sha in pr_call["body"]
    assert test_sha in pr_call["body"]
    assert "add() subtracts" in pr_call["body"]
    assert "Red-before: passed" in pr_call["body"]
    assert "Green-after: passed" in pr_call["body"]
    assert "never auto-merged" in pr_call["body"].lower()
    assert not hasattr(github, "merge_pull_request")

    # Source checkout is untouched (same branch, content, clean status, HEAD).
    assert (repo.checkout / "app.py").read_text(encoding="utf-8") == BASELINE_APP
    assert _git(repo.checkout, "rev-parse", "HEAD", env=repo.env).strip() == repo.initial_head
    assert _git(repo.checkout, "branch", "--show-current", env=repo.env).strip() == "main"
    assert _git(repo.checkout, "status", "--porcelain", env=repo.env).strip() == ""

    # Remote: fix branch pushed without force, main untouched, exact content.
    assert _git_branch_exists(repo.remote, result.branch, repo.env)
    assert (
        _git(repo.remote, "rev-parse", f"refs/heads/{result.branch}", env=repo.env).strip()
        == result.commit_sha
    )
    assert _git(repo.remote, "show", f"refs/heads/{result.branch}:app.py", env=repo.env) == (
        FIXED_APP
    )
    assert (
        _git(
            repo.remote, "show", f"refs/heads/{result.branch}:{REGRESSION_TEST_PATH}", env=repo.env
        )
        == REGRESSION_TEST_CODE
    )
    assert _git(repo.remote, "rev-parse", "refs/heads/main", env=repo.env).strip() == (
        repo.initial_head
    )
    assert _git(repo.remote, "show", "refs/heads/main:app.py", env=repo.env) == BASELINE_APP

    # Persisted DB state: approval row, incident status, timeline.
    approvals = await _fetch_approvals(session_factory, incident_id)
    assert len(approvals) == 1
    approval = approvals[0]
    assert approval.decision == ApprovalDecision.APPROVED.value
    assert approval.approved_by == "approver@acme.test"
    assert approval.patch_attempt_id == patch_id
    assert approval.diff_sha256 == diff_sha
    assert approval.test_sha256 == test_sha
    incident = await _fetch_incident(session_factory, incident_id)
    assert incident.status == IncidentStatus.PR_OPENED.value
    assert incident.pr_url == result.pr_url
    assert incident.error_message is None
    patch = await _fetch_patch(session_factory, patch_id)
    assert patch.red_before_pass is True and patch.green_after_pass is True
    events = await _fetch_timeline(session_factory, incident_id)
    assert any(e.event_type == "approval" and e.stage == "deliver" for e in events)
    assert any(e.event_type == "stage_start" and e.stage == "deliver" for e in events)
    # No rejection memory was written.
    assert await _fetch_memories(session_factory, repo_id) == []


async def test_apply_fix_route_success_scrubs_secrets_before_posting(
    tmp_path: Path,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _configure_local_bypass(monkeypatch)
    repo = _make_local_repo(tmp_path)
    _org_id, _repo_id, incident_id, patch_id, diff_sha, test_sha = await _seed_delivery(
        session_factory,
        root_cause={
            "summary": f"add() bug; leaked credential {SECRET_TOKEN} in stack trace",
            "error_signature": "AssertionError: add(2, 3) != 5",
            "evidence_refs": [f"logs: token={SECRET_TOKEN}", "app.py:2"],
        },
    )
    runner = FakeSandboxRunner(
        result=SandboxRunResult(
            red_before_pass=True,
            green_after_pass=True,
            existing_tests_pass=True,
            stdout="all green",
            stderr=f"warning: secret={SECRET_TOKEN}",
            duration_sec=0.8,
            provider=SandboxProvider.DOCKER,
        )
    )
    github = FakeGitHubClient()
    app = _build_test_app(session_factory)
    app.state.delivery_checkout = str(repo.checkout)
    app.state.sandbox_runner = runner
    app.state.github_client = github

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post(
            "/incident/apply-fix",
            json=_apply_payload(patch_id, diff_sha, test_sha),
        )

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["decision"] == "approved"
    assert body["status"] == "pr_opened"
    assert body["pr_url"] == "https://github.com/acme/payments/pull/17"
    assert body["branch"].startswith("sentinelos/fix-")
    assert body["commit_sha"]
    assert len(github.pr_calls) == 1
    pr_body = github.pr_calls[0]["body"]
    assert SECRET_TOKEN not in pr_body
    assert "[REDACTED" in pr_body
    assert diff_sha in pr_body and test_sha in pr_body
    assert "acme/payments" in body["pr_url"]
    incident = await _fetch_incident(session_factory, incident_id)
    assert incident.status == IncidentStatus.PR_OPENED.value
    assert _git_branch_exists(repo.remote, body["branch"], repo.env)
    assert _git(repo.checkout, "status", "--porcelain", env=repo.env).strip() == ""


async def test_rejection_records_immutable_approval_and_repo_memory_feedback(
    tmp_path: Path,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _configure_local_bypass(monkeypatch)
    repo = _make_local_repo(tmp_path)
    _org_id, repo_id, incident_id, patch_id, diff_sha, test_sha = await _seed_delivery(
        session_factory
    )
    runner = FakeSandboxRunner()
    github = FakeGitHubClient()
    app = _build_test_app(session_factory)
    app.state.delivery_checkout = str(repo.checkout)
    app.state.sandbox_runner = runner
    app.state.github_client = github
    reason = f"Too risky for auto-PR; token={SECRET_TOKEN}"

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post(
            "/incident/apply-fix",
            json=_apply_payload(patch_id, diff_sha, test_sha, approved=False, reason=reason),
        )

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["decision"] == "rejected"
    assert body["status"] == "triaged"
    assert body["pr_url"] is None
    assert github.pr_calls == []
    assert runner.requests == []
    assert _git(repo.checkout, "status", "--porcelain", env=repo.env).strip() == ""

    approvals = await _fetch_approvals(session_factory, incident_id)
    assert len(approvals) == 1
    approval = approvals[0]
    assert approval.decision == ApprovalDecision.REJECTED.value
    assert approval.approved_by == "approver@acme.test"
    assert approval.patch_attempt_id == patch_id
    assert approval.diff_sha256 == diff_sha
    assert approval.test_sha256 == test_sha
    assert approval.reason is not None
    assert SECRET_TOKEN not in approval.reason
    assert "[REDACTED" in approval.reason

    incident = await _fetch_incident(session_factory, incident_id)
    assert incident.status == IncidentStatus.TRIAGED.value
    patch = await _fetch_patch(session_factory, patch_id)
    assert patch.status == PatchStatus.REJECTED.value

    memories = await _fetch_memories(session_factory, repo_id)
    assert len(memories) == 1
    memory = memories[0]
    assert memory.outcome == MemoryOutcome.REJECTED.value
    assert memory.feedback_reason is not None
    assert "Too risky" in memory.feedback_reason
    assert SECRET_TOKEN not in memory.feedback_reason
    assert "[REDACTED" in memory.feedback_reason
    assert memory.error_signature == "AssertionError: add(2, 3) != 5"

    events = await _fetch_timeline(session_factory, incident_id)
    approval_events = [e for e in events if e.stage == "approval"]
    assert len(approval_events) == 1
    assert approval_events[0].event_type == "approval"
    assert approval_events[0].actor == "approver@acme.test"
    assert SECRET_TOKEN not in json.dumps(approval_events[0].payload_json)
    # Rejecting again is blocked because the incident no longer awaits approval.
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        second = await client.post(
            "/incident/apply-fix",
            json=_apply_payload(patch_id, diff_sha, test_sha, approved=False, reason="again"),
        )
    assert second.status_code == 409


async def test_apply_fix_rejects_hash_mismatch_and_tampered_stored_patch(
    tmp_path: Path,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _configure_local_bypass(monkeypatch)
    repo = _make_local_repo(tmp_path)
    org_id, _repo_id, incident_id, patch_id, diff_sha, test_sha = await _seed_delivery(
        session_factory
    )
    runner = FakeSandboxRunner()
    github = FakeGitHubClient()
    app = _build_test_app(session_factory)
    app.state.delivery_checkout = str(repo.checkout)
    app.state.sandbox_runner = runner
    app.state.github_client = github

    # 1) Request hash does not equal stored patch hash.
    wrong_diff_sha = "0" * 64
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        mismatch = await client.post(
            "/incident/apply-fix",
            json=_apply_payload(patch_id, wrong_diff_sha, test_sha),
        )
    assert mismatch.status_code == 409
    assert "hash" in mismatch.json()["detail"].lower()
    assert github.pr_calls == []
    assert runner.requests == []
    assert await _fetch_approvals(session_factory, incident_id) == []
    assert (await _fetch_incident(session_factory, incident_id)).status == (
        IncidentStatus.AWAITING_APPROVAL.value
    )
    assert _git(repo.checkout, "status", "--porcelain", env=repo.env).strip() == ""

    # 2) Stored patch bytes were tampered with while stored hashes stayed the same.
    async with session_factory() as session:
        patch = await session.get(PatchAttempt, patch_id)
        assert patch is not None
        patch.unified_diff = FIX_DIFF.replace("a + b", "a * b")
        await session.commit()
    async with session_factory() as session:
        with pytest.raises(DeliveryConflictError, match="content does not match"):
            await deliver_patch(
                session,
                incident_id=incident_id,
                org_id=org_id,
                approved=True,
                approver="approver@acme.test",
                patch_attempt_id=patch_id,
                diff_sha256=diff_sha,
                test_sha256=test_sha,
                source_checkout=repo.checkout,
                sandbox_runner=runner,  # type: ignore[arg-type]
                github_client=github,  # type: ignore[arg-type]
                settings=get_settings(),
            )
    assert github.pr_calls == []
    assert runner.requests == []


async def test_apply_fix_rejects_unexpected_changed_file_and_cleans_worktree(
    tmp_path: Path,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _configure_local_bypass(monkeypatch)
    repo = _make_local_repo(tmp_path)
    _org_id, _repo_id, incident_id, patch_id, diff_sha, test_sha = await _seed_delivery(
        session_factory,
        diff=EXTRA_FILE_DIFF,
        target_files=["app.py"],
    )
    runner = FakeSandboxRunner()
    github = FakeGitHubClient()
    app = _build_test_app(session_factory)
    app.state.delivery_checkout = str(repo.checkout)
    app.state.sandbox_runner = runner
    app.state.github_client = github

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post(
            "/incident/apply-fix",
            json=_apply_payload(patch_id, diff_sha, test_sha),
        )

    assert response.status_code == 409
    assert "unexpected" in response.json()["detail"].lower()
    assert github.pr_calls == []
    assert runner.requests == []
    incident = await _fetch_incident(session_factory, incident_id)
    assert incident.status == IncidentStatus.BLOCKED.value
    assert "unexpected" in (incident.error_message or "").lower()
    # Source checkout and remote were never mutated, and no worktree remains.
    assert (repo.checkout / "app.py").read_text(encoding="utf-8") == BASELINE_APP
    assert not (repo.checkout / "extra.py").exists()
    assert _git(repo.checkout, "status", "--porcelain", env=repo.env).strip() == ""
    worktrees = _git(repo.checkout, "worktree", "list", "--porcelain", env=repo.env)
    assert worktrees.count("worktree ") == 1
    assert not _git_branch_exists(repo.checkout, f"sentinelos/fix-{incident_id.hex[:12]}", repo.env)
    assert _git(repo.remote, "rev-parse", "refs/heads/main", env=repo.env).strip() == (
        repo.initial_head
    )
    assert not _git_branch_exists(repo.remote, f"sentinelos/fix-{incident_id.hex[:12]}", repo.env)


async def test_apply_fix_allows_identical_existing_regression_test_and_opens_pr(
    tmp_path: Path,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _configure_local_bypass(monkeypatch)
    repo = _make_local_repo(
        tmp_path,
        extra_files={REGRESSION_TEST_PATH: REGRESSION_TEST_CODE},
    )
    _org_id, _repo_id, incident_id, patch_id, diff_sha, test_sha = await _seed_delivery(
        session_factory
    )
    runner = FakeSandboxRunner()
    github = FakeGitHubClient()
    app = _build_test_app(session_factory)
    app.state.delivery_checkout = str(repo.checkout)
    app.state.sandbox_runner = runner
    app.state.github_client = github

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post(
            "/incident/apply-fix",
            json=_apply_payload(patch_id, diff_sha, test_sha),
        )

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["decision"] == "approved"
    assert body["status"] == "pr_opened"
    assert body["pr_url"] == "https://github.com/acme/payments/pull/17"
    assert len(github.pr_calls) == 1
    assert len(runner.requests) == 1

    branch = body["branch"]
    assert _git_branch_exists(repo.remote, branch, repo.env)
    assert _git(repo.remote, "show", f"refs/heads/{branch}:app.py", env=repo.env) == FIXED_APP
    assert (
        _git(
            repo.remote,
            "show",
            f"refs/heads/{branch}:{REGRESSION_TEST_PATH}",
            env=repo.env,
        )
        == REGRESSION_TEST_CODE
    )
    assert _git(
        repo.remote,
        "diff",
        "--name-only",
        "refs/heads/main",
        f"refs/heads/{branch}",
        env=repo.env,
    ).split() == ["app.py"]
    incident = await _fetch_incident(session_factory, incident_id)
    assert incident.status == IncidentStatus.PR_OPENED.value
    approvals = await _fetch_approvals(session_factory, incident_id)
    assert len(approvals) == 1 and approvals[0].decision == ApprovalDecision.APPROVED.value


async def test_apply_fix_missing_regression_test_fails_closed(
    tmp_path: Path,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _configure_local_bypass(monkeypatch)
    repo = _make_local_repo(tmp_path)
    _org_id, _repo_id, incident_id, patch_id, diff_sha, test_sha = await _seed_delivery(
        session_factory
    )

    def skip_write(root: Path, relative_path: str, code: str) -> str:
        del root, code
        return relative_path

    monkeypatch.setattr("app.services.worktree._write_regression_test", skip_write)
    runner = FakeSandboxRunner()
    github = FakeGitHubClient()
    app = _build_test_app(session_factory)
    app.state.delivery_checkout = str(repo.checkout)
    app.state.sandbox_runner = runner
    app.state.github_client = github

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post(
            "/incident/apply-fix",
            json=_apply_payload(patch_id, diff_sha, test_sha),
        )

    assert response.status_code == 409
    detail = response.json()["detail"]
    assert detail.startswith("BLOCKED")
    assert "missing" in detail.lower()
    assert github.pr_calls == []
    assert runner.requests == []
    incident = await _fetch_incident(session_factory, incident_id)
    assert incident.status == IncidentStatus.BLOCKED.value
    assert "missing" in (incident.error_message or "").lower()
    assert not _git_branch_exists(repo.remote, f"sentinelos/fix-{incident_id.hex[:12]}", repo.env)
    assert (repo.checkout / "app.py").read_text(encoding="utf-8") == BASELINE_APP
    assert not (repo.checkout / REGRESSION_TEST_PATH).exists()
    assert _git(repo.checkout, "status", "--porcelain", env=repo.env).strip() == ""


async def test_apply_fix_modified_regression_test_hash_mismatch_fails_closed(
    tmp_path: Path,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _configure_local_bypass(monkeypatch)
    repo = _make_local_repo(tmp_path)
    _org_id, _repo_id, incident_id, patch_id, diff_sha, test_sha = await _seed_delivery(
        session_factory
    )

    def tampered_write(root: Path, relative_path: str, code: str) -> str:
        target = Path(root).joinpath(*relative_path.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(code.encode("utf-8") + b"# not the approved bytes\n")
        return relative_path

    monkeypatch.setattr("app.services.worktree._write_regression_test", tampered_write)
    runner = FakeSandboxRunner()
    github = FakeGitHubClient()
    app = _build_test_app(session_factory)
    app.state.delivery_checkout = str(repo.checkout)
    app.state.sandbox_runner = runner
    app.state.github_client = github

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post(
            "/incident/apply-fix",
            json=_apply_payload(patch_id, diff_sha, test_sha),
        )

    assert response.status_code == 409
    detail = response.json()["detail"]
    assert detail.startswith("BLOCKED")
    assert "test_sha256" in detail
    assert github.pr_calls == []
    assert runner.requests == []
    incident = await _fetch_incident(session_factory, incident_id)
    assert incident.status == IncidentStatus.BLOCKED.value
    assert "test_sha256" in (incident.error_message or "")
    assert not _git_branch_exists(repo.remote, f"sentinelos/fix-{incident_id.hex[:12]}", repo.env)
    assert (repo.checkout / "app.py").read_text(encoding="utf-8") == BASELINE_APP
    assert not (repo.checkout / REGRESSION_TEST_PATH).exists()
    assert _git(repo.checkout, "status", "--porcelain", env=repo.env).strip() == ""


async def test_sandbox_reverification_failure_blocks_before_push_or_pr(
    tmp_path: Path,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    repo = _make_local_repo(tmp_path)
    org_id, _repo_id, incident_id, patch_id, diff_sha, test_sha = await _seed_delivery(
        session_factory
    )
    runner = FakeSandboxRunner(
        result=SandboxRunResult(
            red_before_pass=False,
            green_after_pass=True,
            existing_tests_pass=True,
            stdout="",
            stderr="regression test did not fail before patch",
            duration_sec=0.4,
            provider=SandboxProvider.DOCKER,
        )
    )
    github = FakeGitHubClient()
    async with session_factory() as session:
        with pytest.raises(DeliveryConflictError, match="re-verification failed"):
            await deliver_patch(
                session,
                incident_id=incident_id,
                org_id=org_id,
                approved=True,
                approver="approver@acme.test",
                patch_attempt_id=patch_id,
                diff_sha256=diff_sha,
                test_sha256=test_sha,
                source_checkout=repo.checkout,
                sandbox_runner=runner,  # type: ignore[arg-type]
                github_client=github,  # type: ignore[arg-type]
                settings=get_settings(),
            )
    assert len(runner.requests) == 1
    assert github.pr_calls == []
    incident = await _fetch_incident(session_factory, incident_id)
    assert incident.status == IncidentStatus.BLOCKED.value
    assert "re-verification failed" in (incident.error_message or "")
    assert await _fetch_approvals(session_factory, incident_id) == []
    assert not any(
        branch.startswith("sentinelos/fix-")
        for branch in _git(repo.remote, "branch", "--format=%(refname:short)", env=repo.env).split()
    )


# ===========================================================================
# On-demand ephemeral checkout for apply-fix (API and worker filesystems differ)
# ===========================================================================
async def test_apply_fix_without_local_checkout_clones_verifies_opens_pr_and_cleans_up(
    tmp_path: Path,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _configure_local_bypass(monkeypatch)
    repo = _make_local_repo(tmp_path)
    apply_tmp = tmp_path / "apply-tmp"
    apply_tmp.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(apply_tmp))
    _org_id, _repo_id, incident_id, patch_id, diff_sha, test_sha = await _seed_delivery(
        session_factory
    )
    token = "ghs_" + "E" * 36
    runner = RecordingSandboxRunner()
    github = FakeEphemeralGitHubClient(token=token, installation_id=4242)
    app = _build_test_app(session_factory)
    app.state.delivery_checkout = str(tmp_path / "missing-api-checkout")
    app.state.delivery_remote_url = repo.remote.as_uri()
    app.state.sandbox_runner = runner
    app.state.github_client = github

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post(
            "/incident/apply-fix",
            json=_apply_payload(patch_id, diff_sha, test_sha),
        )

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["decision"] == "approved"
    assert body["status"] == "pr_opened"
    assert body["pr_url"] == "https://github.com/acme/payments/pull/17"

    # Installation id was resolved on demand and reused for clone + PR.
    assert github.resolve_calls == ["acme/payments"]
    assert len(github.token_calls) == 1
    token_call = github.token_calls[0]
    assert token_call["repo_full_name"] == "acme/payments"
    assert token_call["installation_id"] == 4242
    assert token_call["permissions"] == {"contents": "read"}
    assert len(github.pr_calls) == 1
    assert github.pr_calls[0]["installation_id"] == 4242

    # The fresh ephemeral clone (not the source checkout) was the sandbox baseline.
    assert len(runner.baselines) == 1
    baseline = runner.baselines[0]
    assert baseline.name.startswith("sentinelos-apply-")
    assert baseline.parent == apply_tmp.resolve()
    assert baseline != repo.checkout.resolve()
    assert token not in runner.configs[0]
    assert token not in (repo.checkout / ".git" / "config").read_text(encoding="utf-8")
    # Both the ephemeral checkout and isolated worktree were removed in finally.
    assert not baseline.exists()
    assert list(apply_tmp.iterdir()) == []

    # The verified patch + regression test reached the remote fix branch only.
    assert _git_branch_exists(repo.remote, body["branch"], repo.env)
    assert _git(repo.remote, "show", f"refs/heads/{body['branch']}:app.py", env=repo.env) == (
        FIXED_APP
    )
    assert (
        _git(
            repo.remote,
            "show",
            f"refs/heads/{body['branch']}:{REGRESSION_TEST_PATH}",
            env=repo.env,
        )
        == REGRESSION_TEST_CODE
    )
    assert _git(repo.remote, "rev-parse", "refs/heads/main", env=repo.env).strip() == (
        repo.initial_head
    )
    assert (repo.checkout / "app.py").read_text(encoding="utf-8") == BASELINE_APP
    assert _git(repo.checkout, "status", "--porcelain", env=repo.env).strip() == ""
    incident = await _fetch_incident(session_factory, incident_id)
    assert incident.status == IncidentStatus.PR_OPENED.value
    approvals = await _fetch_approvals(session_factory, incident_id)
    assert len(approvals) == 1 and approvals[0].decision == ApprovalDecision.APPROVED.value


async def test_apply_fix_without_local_checkout_hash_mismatch_fails_closed_before_clone(
    tmp_path: Path,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _configure_local_bypass(monkeypatch)
    repo = _make_local_repo(tmp_path)
    apply_tmp = tmp_path / "apply-tmp"
    apply_tmp.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(apply_tmp))
    _org_id, _repo_id, incident_id, patch_id, _diff_sha, test_sha = await _seed_delivery(
        session_factory
    )
    runner = RecordingSandboxRunner()
    github = FakeEphemeralGitHubClient()
    app = _build_test_app(session_factory)
    app.state.delivery_checkout = str(tmp_path / "missing-api-checkout")
    app.state.delivery_remote_url = repo.remote.as_uri()
    app.state.sandbox_runner = runner
    app.state.github_client = github

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post(
            "/incident/apply-fix",
            json=_apply_payload(patch_id, "0" * 64, test_sha),
        )

    assert response.status_code == 409
    assert "hash" in response.json()["detail"].lower()
    # Hash verification happens before any credential lookup, clone, sandbox or PR.
    assert github.resolve_calls == []
    assert github.token_calls == []
    assert github.pr_calls == []
    assert runner.requests == []
    assert list(apply_tmp.iterdir()) == []
    incident = await _fetch_incident(session_factory, incident_id)
    assert incident.status == IncidentStatus.AWAITING_APPROVAL.value
    assert await _fetch_approvals(session_factory, incident_id) == []


async def test_apply_fix_ephemeral_clone_failure_never_leaks_token(
    tmp_path: Path,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    _configure_local_bypass(monkeypatch)
    apply_tmp = tmp_path / "apply-tmp"
    apply_tmp.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(apply_tmp))
    _org_id, _repo_id, incident_id, patch_id, diff_sha, test_sha = await _seed_delivery(
        session_factory
    )
    token = "ghs_" + "S" * 36
    captured: list[dict[str, Any]] = []

    def failing_run_git(
        args: Any,
        *,
        checkout_resolved: Any,
        cwd: Any = None,
        timeout: Any = None,
        secrets: Any = (),
        extra_env: Any = None,
    ) -> Any:
        del checkout_resolved, cwd, timeout, secrets
        captured.append({"args": list(args), "extra_env": dict(extra_env or {})})
        header = (extra_env or {}).get("GIT_CONFIG_VALUE_0", "")
        raise GitCommandError(
            "git " + " ".join(str(arg) for arg in args),
            128,
            stderr=(
                "fatal: unable to access "
                f"'https://x-access-token:{token}@github.com/acme/payments.git/': {header}"
            ),
        )

    monkeypatch.setattr("app.services.repository._run_git", failing_run_git)
    runner = RecordingSandboxRunner()
    github = FakeEphemeralGitHubClient(token=token, installation_id=4242)
    app = _build_test_app(session_factory)
    app.state.delivery_checkout = str(tmp_path / "missing-api-checkout")
    app.state.sandbox_runner = runner
    app.state.github_client = github

    transport = httpx.ASGITransport(app=app)
    with caplog.at_level(logging.DEBUG):
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            response = await client.post(
                "/incident/apply-fix",
                json=_apply_payload(patch_id, diff_sha, test_sha),
            )

    assert response.status_code == 503
    detail = response.json()["detail"]
    assert detail.startswith("UNAVAILABLE")
    assert "ephemeral repository checkout failed" in detail
    assert "[REDACTED" in detail
    assert len(captured) == 1
    header = captured[0]["extra_env"]["GIT_CONFIG_VALUE_0"]
    encoded = header.removeprefix("Authorization: Basic ")
    assert all(token not in str(arg) for arg in captured[0]["args"])
    assert "https://github.com/acme/payments.git" in captured[0]["args"]
    assert token not in response.text
    assert header not in response.text
    assert encoded not in response.text
    assert token not in caplog.text
    assert header not in caplog.text
    assert encoded not in caplog.text
    assert token not in detail
    # Failed clone cleanup + fail-closed incident state: no PR or sandbox run.
    assert list(apply_tmp.iterdir()) == []
    assert github.pr_calls == []
    assert runner.requests == []
    incident = await _fetch_incident(session_factory, incident_id)
    assert incident.status == IncidentStatus.AWAITING_APPROVAL.value
    assert token not in (incident.error_message or "")
    events = await _fetch_timeline(session_factory, incident_id)
    assert token not in json.dumps([event.payload_json for event in events])
    assert await _fetch_approvals(session_factory, incident_id) == []


async def test_apply_fix_ephemeral_clone_missing_credentials_fails_closed(
    tmp_path: Path,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _configure_local_bypass(monkeypatch)
    apply_tmp = tmp_path / "apply-tmp"
    apply_tmp.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(apply_tmp))
    _org_id, _repo_id, incident_id, patch_id, diff_sha, test_sha = await _seed_delivery(
        session_factory
    )
    runner = RecordingSandboxRunner()
    github = FakeEphemeralGitHubClient(
        token_error=GitHubUnavailableError(
            "GitHub App is UNAVAILABLE: configure GITHUB_APP_ID/GITHUB_APP_PRIVATE_KEY"
        )
    )
    app = _build_test_app(session_factory)
    app.state.delivery_checkout = str(tmp_path / "missing-api-checkout")
    app.state.sandbox_runner = runner
    app.state.github_client = github

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post(
            "/incident/apply-fix",
            json=_apply_payload(patch_id, diff_sha, test_sha),
        )

    assert response.status_code == 503
    detail = response.json()["detail"]
    assert detail.startswith("UNAVAILABLE")
    assert "credentials unavailable" in detail
    assert github.pr_calls == []
    assert runner.requests == []
    assert list(apply_tmp.iterdir()) == []
    incident = await _fetch_incident(session_factory, incident_id)
    assert incident.status == IncidentStatus.AWAITING_APPROVAL.value
    assert await _fetch_approvals(session_factory, incident_id) == []


async def test_ephemeral_apply_checkout_cleans_up_on_body_exception_and_base_commit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = _make_local_repo(tmp_path)
    apply_tmp = tmp_path / "apply-tmp"
    apply_tmp.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(apply_tmp))
    token = "ghs_" + "C" * 36

    # Advance the remote main branch so the incident base commit is not HEAD.
    advanced = tmp_path / "advanced"
    subprocess.run(  # noqa: S603, ASYNC221
        ["git", "clone", str(repo.remote), str(advanced)],  # noqa: S607
        cwd=str(tmp_path),
        env=repo.env,
        check=True,
        capture_output=True,
        text=True,
    )
    (advanced / "CHANGELOG.md").write_text("later commit\n", encoding="utf-8", newline="\n")
    _git(advanced, "add", "CHANGELOG.md", env=repo.env)
    _git(advanced, "commit", "-m", "advance main", env=repo.env)
    _git(advanced, "push", "origin", "main", env=repo.env)

    observed: list[Path] = []
    with pytest.raises(RuntimeError, match="boom"):
        async with ephemeral_apply_checkout(
            repo.remote.as_uri(),
            token=token,
            ref="main",
            commit=repo.initial_head,
        ) as checkout:
            observed.append(checkout)
            assert checkout.exists()
            assert _git(checkout, "rev-parse", "HEAD", env=repo.env).strip() == (repo.initial_head)
            assert not (checkout / "CHANGELOG.md").exists()
            assert token not in _git(checkout, "remote", "-v", env=repo.env)
            assert token not in _git(checkout, "config", "--list", env=repo.env)
            raise RuntimeError("boom")

    assert len(observed) == 1
    assert not observed[0].exists()
    assert list(apply_tmp.iterdir()) == []


# ===========================================================================
# Worktree engine: pre-check, cleanup and branch deletion
# ===========================================================================
async def test_git_apply_check_failure_leaves_no_partial_patch_and_cleans_up(
    tmp_path: Path,
) -> None:
    repo = _make_local_repo(tmp_path)
    wt_root = tmp_path / "wt-base"

    with pytest.raises(WorktreeApplyError):
        async with isolated_worktree(
            repo.checkout,
            short_id="applyfail",
            base_tmp_dir=wt_root,
        ) as worktree:
            clean_path = worktree.path
            with pytest.raises(WorktreeApplyError):
                await worktree.apply_patch(
                    unified_diff=PARTIAL_INVALID_DIFF,
                    regression_test_path=REGRESSION_TEST_PATH,
                    regression_test_code=REGRESSION_TEST_CODE,
                    target_files=["app.py"],
                )
            # `git apply --check` failed before any hunk was applied, even the valid first file.
            assert (clean_path / "app.py").read_text(encoding="utf-8") == BASELINE_APP
            assert not (clean_path / REGRESSION_TEST_PATH).exists()
            raise WorktreeApplyError("propagate to trigger cleanup")

    assert (repo.checkout / "app.py").read_text(encoding="utf-8") == BASELINE_APP
    assert _git(repo.checkout, "status", "--porcelain", env=repo.env).strip() == ""
    assert wt_root.exists() and list(wt_root.iterdir()) == []
    assert not _git_branch_exists(repo.checkout, "sentinelos/fix-applyfail", repo.env)
    assert (
        _git(repo.checkout, "worktree", "list", "--porcelain", env=repo.env).count("worktree ") == 1
    )


async def test_worktree_cleans_up_unconditionally_when_body_raises(tmp_path: Path) -> None:
    repo = _make_local_repo(tmp_path)
    wt_root = tmp_path / "wt-base"
    observed: list[Path] = []

    with pytest.raises(RuntimeError, match="boom"):
        async with isolated_worktree(
            repo.checkout,
            short_id="boom",
            base_tmp_dir=wt_root,
        ) as worktree:
            observed.append(worktree.path)
            assert (worktree.path / "app.py").exists()
            assert _git(worktree.path, "branch", "--show-current", env=repo.env).strip() == (
                "sentinelos/fix-boom"
            )
            raise RuntimeError("boom")

    assert observed and not observed[0].exists()
    assert list(wt_root.iterdir()) == []
    assert not _git_branch_exists(repo.checkout, "sentinelos/fix-boom", repo.env)
    assert _git(repo.checkout, "branch", "--show-current", env=repo.env).strip() == "main"
    assert _git(repo.checkout, "status", "--porcelain", env=repo.env).strip() == ""
    assert (
        _git(repo.checkout, "worktree", "list", "--porcelain", env=repo.env).count("worktree ") == 1
    )


async def test_worktree_push_uses_ephemeral_per_command_auth_only(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = _make_local_repo(tmp_path)
    token = "ghs_" + "T" * 36
    captured: list[dict[str, Any]] = []

    def fake_run_git_sync(
        args: Any,
        *,
        cwd: Any,
        safe_dirs: Any,
        timeout: Any,
        secrets: Any = (),
        error_cls: Any = None,
        extra_env: Any = None,
    ) -> str:
        captured.append(
            {
                "args": list(args),
                "cwd": cwd,
                "safe_dirs": safe_dirs,
                "timeout": timeout,
                "secrets": tuple(secrets),
                "error_cls": error_cls,
                "extra_env": dict(extra_env) if extra_env else None,
            }
        )
        return ""

    remote_url = "https://github.com/acme/payments.git"
    async with isolated_worktree(
        repo.checkout,
        short_id="auth12345678",
        base_ref="main",
        base_tmp_dir=tmp_path / "wt-auth",
    ) as worktree:
        with monkeypatch.context() as patched:
            patched.setattr("app.services.worktree._run_git_sync", fake_run_git_sync)
            await worktree.push(
                remote_url=remote_url,
                secrets=(token,),
                auth_token=token,
            )
            # Embedded credentials in remote URLs are rejected before invoking Git.
            with pytest.raises(WorktreePushError, match="embedded credentials"):
                await worktree.push(
                    remote_url=f"https://x-access-token:{token}@github.com/acme/payments.git",
                    auth_token=token,
                )

    assert len(captured) == 1
    call = captured[0]
    assert call["args"][0] == "push"
    assert call["args"][1] == remote_url
    assert all(token not in arg for arg in call["args"])
    assert token in call["secrets"]
    extra_env = call["extra_env"]
    assert extra_env is not None
    assert extra_env["GIT_CONFIG_COUNT"] == "1"
    assert extra_env["GIT_CONFIG_KEY_0"] == "http.https://github.com/.extraheader"
    encoded = extra_env["GIT_CONFIG_VALUE_0"].removeprefix("Authorization: Basic ")
    assert base64.b64decode(encoded).decode() == f"x-access-token:{token}"
    # The checkout's persisted remote config never contains the token.
    remotes = _git(repo.checkout, "remote", "-v", env=repo.env)
    assert token not in remotes
    config_text = _git(repo.checkout, "config", "--list", env=repo.env)
    assert token not in config_text
    assert extra_env["GIT_CONFIG_VALUE_0"] not in config_text


# ===========================================================================
# GitHub App auth, fallback policy, scrubbing, triage and feedback sync
# ===========================================================================
async def test_github_token_fallback_is_blocked_in_prod() -> None:
    prod_settings = get_settings().model_copy(
        update={
            "sentinelos_env": "prod",
            "sentinelos_auth_enabled": True,
            "github_app_id": "",
            "github_app_private_key": SecretStr(""),
            "github_token": SecretStr("ghp_local_only_" + "Z" * 24),
        }
    )
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(500, text="must not be called")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        client = GitHubAppClient(settings=prod_settings, http_client=http)
        with pytest.raises(GitHubUnavailableError, match="UNAVAILABLE"):
            await client.create_pull_request(
                repo_full_name="acme/payments",
                head_branch="sentinelos/fix-abc123",
                base_branch="main",
                title="fix: add",
                body="body",
                installation_id=123,
            )
    assert seen == []
    # Local fallback is permitted when SENTINELOS_ENV=local.
    local_settings = prod_settings.model_copy(update={"sentinelos_env": "local"})
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        local_client = GitHubAppClient(settings=local_settings, http_client=http)
        assert (
            await local_client.get_installation_token(repo_full_name="acme/payments")
            == prod_settings.github_token.get_secret_value()
        )
    assert seen == []


async def test_github_app_jwt_exchanges_installation_token_and_opens_scrubbed_pr() -> None:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    public_key = private_key.public_key()
    settings = get_settings().model_copy(
        update={
            "sentinelos_env": "local",
            "github_app_id": "12345",
            "github_app_private_key": SecretStr(pem.replace("\n", "\\n")),
            "github_token": SecretStr(""),
        }
    )
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.path == "/app/installations/77/access_tokens":
            auth = request.headers["authorization"]
            assert auth.startswith("Bearer ")
            decoded = jwt.decode(
                auth.removeprefix("Bearer "),
                public_key,
                algorithms=["RS256"],
                options={"verify_aud": False},
            )
            assert decoded["iss"] == "12345"
            assert decoded["exp"] > decoded["iat"]
            body = json.loads(request.content)
            assert body["permissions"] == {"contents": "write", "pull_requests": "write"}
            assert body["repositories"] == ["payments"]
            return httpx.Response(
                201,
                json={
                    "token": "ghs_installation",
                    "access_token": "ghs_installation",
                    "expires_at": "2099-01-01T00:00:00Z",
                },
            )
        if request.url.path == "/repos/acme/payments/pulls":
            assert request.headers["authorization"] == "Bearer ghs_installation"
            body = json.loads(request.content)
            assert body["head"] == "sentinelos/fix-abc123"
            assert body["base"] == "main"
            assert body["draft"] is False
            assert SECRET_TOKEN not in body["body"]
            if body["body"] != "second body":
                assert "[REDACTED" in body["body"]
            return httpx.Response(
                201,
                json={
                    "html_url": "https://github.com/acme/payments/pull/42",
                    "number": 42,
                    "url": "https://api.github.com/repos/acme/payments/pulls/42",
                    "state": "open",
                },
            )
        return httpx.Response(404, text="unexpected path")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        client = GitHubAppClient(settings=settings, http_client=http)
        result = await client.create_pull_request(
            repo_full_name="acme/payments",
            head_branch="sentinelos/fix-abc123",
            base_branch="main",
            title=f"fix: bug with {SECRET_TOKEN}",
            body=(f"Root cause summary\nToken: {SECRET_TOKEN}\ndiff_sha256: " + "a" * 64 + "\n"),
            installation_id=77,
        )
        # Second call reuses the cached installation token.
        result_two = await client.create_pull_request(
            repo_full_name="acme/payments",
            head_branch="sentinelos/fix-abc123",
            base_branch="main",
            title="fix: second",
            body="second body",
            installation_id=77,
        )

    assert result.html_url == "https://github.com/acme/payments/pull/42"
    assert result.number == 42
    assert result_two.number == 42
    assert [r.url.path for r in seen].count("/app/installations/77/access_tokens") == 1
    assert [r.url.path for r in seen].count("/repos/acme/payments/pulls") == 2
    assert SECRET_TOKEN not in json.loads(seen[1].content)["body"]
    assert SECRET_TOKEN not in json.loads(seen[1].content)["title"]
    assert "[REDACTED" in json.loads(seen[1].content)["title"]

    # Pure JWT builder rejects incomplete credentials cleanly.
    with pytest.raises(GitHubUnavailableError):
        build_github_app_jwt("12345", "")


def test_pr_and_triage_markdown_scrub_secrets_before_posting() -> None:
    body = build_pr_body(
        incident_title=f"Payment charge leak {SECRET_TOKEN}",
        root_cause=f"Root cause contains {SECRET_TOKEN} and user@example.com",
        error_signature="AssertionError: add(2, 3) != 5",
        evidence_refs=[f"logs: Authorization: Bearer {SECRET_TOKEN}"],
        target_files=["app.py"],
        regression_test_path=REGRESSION_TEST_PATH,
        red_before_pass=True,
        green_after_pass=True,
        existing_tests_pass=True,
        sandbox_provider="docker",
        sandbox_duration_sec=1.25,
        cost_usd=0.0123,
        diff_sha256="b" * 64,
        test_sha256="c" * 64,
        stderr_excerpt=f"stderr {SECRET_TOKEN}",
    )
    assert SECRET_TOKEN not in body
    assert "user@example.com" not in body
    assert "[REDACTED" in body
    assert "b" * 64 in body and "c" * 64 in body
    assert "Root cause" in body

    comment = build_triage_comment(
        incident_title="add() subtracts",
        root_cause=f"Diagnosis includes {SECRET_TOKEN}",
        reason="validation failed with 500",
        confidence=0.22,
        evidence_refs=["logs: trace"],
        failed_checks=["green-after failed"],
        stderr_excerpt=f"trace {SECRET_TOKEN}",
    )
    assert SECRET_TOKEN not in comment
    assert "[REDACTED" in comment
    assert "validation failed" in comment
    assert "No pull request was opened" in comment


async def test_triage_comment_posts_only_when_validation_fails_or_confidence_low() -> None:
    settings = get_settings().model_copy(
        update={
            "sentinelos_env": "local",
            "github_token": SecretStr("ghp_local_fallback"),
        }
    )
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        assert request.headers["authorization"] == "Bearer ghp_local_fallback"
        body = json.loads(request.content)
        assert SECRET_TOKEN not in body["body"]
        if "Sandbox validation failed" in body["body"]:
            assert "[REDACTED" in body["body"]
        return httpx.Response(201, json={"id": 55, "html_url": "https://github.com/c/55"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        client = GitHubAppClient(settings=settings, http_client=http)
        result = await post_triage_if_needed(
            client,
            repo_full_name="acme/payments",
            issue_number=9,
            incident_title="add() subtracts",
            validation_passed=False,
            confidence=0.9,
            reason="Sandbox validation failed",
            root_cause=f"See {SECRET_TOKEN}",
            failed_checks=["green-after failed"],
        )
        skipped_high_confidence = await post_triage_if_needed(
            client,
            repo_full_name="acme/payments",
            issue_number=9,
            incident_title="add() subtracts",
            validation_passed=True,
            confidence=0.95,
        )
        low_confidence = await post_triage_if_needed(
            client,
            repo_full_name="acme/payments",
            issue_number=9,
            incident_title="add() subtracts",
            validation_passed=True,
            confidence=0.2,
            confidence_threshold=0.5,
        )

    assert result is not None and result.id == 55
    assert skipped_high_confidence is None
    assert low_confidence is not None and low_confidence.id == 55
    assert len(seen) == 2
    assert seen[0].url.path == "/repos/acme/payments/issues/9/comments"
    assert "confidence below threshold" in json.loads(seen[1].content)["body"].lower()


async def test_pull_request_feedback_syncs_merge_close_and_review_rejection_to_memory(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    async with session_factory() as session:
        org = Organization(name="Acme", plan="team")
        session.add(org)
        await session.flush()
        repo = Repository(org_id=org.id, full_name="acme/payments", default_branch="main")
        session.add(repo)
        await session.commit()
        repo_id = repo.id

    async with session_factory() as session:
        merged = await sync_pull_request_feedback(
            session,
            repo_id=repo_id,
            error_signature="AssertionError: add(2, 3) != 5",
            root_cause_summary="add() subtracts",
            patch_summary="return a + b",
            merged=True,
            state="closed",
        )
        closed = await sync_pull_request_feedback(
            session,
            repo_id=repo_id,
            error_signature="AssertionError: other",
            root_cause_summary="Other bug",
            state="closed",
            action="closed",
            reason="Superseded by another fix",
        )
        rejected = await sync_pull_request_feedback(
            session,
            repo_id=repo_id,
            error_signature="AssertionError: review",
            root_cause_summary="Review rejected bug",
            action="review",
            review_state="changes_requested",
            reason=f"Needs tests; token={SECRET_TOKEN}",
        )
        await session.commit()
        ids = (merged.id, closed.id, rejected.id)

    async with session_factory() as session:
        rows = {
            row.id: row
            for row in (
                await session.execute(select(RepoMemory).where(RepoMemory.repo_id == repo_id))
            )
            .scalars()
            .all()
        }
    assert rows[ids[0]].outcome == MemoryOutcome.MERGED.value
    assert rows[ids[1]].outcome == MemoryOutcome.CLOSED.value
    assert rows[ids[1]].feedback_reason == "Superseded by another fix"
    assert rows[ids[2]].outcome == MemoryOutcome.REJECTED.value
    assert rows[ids[2]].feedback_reason is not None
    assert "Needs tests" in rows[ids[2]].feedback_reason
    assert SECRET_TOKEN not in rows[ids[2]].feedback_reason
    assert "[REDACTED" in rows[ids[2]].feedback_reason


def test_apply_fix_request_schema_requires_explicit_approval_and_hashes() -> None:
    with pytest.raises(ValueError):
        ApplyFixRequest(
            approved=True,
            approver="   ",
            patch_attempt_id="00000000-0000-0000-0000-000000000001",
            diff_sha256="not-a-sha",
            test_sha256="0" * 64,
        )
