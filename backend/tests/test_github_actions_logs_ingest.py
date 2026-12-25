"""GitHub Actions failed-job log retrieval during pipeline ``ingest``.

Coverage:

* GitHub App token exchange with ``actions: read`` + failed job selection.
* Redirect to a signed log URL never forwards the GitHub Authorization header.
* Log tail is bounded and secrets/PII are scrubbed before persistence/evidence.
* Ingest attaches the scrubbed failed-job traceback to diagnosis/patch evidence.
* 403/404/timeout failures degrade to a scrubbed warning plus existing payload.
"""

from __future__ import annotations

import json
import logging
from typing import Any
from uuid import UUID

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.models import (
    Incident,
    IncidentStatus,
    Organization,
    Repository,
    TimelineEvent,
)
from app.pipeline import orchestrator
from app.pipeline.orchestrator import run_incident
from app.schemas import RootCauseHypothesis
from app.services.github_app import GitHubAppClient, GitHubUnavailableError
from app.services.llm_router import LLMResult
from app.settings import get_settings

FAKE_SECRET = "ghp_" + "Q" * 36
INSTALL_TOKEN = "ghs_" + "T" * 36
FAKE_EMAIL = "oncall@example.com"
LOG_TEXT = (
    "cache restored\n"
    + ("x" * 2000)
    + "\n"
    + "E   AssertionError: total() returned float instead of Decimal\n"
    + "FAILED tests/test_pricing.py::test_total - AssertionError\n"
    + f"debug token={FAKE_SECRET} email={FAKE_EMAIL}\n"
)
SIGNED_LOG_URL = "https://pipelines.actions.githubusercontent.com/signed/job-9001?token=abc"


def _hypothesis(*, confidence: float = 0.9) -> RootCauseHypothesis:
    return RootCauseHypothesis(
        summary="total() returns float instead of Decimal",
        error_signature="AssertionError: total() returned float instead of Decimal",
        target_files=["app/pricing.py"],
        fix_plan=["Use Decimal arithmetic in total()"],
        confidence=confidence,
        evidence_refs=["logs_excerpt", "tests/test_pricing.py"],
    )


class _FakeRouter:
    def __init__(self, responses: list[Any]) -> None:
        self._responses = list(responses)
        self.prompts: list[str] = []

    async def complete_json(
        self,
        task: str,
        system_prompt: str,
        user_prompt: str,
        response_model: Any,
        org: Organization,
        incident_id: UUID | None = None,
    ) -> LLMResult[Any]:
        del system_prompt, response_model, org, incident_id
        self.prompts.append(user_prompt)
        item = self._responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return LLMResult(
            data=item,
            task=task,
            provider="fake",
            model="fake/model",
            prompt_tokens=10,
            completion_tokens=5,
            cost_usd=0.01,
            latency_ms=2,
            attempts=1,
            schema_attempts=1,
            repaired=False,
            used_fallback=False,
        )


def _app_settings() -> Any:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    return get_settings().model_copy(
        update={
            "sentinelos_env": "local",
            "github_app_id": "12345",
            "github_app_private_key": SecretStr(pem.replace("\n", "\\n")),
            "github_token": SecretStr(""),
        }
    )


async def _seed_actions_incident(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    repository_installation_id: int | None = 77,
    payload_installation_id: int | None = 77,
) -> tuple[UUID, UUID]:
    async with session_factory() as session:
        org = Organization(name="Acme", plan="team")
        session.add(org)
        await session.flush()
        repo = Repository(
            org_id=org.id,
            full_name="acme/payments",
            default_branch="main",
            language="python",
            test_command="pytest -q",
            github_installation_id=repository_installation_id,
        )
        session.add(repo)
        await session.flush()
        raw_payload: dict[str, Any] = {
            "error_message": (
                "GitHub Actions workflow 'CI' concluded failure on branch 'main' (run 4242)"
            ),
            "webhook": {
                "provider": "github",
                "event": "workflow_run",
                "run_id": "4242",
            },
            "workflow_run": {"id": 4242, "conclusion": "failure"},
            "repository": {"full_name": "acme/payments"},
        }
        if payload_installation_id is not None:
            raw_payload["installation"] = {"id": payload_installation_id}
        incident = Incident(
            org_id=org.id,
            repo_id=repo.id,
            source="github_actions",
            external_id="4242",
            title="CI failure: CI on main",
            status=IncidentStatus.QUEUED.value,
            raw_payload_scrubbed=raw_payload,
        )
        session.add(incident)
        await session.commit()
        return org.id, incident.id


async def _fetch_incident(
    session_factory: async_sessionmaker[AsyncSession], incident_id: UUID
) -> Incident:
    async with session_factory() as session:
        return (
            await session.execute(select(Incident).where(Incident.id == incident_id))
        ).scalar_one()


async def _fetch_timeline(
    session_factory: async_sessionmaker[AsyncSession], incident_id: UUID
) -> list[TimelineEvent]:
    async with session_factory() as session:
        rows = (
            (
                await session.execute(
                    select(TimelineEvent)
                    .where(TimelineEvent.incident_id == incident_id)
                    .order_by(TimelineEvent.created_at.asc(), TimelineEvent.id.asc())
                )
            )
            .scalars()
            .all()
        )
        return list(rows)


def _github_logs_handler(
    seen: list[httpx.Request],
    *,
    fail_mode: str | None = None,
) -> Any:
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        path = request.url.path
        if path == "/repos/acme/payments/installation":
            auth = request.headers["authorization"]
            assert auth.startswith("Bearer ")
            app_jwt = auth.removeprefix("Bearer ")
            assert app_jwt != INSTALL_TOKEN
            assert app_jwt.count(".") == 2
            if fail_mode == "installation_404":
                return httpx.Response(404, text="installation not found")
            return httpx.Response(200, json={"id": 77})
        if path.endswith("/access_tokens"):
            assert request.headers["authorization"].startswith("Bearer ")
            body = json.loads(request.content)
            assert body["permissions"] == {"actions": "read"}
            assert body["repositories"] == ["payments"]
            return httpx.Response(
                201,
                json={
                    "token": INSTALL_TOKEN,
                    "expires_at": "2099-01-01T00:00:00Z",
                },
            )
        if path == "/repos/acme/payments/actions/runs/4242/jobs":
            assert request.headers["authorization"] == f"Bearer {INSTALL_TOKEN}"
            if fail_mode == "jobs_404":
                return httpx.Response(404, text="not found")
            if fail_mode == "jobs_403":
                return httpx.Response(403, text="forbidden")
            if fail_mode == "jobs_timeout":
                raise httpx.ReadTimeout("timed out", request=request)
            if fail_mode == "no_failed_jobs":
                jobs = [
                    {"id": 9002, "conclusion": "success"},
                    {"id": 9004, "conclusion": "cancelled"},
                ]
                return httpx.Response(200, json={"jobs": jobs})
            jobs = [
                {"id": 9001, "conclusion": "failure"},
                {"id": 9002, "conclusion": "success"},
                {"id": 9003, "conclusion": "failure"},
                {"id": 9004, "conclusion": "cancelled"},
                {"id": 9005, "conclusion": "failure"},
                {"id": 9006, "conclusion": "failure"},
            ]
            return httpx.Response(200, json={"jobs": jobs})
        if path == "/repos/acme/payments/actions/jobs/9001/logs":
            assert request.headers["authorization"] == f"Bearer {INSTALL_TOKEN}"
            if fail_mode == "log_404":
                return httpx.Response(404, text="log expired")
            return httpx.Response(302, headers={"Location": SIGNED_LOG_URL})
        if path == "/signed/job-9001":
            assert "authorization" not in request.headers
            assert "x-github-api-version" not in request.headers
            assert request.url.host == "pipelines.actions.githubusercontent.com"
            return httpx.Response(200, text=LOG_TEXT)
        if path.startswith("/repos/acme/payments/actions/jobs/"):
            assert request.headers["authorization"] == f"Bearer {INSTALL_TOKEN}"
            if path.endswith("/9003/logs") or path.endswith("/9005/logs"):
                return httpx.Response(302, headers={"Location": SIGNED_LOG_URL})
        return httpx.Response(500, text="unexpected request")

    return handler


async def test_fetch_failed_workflow_run_logs_scrubs_tail_and_never_leaks_auth_on_redirect() -> (
    None
):
    seen: list[httpx.Request] = []
    settings = _app_settings()
    async with httpx.AsyncClient(transport=httpx.MockTransport(_github_logs_handler(seen))) as http:
        client = GitHubAppClient(settings=settings, http_client=http)
        logs = await client.fetch_failed_workflow_run_logs(
            repo_full_name="acme/payments",
            run_id=4242,
            installation_id=77,
            max_log_chars=450,
        )

    assert "AssertionError: total() returned float instead of Decimal" in logs
    assert "FAILED tests/test_pricing.py::test_total" in logs
    assert FAKE_SECRET not in logs
    assert FAKE_EMAIL not in logs
    assert "[REDACTED" in logs
    # Each failed job's log is tailed to max_log_chars; the far-away cache
    # prefix is dropped.
    assert len(logs) <= 450 * 3 + 4
    assert "cache restored" not in logs

    # Token exchange once, jobs listing once, and only the first 3 failed jobs
    # (9001, 9003, 9005) had logs requested; success/cancelled/fourth failure skipped.
    paths = [request.url.path for request in seen]
    assert paths.count("/app/installations/77/access_tokens") == 1
    assert paths.count("/repos/acme/payments/actions/runs/4242/jobs") == 1
    assert "/repos/acme/payments/actions/jobs/9002/logs" not in paths
    assert "/repos/acme/payments/actions/jobs/9004/logs" not in paths
    assert "/repos/acme/payments/actions/jobs/9006/logs" not in paths
    assert paths.count("/signed/job-9001") == 3
    # The third-party signed-log request was made without Authorization.
    for request in seen:
        if request.url.host == "pipelines.actions.githubusercontent.com":
            assert "authorization" not in request.headers


@pytest.mark.parametrize(
    "fail_mode",
    ["jobs_404", "jobs_403", "jobs_timeout", "log_404", "no_failed_jobs"],
)
async def test_fetch_failed_workflow_run_logs_raises_clean_unavailable_on_failures(
    fail_mode: str,
) -> None:
    seen: list[httpx.Request] = []
    settings = _app_settings()
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(_github_logs_handler(seen, fail_mode=fail_mode))
    ) as http:
        client = GitHubAppClient(settings=settings, http_client=http)
        with pytest.raises(GitHubUnavailableError):
            await client.fetch_failed_workflow_run_logs(
                repo_full_name="acme/payments",
                run_id=4242,
                installation_id=77,
            )


async def test_github_log_target_parses_numeric_external_id_and_missing_installation() -> None:
    incident = Incident(
        org_id=UUID(int=1),
        source="github_actions",
        external_id="51696936163",
        title="CI failure",
        raw_payload_scrubbed={"repository": {"full_name": "Altamashazam7/sentinelos-canary"}},
    )
    repository = Repository(
        org_id=UUID(int=1),
        full_name="Altamashazam7/sentinelos-canary",
        github_installation_id=None,
    )

    target, error = orchestrator._github_log_target(incident, repository)

    assert error is None
    assert target == ("Altamashazam7/sentinelos-canary", 51696936163, None)


async def test_fetch_failed_workflow_run_logs_resolves_installation_id_from_repo() -> None:
    seen: list[httpx.Request] = []
    settings = _app_settings()
    async with httpx.AsyncClient(transport=httpx.MockTransport(_github_logs_handler(seen))) as http:
        client = GitHubAppClient(settings=settings, http_client=http)
        logs = await client.fetch_failed_workflow_run_logs(
            repo_full_name="acme/payments",
            run_id=4242,
            installation_id=None,
            max_log_chars=450,
        )

    assert "AssertionError: total() returned float instead of Decimal" in logs
    paths = [request.url.path for request in seen]
    assert paths.count("/repos/acme/payments/installation") == 1
    assert paths.count("/app/installations/77/access_tokens") == 1
    assert paths.count("/repos/acme/payments/actions/runs/4242/jobs") == 1
    # Installation lookup used the App JWT, then the token exchange used the
    # resolved installation id from the repository endpoint.
    lookup = next(req for req in seen if req.url.path == "/repos/acme/payments/installation")
    assert lookup.headers["authorization"].startswith("Bearer ")
    assert INSTALL_TOKEN not in lookup.headers["authorization"]


async def test_orchestrator_ingest_fetches_scrubs_and_persists_github_job_logs(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_id, incident_id = await _seed_actions_incident(session_factory)
    del org_id
    settings = _app_settings()
    seen: list[httpx.Request] = []
    router = _FakeRouter([_hypothesis(confidence=0.2)])

    async with httpx.AsyncClient(transport=httpx.MockTransport(_github_logs_handler(seen))) as http:
        client = GitHubAppClient(settings=settings, http_client=http)
        result = await run_incident(
            incident_id,
            checkout=None,
            router=router,  # type: ignore[arg-type]
            github_client=client,
            session_factory=session_factory,
            settings=settings,
        )

    assert result.status is IncidentStatus.TRIAGED
    assert len(router.prompts) == 1
    diagnose_prompt = router.prompts[0]
    assert "AssertionError: total() returned float instead of Decimal" in diagnose_prompt
    assert "tests/test_pricing.py" in diagnose_prompt
    assert FAKE_SECRET not in diagnose_prompt
    assert FAKE_EMAIL not in diagnose_prompt
    assert "[REDACTED" in diagnose_prompt

    incident = await _fetch_incident(session_factory, incident_id)
    assert incident.status == IncidentStatus.TRIAGED.value
    payload = incident.raw_payload_scrubbed or {}
    persisted_logs = str(payload.get("logs") or "")
    assert "AssertionError: total() returned float instead of Decimal" in persisted_logs
    assert FAKE_SECRET not in json.dumps(payload)
    assert FAKE_EMAIL not in json.dumps(payload)
    assert "[REDACTED" in persisted_logs

    timeline = await _fetch_timeline(session_factory, incident_id)
    ingest_result = next(
        event
        for event in timeline
        if event.stage == "ingest" and event.event_type == "stage_result"
    )
    assert (ingest_result.payload_json or {}).get("github_actions_logs_fetched") is True
    assert (ingest_result.payload_json or {}).get("failing_tests", 0) >= 1
    assert "github_actions_logs_error" not in (ingest_result.payload_json or {})


async def test_orchestrator_ingest_resolves_missing_installation_id_and_reports_success(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_id, incident_id = await _seed_actions_incident(
        session_factory,
        repository_installation_id=None,
        payload_installation_id=None,
    )
    del org_id
    settings = _app_settings()
    seen: list[httpx.Request] = []
    router = _FakeRouter([_hypothesis(confidence=0.2)])

    async with httpx.AsyncClient(transport=httpx.MockTransport(_github_logs_handler(seen))) as http:
        client = GitHubAppClient(settings=settings, http_client=http)
        result = await run_incident(
            incident_id,
            checkout=None,
            router=router,  # type: ignore[arg-type]
            github_client=client,
            session_factory=session_factory,
            settings=settings,
        )

    assert result.status is IncidentStatus.TRIAGED
    assert len(router.prompts) == 1
    assert "AssertionError: total() returned float instead of Decimal" in router.prompts[0]
    paths = [request.url.path for request in seen]
    assert paths.count("/repos/acme/payments/installation") == 1
    assert paths.count("/app/installations/77/access_tokens") == 1

    incident = await _fetch_incident(session_factory, incident_id)
    assert "AssertionError: total() returned float instead of Decimal" in str(
        (incident.raw_payload_scrubbed or {}).get("logs") or ""
    )
    timeline = await _fetch_timeline(session_factory, incident_id)
    ingest_result = next(
        event
        for event in timeline
        if event.stage == "ingest" and event.event_type == "stage_result"
    )
    assert (ingest_result.payload_json or {}).get("github_actions_logs_fetched") is True
    assert "github_actions_logs_error" not in (ingest_result.payload_json or {})


EXPECTED_LOG_ERRORS = {
    "jobs_404": "HTTP 404",
    "jobs_403": "HTTP 403",
    "jobs_timeout": "ReadTimeout",
    "log_404": "HTTP 404",
    "no_failed_jobs": "no failed jobs",
}


@pytest.mark.parametrize("fail_mode", list(EXPECTED_LOG_ERRORS))
async def test_orchestrator_ingest_falls_back_softly_when_github_logs_fail(
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
    fail_mode: str,
) -> None:
    org_id, incident_id = await _seed_actions_incident(session_factory)
    del org_id
    settings = _app_settings()
    seen: list[httpx.Request] = []
    warnings: list[dict[str, Any]] = []

    def record_event(event: str, **fields: Any) -> None:
        warnings.append({"event": event, **fields})

    monkeypatch.setattr(orchestrator, "log_event", record_event)
    router = _FakeRouter([_hypothesis(confidence=0.2)])

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(_github_logs_handler(seen, fail_mode=fail_mode))
    ) as http:
        client = GitHubAppClient(settings=settings, http_client=http)
        result = await run_incident(
            incident_id,
            checkout=None,
            router=router,  # type: ignore[arg-type]
            github_client=client,
            session_factory=session_factory,
            settings=settings,
        )

    assert result.status is IncidentStatus.TRIAGED
    assert len(router.prompts) == 1
    assert "CI' concluded failure" in router.prompts[0]

    incident = await _fetch_incident(session_factory, incident_id)
    payload = incident.raw_payload_scrubbed or {}
    assert payload.get("error_message", "").startswith("GitHub Actions workflow")
    assert "logs" not in payload
    assert INSTALL_TOKEN not in json.dumps(payload)

    warning = next(item for item in warnings if item["event"] == "github_actions_log_fetch_failed")
    assert warning["level"] == logging.WARNING
    assert warning["run_id"] == 4242
    assert warning["repo_full_name"] == "acme/payments"
    assert INSTALL_TOKEN not in json.dumps(warning, default=str)
    assert FAKE_SECRET not in json.dumps(warning, default=str)

    timeline = await _fetch_timeline(session_factory, incident_id)
    ingest_result = next(
        event
        for event in timeline
        if event.stage == "ingest" and event.event_type == "stage_result"
    )
    ingest_payload = ingest_result.payload_json or {}
    assert ingest_payload.get("github_actions_logs_fetched") is False
    error = str(ingest_payload.get("github_actions_logs_error") or "")
    assert EXPECTED_LOG_ERRORS[fail_mode] in error
    assert INSTALL_TOKEN not in json.dumps(ingest_payload)
    assert FAKE_SECRET not in json.dumps(ingest_payload)
    assert FAKE_EMAIL not in json.dumps(ingest_payload)


async def test_orchestrator_surfaces_installation_lookup_failure_in_timeline(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_id, incident_id = await _seed_actions_incident(
        session_factory,
        repository_installation_id=None,
        payload_installation_id=None,
    )
    del org_id
    settings = _app_settings()
    seen: list[httpx.Request] = []
    router = _FakeRouter([_hypothesis(confidence=0.2)])

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(_github_logs_handler(seen, fail_mode="installation_404"))
    ) as http:
        client = GitHubAppClient(settings=settings, http_client=http)
        result = await run_incident(
            incident_id,
            checkout=None,
            router=router,  # type: ignore[arg-type]
            github_client=client,
            session_factory=session_factory,
            settings=settings,
        )

    assert result.status is IncidentStatus.TRIAGED
    timeline = await _fetch_timeline(session_factory, incident_id)
    ingest_result = next(
        event
        for event in timeline
        if event.stage == "ingest" and event.event_type == "stage_result"
    )
    ingest_payload = ingest_result.payload_json or {}
    assert ingest_payload.get("github_actions_logs_fetched") is False
    assert "HTTP 404" in str(ingest_payload.get("github_actions_logs_error") or "")
    assert INSTALL_TOKEN not in json.dumps(ingest_payload)


async def test_orchestrator_skips_log_fetch_when_github_credentials_absent(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_id, incident_id = await _seed_actions_incident(session_factory)
    del org_id
    settings = get_settings().model_copy(
        update={
            "sentinelos_env": "prod",
            "sentinelos_auth_enabled": True,
            "github_app_id": "",
            "github_app_private_key": SecretStr(""),
            "github_token": SecretStr(""),
        }
    )

    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError(f"unexpected network call: {request.url}")

    router = _FakeRouter([_hypothesis(confidence=0.2)])
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        client = GitHubAppClient(settings=settings, http_client=http)
        result = await run_incident(
            incident_id,
            checkout=None,
            router=router,  # type: ignore[arg-type]
            github_client=client,
            session_factory=session_factory,
            settings=settings,
        )

    assert result.status is IncidentStatus.TRIAGED
    incident = await _fetch_incident(session_factory, incident_id)
    assert "logs" not in (incident.raw_payload_scrubbed or {})
    timeline = await _fetch_timeline(session_factory, incident_id)
    ingest_result = next(
        event
        for event in timeline
        if event.stage == "ingest" and event.event_type == "stage_result"
    )
    ingest_payload = ingest_result.payload_json or {}
    assert ingest_payload.get("github_actions_logs_fetched") is False
    assert (
        ingest_payload.get("github_actions_logs_error")
        == "GitHub App credentials are not configured"
    )
