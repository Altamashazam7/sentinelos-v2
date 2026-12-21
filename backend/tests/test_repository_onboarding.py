"""Repository onboarding API and manual-payload normalization tests."""

from __future__ import annotations

import time
import uuid
from typing import Any
from uuid import UUID

import httpx
import jwt
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db import get_db
from app.main import create_app
from app.models import Incident, Membership, Organization
from app.pipeline.orchestrator import _incident_source_payload
from app.settings import get_settings

SUPABASE_SECRET = "repository-test-supabase-jwt-secret-32-bytes"


def _enable_auth(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENTINELOS_ENV", "local")
    monkeypatch.setenv("SENTINELOS_AUTH_ENABLED", "true")
    monkeypatch.setenv("SUPABASE_JWT_SECRET", SUPABASE_SECRET)
    monkeypatch.setenv("SUPABASE_URL", "")
    get_settings.cache_clear()


def _build_test_app(session_factory: async_sessionmaker[AsyncSession]) -> Any:
    app = create_app(get_settings())

    async def _override_get_db() -> Any:
        async with session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_get_db
    return app


async def _seed_org(session_factory: async_sessionmaker[AsyncSession], name: str = "Acme") -> UUID:
    async with session_factory() as session:
        organization = Organization(name=name, plan="team")
        session.add(organization)
        await session.commit()
        return organization.id


async def _seed_membership(
    session_factory: async_sessionmaker[AsyncSession],
    org_id: UUID,
    user_id: str,
    role: str,
) -> None:
    async with session_factory() as session:
        session.add(Membership(org_id=org_id, supabase_user_id=user_id, role=role))
        await session.commit()


def _bearer(user_id: str) -> dict[str, str]:
    now = int(time.time())
    token = jwt.encode(
        {
            "sub": user_id,
            "aud": "authenticated",
            "exp": now + 3600,
            "iat": now,
        },
        SUPABASE_SECRET,
        algorithm="HS256",
    )
    return {"Authorization": f"Bearer {token}"}


async def test_create_repository_normalizes_and_is_org_scoped(
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _enable_auth(monkeypatch)
    org_id = await _seed_org(session_factory, "Acme")
    await _seed_membership(session_factory, org_id, "admin-1", "admin")
    await _seed_membership(session_factory, org_id, "viewer-1", "viewer")
    other_org_id = await _seed_org(session_factory, "Other")
    await _seed_membership(session_factory, other_org_id, "admin-2", "admin")

    app = _build_test_app(session_factory)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post(
            "/repositories",
            headers=_bearer("admin-1"),
            json={"full_name": "  Acme/Widgets  ", "test_command": "  pytest -q  "},
        )
        assert response.status_code == 201, response.text
        created = response.json()
        assert created["org_id"] == str(org_id)
        assert created["full_name"] == "Acme/Widgets"
        assert created["default_branch"] == "main"
        assert created["language"] == "python"
        assert created["test_command"] == "pytest -q"
        assert created["github_installation_id"] is None
        assert created["active"] is True

        listed = await client.get("/repositories", headers=_bearer("viewer-1"))
        assert listed.status_code == 200
        assert [repo["full_name"] for repo in listed.json()] == ["Acme/Widgets"]

        duplicate = await client.post(
            "/repositories",
            headers=_bearer("admin-1"),
            json={"full_name": "acme/widgets"},
        )
        assert duplicate.status_code == 409

        other_org = await client.post(
            "/repositories",
            headers=_bearer("admin-2"),
            json={"full_name": "acme/widgets"},
        )
        assert other_org.status_code == 201

        other_listed = await client.get("/repositories", headers=_bearer("admin-2"))
        assert other_listed.status_code == 200
        assert [repo["full_name"] for repo in other_listed.json()] == ["acme/widgets"]


async def test_repository_mutations_require_admin(
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _enable_auth(monkeypatch)
    org_id = await _seed_org(session_factory, "Acme")
    await _seed_membership(session_factory, org_id, "viewer-1", "viewer")
    await _seed_membership(session_factory, org_id, "approver-1", "approver")

    app = _build_test_app(session_factory)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        for user in ("viewer-1", "approver-1"):
            response = await client.post(
                "/repositories",
                headers=_bearer(user),
                json={"full_name": "acme/widgets"},
            )
            assert response.status_code == 403

        assert (await client.get("/repositories", headers=_bearer("viewer-1"))).status_code == 200


async def test_update_and_delete_repositories_are_org_scoped(
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _enable_auth(monkeypatch)
    org_id = await _seed_org(session_factory, "Acme")
    await _seed_membership(session_factory, org_id, "admin-1", "admin")
    other_org_id = await _seed_org(session_factory, "Other")
    await _seed_membership(session_factory, other_org_id, "admin-2", "admin")

    app = _build_test_app(session_factory)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        created = await client.post(
            "/repositories",
            headers=_bearer("admin-1"),
            json={"full_name": "acme/widgets", "github_installation_id": 12345},
        )
        assert created.status_code == 201, created.text
        repo_id = created.json()["id"]

        forbidden = await client.patch(
            f"/repositories/{repo_id}",
            headers=_bearer("admin-2"),
            json={"active": False},
        )
        assert forbidden.status_code == 404

        updated = await client.patch(
            f"/repositories/{repo_id}",
            headers=_bearer("admin-1"),
            json={
                "default_branch": "develop",
                "language": "node",
                "test_command": "npm test",
                "github_installation_id": 67890,
                "active": False,
            },
        )
        assert updated.status_code == 200, updated.text
        body = updated.json()
        assert body["default_branch"] == "develop"
        assert body["language"] == "node"
        assert body["test_command"] == "npm test"
        assert body["github_installation_id"] == 67890
        assert body["active"] is False

        cleared = await client.patch(
            f"/repositories/{repo_id}",
            headers=_bearer("admin-1"),
            json={"test_command": None, "github_installation_id": None},
        )
        assert cleared.status_code == 200
        assert cleared.json()["test_command"] is None
        assert cleared.json()["github_installation_id"] is None

        rename_attempt = await client.patch(
            f"/repositories/{repo_id}",
            headers=_bearer("admin-1"),
            json={"full_name": "acme/other"},
        )
        assert rename_attempt.status_code == 422

        assert (
            await client.delete(f"/repositories/{repo_id}", headers=_bearer("admin-2"))
        ).status_code == 404

        deleted = await client.delete(f"/repositories/{repo_id}", headers=_bearer("admin-1"))
        assert deleted.status_code == 204

        listed = await client.get("/repositories", headers=_bearer("admin-1"))
        assert listed.status_code == 200
        assert listed.json() == []

        missing = await client.delete(f"/repositories/{repo_id}", headers=_bearer("admin-1"))
        assert missing.status_code == 404


@pytest.mark.parametrize(
    "payload",
    [
        {"full_name": ""},
        {"full_name": "no-slash"},
        {"full_name": "a/b/c"},
        {"full_name": "owner/repo with space"},
        {"full_name": "owner//repo"},
        {"full_name": "owner/repo", "default_branch": "   "},
        {"full_name": "owner/repo", "github_installation_id": 0},
        {"full_name": "owner/repo", "github_installation_id": -5},
        {"full_name": "owner/repo", "language": "rust"},
        {"full_name": "owner/repo", "unexpected": "field"},
    ],
)
async def test_repository_create_validation(
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
    payload: dict[str, Any],
) -> None:
    _enable_auth(monkeypatch)
    org_id = await _seed_org(session_factory, "Acme")
    await _seed_membership(session_factory, org_id, "admin-1", "admin")

    app = _build_test_app(session_factory)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post("/repositories", headers=_bearer("admin-1"), json=payload)
    assert response.status_code == 422


@pytest.mark.parametrize(
    ("payload", "expected_logs"),
    [
        ({"error_summary": "AssertionError: boom"}, "AssertionError: boom"),
        ({"failing_test": "tests/test_app.py::test_charge"}, "tests/test_app.py::test_charge"),
        ({"message": "kaboom"}, "kaboom"),
        ({"error_message": "ValueError: bad"}, "ValueError: bad"),
        ({"logs": "real logs", "error_summary": "summary"}, "real logs"),
        ({"log": "short log", "error_summary": "summary"}, "short log"),
        ({"output": "stdout", "error_summary": "summary"}, "stdout"),
        ({"logs": "   ", "error_summary": "summary"}, "summary"),
    ],
)
def test_manual_payload_fields_fall_back_to_logs(
    payload: dict[str, Any], expected_logs: str
) -> None:
    incident = Incident(
        org_id=uuid.uuid4(),
        source="manual",
        title="Manual incident",
        raw_payload_scrubbed=payload,
    )

    logs, _stack_trace, _diff, _error_message = _incident_source_payload(incident)

    assert logs == expected_logs


def test_manual_payload_keeps_stack_trace_precedence() -> None:
    incident = Incident(
        org_id=uuid.uuid4(),
        source="manual",
        title="Manual incident",
        raw_payload_scrubbed={
            "stack_trace": "Traceback (most recent call last): ...",
            "stacktrace": "ignored",
            "traceback": "ignored",
        },
    )

    _logs, stack_trace, diff, error_message = _incident_source_payload(incident)

    assert stack_trace == "Traceback (most recent call last): ..."
    assert diff is None
    assert error_message is None
