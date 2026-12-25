"""Admin-only org-scoped API key management tests."""

from __future__ import annotations

import hashlib
import logging
import time
from typing import Any
from uuid import UUID, uuid4

import httpx
import jwt
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db import get_db
from app.main import create_app
from app.models import ApiKey, Membership, Organization
from app.settings import get_settings

SUPABASE_SECRET = "api-key-test-supabase-jwt-secret-32-bytes"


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


async def test_api_key_lifecycle_hash_only_storage_and_revocation(
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    _enable_auth(monkeypatch)
    org_id = await _seed_org(session_factory, "Acme")
    await _seed_membership(session_factory, org_id, "admin-1", "admin")

    app = _build_test_app(session_factory)
    transport = httpx.ASGITransport(app=app)
    caplog.set_level(logging.DEBUG)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        created = await client.post(
            "/api-keys",
            headers=_bearer("admin-1"),
            json={"name": "  CI runner  ", "role": "approver"},
        )
        assert created.status_code == 201, created.text
        body = created.json()
        assert set(body) == {
            "id",
            "name",
            "prefix",
            "role",
            "created_at",
            "last_used_at",
            "revoked_at",
            "api_key",
        }
        assert body["name"] == "CI runner"
        raw_key = body["api_key"]
        expected_prefix = "sos_" + raw_key.removeprefix("sos_")[:4]
        assert len(expected_prefix) == 8
        assert body["prefix"] == expected_prefix
        assert body["prefix"] != raw_key
        assert body["role"] == "approver"
        assert body["last_used_at"] is None
        assert body["revoked_at"] is None
        assert raw_key.startswith("sos_")
        assert len(raw_key) >= len("sos_") + 40
        key_id = UUID(body["id"])

        async with session_factory() as session:
            stored = (await session.execute(select(ApiKey).where(ApiKey.id == key_id))).scalar_one()
            expected_hash = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
            assert stored.key_hash == expected_hash
            assert stored.key_hash != raw_key
            assert raw_key not in stored.key_hash
            assert stored.prefix == expected_prefix
            row_values = {
                column.name: getattr(stored, column.name) for column in ApiKey.__table__.columns
            }
            assert raw_key not in repr(row_values)
            stored_hash = stored.key_hash

        listed = await client.get("/api-keys", headers=_bearer("admin-1"))
        assert listed.status_code == 200, listed.text
        items = listed.json()
        assert len(items) == 1
        assert set(items[0]) == {
            "id",
            "name",
            "prefix",
            "role",
            "created_at",
            "last_used_at",
            "revoked_at",
        }
        assert items[0]["id"] == str(key_id)
        assert items[0]["prefix"] == expected_prefix
        assert items[0]["last_used_at"] is None
        assert items[0]["revoked_at"] is None
        assert raw_key not in listed.text
        assert stored_hash not in listed.text
        assert "key_hash" not in listed.text

        # The newly minted key authenticates immediately and records last use.
        key_headers = {"X-API-Key": raw_key}
        assert (await client.get("/incidents", headers=key_headers)).status_code == 200
        after_use = await client.get("/api-keys", headers=_bearer("admin-1"))
        assert after_use.status_code == 200
        assert after_use.json()[0]["last_used_at"] is not None

        revoked = await client.delete(f"/api-keys/{key_id}", headers=_bearer("admin-1"))
        assert revoked.status_code == 200, revoked.text
        revoked_body = revoked.json()
        assert revoked_body["revoked_at"] is not None
        assert raw_key not in revoked.text
        assert stored_hash not in revoked.text

        # Revocation takes effect immediately.
        assert (await client.get("/incidents", headers=key_headers)).status_code == 401
        assert (await client.get("/api-keys", headers=key_headers)).status_code == 401

        after_revoke = await client.get("/api-keys", headers=_bearer("admin-1"))
        assert after_revoke.status_code == 200
        assert after_revoke.json()[0]["revoked_at"] is not None
        assert raw_key not in after_revoke.text
        assert stored_hash not in after_revoke.text

        # Idempotent revoke keeps the original revoked_at timestamp.
        second_revoke = await client.delete(f"/api-keys/{key_id}", headers=_bearer("admin-1"))
        assert second_revoke.status_code == 200
        assert second_revoke.json()["revoked_at"] == revoked_body["revoked_at"]

        assert raw_key not in caplog.text


async def test_api_key_management_requires_admin_role(
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _enable_auth(monkeypatch)
    org_id = await _seed_org(session_factory, "Acme")
    await _seed_membership(session_factory, org_id, "admin-1", "admin")
    await _seed_membership(session_factory, org_id, "viewer-1", "viewer")
    await _seed_membership(session_factory, org_id, "approver-1", "approver")

    app = _build_test_app(session_factory)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        created = await client.post(
            "/api-keys",
            headers=_bearer("admin-1"),
            json={"name": "existing-key", "role": "viewer"},
        )
        key_id = created.json()["id"]

        for user in ("viewer-1", "approver-1"):
            assert (await client.get("/api-keys", headers=_bearer(user))).status_code == 403
            assert (
                await client.post(
                    "/api-keys",
                    headers=_bearer(user),
                    json={"name": "nope", "role": "viewer"},
                )
            ).status_code == 403
            assert (
                await client.delete(f"/api-keys/{key_id}", headers=_bearer(user))
            ).status_code == 403


async def test_api_key_revoke_is_org_scoped(
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _enable_auth(monkeypatch)
    org_id = await _seed_org(session_factory, "Acme")
    other_org_id = await _seed_org(session_factory, "Other")
    await _seed_membership(session_factory, org_id, "admin-1", "admin")
    await _seed_membership(session_factory, other_org_id, "admin-2", "admin")

    app = _build_test_app(session_factory)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        created = await client.post(
            "/api-keys",
            headers=_bearer("admin-1"),
            json={"name": "org-a-key", "role": "viewer"},
        )
        assert created.status_code == 201
        key_id = created.json()["id"]
        raw_key = created.json()["api_key"]

        assert (await client.get("/api-keys", headers=_bearer("admin-2"))).json() == []
        assert (
            await client.delete(f"/api-keys/{key_id}", headers=_bearer("admin-2"))
        ).status_code == 404
        assert (
            await client.delete(f"/api-keys/{uuid4()}", headers=_bearer("admin-1"))
        ).status_code == 404

        # Failed cross-tenant revoke leaves the key active.
        assert (await client.get("/incidents", headers={"X-API-Key": raw_key})).status_code == 200

        other = await client.post(
            "/api-keys",
            headers=_bearer("admin-2"),
            json={"name": "org-b-key", "role": "admin"},
        )
        assert other.status_code == 201
        other_list = await client.get("/api-keys", headers=_bearer("admin-2"))
        assert other_list.status_code == 200
        assert [item["name"] for item in other_list.json()] == ["org-b-key"]


@pytest.mark.parametrize(
    "payload",
    [
        {"name": "", "role": "viewer"},
        {"name": "   ", "role": "viewer"},
        {"name": "x" * 121, "role": "viewer"},
        {"name": "ok", "role": "superadmin"},
        {"name": "ok", "role": "viewer", "org_id": str(uuid4())},
        {"name": "ok", "role": "viewer", "key_hash": "a" * 64},
    ],
)
async def test_api_key_create_validation(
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
        response = await client.post("/api-keys", headers=_bearer("admin-1"), json=payload)
    assert response.status_code == 422


async def test_api_key_listing_preserves_legacy_sos_and_null_prefixes(
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _enable_auth(monkeypatch)
    org_id = await _seed_org(session_factory, "Legacy Org")
    await _seed_membership(session_factory, org_id, "admin-1", "admin")
    assert ApiKey.__table__.c.prefix.type.length is not None
    assert ApiKey.__table__.c.prefix.type.length >= len("sos_a1b2")

    legacy_raw_key = "sos_legacykey"
    async with session_factory() as session:
        session.add_all(
            [
                ApiKey(
                    org_id=org_id,
                    name="legacy-sos",
                    prefix="sos_",
                    key_hash=hashlib.sha256(legacy_raw_key.encode()).hexdigest(),
                    role="approver",
                    revoked=False,
                ),
                ApiKey(
                    org_id=org_id,
                    name="legacy-null",
                    prefix=None,
                    key_hash=hashlib.sha256(b"legacy-null-key").hexdigest(),
                    role="viewer",
                    revoked=False,
                ),
            ]
        )
        await session.commit()

    app = _build_test_app(session_factory)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/api-keys", headers=_bearer("admin-1"))
        legacy_auth = await client.get("/incidents", headers={"X-API-Key": legacy_raw_key})

    assert response.status_code == 200, response.text
    prefixes = {item["name"]: item["prefix"] for item in response.json()}
    assert prefixes == {"legacy-sos": "sos_", "legacy-null": "sk_sentinel_"}
    assert legacy_auth.status_code == 200, legacy_auth.text


async def test_api_key_create_accepts_max_length_name(
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _enable_auth(monkeypatch)
    org_id = await _seed_org(session_factory, "Acme")
    await _seed_membership(session_factory, org_id, "admin-1", "admin")

    app = _build_test_app(session_factory)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post(
            "/api-keys",
            headers=_bearer("admin-1"),
            json={"name": "x" * 120, "role": "admin"},
        )
    assert response.status_code == 201
    assert response.json()["role"] == "admin"
