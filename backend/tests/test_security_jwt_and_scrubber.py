"""Tests for the secret/PII scrubber, HMAC verification, Supabase JWT auth, API keys and roles."""

from __future__ import annotations

import base64
import time
from datetime import UTC, datetime
from typing import Annotated, Any
from uuid import UUID, uuid4

import httpx
import jwt
import pytest
import respx
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from fastapi import Depends, FastAPI
from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db import get_db
from app.models import ApiKey, Membership, Organization, Plan, Role
from app.security import (
    Principal,
    api_key_display_prefix,
    clear_jwks_cache,
    generate_api_key,
    hash_api_key,
    is_sensitive_key,
    require_admin,
    require_approver,
    require_viewer,
    scrub_payload,
    scrub_text,
    sign_hmac_sha256,
    verify_hmac_signature,
    verify_stripe_signature,
)
from app.settings import Settings, get_settings

SUPABASE_SECRET = "test-supabase-jwt-secret-that-is-long-enough-123456"
OTHER_SECRET = "a-completely-different-secret-9876543210-abcdefgh"
JWKS_URL = "https://demo.supabase.co/auth/v1/.well-known/jwks.json"


# ===========================================================================
# Scrubber
# ===========================================================================
SECRET_SAMPLES: list[tuple[str, str, str]] = [
    ("aws_access_key", "AKIAIOSFODNN7EXAMPLE", "AWS_ACCESS_KEY"),
    ("github_classic", "ghp_" + "a1B2" * 9, "GITHUB_TOKEN"),
    (
        "github_pat",
        "github_pat_" + "A1b2C3d4E5f6G7h8I9j0_" + "a1B2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0",
        "GITHUB_TOKEN",
    ),
    ("openai", "sk-proj-" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8", "OPENAI_KEY"),
    ("anthropic", "sk-ant-api03-" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8", "ANTHROPIC_KEY"),
    ("google_api_key", "AIza" + "A" * 35, "GOOGLE_API_KEY"),
    ("google_oauth", "GOCSPX-" + "a1B2c3D4e5F6g7H8i9J0k1L2m3", "GOOGLE_OAUTH_SECRET"),
    ("stripe_live", "sk_live_" + "a1B2c3D4e5F6g7H8i9J0k1L2", "STRIPE_KEY"),
    ("stripe_webhook", "whsec_" + "a1B2c3D4e5F6g7H8", "STRIPE_WEBHOOK_SECRET"),
    ("supabase_secret", "sb_secret_" + "a1B2c3D4e5F6g7H8i9J0k1L2", "SUPABASE_SECRET_KEY"),
    ("slack", "xoxb-" + "123456789012-abcdefghijklmnop", "SLACK_TOKEN"),
    (
        "supabase_jwt",
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0."
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        "JWT",
    ),
]


@pytest.mark.parametrize(("kind", "secret", "label"), SECRET_SAMPLES)
def test_scrub_text_redacts_known_secret_formats(kind: str, secret: str, label: str) -> None:
    text = f"Failure while contacting provider ({kind}); leaked value={secret} in logs."
    cleaned = scrub_text(text)
    assert secret not in cleaned
    assert f"[REDACTED:{label}]" in cleaned
    assert kind in cleaned  # surrounding context preserved
    assert scrub_text(cleaned) == cleaned  # idempotent


def test_scrub_text_redacts_bearer_tokens_and_private_keys() -> None:
    token = "abcDEF1234567890._-xyz"
    cleaned = scrub_text(f"Authorization: Bearer {token}")
    assert token not in cleaned
    assert "[REDACTED:BEARER_TOKEN]" in cleaned
    assert cleaned == "Authorization: Bearer [REDACTED:BEARER_TOKEN]"

    # Prose mentioning the scheme is not mangled.
    prose = "Bearer authentication is required for this endpoint"
    assert scrub_text(prose) == prose

    pem = (
        "before\n-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n"
        "-----END RSA PRIVATE KEY-----\nafter"
    )
    cleaned_pem = scrub_text(pem)
    assert "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7" not in cleaned_pem
    assert "BEGIN RSA PRIVATE KEY" not in cleaned_pem
    assert cleaned_pem == "before\n[REDACTED:PRIVATE_KEY]\nafter"

    # Truncated key block without an END marker is still redacted to end of text.
    truncated = "log line\n-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA"
    cleaned_truncated = scrub_text(truncated)
    assert "b3BlbnNzaC1rZXktdjEAAAAA" not in cleaned_truncated
    assert cleaned_truncated == "log line\n[REDACTED:PRIVATE_KEY]"


def test_scrub_text_redacts_url_passwords_query_secrets_and_assignments() -> None:
    dsn = "postgresql://postgres:sup3rs3cret@db.example.com:5432/postgres"
    cleaned_dsn = scrub_text(f"connecting with {dsn} now")
    assert "sup3rs3cret" not in cleaned_dsn
    assert "[REDACTED:URL_PASSWORD]" in cleaned_dsn
    assert "db.example.com" in cleaned_dsn
    assert scrub_text(cleaned_dsn) == cleaned_dsn

    url = "https://api.example.com/cb?token=abc123secret&password=hunter2&page=2"
    cleaned_url = scrub_text(url)
    assert "abc123secret" not in cleaned_url
    assert "hunter2" not in cleaned_url
    assert "[REDACTED:QUERY_SECRET]" in cleaned_url
    assert "page=2" in cleaned_url
    assert scrub_text(cleaned_url) == cleaned_url

    sample = (
        'password=hunter2 client_secret: "s3cr3t-value" '
        '{"password": "hunter2", "token": "tok_abcdef123", "max_tokens": 512}'
    )
    cleaned = scrub_text(sample)
    assert "hunter2" not in cleaned
    assert "s3cr3t-value" not in cleaned
    assert "tok_abcdef123" not in cleaned
    assert "[REDACTED:SECRET]" in cleaned
    assert '"max_tokens": 512' in cleaned
    assert scrub_text(cleaned) == cleaned


def test_scrub_text_redacts_emails_but_keeps_git_ssh_addresses() -> None:
    text = "Escalation contact alice.smith+ops@example.co.uk failed; git remote git@github.com:acme/api.git"
    cleaned = scrub_text(text)
    assert "alice.smith+ops@example.co.uk" not in cleaned
    assert "[REDACTED:EMAIL]" in cleaned
    assert "git@github.com:acme/api.git" in cleaned
    assert scrub_text(cleaned) == cleaned


def test_scrub_payload_recurses_without_mutating_input() -> None:
    payload: dict[str, Any] = {
        "headers": {
            "Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop",
            "X-Hub-Signature-256": "deadbeef" * 8,
            "Content-Type": "application/json",
        },
        "user": {"email": "bob@example.com", "password": "hunter2", "prompt_tokens": 42},
        "logs": ["login failed for carol@example.com", {"deep": ["AKIAIOSFODNN7EXAMPLE"]}],
        "raw": None,
        "count": 3,
        "flag": True,
    }
    cleaned = scrub_payload(payload)

    # Original input is untouched.
    assert payload["user"]["password"] == "hunter2"
    assert payload["logs"][0] == "login failed for carol@example.com"

    assert cleaned["headers"]["Authorization"] == "[REDACTED:SENSITIVE_VALUE]"
    assert cleaned["headers"]["X-Hub-Signature-256"] == "[REDACTED:SENSITIVE_VALUE]"
    assert cleaned["headers"]["Content-Type"] == "application/json"
    assert cleaned["user"]["email"] == "[REDACTED:EMAIL]"
    assert cleaned["user"]["password"] == "[REDACTED:SENSITIVE_VALUE]"
    assert cleaned["user"]["prompt_tokens"] == 42  # not a credential key
    assert "carol@example.com" not in cleaned["logs"][0]
    assert cleaned["logs"][1]["deep"][0] == "[REDACTED:AWS_ACCESS_KEY]"
    assert cleaned["raw"] is None
    assert cleaned["count"] == 3
    assert cleaned["flag"] is True


@pytest.mark.parametrize(
    ("key", "expected"),
    [
        ("password", True),
        ("Authorization", True),
        ("X-API-Key", True),
        ("X-Hub-Signature-256", True),
        ("stripe_secret_key", True),
        ("supabase_service_role_key", True),
        ("access_token", True),
        ("max_tokens", False),
        ("prompt_tokens", False),
        ("tokenizer", False),
        ("zero_prompt_logging", False),
        ("error_signature", False),
    ],
)
def test_is_sensitive_key(key: str, expected: bool) -> None:
    assert is_sensitive_key(key) is expected


def test_scrub_handles_scalars_bytes_and_empty_input() -> None:
    assert scrub_text("") == ""
    assert scrub_payload(None) is None
    assert scrub_payload(42) == 42
    assert scrub_payload(3.5) == 3.5
    assert scrub_payload(True) is True
    assert scrub_payload(b"token=abc12345") == "token=[REDACTED:SECRET]"
    assert scrub_payload(("alice@example.com", 1)) == ["[REDACTED:EMAIL]", 1]


# ===========================================================================
# HMAC
# ===========================================================================
def test_hmac_sign_and_verify() -> None:
    secret = "webhook-secret-value"
    payload = b'{"action":"completed","workflow_run":{"conclusion":"failure"}}'
    signature = sign_hmac_sha256(secret, payload, prefix="sha256=")
    assert signature.startswith("sha256=")
    assert len(signature) == len("sha256=") + 64

    assert verify_hmac_signature(secret, payload, signature, prefix="sha256=") is True
    assert verify_hmac_signature(secret, payload, signature.removeprefix("sha256=")) is True
    assert (
        verify_hmac_signature(
            secret, payload, "sha256=" + signature.removeprefix("sha256=").upper(), prefix="sha256="
        )
        is True
    )

    assert verify_hmac_signature(secret, payload + b" ", signature, prefix="sha256=") is False
    assert verify_hmac_signature("other-secret", payload, signature, prefix="sha256=") is False
    assert verify_hmac_signature(secret, payload, signature, prefix="sha512=") is False
    assert (
        verify_hmac_signature(secret, payload, signature.removeprefix("sha256="), prefix="sha256=")
        is False
    )
    assert verify_hmac_signature(secret, payload, "sha256=deadbeef", prefix="sha256=") is False
    assert verify_hmac_signature(secret, payload, "sha256=" + "z" * 64, prefix="sha256=") is False
    assert verify_hmac_signature(secret, payload, None, prefix="sha256=") is False
    assert verify_hmac_signature("", payload, signature, prefix="sha256=") is False
    assert verify_hmac_signature(secret.encode(), payload, signature, prefix="sha256=") is True


def test_stripe_signature_verification() -> None:
    secret = "whsec_test_secret"
    payload = b'{"type":"checkout.session.completed"}'
    timestamp = 1_700_000_000
    signed = f"{timestamp}.".encode() + payload
    good_signature = sign_hmac_sha256(secret, signed)
    header = f"t={timestamp},v1=deadbeef,v1={good_signature}"

    assert (
        verify_stripe_signature(secret, payload, header, now=timestamp + 10, tolerance_seconds=300)
        is True
    )
    assert verify_stripe_signature(secret, payload + b"!", header, now=timestamp + 10) is False
    assert (
        verify_stripe_signature(secret, payload, header, now=timestamp + 301, tolerance_seconds=300)
        is False
    )
    assert (
        verify_stripe_signature(secret, payload, header, now=timestamp - 301, tolerance_seconds=300)
        is False
    )
    assert verify_stripe_signature(secret, payload, "t=abc,v1=deadbeef", now=timestamp) is False
    assert verify_stripe_signature(secret, payload, None, now=timestamp) is False
    assert verify_stripe_signature("", payload, header, now=timestamp) is False


# ===========================================================================
# Auth test harness
# ===========================================================================
ViewerPrincipal = Annotated[Principal, Depends(require_viewer)]
ApproverPrincipal = Annotated[Principal, Depends(require_approver)]
AdminPrincipal = Annotated[Principal, Depends(require_admin)]


def _build_auth_app(session_factory: async_sessionmaker[AsyncSession]) -> FastAPI:
    app = FastAPI()

    async def _override_get_db() -> Any:
        async with session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_get_db

    @app.get("/me")
    async def me(principal: ViewerPrincipal) -> dict[str, Any]:
        return {
            "org_id": str(principal.org_id),
            "role": principal.role.value,
            "auth_method": principal.auth_method,
            "user_id": principal.user_id,
            "email": principal.email,
            "actor": principal.actor,
            "api_key_name": principal.api_key_name,
        }

    @app.post("/incidents")
    async def create_incident(principal: ApproverPrincipal) -> dict[str, Any]:
        return {"role": principal.role.value, "org_id": str(principal.org_id)}

    @app.get("/admin/settings")
    async def admin_settings(principal: AdminPrincipal) -> dict[str, Any]:
        return {"role": principal.role.value}

    return app


@pytest.fixture
async def client(session_factory: async_sessionmaker[AsyncSession]) -> Any:
    app = _build_auth_app(session_factory)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as async_client:
        yield async_client


def _enable_auth(monkeypatch: pytest.MonkeyPatch, *, secret: str = SUPABASE_SECRET) -> None:
    monkeypatch.setenv("SENTINELOS_ENV", "local")
    monkeypatch.setenv("SENTINELOS_AUTH_ENABLED", "true")
    monkeypatch.setenv("SUPABASE_JWT_SECRET", secret)
    monkeypatch.setenv("SUPABASE_URL", "")
    get_settings.cache_clear()


async def _seed_org(
    session_factory: async_sessionmaker[AsyncSession], name: str = "Acme", plan: str = "team"
) -> Any:
    async with session_factory() as session:
        org = Organization(name=name, plan=plan)
        session.add(org)
        await session.commit()
        return org.id


async def _seed_membership(
    session_factory: async_sessionmaker[AsyncSession],
    org_id: Any,
    user_id: str,
    *,
    role: str = "viewer",
    email: str | None = None,
    created_at: datetime | None = None,
) -> None:
    async with session_factory() as session:
        values: dict[str, Any] = {
            "org_id": org_id,
            "supabase_user_id": user_id,
            "role": role,
            "email": email,
        }
        if created_at is not None:
            values["created_at"] = created_at
        session.add(Membership(**values))
        await session.commit()


def _claims(**overrides: Any) -> dict[str, Any]:
    now = int(time.time())
    claims: dict[str, Any] = {
        "sub": "user-1",
        "aud": "authenticated",
        "exp": now + 3600,
        "iat": now,
    }
    claims.update(overrides)
    return claims


def _hs256(claims: dict[str, Any], *, secret: str = SUPABASE_SECRET) -> str:
    return jwt.encode(claims, secret, algorithm="HS256")


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


# ===========================================================================
# Supabase JWT (HS256)
# ===========================================================================
async def test_hs256_jwt_valid_resolves_membership(
    client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _enable_auth(monkeypatch)
    org_id = await _seed_org(session_factory)
    await _seed_membership(
        session_factory, org_id, "user-approver", role="approver", email="approver@acme.test"
    )
    token = _hs256(_claims(sub="user-approver", email="claim@example.com"))

    response = await client.get("/me", headers=_bearer(token))
    assert response.status_code == 200
    assert response.json() == {
        "org_id": str(org_id),
        "role": "approver",
        "auth_method": "jwt",
        "user_id": "user-approver",
        "email": "approver@acme.test",
        "actor": "approver@acme.test",
        "api_key_name": None,
    }


async def test_role_matrix_viewer_approver_admin(
    client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _enable_auth(monkeypatch)
    org_id = await _seed_org(session_factory)
    await _seed_membership(session_factory, org_id, "user-viewer", role="viewer")
    await _seed_membership(session_factory, org_id, "user-approver", role="approver")
    await _seed_membership(session_factory, org_id, "user-admin", role="admin")

    viewer = _bearer(_hs256(_claims(sub="user-viewer")))
    approver = _bearer(_hs256(_claims(sub="user-approver")))
    admin = _bearer(_hs256(_claims(sub="user-admin")))

    assert (await client.get("/me", headers=viewer)).status_code == 200
    assert (await client.post("/incidents", headers=viewer)).status_code == 403
    assert (await client.get("/admin/settings", headers=viewer)).status_code == 403

    assert (await client.get("/me", headers=approver)).status_code == 200
    assert (await client.post("/incidents", headers=approver)).status_code == 200
    assert (await client.get("/admin/settings", headers=approver)).status_code == 403

    assert (await client.get("/me", headers=admin)).status_code == 200
    assert (await client.post("/incidents", headers=admin)).status_code == 200
    assert (await client.get("/admin/settings", headers=admin)).status_code == 200


async def test_hs256_rejects_expired_token(
    client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _enable_auth(monkeypatch)
    token = _hs256(_claims(exp=int(time.time()) - 60))
    response = await client.get("/me", headers=_bearer(token))
    assert response.status_code == 401
    assert "expired" in response.json()["detail"].lower()


async def test_hs256_rejects_wrong_signature_and_wrong_audience(
    client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _enable_auth(monkeypatch)
    forged = _hs256(_claims(), secret=OTHER_SECRET)
    response = await client.get("/me", headers=_bearer(forged))
    assert response.status_code == 401

    wrong_aud = _hs256(_claims(aud="anon"))
    response = await client.get("/me", headers=_bearer(wrong_aud))
    assert response.status_code == 401
    assert "audience" in response.json()["detail"].lower()


@pytest.mark.parametrize("missing_claim", ["sub", "aud", "exp"])
async def test_hs256_requires_sub_aud_exp(
    client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch, missing_claim: str
) -> None:
    _enable_auth(monkeypatch)
    claims = _claims()
    claims.pop(missing_claim)
    response = await client.get("/me", headers=_bearer(_hs256(claims)))
    assert response.status_code == 401


async def test_hs256_rejects_unsupported_and_malformed_tokens(
    client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _enable_auth(monkeypatch)

    unsigned = jwt.encode(_claims(), "", algorithm="none")
    assert (await client.get("/me", headers=_bearer(unsigned))).status_code == 401

    hs512 = jwt.encode(_claims(), SUPABASE_SECRET * 2, algorithm="HS512")
    assert (await client.get("/me", headers=_bearer(hs512))).status_code == 401

    for token in ("not-a-jwt", "a.b.c", "eyJhbGciOiJIUzI1NiJ9.invalid.sig"):
        assert (await client.get("/me", headers=_bearer(token))).status_code == 401

    # Wrong scheme:
    assert (
        await client.get("/me", headers={"Authorization": f"Token {_hs256(_claims())}"})
    ).status_code == 401
    assert (await client.get("/me", headers={"Authorization": "Bearer "})).status_code == 401


async def test_missing_credentials_returns_401_with_www_authenticate(
    client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _enable_auth(monkeypatch)
    response = await client.get("/me")
    assert response.status_code == 401
    assert response.headers.get("www-authenticate") == "Bearer"
    assert "missing" in response.json()["detail"].lower()


async def test_first_jwt_login_auto_provisions_personal_org_and_reuses_it(
    client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _enable_auth(monkeypatch)
    existing_org = await _seed_org(session_factory)
    token = _hs256(_claims(sub="new-user", email="New.User@example.com"))

    first = await client.get("/me", headers=_bearer(token))
    assert first.status_code == 200
    body = first.json()
    assert body["role"] == "admin"
    assert body["auth_method"] == "jwt"
    assert body["user_id"] == "new-user"
    assert body["email"] == "New.User@example.com"
    org_id = body["org_id"]
    assert org_id != str(existing_org)

    async with session_factory() as session:
        organizations = (await session.execute(select(Organization))).scalars().all()
        assert len(organizations) == 2
        provisioned = await session.get(Organization, UUID(org_id))
        assert provisioned is not None
        assert provisioned.name == "New.User Workspace"
        assert provisioned.plan == Plan.FREE.value
        assert provisioned.monthly_run_limit == 20
        assert provisioned.max_concurrent_sandboxes == 1
        assert provisioned.zero_prompt_logging is True

        memberships = (
            (
                await session.execute(
                    select(Membership).where(Membership.supabase_user_id == "new-user")
                )
            )
            .scalars()
            .all()
        )
        assert len(memberships) == 1
        assert str(memberships[0].org_id) == org_id
        assert memberships[0].role == Role.ADMIN.value
        assert memberships[0].email == "New.User@example.com"

    second = await client.get("/me", headers=_bearer(token))
    assert second.status_code == 200
    assert second.json()["org_id"] == org_id
    assert second.json()["role"] == "admin"

    async with session_factory() as session:
        org_count = (
            await session.execute(select(func.count()).select_from(Organization))
        ).scalar_one()
        membership_count = (
            await session.execute(
                select(func.count())
                .select_from(Membership)
                .where(Membership.supabase_user_id == "new-user")
            )
        ).scalar_one()
    assert org_count == 2
    assert membership_count == 1


async def test_first_jwt_login_without_email_uses_personal_workspace_name(
    client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _enable_auth(monkeypatch)
    response = await client.get("/me", headers=_bearer(_hs256(_claims(sub="nameless"))))
    assert response.status_code == 200
    org_id = response.json()["org_id"]

    async with session_factory() as session:
        organization = await session.get(Organization, UUID(org_id))
        assert organization is not None
        assert organization.name == "Personal Workspace"


async def test_unverified_jwt_and_api_key_auth_do_not_auto_provision(
    client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _enable_auth(monkeypatch)
    bad_token = _hs256(
        _claims(sub="ghost"), secret="wrong-secret-value-that-is-long-enough-for-hs256"
    )
    invalid_jwt = await client.get("/me", headers=_bearer(bad_token))
    assert invalid_jwt.status_code == 401
    invalid_api_key = await client.get("/me", headers={"X-API-Key": "sk_sentinel_invalid"})
    assert invalid_api_key.status_code == 401

    async with session_factory() as session:
        org_count = (
            await session.execute(select(func.count()).select_from(Organization))
        ).scalar_one()
        membership_count = (
            await session.execute(select(func.count()).select_from(Membership))
        ).scalar_one()
    assert org_count == 0
    assert membership_count == 0


async def test_hs256_without_configured_secret_returns_503(
    client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SENTINELOS_AUTH_ENABLED", "true")
    monkeypatch.setenv("SUPABASE_JWT_SECRET", "")
    get_settings.cache_clear()
    token = _hs256(_claims())
    response = await client.get("/me", headers=_bearer(token))
    assert response.status_code == 503


async def test_x_org_id_selects_membership_role(
    client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _enable_auth(monkeypatch)
    org_a = await _seed_org(session_factory, name="Org A")
    org_b = await _seed_org(session_factory, name="Org B")
    await _seed_membership(
        session_factory,
        org_a,
        "multi-org-user",
        role="viewer",
        created_at=datetime(2026, 1, 1, tzinfo=UTC),
    )
    await _seed_membership(
        session_factory,
        org_b,
        "multi-org-user",
        role="admin",
        created_at=datetime(2026, 1, 2, tzinfo=UTC),
    )
    headers = _bearer(_hs256(_claims(sub="multi-org-user")))

    default = await client.get("/me", headers=headers)
    assert default.status_code == 200
    assert default.json()["org_id"] == str(org_a)
    assert default.json()["role"] == "viewer"

    selected = await client.get("/me", headers={**headers, "X-Org-Id": str(org_b)})
    assert selected.status_code == 200
    assert selected.json()["org_id"] == str(org_b)
    assert selected.json()["role"] == "admin"

    invalid = await client.get("/me", headers={**headers, "X-Org-Id": "not-a-uuid"})
    assert invalid.status_code == 403

    not_member = await client.get("/me", headers={**headers, "X-Org-Id": str(uuid4())})
    assert not_member.status_code == 403


# ===========================================================================
# API keys & local bypass
# ===========================================================================
def test_api_key_display_prefix_is_tag_plus_first_four_body_chars() -> None:
    raw_key = "sos_a1b2c3d4e5f6g7h8"
    prefix = api_key_display_prefix(raw_key)
    assert prefix == "sos_a1b2"
    assert len(prefix) == 8
    assert raw_key not in prefix
    assert prefix != raw_key

    generated, _ = generate_api_key()
    assert api_key_display_prefix(generated) == generated[:8]
    assert generated not in api_key_display_prefix(generated)

    for invalid in ("", "sos_abc", "sk_sentinel_a1b2", "other_a1b2"):
        with pytest.raises(ValueError):
            api_key_display_prefix(invalid)
    with pytest.raises(ValueError):
        api_key_display_prefix(None)  # type: ignore[arg-type]


async def test_api_key_auth_uses_hashed_key_and_enforces_roles(
    client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _enable_auth(monkeypatch)
    org_id = await _seed_org(session_factory)
    raw_key, key_hash = generate_api_key()
    assert raw_key.startswith("sos_")
    assert len(key_hash) == 64
    assert hash_api_key(raw_key) == key_hash

    async with session_factory() as session:
        session.add(
            ApiKey(org_id=org_id, name="ci-runner", key_hash=key_hash, role=Role.APPROVER.value)
        )
        await session.commit()

    headers = {"X-API-Key": raw_key}
    me = await client.get("/me", headers=headers)
    assert me.status_code == 200
    assert me.json() == {
        "org_id": str(org_id),
        "role": "approver",
        "auth_method": "api_key",
        "user_id": None,
        "email": None,
        "actor": "api_key:ci-runner",
        "api_key_name": "ci-runner",
    }
    assert (await client.post("/incidents", headers=headers)).status_code == 200
    assert (await client.get("/admin/settings", headers=headers)).status_code == 403

    # Only the hash is stored; the raw key is never persisted.
    async with session_factory() as session:
        stored = (await session.execute(select(ApiKey))).scalar_one()
        assert stored.key_hash == key_hash
        assert raw_key not in stored.key_hash


async def test_api_key_rejects_unknown_revoked_and_invalid_bearer_precedence(
    client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _enable_auth(monkeypatch)
    org_id = await _seed_org(session_factory)
    active_raw, active_hash = generate_api_key()
    revoked_raw, revoked_hash = generate_api_key()
    async with session_factory() as session:
        session.add_all(
            [
                ApiKey(org_id=org_id, name="active", key_hash=active_hash, role="admin"),
                ApiKey(
                    org_id=org_id, name="revoked", key_hash=revoked_hash, role="admin", revoked=True
                ),
            ]
        )
        await session.commit()

    assert (
        await client.get("/me", headers={"X-API-Key": "sk_sentinel_unknown"})
    ).status_code == 401
    assert (await client.get("/me", headers={"X-API-Key": revoked_raw})).status_code == 401
    # An invalid Authorization header must fail closed even if a valid API key is also present.
    response = await client.get(
        "/me",
        headers={"Authorization": "Bearer garbage.token.value", "X-API-Key": active_raw},
    )
    assert response.status_code == 401
    assert (await client.get("/me", headers={"X-API-Key": active_raw})).status_code == 200


async def test_local_bypass_only_when_auth_disabled_in_local(
    client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SENTINELOS_ENV", "local")
    monkeypatch.setenv("SENTINELOS_AUTH_ENABLED", "false")
    get_settings.cache_clear()

    first = await client.get("/me")
    assert first.status_code == 200
    body = first.json()
    assert body["auth_method"] == "local_bypass"
    assert body["role"] == "admin"
    assert body["actor"] == "local-dev"

    second = await client.get("/admin/settings")
    assert second.status_code == 200

    # The local organization is created once and reused.
    third = await client.get("/me")
    assert third.json()["org_id"] == body["org_id"]
    async with session_factory() as session:
        org_count = (
            await session.execute(select(func.count()).select_from(Organization))
        ).scalar_one()
    assert org_count == 1


def test_settings_reject_disabled_auth_in_production(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENTINELOS_ENV", "prod")
    monkeypatch.setenv("SENTINELOS_AUTH_ENABLED", "false")
    with pytest.raises(ValidationError, match="SENTINELOS_AUTH_ENABLED"):
        Settings(_env_file=None)


# ===========================================================================
# Supabase JWT (asymmetric JWKS: RS256 + ES256)
# ===========================================================================
def _b64u_uint(value: int) -> str:
    length = max(1, (value.bit_length() + 7) // 8)
    return base64.urlsafe_b64encode(value.to_bytes(length, "big")).rstrip(b"=").decode("ascii")


def _rsa_jwk(kid: str, alg: str = "RS256") -> tuple[Any, dict[str, Any]]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = private_key.public_key().public_numbers()
    jwk = {
        "kty": "RSA",
        "kid": kid,
        "use": "sig",
        "alg": alg,
        "n": _b64u_uint(numbers.n),
        "e": _b64u_uint(numbers.e),
    }
    return private_key, jwk


def _enable_jwks_auth(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENTINELOS_ENV", "local")
    monkeypatch.setenv("SENTINELOS_AUTH_ENABLED", "true")
    monkeypatch.setenv("SUPABASE_URL", "https://demo.supabase.co")
    monkeypatch.setenv("SUPABASE_JWT_SECRET", "")
    get_settings.cache_clear()
    clear_jwks_cache()


async def test_rs256_jwks_verification_cache_and_key_rotation(
    client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _enable_jwks_auth(monkeypatch)
    org_id = await _seed_org(session_factory)
    await _seed_membership(session_factory, org_id, "user-rs", role="viewer")

    key1, jwk1 = _rsa_jwk("key-1")
    key2, jwk2 = _rsa_jwk("key-2")
    now = int(time.time())
    claims = {"sub": "user-rs", "aud": "authenticated", "exp": now + 3600}
    token1 = jwt.encode(claims, key1, algorithm="RS256", headers={"kid": "key-1"})
    token2 = jwt.encode(claims, key2, algorithm="RS256", headers={"kid": "key-2"})
    token_unknown = jwt.encode(claims, key2, algorithm="RS256", headers={"kid": "rotated-away"})

    with respx.mock(assert_all_called=False) as mock:
        route = mock.get(JWKS_URL).mock(return_value=httpx.Response(200, json={"keys": [jwk1]}))

        first = await client.get("/me", headers=_bearer(token1))
        assert first.status_code == 200
        assert first.json()["auth_method"] == "jwt"
        assert first.json()["user_id"] == "user-rs"
        assert route.call_count == 1

        cached = await client.get("/me", headers=_bearer(token1))
        assert cached.status_code == 200
        assert route.call_count == 1  # served from JWKS cache

        # Key rotation: unknown kid triggers exactly one forced refresh.
        route.mock(return_value=httpx.Response(200, json={"keys": [jwk2]}))
        rotated = await client.get("/me", headers=_bearer(token2))
        assert rotated.status_code == 200
        assert route.call_count == 2

        unknown = await client.get("/me", headers=_bearer(token_unknown))
        assert unknown.status_code == 401
        assert route.call_count == 3


async def test_es256_jwks_verification(
    client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _enable_jwks_auth(monkeypatch)
    org_id = await _seed_org(session_factory)
    await _seed_membership(session_factory, org_id, "user-ec", role="approver")

    private_key = ec.generate_private_key(ec.SECP256R1())
    numbers = private_key.public_key().public_numbers()
    jwk = {
        "kty": "EC",
        "crv": "P-256",
        "kid": "ec-key-1",
        "use": "sig",
        "alg": "ES256",
        "x": _b64u_uint(numbers.x),
        "y": _b64u_uint(numbers.y),
    }
    token = jwt.encode(
        {"sub": "user-ec", "aud": "authenticated", "exp": int(time.time()) + 3600},
        private_key,
        algorithm="ES256",
        headers={"kid": "ec-key-1"},
    )
    with respx.mock(assert_all_called=False) as mock:
        mock.get(JWKS_URL).mock(return_value=httpx.Response(200, json={"keys": [jwk]}))
        response = await client.get("/me", headers=_bearer(token))
    assert response.status_code == 200
    assert response.json()["role"] == "approver"
    assert response.json()["auth_method"] == "jwt"


@pytest.mark.parametrize("failure", ["http_500", "connect_error", "bad_json", "no_keys"])
async def test_jwks_unavailable_fails_closed_with_503(
    client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    _enable_jwks_auth(monkeypatch)
    private_key, _ = _rsa_jwk("key-1")
    token = jwt.encode(
        {"sub": "user-rs", "aud": "authenticated", "exp": int(time.time()) + 3600},
        private_key,
        algorithm="RS256",
        headers={"kid": "key-1"},
    )
    with respx.mock(assert_all_called=False) as mock:
        route = mock.get(JWKS_URL)
        if failure == "http_500":
            route.mock(return_value=httpx.Response(500, text="upstream error"))
        elif failure == "connect_error":
            route.mock(side_effect=httpx.ConnectError("dns failure"))
        elif failure == "bad_json":
            route.mock(return_value=httpx.Response(200, text="not-json"))
        else:
            route.mock(return_value=httpx.Response(200, json={"keys": []}))
        response = await client.get("/me", headers=_bearer(token))
    assert response.status_code == 503


async def test_asymmetric_jwt_without_supabase_url_returns_503(
    client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _enable_jwks_auth(monkeypatch)
    monkeypatch.setenv("SUPABASE_URL", "")
    get_settings.cache_clear()
    private_key, _ = _rsa_jwk("key-1")
    token = jwt.encode(
        {"sub": "user-rs", "aud": "authenticated", "exp": int(time.time()) + 3600},
        private_key,
        algorithm="RS256",
        headers={"kid": "key-1"},
    )
    response = await client.get("/me", headers=_bearer(token))
    assert response.status_code == 503


async def test_rs256_header_with_hmac_signature_is_rejected(
    client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _enable_jwks_auth(monkeypatch)
    # Even if a legacy HS secret is configured, an RS256-header token is only ever
    # verified with the JWKS public key (no algorithm-confusion downgrade).
    monkeypatch.setenv("SUPABASE_JWT_SECRET", SUPABASE_SECRET)
    get_settings.cache_clear()

    hmac_token = jwt.encode(
        {"sub": "user-rs", "aud": "authenticated", "exp": int(time.time()) + 3600},
        SUPABASE_SECRET,
        algorithm="HS256",
        headers={"kid": "key-1"},
    )
    parts = hmac_token.split(".")
    forged_header = (
        base64.urlsafe_b64encode(b'{"alg":"RS256","typ":"JWT","kid":"key-1"}').rstrip(b"=").decode()
    )
    confused = ".".join([forged_header, parts[1], parts[2]])
    _, jwk = _rsa_jwk("key-1")
    with respx.mock(assert_all_called=False) as mock:
        mock.get(JWKS_URL).mock(return_value=httpx.Response(200, json={"keys": [jwk]}))
        response = await client.get("/me", headers=_bearer(confused))
    assert response.status_code == 401
