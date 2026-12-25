"""Authentication, authorization, webhook verification, WS tickets and secret/PII scrubbing."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import json
import math
import re
import secrets
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Annotated, Any, Literal
from uuid import UUID

import httpx
import jwt
from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_db
from app.models import ApiKey, Membership, Organization, Plan, Role, utcnow
from app.settings import Settings, get_settings

# ===========================================================================
# 1. Secret & PII scrubber (applied BEFORE every LiteLLM call and Langfuse trace)
# ===========================================================================
_PLACEHOLDER_PREFIX = "[REDACTED"


def _redacted(kind: str) -> str:
    return f"[REDACTED:{kind}]"


_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
    r"[\s\S]*?"
    r"(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|$)"
)
_ANTHROPIC_KEY_RE = re.compile(r"\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}\b")
_OPENAI_KEY_RE = re.compile(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b")
_GITHUB_TOKEN_RE = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")
_AWS_ACCESS_KEY_RE = re.compile(
    r"\b(?:AKIA|ASIA|AIDA|AROA|AIPA|ANPA|ANVA|A3T[A-Z0-9])[A-Z0-9]{16}\b"
)
_GOOGLE_API_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")
_GOOGLE_OAUTH_SECRET_RE = re.compile(r"\bGOCSPX-[A-Za-z0-9_-]{20,}\b")
_STRIPE_KEY_RE = re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b")
_STRIPE_WEBHOOK_SECRET_RE = re.compile(r"\bwhsec_[A-Za-z0-9]{16,}\b")
_SUPABASE_SECRET_KEY_RE = re.compile(r"\bsb_secret_[A-Za-z0-9_-]{16,}\b")
_SLACK_TOKEN_RE = re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_BEARER_RE = re.compile(
    r"(?i)\b(Bearer)\s+(?!token\b|tokens\b|authentication\b|authorization\b|header\b|scheme\b)"
    r"([A-Za-z0-9._~+/=-]{8,})"
)
_URL_PASSWORD_RE = re.compile(
    r"(?<![A-Za-z0-9+.-])"
    r"([A-Za-z][A-Za-z0-9+.-]{0,31}+://[^:/\s@]++:)([^@/\s]++)@"
)
_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&;](?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?token|auth)=)"
    r"([^&\s'\"#]+)"
)
_GENERIC_ASSIGNMENT_RE = re.compile(
    r"""(?ix)
    \b(
        password|passwd|pwd|secret|client[_-]?secret|api[_-]?key|apikey|
        access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|token|
        private[_-]?key|service[_-]?role[_-]?key|webhook[_-]?secret
    )\b
    (["']?\s*[:=]\s*)
    (?:
        (["'])([^"'\s]+)\3
        |
        ([^\s"'`,;&]+)
    )
    """
)
_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]++)@([A-Za-z0-9-]++(?:\.[A-Za-z0-9-]++)+)"
)
_PRESERVED_GIT_EMAILS: frozenset[tuple[str, str]] = frozenset(
    {("git", "github.com"), ("git", "gitlab.com"), ("git", "bitbucket.org")}
)

# Rules applied in order. More specific credential formats run before generic
# key=value redaction so the audit-friendly labels stay accurate.
_SECRET_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (_PRIVATE_KEY_RE, _redacted("PRIVATE_KEY")),
    (_ANTHROPIC_KEY_RE, _redacted("ANTHROPIC_KEY")),
    (_OPENAI_KEY_RE, _redacted("OPENAI_KEY")),
    (_GITHUB_TOKEN_RE, _redacted("GITHUB_TOKEN")),
    (_AWS_ACCESS_KEY_RE, _redacted("AWS_ACCESS_KEY")),
    (_GOOGLE_OAUTH_SECRET_RE, _redacted("GOOGLE_OAUTH_SECRET")),
    (_GOOGLE_API_KEY_RE, _redacted("GOOGLE_API_KEY")),
    (_STRIPE_KEY_RE, _redacted("STRIPE_KEY")),
    (_STRIPE_WEBHOOK_SECRET_RE, _redacted("STRIPE_WEBHOOK_SECRET")),
    (_SUPABASE_SECRET_KEY_RE, _redacted("SUPABASE_SECRET_KEY")),
    (_SLACK_TOKEN_RE, _redacted("SLACK_TOKEN")),
    (_JWT_RE, _redacted("JWT")),
    (_BEARER_RE, rf"\1 {_redacted('BEARER_TOKEN')}"),
    (_URL_PASSWORD_RE, rf"\1{_redacted('URL_PASSWORD')}@"),
    (_QUERY_SECRET_RE, rf"\1{_redacted('QUERY_SECRET')}"),
)


def _redact_assignment(match: re.Match[str]) -> str:
    name, separator, quote, quoted_value, bare_value = match.groups()
    value = quoted_value if quoted_value is not None else bare_value
    if value is None:
        return match.group(0)
    if value.startswith(_PLACEHOLDER_PREFIX):
        return match.group(0)
    if quote:
        return f"{name}{separator}{quote}{_redacted('SECRET')}{quote}"
    return f"{name}{separator}{_redacted('SECRET')}"


def _redact_email(match: re.Match[str]) -> str:
    local, domain = match.group(1).lower(), match.group(2).lower()
    if (local, domain) in _PRESERVED_GIT_EMAILS:
        return match.group(0)
    return _redacted("EMAIL")


def scrub_text(text: str) -> str:
    """Redact secrets, credentials and emails from free-form text. Idempotent."""

    if not text or not isinstance(text, str):
        return text
    cleaned = text
    for pattern, replacement in _SECRET_RULES:
        cleaned = pattern.sub(replacement, cleaned)
    cleaned = _GENERIC_ASSIGNMENT_RE.sub(_redact_assignment, cleaned)
    cleaned = _EMAIL_RE.sub(_redact_email, cleaned)
    return cleaned


_SENSITIVE_KEY_EXACT: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy_authorization",
        "cookie",
        "set_cookie",
        "password",
        "passwd",
        "pwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "access_key",
        "secret_key",
        "private_key",
        "client_secret",
        "access_token",
        "refresh_token",
        "id_token",
        "x_api_key",
        "x_hub_signature_256",
        "sentry_hook_signature",
        "stripe_signature",
    }
)
_SENSITIVE_KEY_SUFFIXES: tuple[str, ...] = (
    "_password",
    "_passwd",
    "_pwd",
    "_secret",
    "_token",
    "_api_key",
    "_apikey",
    "_access_key",
    "_private_key",
    "_secret_key",
    "_service_role_key",
    "_webhook_secret",
)
_MAX_SCRUB_DEPTH = 32


def is_sensitive_key(key: str) -> bool:
    """True when a mapping key names a credential that should never be logged/forwarded."""

    normalized = key.strip().lower().replace("-", "_")
    if normalized in _SENSITIVE_KEY_EXACT:
        return True
    return any(normalized.endswith(suffix) for suffix in _SENSITIVE_KEY_SUFFIXES)


def scrub_payload(payload: Any, *, _depth: int = 0) -> Any:
    """Recursively redact a JSON-like payload without mutating the input."""

    if _depth > _MAX_SCRUB_DEPTH:
        return _redacted("MAX_DEPTH")
    if payload is None or isinstance(payload, (bool, int, float)):
        return payload
    if isinstance(payload, str):
        return scrub_text(payload)
    if isinstance(payload, bytes):
        return scrub_text(payload.decode("utf-8", errors="replace"))
    if isinstance(payload, dict):
        cleaned_dict: dict[Any, Any] = {}
        for key, value in payload.items():
            clean_key = scrub_text(key) if isinstance(key, str) else key
            if isinstance(key, str) and is_sensitive_key(key):
                cleaned_dict[clean_key] = _redacted("SENSITIVE_VALUE")
            else:
                cleaned_dict[clean_key] = scrub_payload(value, _depth=_depth + 1)
        return cleaned_dict
    if isinstance(payload, (list, tuple, set, frozenset)):
        return [scrub_payload(item, _depth=_depth + 1) for item in payload]
    return scrub_text(str(payload))


# ===========================================================================
# 2. HMAC-SHA256 webhook verification (constant-time)
# ===========================================================================
def compute_hmac_sha256(secret: str | bytes, payload: bytes) -> str:
    """Hex-encoded HMAC-SHA256 of ``payload``."""

    key = secret.encode("utf-8") if isinstance(secret, str) else secret
    return hmac.new(key, payload, hashlib.sha256).hexdigest()


def sign_hmac_sha256(secret: str | bytes, payload: bytes, *, prefix: str = "") -> str:
    """Convenience signer used by tests and webhook simulators."""

    return f"{prefix}{compute_hmac_sha256(secret, payload)}"


def verify_hmac_signature(
    secret: str | bytes | None,
    payload: bytes,
    signature: str | None,
    *,
    prefix: str = "",
) -> bool:
    """Verify a hex HMAC-SHA256 signature in constant time.

    ``prefix`` is an optional required prefix (GitHub uses ``"sha256="``). Missing,
    malformed or mismatched signatures return ``False`` and never raise.
    """

    if not secret or not isinstance(signature, str):
        return False
    key = secret.encode("utf-8") if isinstance(secret, str) else secret
    if not key:
        return False
    candidate = signature.strip()
    if prefix:
        if not candidate.startswith(prefix):
            return False
        candidate = candidate[len(prefix) :]
    if len(candidate) != 64:
        return False
    expected = compute_hmac_sha256(key, payload)
    return hmac.compare_digest(expected, candidate.lower())


def verify_stripe_signature(
    secret: str | bytes | None,
    payload: bytes,
    signature_header: str | None,
    *,
    tolerance_seconds: int = 300,
    now: float | None = None,
) -> bool:
    """Verify a ``Stripe-Signature: t=...,v1=...`` header (timestamp tolerance enforced)."""

    if not secret or not isinstance(signature_header, str) or not signature_header.strip():
        return False
    timestamp: str | None = None
    signatures: list[str] = []
    for part in signature_header.split(","):
        key, _, value = part.strip().partition("=")
        if key == "t":
            timestamp = value
        elif key == "v1" and value:
            signatures.append(value)
    if not timestamp or not signatures or not timestamp.isdigit():
        return False
    current = time.time() if now is None else now
    if tolerance_seconds >= 0 and abs(current - int(timestamp)) > tolerance_seconds:
        return False
    signed_payload = f"{timestamp}.".encode() + payload
    expected = compute_hmac_sha256(secret, signed_payload)
    return any(hmac.compare_digest(expected, candidate.lower()) for candidate in signatures)


# ===========================================================================
# 3. Supabase JWT verification (HS256 shared secret or asymmetric JWKS)
# ===========================================================================
ASYMMETRIC_JWT_ALGORITHMS: frozenset[str] = frozenset(
    {"RS256", "RS384", "RS512", "ES256", "ES384", "ES512"}
)
HMAC_JWT_ALGORITHMS: frozenset[str] = frozenset({"HS256"})


class AuthError(Exception):
    """Authentication/authorization failure carrying an HTTP status for the API layer."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int = status.HTTP_401_UNAUTHORIZED,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        if headers is not None:
            self.headers = headers
        elif status_code == status.HTTP_401_UNAUTHORIZED:
            self.headers = {"WWW-Authenticate": "Bearer"}
        else:
            self.headers = {}


class JWKSUnavailableError(AuthError):
    """Raised when the Supabase JWKS endpoint cannot be reached or is misconfigured."""

    def __init__(self, message: str) -> None:
        super().__init__(message, status_code=status.HTTP_503_SERVICE_UNAVAILABLE)


@dataclass(frozen=True, slots=True)
class _JwksCacheEntry:
    keys: tuple[dict[str, Any], ...]
    fetched_at: float


_jwks_cache: dict[str, _JwksCacheEntry] = {}
_jwks_lock = threading.Lock()


def clear_jwks_cache() -> None:
    """Drop cached JWKS keys (tests / key rotation tooling)."""

    with _jwks_lock:
        _jwks_cache.clear()


def _jwks_url(supabase_url: str) -> str:
    return f"{supabase_url.rstrip('/')}/auth/v1/.well-known/jwks.json"


async def _fetch_jwks(url: str, settings: Settings) -> tuple[dict[str, Any], ...]:
    try:
        async with httpx.AsyncClient(timeout=settings.supabase_jwks_timeout_seconds) as client:
            response = await client.get(url)
    except httpx.HTTPError as exc:
        raise JWKSUnavailableError("Unable to reach Supabase JWKS endpoint") from exc
    if response.status_code != 200:
        raise JWKSUnavailableError(f"Supabase JWKS endpoint returned HTTP {response.status_code}")
    try:
        data = response.json()
    except ValueError as exc:
        raise JWKSUnavailableError("Supabase JWKS endpoint returned invalid JSON") from exc
    keys = data.get("keys") if isinstance(data, dict) else None
    if not isinstance(keys, list):
        raise JWKSUnavailableError("Supabase JWKS response is missing 'keys'")
    usable = tuple(key for key in keys if isinstance(key, dict) and key.get("kty"))
    if not usable:
        raise JWKSUnavailableError("Supabase JWKS response contains no usable keys")
    return usable


async def _get_jwks(
    supabase_url: str, settings: Settings, *, force_refresh: bool = False
) -> tuple[dict[str, Any], ...]:
    url = _jwks_url(supabase_url)
    now = time.monotonic()
    if not force_refresh:
        with _jwks_lock:
            entry = _jwks_cache.get(url)
            if (
                entry is not None
                and (now - entry.fetched_at) < settings.supabase_jwks_cache_seconds
            ):
                return entry.keys
    keys = await _fetch_jwks(url, settings)
    with _jwks_lock:
        _jwks_cache[url] = _JwksCacheEntry(keys=keys, fetched_at=time.monotonic())
    return keys


def _select_jwk(keys: tuple[dict[str, Any], ...], header: dict[str, Any]) -> dict[str, Any] | None:
    algorithm = str(header.get("alg") or "")
    kid = header.get("kid")
    candidates = list(keys)
    if isinstance(kid, str) and kid:
        candidates = [key for key in candidates if key.get("kid") == kid]
        if not candidates:
            return None
    else:
        kid = None
    with_matching_alg = [
        key for key in candidates if not key.get("alg") or key.get("alg") == algorithm
    ]
    if with_matching_alg:
        candidates = with_matching_alg
    expected_kty = (
        "RSA" if algorithm.startswith("RS") else "EC" if algorithm.startswith("ES") else None
    )
    if expected_kty is not None:
        candidates = [key for key in candidates if key.get("kty") == expected_kty]
    candidates = [key for key in candidates if key.get("use") in (None, "sig")]
    if not candidates:
        return None
    if kid is not None or len(candidates) == 1:
        return candidates[0]
    return None


def _decode_jwt_with_key(
    token: str,
    key: Any,
    algorithms: tuple[str, ...],
    audience: str,
) -> dict[str, Any]:
    try:
        claims = jwt.decode(
            token,
            key,
            algorithms=list(algorithms),
            audience=audience,
            options={
                "require": ["exp", "aud", "sub"],
                "verify_signature": True,
                "verify_exp": True,
                "verify_aud": True,
                "verify_nbf": True,
            },
        )
    except jwt.ExpiredSignatureError as exc:
        raise AuthError("Authentication token has expired") from exc
    except jwt.InvalidAudienceError as exc:
        raise AuthError("Authentication token audience is invalid") from exc
    except jwt.PyJWTError as exc:
        raise AuthError("Invalid authentication token") from exc
    subject = claims.get("sub")
    if not isinstance(subject, str) or not subject.strip():
        raise AuthError("Authentication token is missing a subject")
    return claims


async def verify_supabase_jwt(token: str, settings: Settings) -> dict[str, Any]:
    """Verify a Supabase access token and return its claims.

    * ``HS256`` tokens are verified with ``SUPABASE_JWT_SECRET``.
    * Asymmetric tokens (``RS*``/``ES*``) are verified against Supabase's JWKS endpoint
      (``{SUPABASE_URL}/auth/v1/.well-known/jwks.json``), cached and refreshed once on an
      unknown ``kid`` for key rotation.
    * ``sub``, ``exp`` and ``aud`` are mandatory; no unverified fallback exists.
    """

    if not isinstance(token, str) or token.count(".") != 2:
        raise AuthError("Malformed authentication token")
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError as exc:
        raise AuthError("Malformed authentication token") from exc
    algorithm = header.get("alg")
    if not isinstance(algorithm, str) or not algorithm:
        raise AuthError("Authentication token is missing an algorithm")

    if algorithm in HMAC_JWT_ALGORITHMS:
        secret = settings.supabase_jwt_secret.get_secret_value()
        if not secret:
            raise AuthError(
                "Supabase HS256 JWT verification is not configured",
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            )
        return _decode_jwt_with_key(token, secret, (algorithm,), settings.supabase_jwt_audience)

    if algorithm in ASYMMETRIC_JWT_ALGORITHMS:
        if not settings.supabase_url:
            raise JWKSUnavailableError("SUPABASE_URL is required for JWKS verification")
        keys = await _get_jwks(settings.supabase_url, settings)
        jwk = _select_jwk(keys, header)
        if jwk is None and header.get("kid"):
            # Key rotation: refresh once when the kid is unknown.
            keys = await _get_jwks(settings.supabase_url, settings, force_refresh=True)
            jwk = _select_jwk(keys, header)
        if jwk is None:
            raise AuthError("Unknown token signing key")
        try:
            key = jwt.PyJWK(jwk, algorithm=algorithm).key
        except Exception as exc:  # malformed JWK from the JWKS endpoint
            raise JWKSUnavailableError("Supabase JWKS contains an invalid signing key") from exc
        return _decode_jwt_with_key(token, key, (algorithm,), settings.supabase_jwt_audience)

    raise AuthError("Unsupported token signing algorithm")


# ===========================================================================
# 4. Principals, API keys and FastAPI auth dependencies
# ===========================================================================
AuthMethod = Literal["jwt", "api_key", "local_bypass"]

ROLE_RANK: dict[Role, int] = {Role.VIEWER: 0, Role.APPROVER: 1, Role.ADMIN: 2}


@dataclass(frozen=True, slots=True)
class Principal:
    """Authenticated caller scoped to exactly one organization."""

    org_id: UUID
    role: Role
    auth_method: AuthMethod
    user_id: str | None = None
    email: str | None = None
    api_key_id: UUID | None = None
    api_key_name: str | None = None

    @property
    def actor(self) -> str:
        if self.email:
            return self.email
        if self.user_id:
            return self.user_id
        if self.api_key_name:
            return f"api_key:{self.api_key_name}"
        return "unknown"

    def has_at_least(self, minimum: Role) -> bool:
        return ROLE_RANK[self.role] >= ROLE_RANK[minimum]


API_KEY_PREFIX = "sos"
API_KEY_DISPLAY_PREFIX = f"{API_KEY_PREFIX}_"
API_KEY_DISPLAY_PREFIX_CHARS = 4


def api_key_display_prefix(raw_key: str, prefix: str = API_KEY_PREFIX) -> str:
    """Return the non-secret display prefix (tag + first 4 body chars).

    For example ``sos_a1b2`` for a key whose body starts with ``a1b2``. This is
    only for admin identification in Settings and must never include the full key.
    """

    marker = f"{prefix}_"
    if not isinstance(raw_key, str) or not raw_key.startswith(marker):
        raise ValueError("raw API key does not match the configured prefix")
    body = raw_key[len(marker) :]
    if len(body) < API_KEY_DISPLAY_PREFIX_CHARS:
        raise ValueError("raw API key body is too short for a display prefix")
    return f"{marker}{body[:API_KEY_DISPLAY_PREFIX_CHARS]}"


def hash_api_key(raw_key: str) -> str:
    """SHA-256 hex digest stored in ``api_keys.key_hash``."""

    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def generate_api_key(prefix: str = API_KEY_PREFIX) -> tuple[str, str]:
    """Return ``(raw_key, key_hash)``. Only the hash is persisted."""

    raw_key = f"{prefix}_{secrets.token_urlsafe(32)}"
    return raw_key, hash_api_key(raw_key)


def _personal_org_name(email: str | None) -> str:
    """Derive a workspace name from the verified email prefix, with a safe fallback."""

    prefix = email.split("@", 1)[0].strip() if email and "@" in email else ""
    name = f"{prefix} Workspace" if prefix else "Personal Workspace"
    return name[:255]


async def _provision_personal_org(
    db: AsyncSession, subject: str, claims: dict[str, Any]
) -> Membership:
    """Create a free personal workspace and admin membership for a first-time user.

    Runs in a single transaction. If a concurrent first request wins a uniqueness race,
    the transaction is rolled back and the existing membership is re-read.
    """

    claim_email = claims.get("email") if isinstance(claims.get("email"), str) else None
    email = claim_email.strip() if claim_email and claim_email.strip() else None
    organization = Organization(
        name=_personal_org_name(email),
        plan=Plan.FREE.value,
        monthly_run_limit=20,
        max_concurrent_sandboxes=1,
        zero_prompt_logging=True,
    )
    try:
        db.add(organization)
        await db.flush()
        membership = Membership(
            org_id=organization.id,
            supabase_user_id=subject,
            email=email,
            role=Role.ADMIN.value,
        )
        db.add(membership)
        await db.commit()
        return membership
    except IntegrityError:
        await db.rollback()
        existing = (
            await db.execute(
                select(Membership)
                .where(Membership.supabase_user_id == subject)
                .order_by(Membership.created_at.asc(), Membership.id.asc())
                .limit(1)
            )
        ).scalar_one_or_none()
        if existing is None:
            raise AuthError(
                "Could not provision organization membership",
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            ) from None
        return existing


async def _principal_from_claims(
    db: AsyncSession, claims: dict[str, Any], org_hint: str | None
) -> Principal:
    subject = str(claims["sub"]).strip()
    requested_org: UUID | None = None
    if org_hint and org_hint.strip():
        try:
            requested_org = UUID(org_hint.strip())
        except ValueError as exc:
            raise AuthError(
                "Invalid X-Org-Id header", status_code=status.HTTP_403_FORBIDDEN
            ) from exc

    async def _find_membership() -> Membership | None:
        stmt = select(Membership).where(Membership.supabase_user_id == subject)
        if requested_org is not None:
            stmt = stmt.where(Membership.org_id == requested_org)
        stmt = stmt.order_by(Membership.created_at.asc(), Membership.id.asc()).limit(1)
        return (await db.execute(stmt)).scalar_one_or_none()

    membership = await _find_membership()
    if membership is None:
        # First authenticated login: provision a personal workspace only when the user
        # has zero memberships anywhere and is not asking for a specific other org.
        has_any_membership = (
            await db.execute(
                select(Membership.id).where(Membership.supabase_user_id == subject).limit(1)
            )
        ).scalar_one_or_none()
        if has_any_membership is None and requested_org is None:
            membership = await _provision_personal_org(db, subject, claims)
        else:
            raise AuthError(
                "No organization membership for this user",
                status_code=status.HTTP_403_FORBIDDEN,
            )
    try:
        role = Role(membership.role)
    except ValueError as exc:
        raise AuthError(
            "Membership has an invalid role", status_code=status.HTTP_403_FORBIDDEN
        ) from exc
    claim_email = claims.get("email") if isinstance(claims.get("email"), str) else None
    return Principal(
        org_id=membership.org_id,
        role=role,
        auth_method="jwt",
        user_id=subject,
        email=membership.email or claim_email,
    )


def _api_key_last_used_is_stale(last_used_at: datetime | None, *, now: datetime) -> bool:
    if last_used_at is None:
        return True
    if last_used_at.tzinfo is None:
        last_used_at = last_used_at.replace(tzinfo=UTC)
    return (now - last_used_at).total_seconds() >= 60


async def _principal_from_api_key(db: AsyncSession, raw_key: str) -> Principal:
    key_hash = hash_api_key(raw_key)
    stmt = select(ApiKey).where(ApiKey.key_hash == key_hash, ApiKey.revoked.is_(False)).limit(1)
    api_key = (await db.execute(stmt)).scalar_one_or_none()
    if api_key is None:
        raise AuthError("Invalid or revoked API key")
    try:
        role = Role(api_key.role)
    except ValueError as exc:
        raise AuthError(
            "API key has an invalid role", status_code=status.HTTP_403_FORBIDDEN
        ) from exc

    now = utcnow()
    if _api_key_last_used_is_stale(api_key.last_used_at, now=now):
        api_key.last_used_at = now
        await db.commit()

    return Principal(
        org_id=api_key.org_id,
        role=role,
        auth_method="api_key",
        api_key_id=api_key.id,
        api_key_name=api_key.name,
    )


async def _local_principal(db: AsyncSession) -> Principal:
    """Local-only bypass used when ``SENTINELOS_AUTH_ENABLED=false`` and env is local."""

    stmt = (
        select(Organization).order_by(Organization.created_at.asc(), Organization.id.asc()).limit(1)
    )
    organization = (await db.execute(stmt)).scalar_one_or_none()
    if organization is None:
        organization = Organization(
            name="Local Development", plan=Plan.FREE.value, monthly_run_limit=10
        )
        db.add(organization)
        await db.commit()
        await db.refresh(organization)
    return Principal(
        org_id=organization.id,
        role=Role.ADMIN,
        auth_method="local_bypass",
        user_id="local-dev",
    )


async def get_current_principal(
    request: Request,
    db: Annotated[AsyncSession, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> Principal:
    """FastAPI dependency resolving the caller from Bearer JWT or ``X-API-Key``."""

    try:
        if not settings.sentinelos_auth_enabled:
            if settings.sentinelos_env != "local":
                raise AuthError(
                    "Authentication is disabled; refusing requests outside local environment",
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                )
            return await _local_principal(db)

        authorization = request.headers.get("authorization")
        api_key_header = request.headers.get("x-api-key")
        org_hint = request.headers.get("x-org-id")

        if authorization is not None:
            scheme, _, credentials = authorization.partition(" ")
            token = credentials.strip()
            if scheme.lower() != "bearer" or not token:
                raise AuthError("Authorization header must use the Bearer scheme")
            claims = await verify_supabase_jwt(token, settings)
            return await _principal_from_claims(db, claims, org_hint)

        if api_key_header is not None and api_key_header.strip():
            return await _principal_from_api_key(db, api_key_header.strip())

        raise AuthError("Missing authentication credentials")
    except AuthError as exc:
        raise HTTPException(
            status_code=exc.status_code, detail=exc.message, headers=exc.headers
        ) from exc


def require_role(minimum: Role) -> Any:
    """Return a FastAPI dependency that requires at least ``minimum`` role."""

    async def _require(
        principal: Annotated[Principal, Depends(get_current_principal)],
    ) -> Principal:
        if not principal.has_at_least(minimum):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Requires role '{minimum.value}' or higher",
            )
        return principal

    return _require


require_viewer = require_role(Role.VIEWER)
require_approver = require_role(Role.APPROVER)
require_admin = require_role(Role.ADMIN)


# ===========================================================================
# 5. Single-use, short-lived WebSocket tickets (Redis with in-memory fallback)
# ===========================================================================
WS_TICKET_TTL_SECONDS = 30
WS_TICKET_MAX_LENGTH = 512


@dataclass(frozen=True, slots=True)
class WsTicketGrant:
    ticket: str
    expires_in: int


@dataclass(frozen=True, slots=True)
class WsTicketClaims:
    incident_id: UUID
    org_id: UUID
    role: Role
    auth_method: str
    user_id: str | None = None
    email: str | None = None
    api_key_id: UUID | None = None
    api_key_name: str | None = None
    expires_at: float = 0.0


def _encode_ticket_claims(claims: WsTicketClaims) -> str:
    return json.dumps(
        {
            "incident_id": str(claims.incident_id),
            "org_id": str(claims.org_id),
            "role": claims.role.value,
            "auth_method": claims.auth_method,
            "user_id": claims.user_id,
            "email": claims.email,
            "api_key_id": str(claims.api_key_id) if claims.api_key_id else None,
            "api_key_name": claims.api_key_name,
            "expires_at": claims.expires_at,
        },
        separators=(",", ":"),
    )


def _decode_ticket_claims(raw: str) -> WsTicketClaims | None:
    try:
        data = json.loads(raw)
        if not isinstance(data, dict):
            return None
        return WsTicketClaims(
            incident_id=UUID(data["incident_id"]),
            org_id=UUID(data["org_id"]),
            role=Role(data["role"]),
            auth_method=str(data.get("auth_method") or ""),
            user_id=data.get("user_id"),
            email=data.get("email"),
            api_key_id=UUID(data["api_key_id"]) if data.get("api_key_id") else None,
            api_key_name=data.get("api_key_name"),
            expires_at=float(data["expires_at"]),
        )
    except (ValueError, TypeError, KeyError, json.JSONDecodeError):
        return None


class WsTicketStore:
    """Issues and atomically consumes single-use WebSocket tickets.

    Tickets are random 256-bit tokens; the store key is the SHA-256 of the ticket, so raw
    tickets never sit in Redis keys. If no Redis URL is configured — or Redis raises — the
    store transparently falls back to a thread-safe in-memory map with a short circuit-breaker
    so repeated Redis outages never add latency to websocket setup.
    """

    def __init__(
        self,
        redis_url: str | None = None,
        *,
        redis_client: Any | None = None,
        key_prefix: str = "sentinelos:ws:ticket:",
        ttl_seconds: int = WS_TICKET_TTL_SECONDS,
        failure_cooldown_seconds: float = 30.0,
        redis_timeout_seconds: float = 1.0,
    ) -> None:
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        self._redis_url = (redis_url or "").strip() or None
        self._redis: Any | None = redis_client
        self._injected_redis = redis_client is not None
        self._key_prefix = key_prefix
        self.default_ttl_seconds = int(ttl_seconds)
        self._failure_cooldown_seconds = failure_cooldown_seconds
        self._redis_timeout_seconds = redis_timeout_seconds
        self._redis_down_until = 0.0
        self._memory: dict[str, tuple[str, float]] = {}
        self._lock = threading.Lock()

    def _storage_key(self, ticket: str) -> str:
        digest = hashlib.sha256(ticket.encode("utf-8")).hexdigest()
        return f"{self._key_prefix}{digest}"

    def _usable_redis(self) -> Any | None:
        if time.monotonic() < self._redis_down_until:
            return None
        if self._redis is None and self._redis_url:
            try:
                from redis.asyncio import Redis

                self._redis = Redis.from_url(
                    self._redis_url,
                    decode_responses=True,
                    socket_connect_timeout=self._redis_timeout_seconds,
                    socket_timeout=self._redis_timeout_seconds,
                )
            except Exception:
                self._redis_down_until = time.monotonic() + self._failure_cooldown_seconds
                return None
        return self._redis

    async def _record_redis_failure(self) -> None:
        self._redis_down_until = time.monotonic() + self._failure_cooldown_seconds
        if self._redis is not None and not self._injected_redis:
            with contextlib.suppress(Exception):
                await self._redis.aclose()
            self._redis = None

    def _purge_expired_locked(self, now: float) -> None:
        expired = [key for key, (_, expires_at) in self._memory.items() if expires_at <= now]
        for key in expired:
            self._memory.pop(key, None)

    async def issue(
        self,
        *,
        incident_id: UUID,
        principal: Principal,
        ttl_seconds: float | None = None,
    ) -> WsTicketGrant:
        """Create a single-use ticket bound to ``incident_id``, org and role."""

        ttl = float(self.default_ttl_seconds if ttl_seconds is None else ttl_seconds)
        if ttl <= 0:
            raise ValueError("ttl_seconds must be positive")
        now = time.time()
        expires_at = now + ttl
        claims = WsTicketClaims(
            incident_id=incident_id,
            org_id=principal.org_id,
            role=principal.role,
            auth_method=principal.auth_method,
            user_id=principal.user_id,
            email=principal.email,
            api_key_id=principal.api_key_id,
            api_key_name=principal.api_key_name,
            expires_at=expires_at,
        )
        ticket = secrets.token_urlsafe(32)
        payload = _encode_ticket_claims(claims)
        storage_key = self._storage_key(ticket)

        stored_in_redis = False
        redis = self._usable_redis()
        if redis is not None:
            try:
                result = await asyncio.wait_for(
                    redis.set(storage_key, payload, px=max(1, int(ttl * 1000))),
                    timeout=self._redis_timeout_seconds,
                )
                stored_in_redis = bool(result)
            except Exception:
                await self._record_redis_failure()

        if not stored_in_redis:
            with self._lock:
                self._purge_expired_locked(now)
                self._memory[storage_key] = (payload, expires_at)
        return WsTicketGrant(ticket=ticket, expires_in=int(math.ceil(ttl)))

    async def consume(self, ticket: str) -> WsTicketClaims | None:
        """Atomically redeem a ticket. Returns ``None`` if unknown, used or expired."""

        if not isinstance(ticket, str):
            return None
        candidate = ticket.strip()
        if not candidate or len(candidate) > WS_TICKET_MAX_LENGTH:
            return None
        storage_key = self._storage_key(candidate)
        raw: str | None = None

        redis = self._usable_redis()
        if redis is not None:
            try:
                value = await asyncio.wait_for(
                    redis.getdel(storage_key), timeout=self._redis_timeout_seconds
                )
                if isinstance(value, bytes):
                    value = value.decode("utf-8", errors="replace")
                if isinstance(value, str):
                    raw = value
            except Exception:
                await self._record_redis_failure()

        if raw is None:
            with self._lock:
                entry = self._memory.pop(storage_key, None)
            if entry is None:
                return None
            raw, expires_at = entry
            if expires_at <= time.time():
                return None

        claims = _decode_ticket_claims(raw)
        if claims is None or claims.expires_at <= time.time():
            return None
        return claims

    async def aclose(self) -> None:
        if self._redis is not None and not self._injected_redis:
            with contextlib.suppress(Exception):
                await self._redis.aclose()
        if not self._injected_redis:
            self._redis = None


_ws_ticket_store: WsTicketStore | None = None
_ws_ticket_store_key: str | None = None


def get_ws_ticket_store(settings: Settings | None = None) -> WsTicketStore:
    """Return the process-wide ticket store for the configured Redis URL."""

    global _ws_ticket_store, _ws_ticket_store_key
    settings = settings or get_settings()
    key = (settings.redis_url or "").strip()
    if _ws_ticket_store is None or _ws_ticket_store_key != key:
        _ws_ticket_store = WsTicketStore(
            redis_url=key or None,
            ttl_seconds=settings.ws_ticket_ttl_seconds,
            redis_timeout_seconds=settings.redis_socket_timeout_seconds,
        )
        _ws_ticket_store_key = key
    return _ws_ticket_store


async def close_ws_ticket_store() -> None:
    """Close and forget the process-wide ticket store (app shutdown)."""

    global _ws_ticket_store, _ws_ticket_store_key
    store = _ws_ticket_store
    _ws_ticket_store = None
    _ws_ticket_store_key = None
    if store is not None:
        await store.aclose()


def reset_ws_ticket_store() -> None:
    """Forget the process-wide ticket store without awaiting (tests)."""

    global _ws_ticket_store, _ws_ticket_store_key
    _ws_ticket_store = None
    _ws_ticket_store_key = None
