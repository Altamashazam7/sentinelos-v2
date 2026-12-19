"""Tests for single-use, 30-second WebSocket tickets (memory + Redis paths)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
from typing import Any
from uuid import UUID, uuid4

import pytest

from app.models import Role
from app.security import (
    WS_TICKET_TTL_SECONDS,
    Principal,
    WsTicketClaims,
    WsTicketStore,
    close_ws_ticket_store,
    get_ws_ticket_store,
    reset_ws_ticket_store,
)


@pytest.fixture
def principal() -> Principal:
    return Principal(
        org_id=uuid4(),
        role=Role.APPROVER,
        auth_method="jwt",
        user_id="supabase-user-1",
        email="approver@acme.test",
    )


@pytest.fixture
def incident_id() -> UUID:
    return uuid4()


class FakeRedis:
    """Minimal async Redis double implementing the methods the ticket store uses."""

    def __init__(self, *, fail_set: bool = False, fail_getdel: bool = False) -> None:
        self.data: dict[str, str] = {}
        self.set_calls: list[dict[str, Any]] = []
        self.getdel_calls: list[str] = []
        self.closed = False
        self.fail_set = fail_set
        self.fail_getdel = fail_getdel

    async def set(self, key: str, value: str, *, px: int | None = None) -> bool:
        self.set_calls.append({"key": key, "value": value, "px": px})
        if self.fail_set:
            raise ConnectionError("redis unavailable for SET")
        self.data[key] = value
        return True

    async def getdel(self, key: str) -> str | None:
        self.getdel_calls.append(key)
        if self.fail_getdel:
            raise ConnectionError("redis unavailable for GETDEL")
        return self.data.pop(key, None)

    async def aclose(self) -> None:
        self.closed = True
        return None


async def test_issue_returns_short_lived_ticket_and_consume_redeems_once(
    principal: Principal, incident_id: UUID
) -> None:
    store = WsTicketStore(redis_url=None)
    before = time.time()
    grant = await store.issue(incident_id=incident_id, principal=principal)
    after = time.time()

    assert grant.expires_in == 30 == WS_TICKET_TTL_SECONDS
    assert len(grant.ticket) >= 40
    # Raw ticket is never used as a storage key.
    assert all(grant.ticket not in key for key in store._memory)
    assert any(
        key == "sentinelos:ws:ticket:" + hashlib.sha256(grant.ticket.encode()).hexdigest()
        for key in store._memory
    )

    claims = await store.consume(grant.ticket)
    assert isinstance(claims, WsTicketClaims)
    assert claims.incident_id == incident_id
    assert claims.org_id == principal.org_id
    assert claims.role == Role.APPROVER
    assert claims.auth_method == "jwt"
    assert claims.user_id == "supabase-user-1"
    assert claims.email == "approver@acme.test"
    assert before + 30 <= claims.expires_at <= after + 30 + 0.001

    # Single-use: second redemption fails.
    assert await store.consume(grant.ticket) is None


async def test_consume_rejects_unknown_empty_or_garbage_tickets(
    principal: Principal, incident_id: UUID
) -> None:
    store = WsTicketStore(redis_url=None)
    await store.issue(incident_id=incident_id, principal=principal)

    assert await store.consume("") is None
    assert await store.consume("   ") is None
    assert await store.consume("not-a-real-ticket") is None
    assert await store.consume("x" * 600) is None
    assert await store.consume(None) is None  # type: ignore[arg-type]


async def test_ticket_expires_after_ttl(principal: Principal, incident_id: UUID) -> None:
    store = WsTicketStore(redis_url=None)
    grant = await store.issue(incident_id=incident_id, principal=principal, ttl_seconds=0.05)
    assert grant.expires_in == 1  # ceil(0.05)
    await asyncio.sleep(0.09)
    assert await store.consume(grant.ticket) is None


async def test_default_ttl_comes_from_store_configuration(
    principal: Principal, incident_id: UUID
) -> None:
    store = WsTicketStore(redis_url=None, ttl_seconds=15)
    grant = await store.issue(incident_id=incident_id, principal=principal)
    assert grant.expires_in == 15
    claims = await store.consume(grant.ticket)
    assert claims is not None
    assert claims.expires_at > time.time()


@pytest.mark.parametrize("bad_ttl", [0, -1, -0.5])
async def test_non_positive_ttl_is_rejected(
    principal: Principal, incident_id: UUID, bad_ttl: float
) -> None:
    store = WsTicketStore(redis_url=None)
    with pytest.raises(ValueError, match="ttl_seconds"):
        await store.issue(incident_id=incident_id, principal=principal, ttl_seconds=bad_ttl)
    with pytest.raises(ValueError, match="ttl_seconds"):
        WsTicketStore(redis_url=None, ttl_seconds=int(bad_ttl))


async def test_concurrent_consume_redeems_exactly_once(
    principal: Principal, incident_id: UUID
) -> None:
    store = WsTicketStore(redis_url=None)
    grant = await store.issue(incident_id=incident_id, principal=principal)
    results = await asyncio.gather(*(store.consume(grant.ticket) for _ in range(25)))
    redeemed = [claims for claims in results if claims is not None]
    assert len(redeemed) == 1


async def test_expired_entries_are_purged_from_memory(
    principal: Principal, incident_id: UUID
) -> None:
    store = WsTicketStore(redis_url=None)
    await store.issue(incident_id=incident_id, principal=principal, ttl_seconds=0.02)
    await asyncio.sleep(0.05)
    await store.issue(incident_id=incident_id, principal=principal, ttl_seconds=30)
    assert len(store._memory) == 1


async def test_redis_backend_stores_hashed_key_with_ttl_and_getdel(
    principal: Principal, incident_id: UUID
) -> None:
    fake = FakeRedis()
    store = WsTicketStore(redis_client=fake)
    grant = await store.issue(incident_id=incident_id, principal=principal)

    expected_key = "sentinelos:ws:ticket:" + hashlib.sha256(grant.ticket.encode()).hexdigest()
    assert len(fake.set_calls) == 1
    call = fake.set_calls[0]
    assert call["key"] == expected_key
    assert call["px"] == 30_000
    assert grant.ticket not in call["key"]
    assert store._memory == {}

    stored_payload = json.loads(fake.data[expected_key])
    assert stored_payload["incident_id"] == str(incident_id)
    assert stored_payload["org_id"] == str(principal.org_id)
    assert stored_payload["role"] == "approver"
    assert "eyJ" not in fake.data[expected_key]  # no raw token was ever passed in

    claims = await store.consume(grant.ticket)
    assert claims is not None
    assert claims.incident_id == incident_id
    assert claims.org_id == principal.org_id
    assert fake.getdel_calls == [expected_key]
    assert fake.data == {}
    assert await store.consume(grant.ticket) is None
    assert len(fake.getdel_calls) == 2


async def test_redis_set_failure_falls_back_to_memory_and_opens_circuit(
    principal: Principal, incident_id: UUID
) -> None:
    fake = FakeRedis(fail_set=True)
    store = WsTicketStore(redis_client=fake, failure_cooldown_seconds=60)
    grant = await store.issue(incident_id=incident_id, principal=principal)

    assert len(fake.set_calls) == 1  # attempted Redis once
    claims = await store.consume(grant.ticket)
    assert claims is not None and claims.incident_id == incident_id
    assert fake.getdel_calls == []  # circuit breaker skipped Redis during cooldown

    # Subsequent issues stay on the in-memory fallback without hammering Redis.
    second = await store.issue(incident_id=incident_id, principal=principal)
    assert len(fake.set_calls) == 1
    assert await store.consume(second.ticket) is not None
    assert await store.consume(grant.ticket) is None


async def test_redis_consume_failure_fails_closed(principal: Principal, incident_id: UUID) -> None:
    fake = FakeRedis()
    store = WsTicketStore(redis_client=fake, failure_cooldown_seconds=60)
    grant = await store.issue(incident_id=incident_id, principal=principal)
    fake.fail_getdel = True

    # The ticket lives only in Redis; if Redis cannot redeem it we fail closed.
    assert await store.consume(grant.ticket) is None
    assert len(fake.getdel_calls) == 1
    # Breaker open: no second Redis attempt, still denied.
    assert await store.consume(grant.ticket) is None
    assert len(fake.getdel_calls) == 1


async def test_unreachable_redis_url_falls_back_to_memory_quickly(
    principal: Principal, incident_id: UUID
) -> None:
    # Port 1 on loopback refuses connections; the store must fall back without stalling.
    store = WsTicketStore(
        redis_url="redis://127.0.0.1:1/0",
        redis_timeout_seconds=0.25,
        failure_cooldown_seconds=60,
    )
    started = time.perf_counter()
    grant = await store.issue(incident_id=incident_id, principal=principal)
    claims = await store.consume(grant.ticket)
    second = await store.issue(incident_id=incident_id, principal=principal)
    elapsed = time.perf_counter() - started

    assert claims is not None and claims.incident_id == incident_id
    assert await store.consume(second.ticket) is not None
    assert elapsed < 2.0
    await store.aclose()


async def test_process_wide_store_is_singleton_and_resettable(
    principal: Principal, incident_id: UUID
) -> None:
    first = get_ws_ticket_store()
    assert get_ws_ticket_store() is first

    grant = await first.issue(incident_id=incident_id, principal=principal)
    assert grant.expires_in == 30
    claims = await first.consume(grant.ticket)
    assert claims is not None and claims.org_id == principal.org_id

    reset_ws_ticket_store()
    second = get_ws_ticket_store()
    assert second is not first
    # Tickets issued by the old in-memory store do not survive a reset.
    other_grant = await first.issue(incident_id=incident_id, principal=principal)
    assert await second.consume(other_grant.ticket) is None
    await close_ws_ticket_store()
    assert get_ws_ticket_store() is not second


async def test_api_key_principal_claims_round_trip(principal: Principal, incident_id: UUID) -> None:
    api_principal = Principal(
        org_id=principal.org_id,
        role=Role.ADMIN,
        auth_method="api_key",
        api_key_id=uuid4(),
        api_key_name="ci-runner",
    )
    store = WsTicketStore(redis_url=None)
    grant = await store.issue(incident_id=incident_id, principal=api_principal)
    claims = await store.consume(grant.ticket)
    assert claims is not None
    assert claims.auth_method == "api_key"
    assert claims.role == Role.ADMIN
    assert claims.api_key_id == api_principal.api_key_id
    assert claims.api_key_name == "ci-runner"
    assert claims.user_id is None and claims.email is None
