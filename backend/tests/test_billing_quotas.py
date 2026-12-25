"""Phase 9 tests: billing plans, quota enforcement, RBAC matrix and settings hardening."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import httpx
import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db import get_db
from app.main import create_app
from app.models import (
    ApiKey,
    Incident,
    IncidentStatus,
    Organization,
    Plan,
    Repository,
    Role,
    UsageLedger,
)
from app.pipeline.orchestrator import run_incident
from app.schemas import (
    ArchitectureRisk,
    EvolveReport,
    RefactoringRFC,
    RootCauseHypothesis,
)
from app.security import generate_api_key
from app.services.billing import (
    PLAN_DEFINITIONS,
    OrgUsage,
    QuotaExceededError,
    current_billing_period,
    enforce_monthly_quota,
    get_org_usage,
)
from app.services.llm_router import LLMResult
from app.settings import get_settings

STRIPE_SECRET = "whsec_phase9_test_secret_1234567890"


# ===========================================================================
# Helpers
# ===========================================================================
def _configure_env(
    monkeypatch: pytest.MonkeyPatch,
    *,
    auth_enabled: bool = True,
    **values: str,
) -> None:
    monkeypatch.setenv("SENTINELOS_ENV", "local")
    monkeypatch.setenv("SENTINELOS_AUTH_ENABLED", "true" if auth_enabled else "false")
    monkeypatch.setenv("REDIS_URL", "")
    for key, value in values.items():
        monkeypatch.setenv(key, value)
    get_settings.cache_clear()


def _build_test_app(session_factory: async_sessionmaker[AsyncSession]) -> Any:
    app = create_app(get_settings())

    async def _override_get_db() -> AsyncIterator[AsyncSession]:
        async with session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_get_db
    return app


async def _seed_org(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    name: str = "Acme",
    plan: Plan | str = Plan.FREE,
    monthly_run_limit: int = 10,
    stripe_customer_id: str | None = None,
    created_at: datetime | None = None,
) -> UUID:
    async with session_factory() as session:
        values: dict[str, Any] = {
            "name": name,
            "plan": Plan(plan).value if isinstance(plan, str) else plan.value,
            "monthly_run_limit": monthly_run_limit,
            "stripe_customer_id": stripe_customer_id,
        }
        if created_at is not None:
            values["created_at"] = created_at
        org = Organization(**values)
        session.add(org)
        await session.commit()
        return org.id


async def _seed_api_key(
    session_factory: async_sessionmaker[AsyncSession],
    org_id: UUID,
    role: Role | str,
    *,
    name: str | None = None,
) -> str:
    raw_key, key_hash = generate_api_key()
    resolved_role = Role(role) if isinstance(role, str) else role
    async with session_factory() as session:
        session.add(
            ApiKey(
                org_id=org_id,
                name=name or f"{resolved_role.value}-key",
                key_hash=key_hash,
                role=resolved_role.value,
            )
        )
        await session.commit()
    return raw_key


async def _seed_ledger(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    org_id: UUID,
    count: int,
    billing_period: str | None = None,
    incident_id: UUID | None = None,
    event_type: str = "llm_call",
    prompt_tokens: int = 0,
    completion_tokens: int = 0,
    cost_usd: float = 0.0,
) -> None:
    period = billing_period or current_billing_period()
    async with session_factory() as session:
        for _ in range(count):
            session.add(
                UsageLedger(
                    org_id=org_id,
                    incident_id=incident_id,
                    event_type=event_type,
                    provider="openai",
                    model="gpt-4o-mini",
                    prompt_tokens=prompt_tokens,
                    completion_tokens=completion_tokens,
                    cost_usd=cost_usd,
                    billing_period=period,
                )
            )
        await session.commit()


def _hypothesis() -> RootCauseHypothesis:
    return RootCauseHypothesis(
        summary="Price rounding truncates cents",
        error_signature="AssertionError: Decimal mismatch in charge",
        target_files=["app/payments.py"],
        fix_plan=["Quantize to two decimals"],
        confidence=0.91,
        evidence_refs=["app/payments.py:12"],
    )


def _evolve_report() -> EvolveReport:
    return EvolveReport(
        summary="Payments module needs tighter boundaries.",
        architecture_risks=[
            ArchitectureRisk(
                title="Monolithic handler",
                severity="high",
                summary="app/payments.py keeps accumulating churn.",
                evidence_refs=["app/payments.py"],
            )
        ],
        mini_rfcs=[
            RefactoringRFC(
                title="Split validation",
                rationale="Isolate rounding failures.",
                proposed_change="Extract validation helpers.",
                risk="low",
                estimated_effort="S",
            )
        ],
        cost_notes=["Smaller functions reduce incident time."],
    )


class _FakeLLMRouter:
    def __init__(self) -> None:
        self.calls: list[str] = []

    async def complete_json(
        self,
        task: str,
        system_prompt: str,
        user_prompt: str,
        response_model: Any,
        org: Organization,
        incident_id: UUID | None = None,
    ) -> LLMResult[Any]:
        del system_prompt, user_prompt, org, incident_id
        self.calls.append(task)
        data: Any = _evolve_report() if response_model is EvolveReport else _hypothesis()
        return LLMResult(
            data=data,
            task=task,
            provider="fake",
            model="fake/model",
            prompt_tokens=10,
            completion_tokens=5,
            cost_usd=0.0,
            latency_ms=1,
            attempts=1,
            schema_attempts=1,
            repaired=False,
            used_fallback=False,
        )


class _NoCallLLMRouter:
    def __init__(self) -> None:
        self.calls: list[str] = []

    async def complete_json(self, *args: Any, **kwargs: Any) -> LLMResult[Any]:
        del args, kwargs
        self.calls.append("unexpected")
        raise AssertionError("LLM must not be dispatched when quota is exhausted")


def _stripe_signature(
    body: bytes,
    *,
    secret: str = STRIPE_SECRET,
    timestamp: int | None = None,
) -> str:
    stamp = int(time.time()) if timestamp is None else timestamp
    signed = f"{stamp}.".encode() + body
    digest = hmac.new(secret.encode(), signed, hashlib.sha256).hexdigest()
    return f"t={stamp},v1={digest}"


# ===========================================================================
# Plan definitions and usage aggregation
# ===========================================================================
def test_plan_definitions_match_blueprint() -> None:
    free = PLAN_DEFINITIONS[Plan.FREE]
    assert free.monthly_price_usd == 0.0
    assert free.included_repos == 1
    assert free.included_runs == 10
    assert free.overage_usd_per_run == 0.0

    team = PLAN_DEFINITIONS[Plan.TEAM]
    assert team.monthly_price_usd == 299.0
    assert team.included_repos == 5
    assert team.included_runs == 40
    assert team.overage_usd_per_run == 6.0

    growth = PLAN_DEFINITIONS[Plan.GROWTH]
    assert growth.monthly_price_usd == 999.0
    assert growth.included_repos == 20
    assert growth.included_runs == 150
    assert growth.overage_usd_per_run == 5.0

    enterprise = PLAN_DEFINITIONS[Plan.ENTERPRISE]
    assert enterprise.custom_pricing is True
    assert enterprise.monthly_price_usd is None
    assert enterprise.included_runs is None
    joined_features = " ".join(enterprise.features)
    assert "VPC" in joined_features
    assert "SSO" in joined_features
    assert "SLA" in joined_features


async def test_get_org_usage_aggregates_usage_ledger_totals(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    period = "2026-12"
    org_a = await _seed_org(session_factory, name="Org A", plan=Plan.TEAM, monthly_run_limit=40)
    org_b = await _seed_org(session_factory, name="Org B", plan=Plan.GROWTH, monthly_run_limit=150)
    async with session_factory() as session:
        incident_1 = Incident(
            org_id=org_a, source="manual", title="One", status=IncidentStatus.PR_OPENED.value
        )
        incident_2 = Incident(
            org_id=org_a, source="manual", title="Two", status=IncidentStatus.TRIAGED.value
        )
        incident_b = Incident(org_id=org_b, source="manual", title="Other", status="queued")
        session.add_all([incident_1, incident_2, incident_b])
        await session.flush()
        session.add_all(
            [
                UsageLedger(
                    org_id=org_a,
                    incident_id=incident_1.id,
                    event_type="llm_call",
                    provider="openai",
                    model="gpt-4o-mini",
                    prompt_tokens=100,
                    completion_tokens=50,
                    cost_usd=0.10,
                    billing_period=period,
                ),
                UsageLedger(
                    org_id=org_a,
                    incident_id=incident_1.id,
                    event_type="sandbox_run",
                    provider="docker",
                    model=None,
                    prompt_tokens=0,
                    completion_tokens=0,
                    cost_usd=0.0,
                    billing_period=period,
                ),
                UsageLedger(
                    org_id=org_a,
                    incident_id=incident_2.id,
                    event_type="verified_pr",
                    provider=None,
                    model=None,
                    prompt_tokens=200,
                    completion_tokens=100,
                    cost_usd=0.20,
                    billing_period=period,
                ),
                # Stateless analysis call (no incident) counts as its own run.
                UsageLedger(
                    org_id=org_a,
                    incident_id=None,
                    event_type="llm_call",
                    provider="anthropic",
                    model="claude",
                    prompt_tokens=10,
                    completion_tokens=5,
                    cost_usd=0.05,
                    billing_period=period,
                ),
                # Previous period must not be counted.
                UsageLedger(
                    org_id=org_a,
                    incident_id=incident_1.id,
                    event_type="llm_call",
                    provider="openai",
                    model="gpt-4o-mini",
                    prompt_tokens=999,
                    completion_tokens=999,
                    cost_usd=9.99,
                    billing_period="2026-11",
                ),
                # Other organization must never leak into totals.
                UsageLedger(
                    org_id=org_b,
                    incident_id=incident_b.id,
                    event_type="llm_call",
                    provider="openai",
                    model="gpt-4o-mini",
                    prompt_tokens=777,
                    completion_tokens=777,
                    cost_usd=77.0,
                    billing_period=period,
                ),
            ]
        )
        await session.commit()

    async with session_factory() as session:
        usage = await get_org_usage(session, org_a, period)

    assert isinstance(usage, OrgUsage)
    assert usage.plan is Plan.TEAM
    assert usage.billing_period == period
    assert usage.runs_used == 3  # incident_1 + incident_2 + one stateless row
    assert usage.monthly_run_limit == 40
    assert usage.remaining_runs == 37
    assert usage.prompt_tokens == 310
    assert usage.completion_tokens == 155
    assert usage.total_tokens == 465
    assert usage.llm_cost_usd == pytest.approx(0.35)
    assert usage.included_runs == 40
    assert usage.overage_runs == 0
    assert usage.estimated_overage_usd == 0.0


async def test_get_org_usage_estimates_overage_beyond_included_runs(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    period = "2026-12"
    org_team = await _seed_org(
        session_factory, name="Team Org", plan=Plan.TEAM, monthly_run_limit=40
    )
    org_growth = await _seed_org(
        session_factory, name="Growth Org", plan=Plan.GROWTH, monthly_run_limit=150
    )
    await _seed_ledger(session_factory, org_id=org_team, count=42, billing_period=period)
    await _seed_ledger(session_factory, org_id=org_growth, count=152, billing_period=period)

    async with session_factory() as session:
        team_usage = await get_org_usage(session, org_team, period)
        growth_usage = await get_org_usage(session, org_growth, period)

    assert team_usage.runs_used == 42
    assert team_usage.remaining_runs == 0
    assert team_usage.overage_runs == 2
    assert team_usage.estimated_overage_usd == pytest.approx(12.0)

    assert growth_usage.runs_used == 152
    assert growth_usage.overage_runs == 2
    assert growth_usage.estimated_overage_usd == pytest.approx(10.0)


# ===========================================================================
# Quota enforcement before LLM dispatch
# ===========================================================================
async def test_enforce_monthly_quota_blocks_paid_hosted_and_allows_local_ollama(
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    period = current_billing_period()
    free_paid = await _seed_org(
        session_factory, name="Free Paid", plan=Plan.FREE, monthly_run_limit=10
    )
    await _seed_ledger(session_factory, org_id=free_paid, count=10, billing_period=period)

    _configure_env(monkeypatch, LLM_MODEL="openai/gpt-4o-mini", LLM_API_KEY="test-key")
    async with session_factory() as session:
        org = await session.get(Organization, free_paid)
        assert org is not None
        with pytest.raises(QuotaExceededError) as exc_info:
            await enforce_monthly_quota(session, org, settings=get_settings())
    error = exc_info.value
    assert error.status_code == 402
    assert error.code == "quota_exceeded"
    assert error.runs_used == 10
    assert error.monthly_run_limit == 10
    assert error.plan is Plan.FREE

    # Free org configured exclusively for local Ollama keeps working over quota.
    free_local = await _seed_org(
        session_factory, name="Free Local", plan=Plan.FREE, monthly_run_limit=10
    )
    await _seed_ledger(session_factory, org_id=free_local, count=12, billing_period=period)
    _configure_env(monkeypatch, LLM_MODEL="ollama/qwen2.5-coder:7b", LLM_API_KEY="")
    async with session_factory() as session:
        org = await session.get(Organization, free_local)
        assert org is not None
        usage = await enforce_monthly_quota(session, org, settings=get_settings())
    assert usage.runs_used == 12
    assert usage.monthly_run_limit == 10

    # Enterprise organizations are never blocked by run quotas.
    enterprise = await _seed_org(
        session_factory, name="Enterprise", plan=Plan.ENTERPRISE, monthly_run_limit=1
    )
    await _seed_ledger(session_factory, org_id=enterprise, count=5, billing_period=period)
    _configure_env(monkeypatch, LLM_MODEL="openai/gpt-4o-mini", LLM_API_KEY="test-key")
    async with session_factory() as session:
        org = await session.get(Organization, enterprise)
        assert org is not None
        usage = await enforce_monthly_quota(session, org, settings=get_settings())
    assert usage.plan is Plan.ENTERPRISE
    assert usage.runs_used == 5


async def test_quota_exceeded_rejected_before_http_llm_dispatch(
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _configure_env(
        monkeypatch,
        auth_enabled=False,
        LLM_MODEL="openai/gpt-4o-mini",
        LLM_API_KEY="test-key",
    )
    org_id = await _seed_org(
        session_factory, name="Quota Org", plan=Plan.FREE, monthly_run_limit=10
    )
    await _seed_ledger(session_factory, org_id=org_id, count=10)

    router = _NoCallLLMRouter()
    app = _build_test_app(session_factory)
    app.state.llm_router = router
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        analyze = await client.post(
            "/incident/analyze",
            json={"error_message": "AssertionError: Decimal rounding mismatch"},
        )
        evolve = await client.post("/incident/evolve", json={"repo_id": str(uuid4())})
        create = await client.post("/incidents", json={"title": "Blocked by quota"})

    for response in (analyze, evolve, create):
        assert response.status_code == 402
        assert "QUOTA_EXCEEDED" in response.json()["detail"]
    assert router.calls == []

    async with session_factory() as session:
        count = (await session.execute(select(func.count()).select_from(Incident))).scalar_one()
        assert count == 0


async def test_quota_exceeded_blocks_worker_pipeline_before_llm(
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _configure_env(
        monkeypatch,
        LLM_MODEL="openai/gpt-4o-mini",
        LLM_API_KEY="test-key",
    )
    org_id = await _seed_org(
        session_factory, name="Worker Quota Org", plan=Plan.FREE, monthly_run_limit=10
    )
    await _seed_ledger(session_factory, org_id=org_id, count=10)
    async with session_factory() as session:
        incident = Incident(
            org_id=org_id,
            source="manual",
            title="Queued incident over quota",
            status=IncidentStatus.QUEUED.value,
        )
        session.add(incident)
        await session.commit()
        incident_id = incident.id

    router = _NoCallLLMRouter()
    result = await run_incident(
        incident_id,
        checkout=None,
        sandbox_runner=None,
        router=router,  # type: ignore[arg-type]
        session_factory=session_factory,
        settings=get_settings(),
    )

    assert result.status is IncidentStatus.BLOCKED
    assert result.stage == "diagnose"
    assert router.calls == []
    async with session_factory() as session:
        refreshed = await session.get(Incident, incident_id)
        assert refreshed is not None
        assert refreshed.status == IncidentStatus.BLOCKED.value
        assert refreshed.error_message is not None
        assert "quota" in refreshed.error_message.lower()


# ===========================================================================
# Billing usage endpoint
# ===========================================================================
async def test_billing_usage_endpoint_is_org_scoped(
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _configure_env(monkeypatch, auth_enabled=True)
    org_a = await _seed_org(
        session_factory, name="Usage Org A", plan=Plan.TEAM, monthly_run_limit=40
    )
    org_b = await _seed_org(
        session_factory, name="Usage Org B", plan=Plan.GROWTH, monthly_run_limit=150
    )
    await _seed_ledger(
        session_factory,
        org_id=org_a,
        count=2,
        prompt_tokens=100,
        completion_tokens=50,
        cost_usd=0.10,
    )
    await _seed_ledger(
        session_factory,
        org_id=org_b,
        count=1,
        prompt_tokens=900,
        completion_tokens=900,
        cost_usd=99.0,
    )
    key_a = await _seed_api_key(session_factory, org_a, Role.VIEWER)
    key_b = await _seed_api_key(session_factory, org_b, Role.VIEWER)

    app = _build_test_app(session_factory)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        unauthorized = await client.get("/billing/usage")
        usage_a = await client.get("/billing/usage", headers={"X-API-Key": key_a})
        usage_b = await client.get("/billing/usage", headers={"X-API-Key": key_b})

    assert unauthorized.status_code == 401
    assert usage_a.status_code == 200
    body_a = usage_a.json()
    assert body_a["plan"] == "team"
    assert body_a["billing_period"] == current_billing_period()
    assert body_a["runs_used"] == 2
    assert body_a["monthly_run_limit"] == 40
    assert body_a["remaining_runs"] == 38
    assert body_a["prompt_tokens"] == 200
    assert body_a["completion_tokens"] == 100
    assert body_a["total_tokens"] == 300
    assert body_a["llm_cost_usd"] == pytest.approx(0.20)
    assert body_a["estimated_overage_usd"] == 0.0

    assert usage_b.status_code == 200
    body_b = usage_b.json()
    assert body_b["plan"] == "growth"
    assert body_b["runs_used"] == 1
    assert body_b["prompt_tokens"] == 900
    assert body_b["llm_cost_usd"] == pytest.approx(99.0)


# ===========================================================================
# PATCH /organization hardening
# ===========================================================================
async def test_patch_organization_rejects_billing_fields_and_allows_non_billing(
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _configure_env(monkeypatch, auth_enabled=False)
    org_id = await _seed_org(
        session_factory,
        name="Original Name",
        plan=Plan.TEAM,
        monthly_run_limit=40,
        stripe_customer_id="cus_original",
    )
    app = _build_test_app(session_factory)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        rejected = [
            await client.patch("/organization", json={"plan": "enterprise"}),
            await client.patch("/organization", json={"monthly_run_limit": 9999}),
            await client.patch("/organization", json={"stripe_customer_id": "cus_attacker"}),
            await client.patch(
                "/organization",
                json={"zero_prompt_logging": True, "monthly_run_limit": 9999},
            ),
            await client.patch("/organization", json={"unknown_field": "value"}),
        ]
        accepted = await client.patch(
            "/organization",
            json={
                "name": "Renamed Org",
                "zero_prompt_logging": True,
                "max_concurrent_sandboxes": 3,
            },
        )

    assert all(response.status_code == 422 for response in rejected)
    assert accepted.status_code == 200
    accepted_body = accepted.json()
    assert accepted_body["organization"]["name"] == "Renamed Org"
    assert accepted_body["organization"]["zero_prompt_logging"] is True
    assert accepted_body["organization"]["max_concurrent_sandboxes"] == 3
    assert accepted_body["organization"]["plan"] == "team"
    assert accepted_body["organization"]["monthly_run_limit"] == 40
    assert accepted_body["organization"]["stripe_customer_id"] == "cus_original"

    async with session_factory() as session:
        org = await session.get(Organization, org_id)
        assert org is not None
        assert org.plan == Plan.TEAM.value
        assert org.monthly_run_limit == 40
        assert org.stripe_customer_id == "cus_original"


@pytest.mark.parametrize(
    ("plan", "cap"),
    [
        (Plan.FREE, 1),
        (Plan.TEAM, 3),
        (Plan.GROWTH, 10),
        (Plan.ENTERPRISE, 50),
    ],
)
async def test_patch_organization_caps_max_concurrent_sandboxes_by_plan(
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
    plan: Plan,
    cap: int,
) -> None:
    _configure_env(monkeypatch, auth_enabled=False)
    org_id = await _seed_org(
        session_factory,
        name=f"{plan.value} Cap Org",
        plan=plan,
        monthly_run_limit=10,
    )
    app = _build_test_app(session_factory)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        at_cap = await client.patch("/organization", json={"max_concurrent_sandboxes": cap})
        above_cap = await client.patch("/organization", json={"max_concurrent_sandboxes": cap + 1})

    assert at_cap.status_code == 200, at_cap.text
    assert at_cap.json()["organization"]["max_concurrent_sandboxes"] == cap
    assert above_cap.status_code == 422, above_cap.text
    detail = above_cap.json()["detail"]
    if isinstance(detail, str):
        assert plan.value in detail
        assert str(cap) in detail

    async with session_factory() as session:
        org = await session.get(Organization, org_id)
        assert org is not None
        assert org.max_concurrent_sandboxes == cap


# ===========================================================================
# Full RBAC matrix
# ===========================================================================
async def test_full_rbac_matrix_across_routes(
    tmp_path: Path,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _configure_env(monkeypatch, auth_enabled=True, LLM_MODEL="ollama/qwen2.5-coder:7b")
    org_id = await _seed_org(session_factory, name="RBAC Org", plan=Plan.TEAM, monthly_run_limit=40)
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    (checkout / "app.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    async with session_factory() as session:
        repo = Repository(
            org_id=org_id,
            full_name="acme/rbac",
            default_branch="main",
            language="python",
            active=True,
        )
        session.add(repo)
        await session.flush()
        incident = Incident(
            org_id=org_id,
            repo_id=repo.id,
            source="manual",
            title="RBAC incident",
            status=IncidentStatus.BLOCKED.value,
        )
        session.add(incident)
        await session.commit()
        repo_id = repo.id

    keys = {
        "viewer": {"X-API-Key": await _seed_api_key(session_factory, org_id, Role.VIEWER)},
        "approver": {"X-API-Key": await _seed_api_key(session_factory, org_id, Role.APPROVER)},
        "admin": {"X-API-Key": await _seed_api_key(session_factory, org_id, Role.ADMIN)},
    }
    router = _FakeLLMRouter()
    app = _build_test_app(session_factory)
    app.state.llm_router = router
    app.state.evolve_checkout = str(checkout)
    app.state.evolve_repository_root = str(tmp_path)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # Read-only routes: viewer, approver and admin are all allowed.
        reads = [
            "/incidents",
            "/incidents/stats",
            "/organization",
            "/billing/usage",
            f"/incidents/{incident.id}",
        ]
        for role, headers in keys.items():
            for path in reads:
                response = await client.get(path, headers=headers)
                assert response.status_code == 200, (role, path, response.text)

        # POST /incidents: viewer denied; approver/admin allowed.
        assert (
            await client.post("/incidents", json={"title": "No"}, headers=keys["viewer"])
        ).status_code == 403
        for role in ("approver", "admin"):
            response = await client.post(
                "/incidents", json={"title": f"{role} incident"}, headers=keys[role]
            )
            assert response.status_code == 202, (role, response.text)

        # POST /incident/analyze: viewer denied; approver/admin reach the LLM.
        analyze_body = {"error_message": "AssertionError: Decimal rounding mismatch"}
        assert (
            await client.post("/incident/analyze", json=analyze_body, headers=keys["viewer"])
        ).status_code == 403
        for role in ("approver", "admin"):
            response = await client.post("/incident/analyze", json=analyze_body, headers=keys[role])
            assert response.status_code == 200, (role, response.text)

        # POST /incident/evolve: viewer denied; approver/admin reach the LLM.
        evolve_body = {"repo_id": str(repo_id), "max_risks": 1}
        assert (
            await client.post("/incident/evolve", json=evolve_body, headers=keys["viewer"])
        ).status_code == 403
        for role in ("approver", "admin"):
            response = await client.post("/incident/evolve", json=evolve_body, headers=keys[role])
            assert response.status_code == 200, (role, response.text)
        assert router.calls.count("diagnose") == 2
        assert router.calls.count("evolve") == 2

        # POST /incident/apply-fix: viewer denied; approver/admin pass RBAC.
        apply_body = {
            "approved": True,
            "approver": "approver@acme.test",
            "patch_attempt_id": str(uuid4()),
            "diff_sha256": "a" * 64,
            "test_sha256": "b" * 64,
        }
        assert (
            await client.post("/incident/apply-fix", json=apply_body, headers=keys["viewer"])
        ).status_code == 403
        for role in ("approver", "admin"):
            response = await client.post("/incident/apply-fix", json=apply_body, headers=keys[role])
            assert response.status_code == 404, (role, response.text)

        # PATCH /organization: only admin is allowed.
        patch_body = {"zero_prompt_logging": True}
        for role in ("viewer", "approver"):
            response = await client.patch("/organization", json=patch_body, headers=keys[role])
            assert response.status_code == 403, (role, response.text)
        admin_patch = await client.patch("/organization", json=patch_body, headers=keys["admin"])
        assert admin_patch.status_code == 200
        assert admin_patch.json()["organization"]["zero_prompt_logging"] is True

        # API key management: only admin is allowed.
        for role in ("viewer", "approver"):
            assert (await client.get("/api-keys", headers=keys[role])).status_code == 403
            create_attempt = await client.post(
                "/api-keys", json={"name": "nope", "role": "viewer"}, headers=keys[role]
            )
            assert create_attempt.status_code == 403
            revoke_attempt = await client.delete(f"/api-keys/{uuid4()}", headers=keys[role])
            assert revoke_attempt.status_code == 403

        listed = await client.get("/api-keys", headers=keys["admin"])
        assert listed.status_code == 200
        listed_text = listed.text
        for role in ("viewer", "approver", "admin"):
            assert keys[role]["X-API-Key"] not in listed_text
        created = await client.post(
            "/api-keys",
            json={"name": "ci-key", "role": "approver"},
            headers=keys["admin"],
        )
        assert created.status_code == 201
        created_body = created.json()
        raw_new_key = created_body["api_key"]
        expected_new_prefix = "sos_" + raw_new_key.removeprefix("sos_")[:4]
        assert raw_new_key.startswith("sos_")
        assert created_body["prefix"] == expected_new_prefix
        assert len(expected_new_prefix) == 8
        assert "key_hash" not in created_body
        created_id = created_body["id"]

        # Newly minted key works and admin can revoke it.
        new_headers = {"X-API-Key": created_body["api_key"]}
        assert (await client.get("/incidents", headers=new_headers)).status_code == 200
        revoked = await client.delete(f"/api-keys/{created_id}", headers=keys["admin"])
        assert revoked.status_code == 200
        assert revoked.json()["revoked_at"] is not None
        assert (await client.get("/incidents", headers=new_headers)).status_code == 401


# ===========================================================================
# Stripe webhook timestamp tolerance and idempotent plan sync
# ===========================================================================
async def test_stripe_webhook_timestamp_tolerance_and_idempotent_plan_updates(
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _configure_env(monkeypatch, auth_enabled=False, STRIPE_WEBHOOK_SECRET=STRIPE_SECRET)
    org_id = await _seed_org(
        session_factory,
        name="Stripe Org",
        plan=Plan.FREE,
        monthly_run_limit=10,
        stripe_customer_id="cus_existing",
    )
    event = {
        "id": "evt_phase9_1",
        "type": "customer.subscription.updated",
        "data": {
            "object": {
                "customer": "cus_phase9",
                "status": "active",
                "metadata": {"org_id": str(org_id), "plan": "growth"},
            }
        },
    }
    body = json.dumps(event).encode()
    app = _build_test_app(session_factory)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        stale = await client.post(
            "/webhooks/stripe",
            content=body,
            headers={
                "Stripe-Signature": _stripe_signature(body, timestamp=int(time.time()) - 1000),
                "Content-Type": "application/json",
            },
        )
        future = await client.post(
            "/webhooks/stripe",
            content=body,
            headers={
                "Stripe-Signature": _stripe_signature(body, timestamp=int(time.time()) + 1000),
                "Content-Type": "application/json",
            },
        )
        first = await client.post(
            "/webhooks/stripe",
            content=body,
            headers={
                "Stripe-Signature": _stripe_signature(body),
                "Content-Type": "application/json",
            },
        )
        # Replaying the same event with a fresh timestamp is idempotent.
        replay = await client.post(
            "/webhooks/stripe",
            content=body,
            headers={
                "Stripe-Signature": _stripe_signature(body),
                "Content-Type": "application/json",
            },
        )

    assert stale.status_code == 401
    assert future.status_code == 401
    assert first.status_code == 202
    assert first.json()["status"] == "updated"
    assert replay.status_code == 202
    assert replay.json()["status"] == "duplicate"

    async with session_factory() as session:
        org = await session.get(Organization, org_id)
        assert org is not None
        assert org.plan == Plan.GROWTH.value
        assert org.monthly_run_limit == 150
        assert org.stripe_customer_id == "cus_phase9"

    deleted_event = {
        "id": "evt_phase9_2",
        "type": "customer.subscription.deleted",
        "data": {
            "object": {
                "customer": "cus_phase9",
                "metadata": {"org_id": str(org_id)},
            }
        },
    }
    deleted_body = json.dumps(deleted_event).encode()
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        downgraded = await client.post(
            "/webhooks/stripe",
            content=deleted_body,
            headers={
                "Stripe-Signature": _stripe_signature(deleted_body),
                "Content-Type": "application/json",
            },
        )
        downgraded_replay = await client.post(
            "/webhooks/stripe",
            content=deleted_body,
            headers={
                "Stripe-Signature": _stripe_signature(deleted_body),
                "Content-Type": "application/json",
            },
        )

    assert downgraded.status_code == 202
    assert downgraded.json()["status"] == "updated"
    assert downgraded_replay.status_code == 202
    assert downgraded_replay.json()["status"] == "duplicate"
    async with session_factory() as session:
        org = await session.get(Organization, org_id)
        assert org is not None
        assert org.plan == Plan.FREE.value
        assert org.monthly_run_limit == 10
        assert org.stripe_customer_id == "cus_phase9"


async def test_billing_usage_period_defaults_to_current_utc_month(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_id = await _seed_org(session_factory, name="Current Period Org", plan=Plan.FREE)
    period = current_billing_period()
    await _seed_ledger(session_factory, org_id=org_id, count=1, billing_period=period)
    async with session_factory() as session:
        usage = await get_org_usage(session, org_id)
    assert usage.billing_period == period
    assert len(period) == 7
    assert current_billing_period(datetime(2026, 12, 19, tzinfo=UTC)) == "2026-12"
    assert usage.runs_used == 1
    assert usage.remaining_runs == 9
    assert isinstance(usage.plan, Plan)
    assert usage.plan is Plan.FREE
