"""Plan definitions, usage aggregation and monthly quota enforcement.

Billing units are derived from real persisted ``usage_ledger`` rows:

* ``runs_used`` counts distinct incident runs (grouped by ``incident_id``) plus
  each stateless ``incident_id IS NULL`` analysis/evolution call in the period.
* ``llm_cost_usd`` and token totals sum every usage ledger row in the period.
* ``estimated_overage_usd`` prices runs beyond the plan's included allowance.

Paid hosted LLM dispatches are blocked before any provider call when a
non-enterprise organization has exhausted its monthly run allowance. A free
organization configured exclusively for local Ollama is allowed to continue
because no paid hosted provider is dispatched.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import Organization, Plan, UsageLedger
from app.settings import Settings, get_settings


@dataclass(frozen=True, slots=True)
class PlanDefinition:
    """Commercial definition for one subscription plan."""

    plan: Plan
    name: str
    monthly_price_usd: float | None
    included_repos: int | None
    included_runs: int | None
    overage_usd_per_run: float
    description: str
    features: tuple[str, ...] = ()
    custom_pricing: bool = False


PLAN_DEFINITIONS: dict[Plan, PlanDefinition] = {
    Plan.FREE: PlanDefinition(
        plan=Plan.FREE,
        name="Free",
        monthly_price_usd=0.0,
        included_repos=1,
        included_runs=10,
        overage_usd_per_run=0.0,
        description="OSS / BYOK / local Ollama",
        features=("1 repository", "10 runs / month", "BYOK or local Ollama"),
    ),
    Plan.TEAM: PlanDefinition(
        plan=Plan.TEAM,
        name="Team",
        monthly_price_usd=299.0,
        included_repos=5,
        included_runs=40,
        overage_usd_per_run=6.0,
        description="For small engineering teams shipping continuously",
        features=("5 repositories", "40 verified runs / month", "$6 per overage run"),
    ),
    Plan.GROWTH: PlanDefinition(
        plan=Plan.GROWTH,
        name="Growth",
        monthly_price_usd=999.0,
        included_repos=20,
        included_runs=150,
        overage_usd_per_run=5.0,
        description="For scaling teams with higher incident volume",
        features=("20 repositories", "150 verified runs / month", "$5 per overage run"),
    ),
    Plan.ENTERPRISE: PlanDefinition(
        plan=Plan.ENTERPRISE,
        name="Enterprise",
        monthly_price_usd=None,
        included_repos=None,
        included_runs=None,
        overage_usd_per_run=0.0,
        description="Custom VPC / BYOC deployment with SSO/RBAC and SLA",
        features=("Custom pricing", "VPC / BYOC sandbox", "SSO / RBAC", "SLA"),
        custom_pricing=True,
    ),
}

# Backwards-compatible lookup used by Stripe plan sync for self-serve tiers.
PLAN_INCLUDED_RUNS: dict[Plan, int] = {
    plan: definition.included_runs
    for plan, definition in PLAN_DEFINITIONS.items()
    if definition.included_runs is not None
}


@dataclass(frozen=True, slots=True)
class OrgUsage:
    """Aggregated usage for one organization and billing period."""

    org_id: UUID
    plan: Plan
    billing_period: str
    runs_used: int
    monthly_run_limit: int
    remaining_runs: int
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int
    llm_cost_usd: float
    included_runs: int | None
    overage_runs: int
    overage_usd_per_run: float
    estimated_overage_usd: float

    @property
    def remaining_quota(self) -> int:
        """Alias for :attr:`remaining_runs`."""

        return self.remaining_runs


class QuotaExceededError(RuntimeError):
    """Raised before dispatching a paid hosted LLM call when quota is exhausted."""

    code = "quota_exceeded"
    status_code = 402

    def __init__(
        self,
        *,
        org_id: UUID,
        plan: Plan,
        billing_period: str,
        runs_used: int,
        monthly_run_limit: int,
    ) -> None:
        self.org_id = org_id
        self.plan = plan
        self.billing_period = billing_period
        self.runs_used = runs_used
        self.monthly_run_limit = monthly_run_limit
        super().__init__(
            f"Monthly run quota exceeded for plan '{plan.value}': "
            f"{runs_used}/{monthly_run_limit} runs used in {billing_period}"
        )


def current_billing_period(now: datetime | None = None) -> str:
    """Return the UTC billing period (``YYYY-MM``)."""

    current = now if now is not None else datetime.now(UTC)
    if current.tzinfo is None:
        current = current.replace(tzinfo=UTC)
    else:
        current = current.astimezone(UTC)
    return current.strftime("%Y-%m")


def plan_definition(plan: Plan | str) -> PlanDefinition:
    """Resolve a plan definition, defaulting unknown values to ``free``."""

    try:
        resolved = plan if isinstance(plan, Plan) else Plan(str(plan))
    except ValueError:
        resolved = Plan.FREE
    return PLAN_DEFINITIONS[resolved]


def local_ollama_configured(settings: Settings | None = None) -> bool:
    """True when every configured model in the routing chain is local Ollama."""

    active = settings or get_settings()
    chain = [model.strip().lower() for model in active.llm_model_chain if model.strip()]
    if not chain:
        return False
    return all(model.startswith("ollama/") or model.startswith("ollama_chat/") for model in chain)


def _coerce_plan(value: Plan | str) -> Plan:
    try:
        return value if isinstance(value, Plan) else Plan(str(value))
    except ValueError:
        return Plan.FREE


def _effective_monthly_limit(org: Organization, definition: PlanDefinition) -> int:
    stored = int(org.monthly_run_limit or 0)
    if stored > 0:
        return stored
    if definition.included_runs is not None:
        return definition.included_runs
    return 0


async def get_org_usage(
    session: AsyncSession,
    org_id: UUID,
    billing_period: str | None = None,
) -> OrgUsage:
    """Aggregate real usage-ledger totals for an org and billing period."""

    organization = await session.get(Organization, org_id)
    if organization is None:
        raise LookupError(f"Organization {org_id} was not found")

    period = (billing_period or "").strip() or current_billing_period()
    plan = _coerce_plan(organization.plan)
    definition = PLAN_DEFINITIONS[plan]

    rows = (
        await session.execute(
            select(
                UsageLedger.incident_id,
                UsageLedger.prompt_tokens,
                UsageLedger.completion_tokens,
                UsageLedger.cost_usd,
            ).where(
                UsageLedger.org_id == org_id,
                UsageLedger.billing_period == period,
            )
        )
    ).all()

    incident_runs: set[str] = set()
    stateless_runs = 0
    prompt_tokens = 0
    completion_tokens = 0
    llm_cost_usd = 0.0
    for incident_id, prompt, completion, cost in rows:
        if incident_id is None:
            stateless_runs += 1
        else:
            incident_runs.add(str(incident_id))
        prompt_tokens += int(prompt or 0)
        completion_tokens += int(completion or 0)
        llm_cost_usd += float(cost or 0.0)

    runs_used = len(incident_runs) + stateless_runs
    monthly_limit = _effective_monthly_limit(organization, definition)
    remaining_runs = max(0, monthly_limit - runs_used)

    included_runs = definition.included_runs
    overage_runs = (
        max(0, runs_used - included_runs)
        if included_runs is not None and definition.overage_usd_per_run > 0
        else 0
    )
    estimated_overage_usd = round(overage_runs * definition.overage_usd_per_run, 2)

    return OrgUsage(
        org_id=org_id,
        plan=plan,
        billing_period=period,
        runs_used=runs_used,
        monthly_run_limit=monthly_limit,
        remaining_runs=remaining_runs,
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        total_tokens=prompt_tokens + completion_tokens,
        llm_cost_usd=round(llm_cost_usd, 6),
        included_runs=included_runs,
        overage_runs=overage_runs,
        overage_usd_per_run=definition.overage_usd_per_run,
        estimated_overage_usd=estimated_overage_usd,
    )


async def enforce_monthly_quota(
    session: AsyncSession,
    org: Organization,
    *,
    settings: Settings | None = None,
    billing_period: str | None = None,
) -> OrgUsage:
    """Raise :class:`QuotaExceededError` before paid hosted LLM dispatch.

    Enterprise organizations are never blocked. A ``free`` organization whose
    entire configured model chain is local Ollama is also allowed because no
    paid hosted provider is called. All other organizations at or above their
    monthly run limit must fail closed with ``QuotaExceededError``.
    """

    usage = await get_org_usage(session, org.id, billing_period)
    if usage.plan is Plan.ENTERPRISE:
        return usage

    active_settings = settings or get_settings()
    if usage.plan is Plan.FREE and local_ollama_configured(active_settings):
        return usage

    if usage.runs_used >= usage.monthly_run_limit:
        raise QuotaExceededError(
            org_id=org.id,
            plan=usage.plan,
            billing_period=usage.billing_period,
            runs_used=usage.runs_used,
            monthly_run_limit=usage.monthly_run_limit,
        )
    return usage
