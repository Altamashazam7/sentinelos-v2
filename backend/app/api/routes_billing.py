"""Billing usage endpoints (org-scoped, viewer+)."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_db
from app.schemas import BillingUsageOut
from app.security import Principal, require_viewer
from app.services.billing import get_org_usage

router = APIRouter(tags=["billing"])

DbSession = Annotated[AsyncSession, Depends(get_db)]
ViewerPrincipal = Annotated[Principal, Depends(require_viewer)]


@router.get("/billing/usage", response_model=BillingUsageOut)
async def billing_usage(
    db: DbSession,
    principal: ViewerPrincipal,
) -> BillingUsageOut:
    """Return real usage-ledger totals, quota remaining and estimated overage."""

    try:
        usage = await get_org_usage(db, principal.org_id)
    except LookupError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found"
        ) from exc
    return BillingUsageOut(
        plan=usage.plan,
        billing_period=usage.billing_period,
        runs_used=usage.runs_used,
        monthly_run_limit=usage.monthly_run_limit,
        remaining_runs=usage.remaining_runs,
        prompt_tokens=usage.prompt_tokens,
        completion_tokens=usage.completion_tokens,
        total_tokens=usage.total_tokens,
        llm_cost_usd=usage.llm_cost_usd,
        included_runs=usage.included_runs,
        overage_runs=usage.overage_runs,
        overage_usd_per_run=usage.overage_usd_per_run,
        estimated_overage_usd=usage.estimated_overage_usd,
    )
