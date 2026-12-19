"""Organization settings view/toggle for the dashboard (secrets-free by construction)."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.routes_health import _integration_statuses
from app.db import get_db
from app.models import Organization, Plan, Repository
from app.schemas import (
    OrganizationOut,
    OrganizationSettingsOut,
    OrganizationSettingsUpdate,
    RepositoryOut,
)
from app.security import Principal, require_admin, require_viewer
from app.services.billing import get_org_usage
from app.settings import Settings, get_settings

router = APIRouter(tags=["organization"])

DbSession = Annotated[AsyncSession, Depends(get_db)]
ViewerPrincipal = Annotated[Principal, Depends(require_viewer)]
AdminPrincipal = Annotated[Principal, Depends(require_admin)]

PLAN_MAX_CONCURRENT_SANDBOXES: dict[Plan, int] = {
    Plan.FREE: 1,
    Plan.TEAM: 3,
    Plan.GROWTH: 10,
    Plan.ENTERPRISE: 50,
}


def _app_settings(request: Request) -> Settings:
    settings = getattr(request.app.state, "settings", None)
    if isinstance(settings, Settings):
        return settings
    return get_settings()


async def _build_settings_view(
    db: AsyncSession,
    *,
    principal: Principal,
    settings: Settings,
) -> OrganizationSettingsOut:
    organization = (
        await db.execute(select(Organization).where(Organization.id == principal.org_id))
    ).scalar_one_or_none()
    if organization is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found")

    repositories = (
        (
            await db.execute(
                select(Repository)
                .where(Repository.org_id == principal.org_id)
                .order_by(Repository.full_name.asc(), Repository.id.asc())
            )
        )
        .scalars()
        .all()
    )
    usage = await get_org_usage(db, principal.org_id)

    return OrganizationSettingsOut(
        organization=OrganizationOut.model_validate(organization),
        repositories=[RepositoryOut.model_validate(repo) for repo in repositories],
        role=principal.role,
        llm_model=settings.llm_model,
        llm_fallback_models=list(settings.llm_fallback_models),
        sandbox_provider=settings.sandbox_provider,
        integrations=_integration_statuses(settings),
        runs_used=usage.runs_used,
        billing_period=usage.billing_period,
    )


@router.get("/organization", response_model=OrganizationSettingsOut)
async def get_organization_settings(
    request: Request,
    db: DbSession,
    principal: ViewerPrincipal,
) -> OrganizationSettingsOut:
    """Return plan, quota, LLM/sandbox config and integration status (never secrets)."""

    return await _build_settings_view(db, principal=principal, settings=_app_settings(request))


@router.patch("/organization", response_model=OrganizationSettingsOut)
async def update_organization_settings(
    payload: OrganizationSettingsUpdate,
    request: Request,
    db: DbSession,
    principal: AdminPrincipal,
) -> OrganizationSettingsOut:
    """Admin-only update for allowlisted non-billing organization settings.

    Billing-owned fields (``plan``, ``monthly_run_limit``, ``stripe_customer_id``)
    are rejected by the strict request schema and can only change via verified
    Stripe webhooks.
    """

    organization = (
        await db.execute(select(Organization).where(Organization.id == principal.org_id))
    ).scalar_one_or_none()
    if organization is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found")

    changed = False
    if payload.name is not None:
        organization.name = payload.name
        changed = True
    if payload.zero_prompt_logging is not None:
        organization.zero_prompt_logging = payload.zero_prompt_logging
        changed = True
    if payload.max_concurrent_sandboxes is not None:
        try:
            plan = Plan(organization.plan)
        except ValueError:
            plan = Plan.FREE
        cap = PLAN_MAX_CONCURRENT_SANDBOXES[plan]
        if payload.max_concurrent_sandboxes > cap:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"max_concurrent_sandboxes for plan '{plan.value}' cannot exceed {cap}",
            )
        organization.max_concurrent_sandboxes = payload.max_concurrent_sandboxes
        changed = True
    if changed:
        await db.commit()
        await db.refresh(organization)

    return await _build_settings_view(db, principal=principal, settings=_app_settings(request))
