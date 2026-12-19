"""Organization settings view/toggle for the dashboard (secrets-free by construction)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.routes_health import _integration_statuses
from app.db import get_db
from app.models import Incident, Organization, Repository
from app.schemas import (
    OrganizationOut,
    OrganizationSettingsOut,
    OrganizationSettingsUpdate,
    RepositoryOut,
)
from app.security import Principal, require_admin, require_viewer
from app.settings import Settings, get_settings

router = APIRouter(tags=["organization"])

DbSession = Annotated[AsyncSession, Depends(get_db)]
ViewerPrincipal = Annotated[Principal, Depends(require_viewer)]
AdminPrincipal = Annotated[Principal, Depends(require_admin)]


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
    now = datetime.now(UTC)
    period = f"{now.year:04d}-{now.month:02d}"
    month_start = datetime(now.year, now.month, 1, tzinfo=UTC)
    runs_used = (
        await db.execute(
            select(func.count(Incident.id)).where(
                Incident.org_id == principal.org_id,
                Incident.created_at >= month_start,
            )
        )
    ).scalar_one()

    return OrganizationSettingsOut(
        organization=OrganizationOut.model_validate(organization),
        repositories=[RepositoryOut.model_validate(repo) for repo in repositories],
        role=principal.role,
        llm_model=settings.llm_model,
        llm_fallback_models=list(settings.llm_fallback_models),
        sandbox_provider=settings.sandbox_provider,
        integrations=_integration_statuses(settings),
        runs_used=int(runs_used or 0),
        billing_period=period,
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
    """Admin-only update for zero_prompt_logging and sandbox concurrency cap."""

    organization = (
        await db.execute(select(Organization).where(Organization.id == principal.org_id))
    ).scalar_one_or_none()
    if organization is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found")

    changed = False
    if payload.zero_prompt_logging is not None:
        organization.zero_prompt_logging = payload.zero_prompt_logging
        changed = True
    if payload.max_concurrent_sandboxes is not None:
        organization.max_concurrent_sandboxes = payload.max_concurrent_sandboxes
        changed = True
    if changed:
        await db.commit()
        await db.refresh(organization)

    return await _build_settings_view(db, principal=principal, settings=_app_settings(request))
