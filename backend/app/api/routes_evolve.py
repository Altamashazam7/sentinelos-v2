"""Architecture evolution mode route (``POST /incident/evolve``)."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_db
from app.models import Organization, Repository
from app.pipeline.evolve import evolve_repository
from app.schemas import EvolveReport, EvolveRequest
from app.security import Principal, require_approver, scrub_text
from app.services.billing import QuotaExceededError, enforce_monthly_quota
from app.services.llm_router import LLMError, LLMRouter
from app.services.repository import RepositoryError
from app.settings import Settings, get_settings

router = APIRouter(tags=["evolve"])

DbSession = Annotated[AsyncSession, Depends(get_db)]
ApproverPrincipal = Annotated[Principal, Depends(require_approver)]


def _app_settings(request: Request) -> Settings:
    settings = getattr(request.app.state, "settings", None)
    if isinstance(settings, Settings):
        return settings
    return get_settings()


def _llm_router(request: Request, settings: Settings) -> LLMRouter:
    injected = getattr(request.app.state, "llm_router", None)
    if injected is not None:
        return injected
    return LLMRouter(settings=settings)


def _unavailable(message: str) -> HTTPException:
    detail = scrub_text(message).strip() or "evolution analysis is unavailable"
    if not detail.upper().startswith("UNAVAILABLE"):
        detail = f"UNAVAILABLE: {detail}"
    return HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail=detail[:500],
    )


@router.post("/incident/evolve", response_model=EvolveReport)
async def evolve_incident(
    payload: EvolveRequest,
    request: Request,
    db: DbSession,
    principal: ApproverPrincipal,
) -> EvolveReport:
    """Analyze repository inventory, Git churn and incident memory via LLM."""

    org = (
        await db.execute(select(Organization).where(Organization.id == principal.org_id))
    ).scalar_one_or_none()
    if org is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found")

    settings = _app_settings(request)
    try:
        await enforce_monthly_quota(db, org, settings=settings)
    except QuotaExceededError as exc:
        raise HTTPException(
            status_code=status.HTTP_402_PAYMENT_REQUIRED,
            detail=f"QUOTA_EXCEEDED: {scrub_text(str(exc))[:500]}",
        ) from exc

    repository = (
        await db.execute(
            select(Repository).where(
                Repository.id == payload.repo_id,
                Repository.org_id == principal.org_id,
            )
        )
    ).scalar_one_or_none()
    if repository is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Repository not found for this organization",
        )

    repository_root = settings.sentinelos_repository_root
    injected_checkout = getattr(request.app.state, "evolve_checkout", None)
    if injected_checkout is not None:
        checkout = Path(injected_checkout)
        injected_root = getattr(request.app.state, "evolve_repository_root", None)
        effective_root = Path(injected_root) if injected_root is not None else repository_root
    else:
        checkout = repository_root / repository.full_name
        effective_root = repository_root

    try:
        result = await evolve_repository(
            db=db,
            repository=repository,
            org=org,
            checkout=checkout,
            repository_root=effective_root,
            focus=payload.focus,
            max_risks=payload.max_risks,
            router=_llm_router(request, settings),
        )
    except LLMError as exc:
        raise _unavailable(str(exc)) from exc
    except RepositoryError as exc:
        raise _unavailable(f"repository checkout is not available ({exc})") from exc
    except OSError as exc:
        raise _unavailable(f"repository checkout could not be read ({type(exc).__name__})") from exc

    return result.report
