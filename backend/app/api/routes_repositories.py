"""Admin-only org-scoped repository onboarding and lifecycle management."""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_db
from app.models import Repository
from app.schemas import RepositoryCreate, RepositoryOut, RepositoryUpdate
from app.security import Principal, require_admin, require_viewer

router = APIRouter(prefix="/repositories", tags=["repositories"])

DbSession = Annotated[AsyncSession, Depends(get_db)]
ViewerPrincipal = Annotated[Principal, Depends(require_viewer)]
AdminPrincipal = Annotated[Principal, Depends(require_admin)]


async def _get_repository(db: AsyncSession, repo_id: UUID, org_id: UUID) -> Repository:
    repository = (
        await db.execute(
            select(Repository).where(Repository.id == repo_id, Repository.org_id == org_id)
        )
    ).scalar_one_or_none()
    if repository is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found")
    return repository


@router.get("", response_model=list[RepositoryOut])
async def list_repositories(db: DbSession, principal: ViewerPrincipal) -> list[RepositoryOut]:
    """List repositories connected to the caller's organization (strictly org-scoped)."""

    rows = (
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
    return [RepositoryOut.model_validate(row) for row in rows]


@router.post("", response_model=RepositoryOut, status_code=status.HTTP_201_CREATED)
async def create_repository(
    payload: RepositoryCreate,
    db: DbSession,
    principal: AdminPrincipal,
) -> RepositoryOut:
    """Connect a repository to the caller's organization (admin only).

    Duplicate ``(org_id, full_name)`` pairs return ``409``. The comparison is
    case-insensitive so webhook lookups (which also compare case-insensitively)
    can never resolve an ambiguous repository.
    """

    duplicate = (
        await db.execute(
            select(Repository.id).where(
                Repository.org_id == principal.org_id,
                func.lower(Repository.full_name) == payload.full_name.lower(),
            )
        )
    ).scalar_one_or_none()
    if duplicate is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Repository is already connected to this organization",
        )

    repository = Repository(
        org_id=principal.org_id,
        full_name=payload.full_name,
        default_branch=payload.default_branch,
        language=payload.language.value,
        test_command=payload.test_command,
        github_installation_id=payload.github_installation_id,
        active=payload.active,
    )
    db.add(repository)
    try:
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Repository is already connected to this organization",
        ) from exc
    await db.refresh(repository)
    return RepositoryOut.model_validate(repository)


@router.patch("/{repo_id}", response_model=RepositoryOut)
async def update_repository(
    repo_id: UUID,
    payload: RepositoryUpdate,
    db: DbSession,
    principal: AdminPrincipal,
) -> RepositoryOut:
    """Update allowlisted repository fields for the caller's organization."""

    repository = await _get_repository(db, repo_id, principal.org_id)
    provided = payload.model_fields_set
    changed = False

    if payload.default_branch is not None:
        repository.default_branch = payload.default_branch
        changed = True
    if payload.language is not None:
        repository.language = payload.language.value
        changed = True
    if "test_command" in provided:
        repository.test_command = payload.test_command
        changed = True
    if "github_installation_id" in provided:
        repository.github_installation_id = payload.github_installation_id
        changed = True
    if payload.active is not None:
        repository.active = payload.active
        changed = True

    if changed:
        await db.commit()
        await db.refresh(repository)
    return RepositoryOut.model_validate(repository)


@router.delete("/{repo_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_repository(
    repo_id: UUID,
    db: DbSession,
    principal: AdminPrincipal,
) -> Response:
    """Remove a repository from the caller's organization (admin only)."""

    repository = await _get_repository(db, repo_id, principal.org_id)
    await db.delete(repository)
    await db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
