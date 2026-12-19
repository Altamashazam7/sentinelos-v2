"""Admin-only API key management (metadata listing, one-time secret issuance, revoke)."""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_db
from app.models import ApiKey, Role
from app.schemas import ApiKeyCreate, ApiKeyCreated, ApiKeyOut
from app.security import Principal, generate_api_key, require_admin

router = APIRouter(prefix="/api-keys", tags=["api-keys"])

DbSession = Annotated[AsyncSession, Depends(get_db)]
AdminPrincipal = Annotated[Principal, Depends(require_admin)]


@router.get("", response_model=list[ApiKeyOut])
async def list_api_keys(db: DbSession, principal: AdminPrincipal) -> list[ApiKeyOut]:
    """List API key metadata for the caller's organization (never raw keys or hashes)."""

    rows = (
        (
            await db.execute(
                select(ApiKey)
                .where(ApiKey.org_id == principal.org_id)
                .order_by(ApiKey.created_at.desc(), ApiKey.id.desc())
            )
        )
        .scalars()
        .all()
    )
    return [ApiKeyOut.model_validate(row) for row in rows]


@router.post("", response_model=ApiKeyCreated, status_code=status.HTTP_201_CREATED)
async def create_api_key(
    payload: ApiKeyCreate,
    db: DbSession,
    principal: AdminPrincipal,
) -> ApiKeyCreated:
    """Issue a new org-scoped API key. The raw key is returned exactly once."""

    raw_key, key_hash = generate_api_key()
    api_key = ApiKey(
        org_id=principal.org_id,
        name=payload.name.strip(),
        key_hash=key_hash,
        role=Role(payload.role).value,
        revoked=False,
    )
    db.add(api_key)
    await db.commit()
    await db.refresh(api_key)
    return ApiKeyCreated(
        id=api_key.id,
        org_id=api_key.org_id,
        name=api_key.name,
        role=Role(api_key.role),
        revoked=api_key.revoked,
        created_at=api_key.created_at,
        api_key=raw_key,
    )


@router.delete("/{key_id}", response_model=ApiKeyOut)
async def revoke_api_key(
    key_id: UUID,
    db: DbSession,
    principal: AdminPrincipal,
) -> ApiKeyOut:
    """Revoke an API key belonging to the caller's organization (idempotent)."""

    api_key = (
        await db.execute(
            select(ApiKey).where(ApiKey.id == key_id, ApiKey.org_id == principal.org_id)
        )
    ).scalar_one_or_none()
    if api_key is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="API key not found")
    if not api_key.revoked:
        api_key.revoked = True
        await db.commit()
        await db.refresh(api_key)
    return ApiKeyOut.model_validate(api_key)
