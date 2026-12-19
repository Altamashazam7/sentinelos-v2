"""Health endpoint: local-config checks only, never blocks on external LLM/DNS calls."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends

from app import __version__
from app.db import ping_db
from app.schemas import HealthResponse, IntegrationStatus
from app.settings import Settings, get_settings

router = APIRouter(tags=["health"])


def _integration_statuses(settings: Settings) -> dict[str, IntegrationStatus]:
    """Report configuration presence only. Performs zero network calls."""

    def status(ok: bool, *, enabled: bool = True) -> IntegrationStatus:
        if not enabled:
            return "disabled"
        return "configured" if ok else "unconfigured"

    return {
        "llm": status(bool(settings.llm_model.strip())),
        "github_app": status(
            bool(
                settings.github_app_id.strip()
                and settings.github_app_private_key.get_secret_value().strip()
            )
        ),
        "sentry": status(bool(settings.sentry_webhook_secret.get_secret_value().strip())),
        "stripe": status(bool(settings.stripe_webhook_secret.get_secret_value().strip())),
        "langfuse": status(
            bool(
                settings.langfuse_public_key.strip()
                and settings.langfuse_secret_key.get_secret_value().strip()
            )
        ),
        "supabase_auth": status(
            bool(
                settings.supabase_url.strip()
                or settings.supabase_jwt_secret.get_secret_value().strip()
            ),
            enabled=settings.sentinelos_auth_enabled,
        ),
    }


@router.get("/health", response_model=HealthResponse, summary="Service health & integration status")
async def health(settings: Annotated[Settings, Depends(get_settings)]) -> HealthResponse:
    db_ok = await ping_db(settings.health_db_timeout_seconds)
    return HealthResponse(
        status="ok" if db_ok else "degraded",
        service="sentinelos-api",
        version=__version__,
        env=settings.sentinelos_env,
        db="ok" if db_ok else "unavailable",
        auth_enabled=settings.sentinelos_auth_enabled,
        sandbox_provider=settings.sandbox_provider,
        integrations=_integration_statuses(settings),
    )
