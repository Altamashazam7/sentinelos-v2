"""FastAPI application factory and ASGI entrypoint (``uvicorn app.main:app``)."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app import __version__
from app.api.routes_api_keys import router as api_keys_router
from app.api.routes_billing import router as billing_router
from app.api.routes_evolve import router as evolve_router
from app.api.routes_health import router as health_router
from app.api.routes_incidents import router as incidents_router
from app.api.routes_organization import router as organization_router
from app.api.routes_repositories import router as repositories_router
from app.api.routes_webhooks import router as webhooks_router
from app.api.routes_ws import router as ws_router
from app.db import dispose_db, init_db
from app.security import close_ws_ticket_store
from app.services.telemetry import configure_json_logging
from app.settings import Settings, get_settings

ALLOWED_CORS_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
ALLOWED_CORS_HEADERS = [
    "Authorization",
    "Content-Type",
    "X-API-Key",
    "X-Org-Id",
    "X-Hub-Signature-256",
    "Sentry-Hook-Signature",
    "Stripe-Signature",
]


def create_app(settings: Settings | None = None) -> FastAPI:
    resolved_settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        active_settings: Settings = getattr(application.state, "settings", None) or get_settings()
        configure_json_logging("INFO")
        await init_db(active_settings)
        try:
            yield
        finally:
            await close_ws_ticket_store()
            await dispose_db()

    application = FastAPI(
        title="SentinelOS API",
        version=__version__,
        description=(
            "Evidence-driven incident investigation, sandbox-verified patches and "
            "approval-gated pull requests."
        ),
        lifespan=lifespan,
    )
    application.state.settings = resolved_settings

    # CORS is scoped strictly to configured frontend origins (Vercel URL in prod).
    application.add_middleware(
        CORSMiddleware,
        allow_origins=list(resolved_settings.frontend_origins),
        allow_credentials=True,
        allow_methods=ALLOWED_CORS_METHODS,
        allow_headers=ALLOWED_CORS_HEADERS,
    )

    application.include_router(health_router)
    application.include_router(incidents_router)
    application.include_router(organization_router)
    application.include_router(repositories_router)
    application.include_router(billing_router)
    application.include_router(api_keys_router)
    application.include_router(webhooks_router)
    application.include_router(evolve_router)
    application.include_router(ws_router)
    return application


app = create_app()
