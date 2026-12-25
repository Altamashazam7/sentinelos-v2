"""Railway API-only entrypoint: run Alembic migrations, then start Uvicorn.

The API service (``railway.toml``) invokes ``python -m app.railway_api``. The
ARQ worker service keeps its own start command (``arq app.worker.WorkerSettings``)
and therefore never runs migrations. Local development commands such as
``just dev`` continue to launch Uvicorn directly and are unchanged.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path

import uvicorn
from alembic.config import Config

from alembic import command
from app.security import scrub_text
from app.services.telemetry import configure_json_logging, log_event

_BACKEND_ROOT = Path(__file__).resolve().parent.parent
_MAX_ERROR_CHARS = 1200


def _alembic_config() -> Config:
    config = Config(str(_BACKEND_ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(_BACKEND_ROOT / "alembic"))
    return config


def run_migrations() -> None:
    """Apply all pending migrations idempotently (``alembic upgrade head``)."""

    command.upgrade(_alembic_config(), "head")


def main() -> None:
    configure_json_logging("INFO")
    log_event("api_migrations_started")
    try:
        run_migrations()
    except Exception as exc:
        log_event(
            "api_migrations_failed",
            level=logging.ERROR,
            error_type=type(exc).__name__,
            error=scrub_text(str(exc))[:_MAX_ERROR_CHARS],
        )
        raise SystemExit(1) from exc
    log_event("api_migrations_completed")

    port_raw = (os.environ.get("PORT") or "8000").strip()
    try:
        port = int(port_raw)
    except ValueError as exc:
        log_event(
            "api_startup_invalid_port",
            level=logging.ERROR,
            port=scrub_text(port_raw)[:80],
        )
        raise SystemExit(1) from exc
    if not 1 <= port <= 65535:
        log_event("api_startup_invalid_port", level=logging.ERROR, port=port)
        raise SystemExit(1)
    log_event("api_server_starting", port=port)
    uvicorn.run("app.main:app", host="0.0.0.0", port=port)  # noqa: S104 - container listener


if __name__ == "__main__":  # pragma: no cover - exercised via subprocess in production
    main()
