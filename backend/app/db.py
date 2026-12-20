"""Async SQLAlchemy engine/session management (SQLite local, Postgres/Supabase production)."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from typing import Any

from sqlalchemy import MetaData, event, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase
from sqlalchemy.pool import StaticPool

from app.settings import Settings, get_settings, normalize_database_url

NAMING_CONVENTION: dict[str, str] = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class Base(DeclarativeBase):
    """Declarative base shared by every ORM model and by Alembic."""

    metadata = MetaData(naming_convention=NAMING_CONVENTION)


_engine: AsyncEngine | None = None
_engine_url: str | None = None
_session_factory: async_sessionmaker[AsyncSession] | None = None


def _is_sqlite_memory(url: str) -> bool:
    if ":memory:" in url:
        return True
    return url.rstrip("/") in {"sqlite+aiosqlite:", "sqlite+aiosqlite://"}


def build_engine(database_url: str) -> AsyncEngine:
    """Create a fresh async engine for ``database_url``.

    * SQLite connections enable ``PRAGMA foreign_keys=ON`` so FK/ON DELETE behaviour matches
      production Postgres (off by default in SQLite).
    * In-memory SQLite uses a ``StaticPool`` so every session sees the same database.
    """

    url = normalize_database_url(database_url)
    kwargs: dict[str, Any] = {}
    if url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False, "timeout": 30}
        if _is_sqlite_memory(url):
            kwargs["poolclass"] = StaticPool
    else:
        kwargs["pool_pre_ping"] = True
        kwargs["pool_recycle"] = 1800

    engine = create_async_engine(url, **kwargs)

    if engine.dialect.name == "sqlite":

        @event.listens_for(engine.sync_engine, "connect")
        def _enable_sqlite_foreign_keys(dbapi_connection: Any, _record: Any) -> None:
            cursor = dbapi_connection.cursor()
            try:
                cursor.execute("PRAGMA foreign_keys=ON")
                cursor.execute("PRAGMA busy_timeout=30000")
            finally:
                cursor.close()

    return engine


def get_engine(database_url: str | None = None) -> AsyncEngine:
    """Return the process-wide engine, recreating it if the configured URL changes."""

    global _engine, _engine_url, _session_factory
    url = normalize_database_url(database_url or get_settings().database_url)
    if _engine is None or _engine_url != url:
        _engine = build_engine(url)
        _engine_url = url
        _session_factory = async_sessionmaker(_engine, expire_on_commit=False, autoflush=False)
    return _engine


def get_session_factory() -> async_sessionmaker[AsyncSession]:
    """Return the async session factory bound to the process-wide engine."""

    get_engine()
    factory = _session_factory
    if factory is None:  # pragma: no cover - defensive; get_engine() always sets it
        raise RuntimeError("Database session factory is not initialized")
    return factory


async def dispose_db() -> None:
    """Dispose the process-wide engine and clear cached state (tests / shutdown)."""

    global _engine, _engine_url, _session_factory
    if _engine is not None:
        await _engine.dispose()
    _engine = None
    _engine_url = None
    _session_factory = None


async def get_db() -> AsyncIterator[AsyncSession]:
    """FastAPI dependency yielding a request-scoped async session."""

    factory = get_session_factory()
    async with factory() as session:
        try:
            yield session
        except Exception:
            await session.rollback()
            raise


async def init_db(settings: Settings | None = None) -> None:
    """Initialize database state for application startup.

    Local SQLite installs get their schema created automatically so ``just dev`` works
    offline with zero setup. Postgres (local or Supabase) is owned by Alembic migrations.
    """

    settings = settings or get_settings()
    engine = get_engine(settings.database_url)
    if settings.sentinelos_env == "local" and engine.dialect.name == "sqlite":
        from app import models  # noqa: F401  (register ORM tables on Base.metadata)

        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)


async def ping_db(timeout_seconds: float = 1.0) -> bool:
    """Return True when ``SELECT 1`` succeeds within ``timeout_seconds``; never raises."""

    import asyncio

    # Deferred import avoids a db -> telemetry -> security -> db import cycle.
    from app.services.telemetry import log_event

    try:
        async with asyncio.timeout(timeout_seconds):
            engine = get_engine()
            async with engine.connect() as connection:
                await connection.execute(text("SELECT 1"))
        return True
    except Exception as exc:
        try:
            database = describe_database(get_settings().database_url)
        except Exception:
            database = "<unavailable>"
        log_event(
            "db_health_probe_failed",
            level=logging.WARNING,
            error_type=type(exc).__name__,
            database=database,
            timeout_seconds=timeout_seconds,
        )
        return False


def describe_database(database_url: str) -> str:
    """Return a log-safe description of a database URL (driver + host + database)."""

    try:
        parsed = make_url(normalize_database_url(database_url))
    except Exception:
        return "<invalid database url>"
    if parsed.get_backend_name() == "sqlite":
        return f"sqlite:{parsed.database}"
    return f"{parsed.get_backend_name()}://{parsed.host or '<local>'}:{parsed.port or ''}/{parsed.database or ''}"
