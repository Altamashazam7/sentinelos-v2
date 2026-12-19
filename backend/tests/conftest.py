"""Shared pytest fixtures for the SentinelOS backend test suite."""

from __future__ import annotations

import os
from collections.abc import AsyncIterator, Iterator
from pathlib import Path

# Baseline environment MUST be set before any test module imports ``app.main`` (which
# builds the module-level ASGI app at import time). Tests override these per-case with
# monkeypatch and then call ``get_settings.cache_clear()``.
_BASELINE_ENV: dict[str, str] = {
    "SENTINELOS_ENV": "local",
    "SENTINELOS_AUTH_ENABLED": "true",
    "DATABASE_URL": "sqlite+aiosqlite:///:memory:",
    "REDIS_URL": "",
    "FRONTEND_ORIGINS": "http://localhost:5173",
    "LLM_MODEL": "ollama/qwen2.5-coder:7b",
    "LLM_FALLBACK_MODELS": "",
    "LLM_API_KEY": "",
    "SUPABASE_URL": "",
    "SUPABASE_JWT_SECRET": "",
    "SUPABASE_SERVICE_ROLE_KEY": "",
    "SANDBOX_PROVIDER": "docker",
    "DAYTONA_API_KEY": "",
    "GITHUB_APP_ID": "",
    "GITHUB_APP_PRIVATE_KEY": "",
    "GITHUB_WEBHOOK_SECRET": "",
    "GITHUB_TOKEN": "",
    "SENTRY_WEBHOOK_SECRET": "",
    "SENTRY_DSN": "",
    "STRIPE_WEBHOOK_SECRET": "",
    "STRIPE_SECRET_KEY": "",
    "LANGFUSE_PUBLIC_KEY": "",
    "LANGFUSE_SECRET_KEY": "",
}
os.environ.update(_BASELINE_ENV)

import pytest  # noqa: E402
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker  # noqa: E402

from app import models  # noqa: E402,F401  (register ORM tables on Base.metadata)
from app.db import Base, build_engine  # noqa: E402
from app.security import clear_jwks_cache, reset_ws_ticket_store  # noqa: E402
from app.settings import get_settings  # noqa: E402

BACKEND_DIR = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def base_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> dict[str, str]:
    """Isolate every test from the developer's backend/.env and shell environment."""

    db_file = tmp_path / "sentinelos-test.db"
    env = dict(_BASELINE_ENV)
    env["DATABASE_URL"] = f"sqlite+aiosqlite:///{db_file.as_posix()}"
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    get_settings.cache_clear()
    clear_jwks_cache()
    reset_ws_ticket_store()
    return env


@pytest.fixture(autouse=True)
def _cleanup_caches() -> Iterator[None]:
    yield
    get_settings.cache_clear()
    clear_jwks_cache()
    reset_ws_ticket_store()


@pytest.fixture
async def engine(tmp_path: Path) -> AsyncIterator[AsyncEngine]:
    """Fresh file-backed SQLite engine with the full schema created via metadata."""

    db_file = tmp_path / "engine.db"
    test_engine = build_engine(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    async with test_engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    try:
        yield test_engine
    finally:
        await test_engine.dispose()


@pytest.fixture
async def session_factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(engine, expire_on_commit=False, autoflush=False)


@pytest.fixture
async def db_session(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[AsyncSession]:
    async with session_factory() as session:
        yield session
