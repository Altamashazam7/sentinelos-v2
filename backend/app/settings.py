"""Typed application settings, loaded from environment variables and ``backend/.env``."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

_BACKEND_DIR = Path(__file__).resolve().parent.parent


def normalize_database_url(url: str) -> str:
    """Normalize common Postgres/SQLite URLs to their async SQLAlchemy drivers.

    Supabase and Railway hand out ``postgres://`` / ``postgresql://`` URLs; SQLAlchemy's
    asyncio engine needs ``postgresql+asyncpg://``. Plain ``sqlite:///`` URLs are mapped to
    ``sqlite+aiosqlite:///`` so local offline mode works with the async stack.
    """

    value = (url or "").strip()
    if not value:
        raise ValueError("DATABASE_URL must not be empty")
    if value.startswith("postgres://"):
        return "postgresql+asyncpg://" + value[len("postgres://") :]
    if value.startswith("postgresql://"):
        return "postgresql+asyncpg://" + value[len("postgresql://") :]
    if value.startswith("sqlite:///"):
        return "sqlite+aiosqlite:///" + value[len("sqlite:///") :]
    if value.startswith("sqlite://"):
        return "sqlite+aiosqlite://" + value[len("sqlite://") :]
    return value


class Settings(BaseSettings):
    """Strongly typed SentinelOS configuration (see ``backend/.env.example``)."""

    model_config = SettingsConfigDict(
        env_file=str(_BACKEND_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # --- Runtime ---------------------------------------------------------------
    sentinelos_env: Literal["local", "prod"] = "local"
    database_url: str = "sqlite+aiosqlite:///./sentinelos.db"
    redis_url: str = "redis://localhost:6379/0"
    frontend_origins: Annotated[list[str], NoDecode] = ["http://localhost:5173"]

    # --- Auth (Supabase) -------------------------------------------------------
    supabase_url: str = ""
    supabase_jwt_secret: SecretStr = SecretStr("")
    # Backend-only. Never send this to the browser or include it in API responses.
    supabase_service_role_key: SecretStr = SecretStr("")
    supabase_jwt_audience: str = "authenticated"
    supabase_jwks_cache_seconds: int = Field(default=300, ge=0)
    supabase_jwks_timeout_seconds: float = Field(default=5.0, gt=0, le=30)
    sentinelos_auth_enabled: bool = True

    # --- Repository access (read-only) ----------------------------------------
    sentinelos_repository_root: Path = Path("./repos")

    # --- Sandbox ---------------------------------------------------------------
    sandbox_provider: Literal["docker", "daytona"] = "docker"
    daytona_api_key: SecretStr = SecretStr("")
    daytona_snapshot: str = ""
    sentinelos_docker_image: str = "sentinel-os-sandbox:latest"
    # Hard wall-clock timeout for one red -> green sandbox verification run.
    sandbox_timeout_seconds: float = Field(default=180.0, gt=0, le=600)
    # Install target Python repo dependencies inside the disposable sandbox
    # before red -> green verification. Never installs on the host OS.
    sandbox_install_deps: bool = True
    # Total wall-clock budget for sandbox dependency bootstrap.
    sandbox_install_timeout_seconds: float = Field(default=120.0, gt=0, le=600)

    @field_validator("sandbox_provider", mode="before")
    @classmethod
    def _normalize_sandbox_provider(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip().lower()
        return value

    # --- LLM routing (LiteLLM model strings) ----------------------------------
    llm_model: str = "ollama/qwen2.5-coder:7b"
    llm_fallback_models: Annotated[list[str], NoDecode] = []
    llm_api_key: SecretStr = SecretStr("")
    llm_timeout_seconds: float = Field(default=60.0, gt=0, le=600)
    llm_retry_after_max_seconds: float = Field(default=15.0, ge=0.0, le=300.0)

    # --- Patch guardrails -------------------------------------------------------
    max_diff_files: int = Field(default=3, ge=1)
    max_diff_lines: int = Field(default=200, ge=1)
    max_patch_retries: int = Field(default=2, ge=0)

    # --- Observability -----------------------------------------------------------
    langfuse_public_key: str = ""
    langfuse_secret_key: SecretStr = SecretStr("")
    langfuse_host: str = "https://cloud.langfuse.com"
    sentry_dsn: str = ""

    # --- GitHub App ----------------------------------------------------------------
    github_app_id: str = ""
    github_app_private_key: SecretStr = SecretStr("")
    github_webhook_secret: SecretStr = SecretStr("")
    # Local development fallback ONLY; ignored when SENTINELOS_ENV=prod.
    github_token: SecretStr = SecretStr("")

    # --- Webhooks & billing -----------------------------------------------------------
    sentry_webhook_secret: SecretStr = SecretStr("")
    stripe_webhook_secret: SecretStr = SecretStr("")
    stripe_secret_key: SecretStr = SecretStr("")
    stripe_price_team: str = ""
    stripe_price_growth: str = ""

    # --- Tickets / timeouts ---------------------------------------------------------
    ws_ticket_ttl_seconds: int = Field(default=30, ge=1, le=300)
    redis_socket_timeout_seconds: float = Field(default=1.0, gt=0, le=30)
    health_db_timeout_seconds: float = Field(default=5.0, gt=0, le=10)

    @field_validator("database_url", mode="before")
    @classmethod
    def _normalize_db_url(cls, value: object) -> object:
        if isinstance(value, str):
            return normalize_database_url(value)
        return value

    @field_validator("frontend_origins", "llm_fallback_models", mode="before")
    @classmethod
    def _parse_string_list(cls, value: object) -> object:
        """Accept JSON arrays or comma-separated strings for list settings."""

        if value is None:
            return []
        if isinstance(value, str):
            raw = value.strip()
            if not raw:
                return []
            if raw.startswith("["):
                try:
                    parsed = json.loads(raw)
                except json.JSONDecodeError:
                    parsed = None
                if isinstance(parsed, list):
                    return [str(item).strip() for item in parsed if str(item).strip()]
            return [item.strip() for item in raw.split(",") if item.strip()]
        if isinstance(value, (list, tuple, set)):
            return [str(item).strip() for item in value if str(item).strip()]
        return value

    @field_validator("frontend_origins")
    @classmethod
    def _strip_trailing_slashes(cls, value: list[str]) -> list[str]:
        return [origin.rstrip("/") for origin in value if origin.strip()]

    @field_validator("supabase_jwt_audience", "supabase_url", "langfuse_host")
    @classmethod
    def _strip_text(cls, value: str) -> str:
        return value.strip().rstrip("/") if value else value

    @model_validator(mode="after")
    def _validate_production_rules(self) -> Settings:
        if self.sentinelos_env == "prod" and not self.sentinelos_auth_enabled:
            raise ValueError("SENTINELOS_AUTH_ENABLED cannot be disabled when SENTINELOS_ENV=prod")
        return self

    @property
    def is_prod(self) -> bool:
        return self.sentinelos_env == "prod"

    @property
    def llm_model_chain(self) -> list[str]:
        """Primary model followed by de-duplicated fallbacks, in order."""

        chain: list[str] = []
        for model in [self.llm_model, *self.llm_fallback_models]:
            candidate = (model or "").strip()
            if candidate and candidate not in chain:
                chain.append(candidate)
        return chain


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the process-wide settings instance (cached)."""

    return Settings()
