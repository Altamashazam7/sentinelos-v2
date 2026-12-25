"""Schema/model, Alembic migration, settings and health endpoint tests."""

from __future__ import annotations

import asyncio
import logging
import sqlite3
import time
import tomllib
from pathlib import Path
from uuid import uuid4

import pytest
from alembic.config import Config
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import func, inspect, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from alembic import command
from app import __version__
from app import railway_api as railway_api_module
from app.db import Base, build_engine, describe_database, dispose_db, ping_db
from app.main import create_app
from app.models import (
    MODEL_TABLES,
    ApiKey,
    Approval,
    ApprovalDecision,
    Incident,
    IncidentSource,
    IncidentStatus,
    Language,
    Membership,
    MemoryOutcome,
    Organization,
    PatchAttempt,
    PatchStatus,
    Plan,
    RepoMemory,
    Repository,
    Role,
    SandboxProvider,
    TimelineEvent,
    TimelineEventType,
    UsageEventType,
    UsageLedger,
)
from app.settings import Settings, get_settings, normalize_database_url

BACKEND_DIR = Path(__file__).resolve().parents[1]


def _incident(org_id: object, **overrides: object) -> Incident:
    values: dict[str, object] = {
        "org_id": org_id,
        "source": IncidentSource.MANUAL.value,
        "title": "Test incident",
        "status": IncidentStatus.QUEUED.value,
    }
    values.update(overrides)
    return Incident(**values)


# ---------------------------------------------------------------------------
# Schema & models
# ---------------------------------------------------------------------------
def test_metadata_declares_exactly_the_ten_blueprint_tables() -> None:
    expected = {
        "organizations",
        "memberships",
        "repositories",
        "incidents",
        "timeline_events",
        "patch_attempts",
        "approvals",
        "repo_memory",
        "usage_ledger",
        "api_keys",
    }
    assert len(MODEL_TABLES) == 10
    assert set(MODEL_TABLES) == expected
    assert set(Base.metadata.tables) == expected


async def test_sqlite_schema_creates_exactly_ten_domain_tables(engine: AsyncEngine) -> None:
    async with engine.connect() as connection:
        names = await connection.run_sync(lambda sync_conn: inspect(sync_conn).get_table_names())
    assert set(names) == set(MODEL_TABLES)


async def test_models_roundtrip_all_ten_tables(db_session: AsyncSession) -> None:
    org = Organization(
        name="Acme Robotics",
        plan=Plan.TEAM.value,
        stripe_customer_id="cus_123",
        monthly_run_limit=40,
        max_concurrent_sandboxes=3,
        zero_prompt_logging=True,
    )
    db_session.add(org)
    await db_session.flush()
    org_id = org.id

    membership = Membership(
        org_id=org_id,
        supabase_user_id="supabase-user-abc",
        email="dev@acme.test",
        role=Role.APPROVER.value,
    )
    repo = Repository(
        org_id=org_id,
        full_name="acme/api",
        default_branch="main",
        language=Language.PYTHON.value,
        test_command="pytest -q",
        github_installation_id=9_876_543_210,
        active=True,
    )
    db_session.add_all([membership, repo])
    await db_session.flush()
    repo_id = repo.id

    incident = _incident(
        org_id,
        repo_id=repo_id,
        source=IncidentSource.SENTRY.value,
        external_id="sentry-evt-1",
        title="ZeroDivisionError in checkout",
        status=IncidentStatus.AWAITING_APPROVAL.value,
        severity="high",
        raw_payload_scrubbed={"exception": {"type": "ZeroDivisionError"}, "tags": ["prod"]},
        root_cause_json={"summary": "division by zero"},
        confidence=0.91,
        llm_cost_usd=0.0123,
        duration_ms=4200,
    )
    db_session.add(incident)
    await db_session.flush()
    incident_id = incident.id

    event = TimelineEvent(
        incident_id=incident_id,
        stage="diagnose",
        event_type=TimelineEventType.STAGE_RESULT.value,
        actor="system",
        message="Root cause identified",
        payload_json={"confidence": 0.91},
    )
    patch = PatchAttempt(
        incident_id=incident_id,
        attempt_number=1,
        target_files=["app/checkout.py"],
        unified_diff="--- a/app/checkout.py\n+++ b/app/checkout.py\n@@ -1 +1 @@\n-old\n+new\n",
        regression_test_path="tests/test_checkout.py",
        regression_test_code="def test_zero_denominator():\n    assert True\n",
        diff_sha256="a" * 64,
        test_sha256="b" * 64,
        files_changed=1,
        lines_changed=2,
        red_before_pass=True,
        green_after_pass=True,
        existing_tests_pass=True,
        sandbox_provider=SandboxProvider.DOCKER.value,
        sandbox_duration_sec=2.5,
        sandbox_stdout="1 failed, 0 passed",
        sandbox_stderr="",
        status=PatchStatus.VALIDATED.value,
    )
    db_session.add_all([event, patch])
    await db_session.flush()
    patch_id = patch.id

    approval = Approval(
        incident_id=incident_id,
        patch_attempt_id=patch_id,
        approved_by="lead@acme.test",
        decision=ApprovalDecision.APPROVED.value,
        diff_sha256=patch.diff_sha256,
        test_sha256=patch.test_sha256,
        reason="Looks minimal and safe",
    )
    memory = RepoMemory(
        repo_id=repo_id,
        error_signature="ZeroDivisionError: division by zero",
        root_cause_summary="Empty denominator was not validated",
        patch_summary="Guard empty denominator before dividing",
        outcome=MemoryOutcome.MERGED.value,
        embedding=[0.125, -0.5, 0.75],
    )
    usage = UsageLedger(
        org_id=org_id,
        incident_id=incident_id,
        event_type=UsageEventType.LLM_CALL.value,
        provider="nvidia_nim",
        model="meta/llama-3.1-70b-instruct",
        prompt_tokens=1200,
        completion_tokens=350,
        cost_usd=0.0042,
        billing_period="2026-12",
    )
    key_hash = "c" * 64
    api_key = ApiKey(org_id=org_id, name="CI pipeline", key_hash=key_hash, role=Role.APPROVER.value)
    db_session.add_all([approval, memory, usage, api_key])
    await db_session.commit()

    # Drop identity map so every assertion reads back from SQLite.
    db_session.expunge_all()

    async def count(model: type[object]) -> int:
        return int((await db_session.execute(select(func.count()).select_from(model))).scalar_one())

    assert await count(Organization) == 1
    assert await count(Membership) == 1
    assert await count(Repository) == 1
    assert await count(Incident) == 1
    assert await count(TimelineEvent) == 1
    assert await count(PatchAttempt) == 1
    assert await count(Approval) == 1
    assert await count(RepoMemory) == 1
    assert await count(UsageLedger) == 1
    assert await count(ApiKey) == 1

    fetched_org = (await db_session.execute(select(Organization))).scalar_one()
    assert fetched_org.plan == "team"
    assert fetched_org.zero_prompt_logging is True
    assert fetched_org.max_concurrent_sandboxes == 3

    fetched_membership = (await db_session.execute(select(Membership))).scalar_one()
    assert fetched_membership.role == "approver"
    assert fetched_membership.email == "dev@acme.test"

    fetched_repo = (await db_session.execute(select(Repository))).scalar_one()
    assert fetched_repo.full_name == "acme/api"
    assert fetched_repo.language == "python"
    assert fetched_repo.github_installation_id == 9_876_543_210

    fetched_incident = (await db_session.execute(select(Incident))).scalar_one()
    assert fetched_incident.id == incident_id
    assert fetched_incident.raw_payload_scrubbed == {
        "exception": {"type": "ZeroDivisionError"},
        "tags": ["prod"],
    }
    assert fetched_incident.root_cause_json == {"summary": "division by zero"}
    assert fetched_incident.confidence == pytest.approx(0.91)
    assert fetched_incident.status == "awaiting_approval"
    assert fetched_incident.enqueued_at is None

    fetched_event = (await db_session.execute(select(TimelineEvent))).scalar_one()
    assert fetched_event.event_type == "stage_result"
    assert fetched_event.payload_json == {"confidence": 0.91}

    fetched_patch = (await db_session.execute(select(PatchAttempt))).scalar_one()
    assert fetched_patch.target_files == ["app/checkout.py"]
    assert fetched_patch.red_before_pass is True
    assert fetched_patch.green_after_pass is True
    assert fetched_patch.existing_tests_pass is True
    assert fetched_patch.sandbox_provider == "docker"
    assert fetched_patch.sandbox_duration_sec == pytest.approx(2.5)
    assert fetched_patch.status == "validated"

    fetched_approval = (await db_session.execute(select(Approval))).scalar_one()
    assert fetched_approval.decision == "approved"
    assert fetched_approval.diff_sha256 == "a" * 64

    fetched_memory = (await db_session.execute(select(RepoMemory))).scalar_one()
    assert fetched_memory.outcome == "merged"
    assert fetched_memory.embedding == pytest.approx([0.125, -0.5, 0.75])

    fetched_usage = (await db_session.execute(select(UsageLedger))).scalar_one()
    assert fetched_usage.billing_period == "2026-12"
    assert fetched_usage.prompt_tokens == 1200
    assert fetched_usage.completion_tokens == 350
    assert fetched_usage.cost_usd == pytest.approx(0.0042)

    fetched_key = (await db_session.execute(select(ApiKey))).scalar_one()
    assert fetched_key.key_hash == key_hash
    assert fetched_key.revoked is False
    assert fetched_key.role == "approver"


async def test_incident_unique_source_external_id(db_session: AsyncSession) -> None:
    org = Organization(name="Acme")
    db_session.add(org)
    await db_session.flush()
    org_id = org.id
    await db_session.commit()

    db_session.add(_incident(org_id, source="sentry", external_id="evt-1"))
    await db_session.commit()

    # Same (source, external_id) is rejected by the unique constraint.
    db_session.add(_incident(org_id, source="sentry", external_id="evt-1"))
    with pytest.raises(IntegrityError):
        await db_session.commit()
    await db_session.rollback()

    # Same external_id from a different source is allowed.
    db_session.add(_incident(org_id, source="github_actions", external_id="evt-1"))
    await db_session.commit()

    # Manual incidents have NULL external_id; SQL NULLs do not collide.
    db_session.add_all(
        [
            _incident(org_id, source="manual", external_id=None),
            _incident(org_id, source="manual", external_id=None),
        ]
    )
    await db_session.commit()

    total = (await db_session.execute(select(func.count()).select_from(Incident))).scalar_one()
    assert total == 4


async def test_check_constraints_reject_invalid_enum_values(db_session: AsyncSession) -> None:
    db_session.add(Organization(name="Bad Plan Co", plan="platinum"))
    with pytest.raises(IntegrityError):
        await db_session.flush()
    await db_session.rollback()

    org = Organization(name="Good Co", plan="free")
    db_session.add(org)
    await db_session.flush()
    org_id = org.id
    await db_session.commit()

    db_session.add(_incident(org_id, status="exploded"))
    with pytest.raises(IntegrityError):
        await db_session.flush()
    await db_session.rollback()

    db_session.add(Membership(org_id=org_id, supabase_user_id="u1", role="superadmin"))
    with pytest.raises(IntegrityError):
        await db_session.flush()
    await db_session.rollback()

    db_session.add(
        UsageLedger(
            org_id=org_id,
            event_type="llm_call",
            billing_period="2026-13-01",
            cost_usd=0.0,
        )
    )
    with pytest.raises(IntegrityError):
        await db_session.flush()
    await db_session.rollback()


async def test_sqlite_foreign_keys_are_enforced(db_session: AsyncSession) -> None:
    db_session.add(Membership(org_id=uuid4(), supabase_user_id="ghost", role="viewer"))
    with pytest.raises(IntegrityError):
        await db_session.flush()
    await db_session.rollback()


async def test_organization_delete_cascades_via_sqlite_foreign_keys(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    async with session_factory() as session:
        org = Organization(name="Cascade Co")
        session.add(org)
        await session.flush()
        org_id = org.id
        session.add(Membership(org_id=org_id, supabase_user_id="u1", role="admin"))
        session.add(_incident(org_id))
        await session.commit()

    async with session_factory() as session:
        org = await session.get(Organization, org_id)
        assert org is not None
        await session.delete(org)
        await session.commit()

    async with session_factory() as session:
        assert (
            await session.execute(select(func.count()).select_from(Membership))
        ).scalar_one() == 0
        assert (await session.execute(select(func.count()).select_from(Incident))).scalar_one() == 0


# ---------------------------------------------------------------------------
# Alembic
# ---------------------------------------------------------------------------
def _alembic_config() -> Config:
    config = Config(str(BACKEND_DIR / "alembic.ini"))
    config.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    return config


def test_alembic_initial_migration_upgrade_and_downgrade(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "alembic.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite+aiosqlite:///{db_path.as_posix()}")
    get_settings.cache_clear()
    config = _alembic_config()
    try:
        command.upgrade(config, "head")

        connection = sqlite3.connect(db_path)
        try:
            tables = {
                row[0]
                for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")
            }
            assert set(MODEL_TABLES) <= tables
            assert "alembic_version" in tables

            incidents_sql = connection.execute(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name='incidents'"
            ).fetchone()[0]
            assert "uq_incidents_source_external_id" in incidents_sql
            assert "ck_incidents_status_valid" in incidents_sql
            assert "ck_incidents_ck_incidents" not in incidents_sql

            columns = {row[1] for row in connection.execute("PRAGMA table_info('incidents')")}
            assert {
                "id",
                "org_id",
                "repo_id",
                "source",
                "external_id",
                "title",
                "status",
                "severity",
                "raw_payload_scrubbed",
                "root_cause_json",
                "confidence",
                "pr_url",
                "error_message",
                "llm_cost_usd",
                "duration_ms",
                "enqueued_at",
                "created_at",
                "updated_at",
            } <= columns

            indexes = {
                row[0]
                for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='incidents'"
                )
            }
            assert {
                "ix_incidents_org_id",
                "ix_incidents_repo_id",
                "ix_incidents_org_created",
                "ix_incidents_org_status",
                "ix_incidents_status_enqueued",
            } <= indexes
        finally:
            connection.close()

        command.downgrade(config, "base")
        connection = sqlite3.connect(db_path)
        try:
            remaining = {
                row[0]
                for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")
            }
            assert remaining <= {"alembic_version"}
        finally:
            connection.close()
    finally:
        get_settings.cache_clear()


def test_alembic_postgres_offline_sql_uses_vector_and_jsonb(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(
        "DATABASE_URL", "postgresql+asyncpg://sentinelos:pass@db.example.com:5432/postgres"
    )
    get_settings.cache_clear()
    try:
        command.upgrade(_alembic_config(), "head", sql=True)
    finally:
        get_settings.cache_clear()
    sql_text = capsys.readouterr().out
    assert "CREATE EXTENSION IF NOT EXISTS vector" in sql_text
    assert "VECTOR" in sql_text.upper()
    assert "JSONB" in sql_text.upper()
    assert "uq_incidents_source_external_id" in sql_text
    assert "ck_organizations_plan_valid" in sql_text


def test_railway_api_config_runs_migrations_before_uvicorn_and_worker_is_separate() -> None:
    repo_root = BACKEND_DIR.parent
    railway = tomllib.loads((repo_root / "railway.toml").read_text(encoding="utf-8"))
    deploy = railway["deploy"]
    assert deploy["startCommand"] == "python -m app.railway_api"
    assert deploy["healthcheckPath"] == "/health"
    assert deploy["numReplicas"] == 1

    config = railway_api_module._alembic_config()
    assert (
        Path(str(config.get_main_option("script_location"))).resolve()
        == (BACKEND_DIR / "alembic").resolve()
    )
    assert (BACKEND_DIR / "alembic.ini").is_file()


def test_railway_api_run_migrations_is_idempotent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "railway-api.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite+aiosqlite:///{db_path.as_posix()}")
    get_settings.cache_clear()
    try:
        railway_api_module.run_migrations()
        railway_api_module.run_migrations()
        connection = sqlite3.connect(db_path)
        try:
            tables = {
                row[0]
                for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")
            }
            assert "alembic_version" in tables
            assert "api_keys" in tables
        finally:
            connection.close()
    finally:
        get_settings.cache_clear()


def test_railway_api_main_migrates_then_starts_uvicorn(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    migrations: list[str] = []
    uvicorn_calls: list[tuple[str, dict[str, object]]] = []
    monkeypatch.setattr(railway_api_module, "configure_json_logging", lambda *a, **k: None)
    monkeypatch.setattr(railway_api_module, "log_event", lambda *a, **k: None)
    monkeypatch.setattr(railway_api_module, "run_migrations", lambda: migrations.append("migrate"))

    def _fake_uvicorn(target: str, **kwargs: object) -> None:
        uvicorn_calls.append((target, kwargs))

    monkeypatch.setattr(railway_api_module.uvicorn, "run", _fake_uvicorn)
    monkeypatch.setenv("PORT", "9123")

    railway_api_module.main()

    assert migrations == ["migrate"]
    assert len(uvicorn_calls) == 1
    target, kwargs = uvicorn_calls[0]
    assert target == "app.main:app"
    assert kwargs["port"] == 9123


def test_railway_api_migration_failure_fails_fast_with_scrubbed_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[tuple[str, dict[str, object]]] = []
    started: list[object] = []
    monkeypatch.setattr(railway_api_module, "configure_json_logging", lambda *a, **k: None)
    monkeypatch.setattr(
        railway_api_module,
        "log_event",
        lambda event, **fields: events.append((event, fields)),
    )
    monkeypatch.setattr(
        railway_api_module.uvicorn, "run", lambda *a, **k: started.append("uvicorn")
    )
    leaked_token = "ghp_" + "a1B2" * 9

    def _fail_migrations() -> None:
        raise RuntimeError(f"connection failed using {leaked_token}")

    monkeypatch.setattr(railway_api_module, "run_migrations", _fail_migrations)

    with pytest.raises(SystemExit) as exc_info:
        railway_api_module.main()

    assert exc_info.value.code == 1
    assert started == []
    assert [event for event, _ in events] == ["api_migrations_started", "api_migrations_failed"]
    failed_fields = events[-1][1]
    assert failed_fields["error_type"] == "RuntimeError"
    assert leaked_token not in str(failed_fields["error"])
    assert "[REDACTED:GITHUB_TOKEN]" in str(failed_fields["error"])


# ---------------------------------------------------------------------------
# Settings & database helpers
# ---------------------------------------------------------------------------
def test_settings_prod_rejects_disabled_auth(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENTINELOS_ENV", "prod")
    monkeypatch.setenv("SENTINELOS_AUTH_ENABLED", "false")
    with pytest.raises(ValidationError, match="SENTINELOS_AUTH_ENABLED"):
        Settings(_env_file=None)


def test_settings_parse_csv_and_json_lists(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_MODEL", "nvidia_nim/a")
    monkeypatch.setenv("LLM_FALLBACK_MODELS", "gemini/b, ollama/c , nvidia_nim/a,  ")
    monkeypatch.setenv("FRONTEND_ORIGINS", "https://app.sentinelos.dev/, http://localhost:5173")
    monkeypatch.setenv("SUPABASE_SERVICE_ROLE_KEY", "super-secret-service-role")
    settings = Settings(_env_file=None)
    assert settings.frontend_origins == ["https://app.sentinelos.dev", "http://localhost:5173"]
    assert settings.llm_fallback_models == ["gemini/b", "ollama/c", "nvidia_nim/a"]
    assert settings.llm_model_chain == ["nvidia_nim/a", "gemini/b", "ollama/c"]
    # Secrets are wrapped and masked in repr/dump output.
    assert settings.supabase_service_role_key.get_secret_value() == "super-secret-service-role"
    assert "super-secret-service-role" not in repr(settings)
    assert "super-secret-service-role" not in str(settings.model_dump())

    monkeypatch.setenv("FRONTEND_ORIGINS", '["https://one.example", "https://two.example/"]')
    json_settings = Settings(_env_file=None)
    assert json_settings.frontend_origins == ["https://one.example", "https://two.example"]


def test_settings_defaults_and_guardrails() -> None:
    settings = Settings(_env_file=None)
    assert settings.max_diff_files == 3
    assert settings.max_diff_lines == 200
    assert settings.max_patch_retries == 2
    assert settings.ws_ticket_ttl_seconds == 30
    assert settings.health_db_timeout_seconds == 5.0
    assert settings.sentinelos_env == "local"
    with pytest.raises(ValidationError):
        Settings(_env_file=None, max_diff_files=0)


def test_settings_normalizes_sandbox_provider_case_and_whitespace(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert Settings(_env_file=None, sandbox_provider="Daytona").sandbox_provider == "daytona"
    assert Settings(_env_file=None, sandbox_provider="DOCKER ").sandbox_provider == "docker"
    assert Settings(_env_file=None, sandbox_provider="  docker  ").sandbox_provider == "docker"

    monkeypatch.setenv("SANDBOX_PROVIDER", " Daytona ")
    get_settings.cache_clear()
    assert get_settings().sandbox_provider == "daytona"

    with pytest.raises(ValidationError):
        Settings(_env_file=None, sandbox_provider="unknown")


async def test_ping_db_failure_logs_scrubbed_warning_without_credentials(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    secret_url = "postgresql://svc:supersecret-password@db.example.com:5432/postgres"
    monkeypatch.setenv("DATABASE_URL", secret_url)
    get_settings.cache_clear()

    def _raise_timeout(*_args: object, **_kwargs: object) -> object:
        raise TimeoutError("connection timed out")

    monkeypatch.setattr("app.db.get_engine", _raise_timeout)
    try:
        with caplog.at_level(logging.WARNING, logger="sentinelos"):
            assert await ping_db(timeout_seconds=0.25) is False
    finally:
        await dispose_db()

    records = [
        record
        for record in caplog.records
        if getattr(record, "event", None) == "db_health_probe_failed"
    ]
    assert len(records) == 1
    record = records[0]
    assert record.levelno == logging.WARNING
    fields = record.fields  # type: ignore[attr-defined]
    assert fields["error_type"] == "TimeoutError"
    assert fields["database"] == describe_database(secret_url)
    assert "db.example.com" in fields["database"]
    assert "svc" not in fields["database"]
    assert "supersecret-password" not in fields["database"]
    assert "supersecret-password" not in caplog.text
    assert secret_url not in caplog.text


def test_normalize_database_url_and_describe_database() -> None:
    assert (
        normalize_database_url("postgres://u:p@h:5432/db") == "postgresql+asyncpg://u:p@h:5432/db"
    )
    assert (
        normalize_database_url("postgresql://u:p@h:5432/db") == "postgresql+asyncpg://u:p@h:5432/db"
    )
    assert normalize_database_url("sqlite:///./local.db") == "sqlite+aiosqlite:///./local.db"
    assert (
        normalize_database_url("sqlite+aiosqlite:///./local.db") == "sqlite+aiosqlite:///./local.db"
    )
    with pytest.raises(ValueError):
        normalize_database_url("   ")

    described = describe_database("postgresql://user:supersecret@db.example.com:5432/postgres")
    assert "supersecret" not in described
    assert "db.example.com" in described
    assert describe_database("sqlite+aiosqlite:///./local.db").startswith("sqlite:")


# ---------------------------------------------------------------------------
# Health endpoint
# ---------------------------------------------------------------------------
def test_health_ok_and_does_not_block_on_unreachable_llm(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LLM_MODEL", "nvidia_nim/unreachable.invalid/some-model")
    monkeypatch.setenv("LLM_API_KEY", "not-a-real-key")
    get_settings.cache_clear()
    application = create_app(get_settings())
    with TestClient(application) as client:
        started = time.perf_counter()
        response = client.get("/health")
        elapsed = time.perf_counter() - started

    assert response.status_code == 200
    body = response.json()
    assert body == {
        "status": "ok",
        "service": "sentinelos-api",
        "version": __version__,
        "env": "local",
        "db": "ok",
        "auth_enabled": True,
        "sandbox_provider": "docker",
        "integrations": {
            "llm": "configured",
            "github_app": "unconfigured",
            "sentry": "unconfigured",
            "stripe": "unconfigured",
            "langfuse": "unconfigured",
            "supabase_auth": "unconfigured",
        },
    }
    # An unreachable LLM host must never be contacted during /health.
    assert elapsed < 2.0


def test_health_reports_integrations_without_leaking_secrets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GITHUB_APP_ID", "123456")
    monkeypatch.setenv(
        "GITHUB_APP_PRIVATE_KEY", "-----BEGIN PRIVATE KEY-----\nabc123\n-----END PRIVATE KEY-----"
    )
    monkeypatch.setenv("SENTRY_WEBHOOK_SECRET", "sentry-webhook-secret-value")
    monkeypatch.setenv("STRIPE_WEBHOOK_SECRET", "stripe-webhook-secret-value")
    monkeypatch.setenv("LANGFUSE_PUBLIC_KEY", "pk-lf-demo")
    monkeypatch.setenv("LANGFUSE_SECRET_KEY", "sk-lf-super-secret-langfuse")
    monkeypatch.setenv("SUPABASE_URL", "https://demo.supabase.co")
    monkeypatch.setenv("SUPABASE_JWT_SECRET", "jwt-signing-secret-xyz")
    monkeypatch.setenv("SUPABASE_SERVICE_ROLE_KEY", "service-role-secret-value")
    get_settings.cache_clear()
    application = create_app(get_settings())
    with TestClient(application) as client:
        response = client.get("/health")

    assert response.status_code == 200
    integrations = response.json()["integrations"]
    assert integrations["github_app"] == "configured"
    assert integrations["sentry"] == "configured"
    assert integrations["stripe"] == "configured"
    assert integrations["langfuse"] == "configured"
    assert integrations["supabase_auth"] == "configured"
    for secret in (
        "sentry-webhook-secret-value",
        "stripe-webhook-secret-value",
        "sk-lf-super-secret-langfuse",
        "jwt-signing-secret-xyz",
        "service-role-secret-value",
        "abc123",
        "BEGIN PRIVATE KEY",
    ):
        assert secret not in response.text


def test_health_degrades_when_database_is_unavailable(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # Point SQLite at a directory: opening it as a database file fails immediately.
    monkeypatch.setenv("DATABASE_URL", f"sqlite+aiosqlite:///{tmp_path.as_posix()}")
    get_settings.cache_clear()
    application = create_app(get_settings())
    client = TestClient(application)  # intentionally no lifespan/context
    try:
        started = time.perf_counter()
        response = client.get("/health")
        elapsed = time.perf_counter() - started
    finally:
        asyncio.run(dispose_db())
        get_settings.cache_clear()

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "degraded"
    assert body["db"] == "unavailable"
    assert elapsed < 3.0


def test_cors_is_scoped_to_configured_frontend_origins(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("FRONTEND_ORIGINS", "https://app.sentinelos.dev/, http://localhost:5173")
    get_settings.cache_clear()
    application = create_app(get_settings())
    with TestClient(application) as client:
        allowed = client.get("/health", headers={"Origin": "https://app.sentinelos.dev"})
        assert allowed.status_code == 200
        assert allowed.headers.get("access-control-allow-origin") == "https://app.sentinelos.dev"

        preflight = client.options(
            "/health",
            headers={
                "Origin": "http://localhost:5173",
                "Access-Control-Request-Method": "GET",
            },
        )
        assert preflight.status_code == 200
        assert preflight.headers.get("access-control-allow-origin") == "http://localhost:5173"

        rejected = client.get("/health", headers={"Origin": "https://evil.example"})
        assert rejected.status_code == 200
        assert "access-control-allow-origin" not in rejected.headers


async def test_build_engine_supports_in_memory_sqlite() -> None:
    memory_engine = build_engine("sqlite+aiosqlite:///:memory:")
    async with memory_engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    try:
        async with memory_engine.connect() as connection:
            names = await connection.run_sync(
                lambda sync_conn: inspect(sync_conn).get_table_names()
            )
        assert set(names) == set(MODEL_TABLES)
    finally:
        await memory_engine.dispose()
