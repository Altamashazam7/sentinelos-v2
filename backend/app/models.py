"""SQLAlchemy ORM models for SentinelOS (SQLite-compatible, Postgres/Supabase-ready)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pgvector.sqlalchemy import Vector
from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base


# ---------------------------------------------------------------------------
# Enumerations (stored as portable VARCHAR + CHECK constraints)
# ---------------------------------------------------------------------------
class Plan(StrEnum):
    FREE = "free"
    TEAM = "team"
    GROWTH = "growth"
    ENTERPRISE = "enterprise"


class Role(StrEnum):
    VIEWER = "viewer"
    APPROVER = "approver"
    ADMIN = "admin"


class IncidentSource(StrEnum):
    MANUAL = "manual"
    GITHUB_ACTIONS = "github_actions"
    SENTRY = "sentry"
    DEMO = "demo"


class IncidentStatus(StrEnum):
    QUEUED = "queued"
    INGESTING = "ingesting"
    DIAGNOSING = "diagnosing"
    PATCHING = "patching"
    VALIDATING = "validating"
    AWAITING_APPROVAL = "awaiting_approval"
    TRIAGED = "triaged"
    APPLYING = "applying"
    PR_OPENED = "pr_opened"
    BLOCKED = "blocked"
    FAILED = "failed"


class TimelineEventType(StrEnum):
    STAGE_START = "stage_start"
    STAGE_RESULT = "stage_result"
    WARNING = "warning"
    ERROR = "error"
    APPROVAL = "approval"


class PatchStatus(StrEnum):
    PROPOSED = "proposed"
    VALIDATED = "validated"
    REJECTED = "rejected"
    BLOCKED = "blocked"


class SandboxProvider(StrEnum):
    DOCKER = "docker"
    DAYTONA = "daytona"


class ApprovalDecision(StrEnum):
    APPROVED = "approved"
    REJECTED = "rejected"


class MemoryOutcome(StrEnum):
    MERGED = "merged"
    REJECTED = "rejected"
    CLOSED = "closed"


class UsageEventType(StrEnum):
    LLM_CALL = "llm_call"
    SANDBOX_RUN = "sandbox_run"
    VERIFIED_PR = "verified_pr"


class Language(StrEnum):
    PYTHON = "python"
    NODE = "node"
    GO = "go"


def _in_list(column: str, enum_cls: type[StrEnum]) -> str:
    values = ", ".join(f"'{member.value}'" for member in enum_cls)
    return f"{column} IN ({values})"


def utcnow() -> datetime:
    """Timezone-aware UTC timestamp."""

    return datetime.now(UTC)


def _json_type() -> JSON:
    """Generic JSON on SQLite, JSONB on PostgreSQL."""

    return JSON().with_variant(JSONB(), "postgresql")


def _embedding_type() -> Any:
    """JSON float array on SQLite, pgvector ``vector`` column on PostgreSQL."""

    return JSON().with_variant(Vector(), "postgresql")


# ---------------------------------------------------------------------------
# 1. organizations
# ---------------------------------------------------------------------------
class Organization(Base):
    __tablename__ = "organizations"
    __table_args__ = (CheckConstraint(_in_list("plan", Plan), name="plan_valid"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    plan: Mapped[str] = mapped_column(
        String(32), nullable=False, default=Plan.FREE.value, server_default=Plan.FREE.value
    )
    stripe_customer_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    monthly_run_limit: Mapped[int] = mapped_column(
        Integer, nullable=False, default=10, server_default="10"
    )
    max_concurrent_sandboxes: Mapped[int] = mapped_column(
        Integer, nullable=False, default=2, server_default="2"
    )
    zero_prompt_logging: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, server_default=func.now()
    )

    memberships: Mapped[list[Membership]] = relationship(
        back_populates="organization", cascade="all, delete-orphan", passive_deletes=True
    )
    repositories: Mapped[list[Repository]] = relationship(
        back_populates="organization", cascade="all, delete-orphan", passive_deletes=True
    )
    incidents: Mapped[list[Incident]] = relationship(
        back_populates="organization", cascade="all, delete-orphan", passive_deletes=True
    )
    usage_events: Mapped[list[UsageLedger]] = relationship(
        back_populates="organization", cascade="all, delete-orphan", passive_deletes=True
    )
    api_keys: Mapped[list[ApiKey]] = relationship(
        back_populates="organization", cascade="all, delete-orphan", passive_deletes=True
    )


# ---------------------------------------------------------------------------
# 2. memberships
# ---------------------------------------------------------------------------
class Membership(Base):
    __tablename__ = "memberships"
    __table_args__ = (
        CheckConstraint(_in_list("role", Role), name="role_valid"),
        UniqueConstraint("org_id", "supabase_user_id", name="uq_memberships_org_user"),
        Index("ix_memberships_supabase_user_id", "supabase_user_id"),
        Index("ix_memberships_org_id", "org_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey(
            "organizations.id", ondelete="CASCADE", name="fk_memberships_org_id_organizations"
        ),
        nullable=False,
    )
    supabase_user_id: Mapped[str] = mapped_column(String(255), nullable=False)
    email: Mapped[str | None] = mapped_column(String(320), nullable=True)
    role: Mapped[str] = mapped_column(
        String(32), nullable=False, default=Role.VIEWER.value, server_default=Role.VIEWER.value
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, server_default=func.now()
    )

    organization: Mapped[Organization] = relationship(back_populates="memberships")


# ---------------------------------------------------------------------------
# 3. repositories
# ---------------------------------------------------------------------------
class Repository(Base):
    __tablename__ = "repositories"
    __table_args__ = (
        CheckConstraint(_in_list("language", Language), name="language_valid"),
        UniqueConstraint("org_id", "full_name", name="uq_repositories_org_full_name"),
        Index("ix_repositories_org_id", "org_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey(
            "organizations.id", ondelete="CASCADE", name="fk_repositories_org_id_organizations"
        ),
        nullable=False,
    )
    full_name: Mapped[str] = mapped_column(String(255), nullable=False)
    default_branch: Mapped[str] = mapped_column(
        String(255), nullable=False, default="main", server_default="main"
    )
    language: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default=Language.PYTHON.value,
        server_default=Language.PYTHON.value,
    )
    test_command: Mapped[str | None] = mapped_column(String(512), nullable=True)
    github_installation_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    active: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default="true"
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, server_default=func.now()
    )

    organization: Mapped[Organization] = relationship(back_populates="repositories")
    incidents: Mapped[list[Incident]] = relationship(back_populates="repository")
    memory_entries: Mapped[list[RepoMemory]] = relationship(back_populates="repository")


# ---------------------------------------------------------------------------
# 4. incidents
# ---------------------------------------------------------------------------
class Incident(Base):
    __tablename__ = "incidents"
    __table_args__ = (
        CheckConstraint(_in_list("source", IncidentSource), name="source_valid"),
        CheckConstraint(_in_list("status", IncidentStatus), name="status_valid"),
        UniqueConstraint("source", "external_id", name="uq_incidents_source_external_id"),
        Index("ix_incidents_org_id", "org_id"),
        Index("ix_incidents_repo_id", "repo_id"),
        Index("ix_incidents_org_created", "org_id", "created_at"),
        Index("ix_incidents_org_status", "org_id", "status"),
        Index("ix_incidents_status_enqueued", "status", "enqueued_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey(
            "organizations.id", ondelete="CASCADE", name="fk_incidents_org_id_organizations"
        ),
        nullable=False,
    )
    repo_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey(
            "repositories.id", ondelete="SET NULL", name="fk_incidents_repo_id_repositories"
        ),
        nullable=True,
    )
    source: Mapped[str] = mapped_column(
        String(32), nullable=False, default=IncidentSource.MANUAL.value, server_default="manual"
    )
    external_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default=IncidentStatus.QUEUED.value, server_default="queued"
    )
    severity: Mapped[str | None] = mapped_column(String(32), nullable=True)
    raw_payload_scrubbed: Mapped[dict[str, Any] | None] = mapped_column(_json_type(), nullable=True)
    root_cause_json: Mapped[dict[str, Any] | None] = mapped_column(_json_type(), nullable=True)
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    pr_url: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    llm_cost_usd: Mapped[float] = mapped_column(
        Float, nullable=False, default=0.0, server_default="0"
    )
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    enqueued_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utcnow,
        onupdate=utcnow,
        server_default=func.now(),
    )

    organization: Mapped[Organization] = relationship(back_populates="incidents")
    repository: Mapped[Repository | None] = relationship(back_populates="incidents")
    timeline_events: Mapped[list[TimelineEvent]] = relationship(
        back_populates="incident", cascade="all, delete-orphan", passive_deletes=True
    )
    patch_attempts: Mapped[list[PatchAttempt]] = relationship(
        back_populates="incident", cascade="all, delete-orphan", passive_deletes=True
    )
    approvals: Mapped[list[Approval]] = relationship(
        back_populates="incident", cascade="all, delete-orphan", passive_deletes=True
    )
    usage_events: Mapped[list[UsageLedger]] = relationship(back_populates="incident")


# ---------------------------------------------------------------------------
# 5. timeline_events
# ---------------------------------------------------------------------------
class TimelineEvent(Base):
    __tablename__ = "timeline_events"
    __table_args__ = (
        CheckConstraint(_in_list("event_type", TimelineEventType), name="event_type_valid"),
        Index("ix_timeline_events_incident_id", "incident_id"),
        Index("ix_timeline_events_incident_created", "incident_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    incident_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey(
            "incidents.id", ondelete="CASCADE", name="fk_timeline_events_incident_id_incidents"
        ),
        nullable=False,
    )
    stage: Mapped[str] = mapped_column(String(64), nullable=False)
    event_type: Mapped[str] = mapped_column(String(32), nullable=False)
    actor: Mapped[str] = mapped_column(String(128), nullable=False, default="system")
    message: Mapped[str] = mapped_column(Text, nullable=False)
    payload_json: Mapped[dict[str, Any] | None] = mapped_column(_json_type(), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, server_default=func.now()
    )

    incident: Mapped[Incident] = relationship(back_populates="timeline_events")


# ---------------------------------------------------------------------------
# 6. patch_attempts
# ---------------------------------------------------------------------------
class PatchAttempt(Base):
    __tablename__ = "patch_attempts"
    __table_args__ = (
        CheckConstraint(_in_list("status", PatchStatus), name="status_valid"),
        CheckConstraint(
            "sandbox_provider IS NULL OR " + _in_list("sandbox_provider", SandboxProvider),
            name="sandbox_provider_valid",
        ),
        UniqueConstraint(
            "incident_id", "attempt_number", name="uq_patch_attempts_incident_attempt"
        ),
        Index("ix_patch_attempts_incident_id", "incident_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    incident_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey(
            "incidents.id", ondelete="CASCADE", name="fk_patch_attempts_incident_id_incidents"
        ),
        nullable=False,
    )
    attempt_number: Mapped[int] = mapped_column(
        Integer, nullable=False, default=1, server_default="1"
    )
    target_files: Mapped[list[str]] = mapped_column(_json_type(), nullable=False, default=list)
    unified_diff: Mapped[str] = mapped_column(Text, nullable=False)
    regression_test_path: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    regression_test_code: Mapped[str | None] = mapped_column(Text, nullable=True)
    diff_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    test_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    files_changed: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    lines_changed: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    red_before_pass: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    green_after_pass: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    existing_tests_pass: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    sandbox_provider: Mapped[str | None] = mapped_column(String(32), nullable=True)
    sandbox_duration_sec: Mapped[float | None] = mapped_column(Float, nullable=True)
    sandbox_stdout: Mapped[str | None] = mapped_column(Text, nullable=True)
    sandbox_stderr: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default=PatchStatus.PROPOSED.value, server_default="proposed"
    )
    block_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, server_default=func.now()
    )

    incident: Mapped[Incident] = relationship(back_populates="patch_attempts")
    approvals: Mapped[list[Approval]] = relationship(
        back_populates="patch_attempt", cascade="all, delete-orphan", passive_deletes=True
    )


# ---------------------------------------------------------------------------
# 7. approvals (immutable audit rows)
# ---------------------------------------------------------------------------
class Approval(Base):
    __tablename__ = "approvals"
    __table_args__ = (
        CheckConstraint(_in_list("decision", ApprovalDecision), name="decision_valid"),
        Index("ix_approvals_incident_id", "incident_id"),
        Index("ix_approvals_patch_attempt_id", "patch_attempt_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    incident_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("incidents.id", ondelete="CASCADE", name="fk_approvals_incident_id_incidents"),
        nullable=False,
    )
    patch_attempt_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey(
            "patch_attempts.id",
            ondelete="CASCADE",
            name="fk_approvals_patch_attempt_id_patch_attempts",
        ),
        nullable=False,
    )
    approved_by: Mapped[str] = mapped_column(String(255), nullable=False)
    decision: Mapped[str] = mapped_column(String(32), nullable=False)
    diff_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    test_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, server_default=func.now()
    )

    incident: Mapped[Incident] = relationship(back_populates="approvals")
    patch_attempt: Mapped[PatchAttempt] = relationship(back_populates="approvals")


# ---------------------------------------------------------------------------
# 8. repo_memory
# ---------------------------------------------------------------------------
class RepoMemory(Base):
    __tablename__ = "repo_memory"
    __table_args__ = (
        CheckConstraint(_in_list("outcome", MemoryOutcome), name="outcome_valid"),
        Index("ix_repo_memory_error_signature", "error_signature"),
        Index("ix_repo_memory_repo_id", "repo_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    repo_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey(
            "repositories.id", ondelete="SET NULL", name="fk_repo_memory_repo_id_repositories"
        ),
        nullable=True,
    )
    error_signature: Mapped[str] = mapped_column(String(512), nullable=False)
    root_cause_summary: Mapped[str] = mapped_column(Text, nullable=False)
    patch_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    feedback_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    embedding: Mapped[list[float] | None] = mapped_column(_embedding_type(), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, server_default=func.now()
    )

    repository: Mapped[Repository | None] = relationship(back_populates="memory_entries")


# ---------------------------------------------------------------------------
# 9. usage_ledger
# ---------------------------------------------------------------------------
class UsageLedger(Base):
    __tablename__ = "usage_ledger"
    __table_args__ = (
        CheckConstraint(_in_list("event_type", UsageEventType), name="event_type_valid"),
        CheckConstraint("length(billing_period) = 7", name="billing_period_format"),
        Index("ix_usage_ledger_org_id", "org_id"),
        Index("ix_usage_ledger_incident_id", "incident_id"),
        Index("ix_usage_ledger_org_period", "org_id", "billing_period"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey(
            "organizations.id", ondelete="CASCADE", name="fk_usage_ledger_org_id_organizations"
        ),
        nullable=False,
    )
    incident_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey(
            "incidents.id", ondelete="SET NULL", name="fk_usage_ledger_incident_id_incidents"
        ),
        nullable=True,
    )
    event_type: Mapped[str] = mapped_column(String(32), nullable=False)
    provider: Mapped[str | None] = mapped_column(String(64), nullable=True)
    model: Mapped[str | None] = mapped_column(String(128), nullable=True)
    prompt_tokens: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    completion_tokens: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    cost_usd: Mapped[float] = mapped_column(Float, nullable=False, default=0.0, server_default="0")
    billing_period: Mapped[str] = mapped_column(String(7), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, server_default=func.now()
    )

    organization: Mapped[Organization] = relationship(back_populates="usage_events")
    incident: Mapped[Incident | None] = relationship(back_populates="usage_events")


# ---------------------------------------------------------------------------
# 10. api_keys
# ---------------------------------------------------------------------------
class ApiKey(Base):
    __tablename__ = "api_keys"
    __table_args__ = (
        CheckConstraint(_in_list("role", Role), name="role_valid"),
        UniqueConstraint("key_hash", name="uq_api_keys_key_hash"),
        Index("ix_api_keys_org_id", "org_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE", name="fk_api_keys_org_id_organizations"),
        nullable=False,
    )
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    # Short non-secret display prefix (for example ``sos_a1b2``; legacy rows may be
    # ``sos_`` or ``sk_sentinel_``) for key identification in Settings.
    prefix: Mapped[str | None] = mapped_column(String(32), nullable=True)
    # SHA-256 hex digest of the raw key. The raw key is shown once at creation and never stored.
    key_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    role: Mapped[str] = mapped_column(
        String(32), nullable=False, default=Role.VIEWER.value, server_default=Role.VIEWER.value
    )
    revoked: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, server_default=func.now()
    )

    organization: Mapped[Organization] = relationship(back_populates="api_keys")


# ---------------------------------------------------------------------------
# Exported table order (used by tests and documentation)
# ---------------------------------------------------------------------------
MODEL_TABLES: tuple[str, ...] = (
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
)
