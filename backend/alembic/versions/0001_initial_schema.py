"""initial schema: all ten SentinelOS tables

Revision ID: 0001_initial
Revises:
Create Date: 2026-12-19

"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from pgvector.sqlalchemy import Vector
from sqlalchemy.dialects.postgresql import JSONB

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0001_initial"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _json() -> sa.JSON:
    """JSON on SQLite, JSONB on PostgreSQL."""

    return sa.JSON().with_variant(JSONB(), "postgresql")


def _embedding() -> sa.JSON:
    """JSON float array on SQLite, pgvector ``vector`` on PostgreSQL."""

    return sa.JSON().with_variant(Vector(), "postgresql")


def upgrade() -> None:
    dialect_name = op.get_context().dialect.name
    if dialect_name == "postgresql":
        # Supabase ships pgvector; local Postgres uses the pgvector/pgvector image.
        op.execute("CREATE EXTENSION IF NOT EXISTS vector")

    # ------------------------------------------------------------------
    # 1. organizations
    # ------------------------------------------------------------------
    op.create_table(
        "organizations",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("plan", sa.String(length=32), server_default="free", nullable=False),
        sa.Column("stripe_customer_id", sa.String(length=255), nullable=True),
        sa.Column("monthly_run_limit", sa.Integer(), server_default="10", nullable=False),
        sa.Column("max_concurrent_sandboxes", sa.Integer(), server_default="2", nullable=False),
        sa.Column("zero_prompt_logging", sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint(
            "plan IN ('free', 'team', 'growth', 'enterprise')",
            name="plan_valid",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_organizations"),
    )

    # ------------------------------------------------------------------
    # 2. memberships
    # ------------------------------------------------------------------
    op.create_table(
        "memberships",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("org_id", sa.Uuid(), nullable=False),
        sa.Column("supabase_user_id", sa.String(length=255), nullable=False),
        sa.Column("email", sa.String(length=320), nullable=True),
        sa.Column("role", sa.String(length=32), server_default="viewer", nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint("role IN ('viewer', 'approver', 'admin')", name="role_valid"),
        sa.ForeignKeyConstraint(
            ["org_id"],
            ["organizations.id"],
            name="fk_memberships_org_id_organizations",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_memberships"),
        sa.UniqueConstraint("org_id", "supabase_user_id", name="uq_memberships_org_user"),
    )
    op.create_index(
        "ix_memberships_supabase_user_id", "memberships", ["supabase_user_id"], unique=False
    )
    op.create_index("ix_memberships_org_id", "memberships", ["org_id"], unique=False)

    # ------------------------------------------------------------------
    # 3. repositories
    # ------------------------------------------------------------------
    op.create_table(
        "repositories",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("org_id", sa.Uuid(), nullable=False),
        sa.Column("full_name", sa.String(length=255), nullable=False),
        sa.Column("default_branch", sa.String(length=255), server_default="main", nullable=False),
        sa.Column("language", sa.String(length=32), server_default="python", nullable=False),
        sa.Column("test_command", sa.String(length=512), nullable=True),
        sa.Column("github_installation_id", sa.BigInteger(), nullable=True),
        sa.Column("active", sa.Boolean(), server_default=sa.true(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint("language IN ('python', 'node', 'go')", name="language_valid"),
        sa.ForeignKeyConstraint(
            ["org_id"],
            ["organizations.id"],
            name="fk_repositories_org_id_organizations",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_repositories"),
        sa.UniqueConstraint("org_id", "full_name", name="uq_repositories_org_full_name"),
    )
    op.create_index("ix_repositories_org_id", "repositories", ["org_id"], unique=False)

    # ------------------------------------------------------------------
    # 4. incidents
    # ------------------------------------------------------------------
    op.create_table(
        "incidents",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("org_id", sa.Uuid(), nullable=False),
        sa.Column("repo_id", sa.Uuid(), nullable=True),
        sa.Column("source", sa.String(length=32), server_default="manual", nullable=False),
        sa.Column("external_id", sa.String(length=255), nullable=True),
        sa.Column("title", sa.String(length=512), nullable=False),
        sa.Column("status", sa.String(length=32), server_default="queued", nullable=False),
        sa.Column("severity", sa.String(length=32), nullable=True),
        sa.Column("raw_payload_scrubbed", _json(), nullable=True),
        sa.Column("root_cause_json", _json(), nullable=True),
        sa.Column("confidence", sa.Float(), nullable=True),
        sa.Column("pr_url", sa.String(length=1024), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("llm_cost_usd", sa.Float(), server_default="0", nullable=False),
        sa.Column("duration_ms", sa.Integer(), nullable=True),
        sa.Column("enqueued_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint(
            "source IN ('manual', 'github_actions', 'sentry', 'demo')",
            name="source_valid",
        ),
        sa.CheckConstraint(
            "status IN ('queued', 'ingesting', 'diagnosing', 'patching', 'validating', "
            "'awaiting_approval', 'triaged', 'applying', 'pr_opened', 'blocked', 'failed')",
            name="status_valid",
        ),
        sa.ForeignKeyConstraint(
            ["org_id"],
            ["organizations.id"],
            name="fk_incidents_org_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["repo_id"],
            ["repositories.id"],
            name="fk_incidents_repo_id_repositories",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_incidents"),
        sa.UniqueConstraint("source", "external_id", name="uq_incidents_source_external_id"),
    )
    op.create_index("ix_incidents_org_id", "incidents", ["org_id"], unique=False)
    op.create_index("ix_incidents_repo_id", "incidents", ["repo_id"], unique=False)
    op.create_index("ix_incidents_org_created", "incidents", ["org_id", "created_at"], unique=False)
    op.create_index("ix_incidents_org_status", "incidents", ["org_id", "status"], unique=False)
    op.create_index(
        "ix_incidents_status_enqueued", "incidents", ["status", "enqueued_at"], unique=False
    )

    # ------------------------------------------------------------------
    # 5. timeline_events
    # ------------------------------------------------------------------
    op.create_table(
        "timeline_events",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("incident_id", sa.Uuid(), nullable=False),
        sa.Column("stage", sa.String(length=64), nullable=False),
        sa.Column("event_type", sa.String(length=32), nullable=False),
        sa.Column("actor", sa.String(length=128), nullable=False),
        sa.Column("message", sa.Text(), nullable=False),
        sa.Column("payload_json", _json(), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint(
            "event_type IN ('stage_start', 'stage_result', 'warning', 'error', 'approval')",
            name="event_type_valid",
        ),
        sa.ForeignKeyConstraint(
            ["incident_id"],
            ["incidents.id"],
            name="fk_timeline_events_incident_id_incidents",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_timeline_events"),
    )
    op.create_index(
        "ix_timeline_events_incident_id", "timeline_events", ["incident_id"], unique=False
    )
    op.create_index(
        "ix_timeline_events_incident_created",
        "timeline_events",
        ["incident_id", "created_at"],
        unique=False,
    )

    # ------------------------------------------------------------------
    # 6. patch_attempts
    # ------------------------------------------------------------------
    op.create_table(
        "patch_attempts",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("incident_id", sa.Uuid(), nullable=False),
        sa.Column("attempt_number", sa.Integer(), server_default="1", nullable=False),
        sa.Column("target_files", _json(), nullable=False),
        sa.Column("unified_diff", sa.Text(), nullable=False),
        sa.Column("regression_test_path", sa.String(length=1024), nullable=True),
        sa.Column("regression_test_code", sa.Text(), nullable=True),
        sa.Column("diff_sha256", sa.String(length=64), nullable=False),
        sa.Column("test_sha256", sa.String(length=64), nullable=False),
        sa.Column("files_changed", sa.Integer(), server_default="0", nullable=False),
        sa.Column("lines_changed", sa.Integer(), server_default="0", nullable=False),
        sa.Column("red_before_pass", sa.Boolean(), nullable=True),
        sa.Column("green_after_pass", sa.Boolean(), nullable=True),
        sa.Column("existing_tests_pass", sa.Boolean(), nullable=True),
        sa.Column("sandbox_provider", sa.String(length=32), nullable=True),
        sa.Column("sandbox_duration_sec", sa.Float(), nullable=True),
        sa.Column("sandbox_stdout", sa.Text(), nullable=True),
        sa.Column("sandbox_stderr", sa.Text(), nullable=True),
        sa.Column("status", sa.String(length=32), server_default="proposed", nullable=False),
        sa.Column("block_reason", sa.Text(), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint(
            "status IN ('proposed', 'validated', 'rejected', 'blocked')",
            name="status_valid",
        ),
        sa.CheckConstraint(
            "sandbox_provider IS NULL OR sandbox_provider IN ('docker', 'daytona')",
            name="sandbox_provider_valid",
        ),
        sa.ForeignKeyConstraint(
            ["incident_id"],
            ["incidents.id"],
            name="fk_patch_attempts_incident_id_incidents",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_patch_attempts"),
        sa.UniqueConstraint(
            "incident_id", "attempt_number", name="uq_patch_attempts_incident_attempt"
        ),
    )
    op.create_index(
        "ix_patch_attempts_incident_id", "patch_attempts", ["incident_id"], unique=False
    )

    # ------------------------------------------------------------------
    # 7. approvals
    # ------------------------------------------------------------------
    op.create_table(
        "approvals",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("incident_id", sa.Uuid(), nullable=False),
        sa.Column("patch_attempt_id", sa.Uuid(), nullable=False),
        sa.Column("approved_by", sa.String(length=255), nullable=False),
        sa.Column("decision", sa.String(length=32), nullable=False),
        sa.Column("diff_sha256", sa.String(length=64), nullable=False),
        sa.Column("test_sha256", sa.String(length=64), nullable=False),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint("decision IN ('approved', 'rejected')", name="decision_valid"),
        sa.ForeignKeyConstraint(
            ["incident_id"],
            ["incidents.id"],
            name="fk_approvals_incident_id_incidents",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["patch_attempt_id"],
            ["patch_attempts.id"],
            name="fk_approvals_patch_attempt_id_patch_attempts",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_approvals"),
    )
    op.create_index("ix_approvals_incident_id", "approvals", ["incident_id"], unique=False)
    op.create_index(
        "ix_approvals_patch_attempt_id", "approvals", ["patch_attempt_id"], unique=False
    )

    # ------------------------------------------------------------------
    # 8. repo_memory
    # ------------------------------------------------------------------
    op.create_table(
        "repo_memory",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("repo_id", sa.Uuid(), nullable=True),
        sa.Column("error_signature", sa.String(length=512), nullable=False),
        sa.Column("root_cause_summary", sa.Text(), nullable=False),
        sa.Column("patch_summary", sa.Text(), nullable=True),
        sa.Column("outcome", sa.String(length=32), nullable=False),
        sa.Column("feedback_reason", sa.Text(), nullable=True),
        sa.Column("embedding", _embedding(), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint("outcome IN ('merged', 'rejected', 'closed')", name="outcome_valid"),
        sa.ForeignKeyConstraint(
            ["repo_id"],
            ["repositories.id"],
            name="fk_repo_memory_repo_id_repositories",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_repo_memory"),
    )
    op.create_index(
        "ix_repo_memory_error_signature", "repo_memory", ["error_signature"], unique=False
    )
    op.create_index("ix_repo_memory_repo_id", "repo_memory", ["repo_id"], unique=False)

    # ------------------------------------------------------------------
    # 9. usage_ledger
    # ------------------------------------------------------------------
    op.create_table(
        "usage_ledger",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("org_id", sa.Uuid(), nullable=False),
        sa.Column("incident_id", sa.Uuid(), nullable=True),
        sa.Column("event_type", sa.String(length=32), nullable=False),
        sa.Column("provider", sa.String(length=64), nullable=True),
        sa.Column("model", sa.String(length=128), nullable=True),
        sa.Column("prompt_tokens", sa.Integer(), server_default="0", nullable=False),
        sa.Column("completion_tokens", sa.Integer(), server_default="0", nullable=False),
        sa.Column("cost_usd", sa.Float(), server_default="0", nullable=False),
        sa.Column("billing_period", sa.String(length=7), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint(
            "event_type IN ('llm_call', 'sandbox_run', 'verified_pr')",
            name="event_type_valid",
        ),
        sa.CheckConstraint("length(billing_period) = 7", name="billing_period_format"),
        sa.ForeignKeyConstraint(
            ["org_id"],
            ["organizations.id"],
            name="fk_usage_ledger_org_id_organizations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["incident_id"],
            ["incidents.id"],
            name="fk_usage_ledger_incident_id_incidents",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_usage_ledger"),
    )
    op.create_index("ix_usage_ledger_org_id", "usage_ledger", ["org_id"], unique=False)
    op.create_index("ix_usage_ledger_incident_id", "usage_ledger", ["incident_id"], unique=False)
    op.create_index(
        "ix_usage_ledger_org_period", "usage_ledger", ["org_id", "billing_period"], unique=False
    )

    # ------------------------------------------------------------------
    # 10. api_keys
    # ------------------------------------------------------------------
    op.create_table(
        "api_keys",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("org_id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("key_hash", sa.String(length=64), nullable=False),
        sa.Column("role", sa.String(length=32), server_default="viewer", nullable=False),
        sa.Column("revoked", sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint("role IN ('viewer', 'approver', 'admin')", name="role_valid"),
        sa.ForeignKeyConstraint(
            ["org_id"],
            ["organizations.id"],
            name="fk_api_keys_org_id_organizations",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_api_keys"),
        sa.UniqueConstraint("key_hash", name="uq_api_keys_key_hash"),
    )
    op.create_index("ix_api_keys_org_id", "api_keys", ["org_id"], unique=False)


def downgrade() -> None:
    op.drop_table("api_keys")
    op.drop_table("usage_ledger")
    op.drop_table("repo_memory")
    op.drop_table("approvals")
    op.drop_table("patch_attempts")
    op.drop_table("timeline_events")
    op.drop_table("incidents")
    op.drop_table("repositories")
    op.drop_table("memberships")
    op.drop_table("organizations")
