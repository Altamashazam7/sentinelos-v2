"""add API key metadata columns

Revision ID: 0002_api_key_metadata
Revises: 0001_initial
Create Date: 2026-12-21

"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0002_api_key_metadata"
down_revision: str | None = "0001_initial"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("api_keys", sa.Column("prefix", sa.String(length=32), nullable=True))
    op.add_column("api_keys", sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("api_keys", sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True))
    op.execute("UPDATE api_keys SET prefix = 'sk_sentinel_' WHERE prefix IS NULL")
    op.execute("UPDATE api_keys SET revoked_at = created_at WHERE revoked AND revoked_at IS NULL")


def downgrade() -> None:
    op.drop_column("api_keys", "revoked_at")
    op.drop_column("api_keys", "last_used_at")
    op.drop_column("api_keys", "prefix")
