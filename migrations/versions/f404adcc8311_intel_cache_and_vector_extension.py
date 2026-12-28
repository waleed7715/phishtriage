"""intel cache and vector extension

Revision ID: f404adcc8311
Revises:
Create Date: 2026-12-13 22:53:47.395877

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "f404adcc8311"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("CREATE EXTENSION IF NOT EXISTS vector")

    op.create_table(
        "intel_cache",
        sa.Column("source", sa.Text(), primary_key=True),
        sa.Column("kind", sa.Text(), primary_key=True),
        sa.Column("value", sa.Text(), primary_key=True),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column("data", postgresql.JSONB(), nullable=False),
        sa.Column(
            "fetched_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "expires_at",
            sa.DateTime(timezone=True),
            nullable=False,
        ),
        sa.CheckConstraint(
            "status IN ('found', 'not_found')",
            name="intel_cache_status",
        ),
    )

    op.create_index(
        "ix_intel_cache_expires_at",
        "intel_cache",
        ["expires_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_intel_cache_expires_at",
        table_name="intel_cache",
    )

    op.drop_table("intel_cache")
