"""intel quota counters

Revision ID: b26ade1833e1
Revises: f404adcc8311
Create Date: 2026-12-17 17:55:29.379235

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "b26ade1833e1"
down_revision: str | Sequence[str] | None = "f404adcc8311"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "intel_quota",
        sa.Column("source", sa.Text(), primary_key=True),
        sa.Column("day", sa.Date(), primary_key=True),
        sa.Column("used", sa.Integer(), nullable=False, server_default="0"),
    )


def downgrade() -> None:
    op.drop_table("intel_quota")
