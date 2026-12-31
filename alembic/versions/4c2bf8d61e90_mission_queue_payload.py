"""Persist queue payload and error state in durable missions.

Revision ID: 4c2bf8d61e90
Revises: 91f4c2a81d77
Create Date: 2026-12-31 20:15:00
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision = "4c2bf8d61e90"
down_revision = "91f4c2a81d77"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "missions",
        sa.Column("payload_json", sa.JSON(), nullable=True),
    )
    op.add_column(
        "missions",
        sa.Column("error", sa.Text(), nullable=True),
    )
    op.execute("UPDATE missions SET payload_json = '{}' WHERE payload_json IS NULL")
    op.execute("UPDATE missions SET error = '' WHERE error IS NULL")


def downgrade() -> None:
    op.drop_column("missions", "error")
    op.drop_column("missions", "payload_json")
