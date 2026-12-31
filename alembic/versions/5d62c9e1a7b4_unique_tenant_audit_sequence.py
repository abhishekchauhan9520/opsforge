"""Enforce monotonically unique audit sequence numbers per tenant.

Revision ID: 5d62c9e1a7b4
Revises: 3a7f1d9c42e8
Create Date: 2026-12-31 21:25:00
"""

from __future__ import annotations

from alembic import op

revision = "5d62c9e1a7b4"
down_revision = "3a7f1d9c42e8"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_index(
        "uq_audit_events_org_sequence",
        "audit_events",
        ["org_id", "sequence"],
        unique=True,
    )


def downgrade() -> None:
    op.drop_index(
        "uq_audit_events_org_sequence",
        table_name="audit_events",
    )
