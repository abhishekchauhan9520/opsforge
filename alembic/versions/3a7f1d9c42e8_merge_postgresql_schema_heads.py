"""Merge the PostgreSQL identity, mission and project schema revisions.

Revision ID: 3a7f1d9c42e8
Revises: 4c2bf8d61e90, c4d2b3a8e920
Create Date: 2026-12-31 20:45:00
"""

from __future__ import annotations

revision = "3a7f1d9c42e8"
down_revision = ("4c2bf8d61e90", "c4d2b3a8e920")
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Merge the two independent schema branches."""


def downgrade() -> None:
    """A merge revision has no schema operations to reverse."""
