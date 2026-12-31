"""PostgreSQL-native project binding, mission queue and GitHub delivery ledger.

Revision ID: c4d2b3a8e920
Revises: 91f4c2a81d77
Create Date: 2026-12-31 19:35:00
"""
from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision = "c4d2b3a8e920"
down_revision = "91f4c2a81d77"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("projects", sa.Column("github_repository", sa.String(length=255), nullable=True))
    op.create_index(
        "uq_projects_github_repository",
        "projects",
        ["github_repository"],
        unique=True,
    )

    op.create_table(
        "mission_jobs",
        sa.Column("mission_id", sa.String(length=128), nullable=False),
        sa.Column("org_id", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("lifecycle_state", sa.String(length=32), nullable=False),
        sa.Column("created_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("error", sa.Text(), nullable=False),
        sa.Column("spend_inr", sa.Float(), nullable=False, server_default="0"),
        sa.Column("worker_steps", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("cancelled", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("done", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("halt_reason", sa.Text(), nullable=False, server_default=""),
        sa.ForeignKeyConstraint(
            ["org_id"], ["organizations.id"], ondelete="CASCADE",
            name="fk_mission_jobs_organization",
        ),
        sa.PrimaryKeyConstraint("mission_id"),
    )
    op.create_index("ix_mission_jobs_org_created", "mission_jobs", ["org_id", "created_utc"])

    op.create_table(
        "github_webhook_deliveries",
        sa.Column("delivery_id", sa.String(length=128), nullable=False),
        sa.Column("repository", sa.String(length=255), nullable=False),
        sa.Column("org_id", sa.String(length=64), nullable=False),
        sa.Column("project_id", sa.String(length=64), nullable=False),
        sa.Column("mission_id", sa.String(length=128), nullable=False),
        sa.Column("event_fingerprint", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="queued"),
        sa.Column("created_utc", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["org_id"], ["organizations.id"], ondelete="CASCADE",
            name="fk_github_deliveries_organization",
        ),
        sa.ForeignKeyConstraint(
            ["project_id"], ["projects.id"], ondelete="CASCADE",
            name="fk_github_deliveries_project",
        ),
        sa.PrimaryKeyConstraint("delivery_id"),
    )
    op.create_index(
        "ix_github_deliveries_org_project",
        "github_webhook_deliveries",
        ["org_id", "project_id", "created_utc"],
    )


def downgrade() -> None:
    op.drop_index("ix_github_deliveries_org_project", table_name="github_webhook_deliveries")
    op.drop_table("github_webhook_deliveries")
    op.drop_index("ix_mission_jobs_org_created", table_name="mission_jobs")
    op.drop_table("mission_jobs")
    op.drop_index("uq_projects_github_repository", table_name="projects")
    op.drop_column("projects", "github_repository")
