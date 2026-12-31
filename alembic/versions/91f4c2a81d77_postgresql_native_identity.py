"""PostgreSQL-native authentication identity tables.

Revision ID: 91f4c2a81d77
Revises: 86109f95c2ba
Create Date: 2026-12-31 19:05:00
"""
from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision = "91f4c2a81d77"
down_revision = "86109f95c2ba"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # SQLite keeps its existing, raw-SQL auth_* schema managed by IdentityStore.
    # These ORM identity tables are the PostgreSQL-native authentication backend.
    if op.get_bind().dialect.name == "sqlite":
        return

    op.create_table(
        "auth_organizations",
        sa.Column("org_id", sa.String(length=64), nullable=False),
        sa.Column("slug", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("created_utc", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("org_id"),
        sa.UniqueConstraint("slug", name="uq_auth_organizations_slug"),
    )
    op.create_index("ix_auth_organizations_slug", "auth_organizations", ["slug"])

    op.create_table(
        "auth_users",
        sa.Column("user_id", sa.String(length=64), nullable=False),
        sa.Column("email", sa.String(length=254), nullable=False),
        sa.Column("display_name", sa.String(length=200), nullable=False),
        sa.Column("password_hash", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("created_utc", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("user_id"),
        sa.UniqueConstraint("email", name="uq_auth_users_email"),
    )
    op.create_index("ix_auth_users_email", "auth_users", ["email"])

    op.create_table(
        "auth_memberships",
        sa.Column("org_id", sa.String(length=64), nullable=False),
        sa.Column("user_id", sa.String(length=64), nullable=False),
        sa.Column("role", sa.String(length=32), nullable=False),
        sa.Column("created_utc", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["org_id"], ["auth_organizations.org_id"], ondelete="CASCADE",
            name="fk_auth_memberships_org",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"], ["auth_users.user_id"], ondelete="CASCADE",
            name="fk_auth_memberships_user",
        ),
        sa.PrimaryKeyConstraint("org_id", "user_id"),
    )
    op.create_index("ix_auth_memberships_user_org", "auth_memberships", ["user_id", "org_id"])
    op.create_index("ix_auth_memberships_org_role", "auth_memberships", ["org_id", "role"])

    op.create_table(
        "auth_sessions",
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("user_id", sa.String(length=64), nullable=False),
        sa.Column("org_id", sa.String(length=64), nullable=False),
        sa.Column("created_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.ForeignKeyConstraint(
            ["user_id"], ["auth_users.user_id"], ondelete="CASCADE",
            name="fk_auth_sessions_user",
        ),
        sa.ForeignKeyConstraint(
            ["org_id"], ["auth_organizations.org_id"], ondelete="CASCADE",
            name="fk_auth_sessions_org",
        ),
        sa.PrimaryKeyConstraint("token_hash"),
    )
    op.create_index("ix_auth_sessions_user", "auth_sessions", ["user_id"])
    op.create_index("ix_auth_sessions_org_expiry", "auth_sessions", ["org_id", "expires_utc"])


def downgrade() -> None:
    if op.get_bind().dialect.name == "sqlite":
        return

    op.drop_index("ix_auth_sessions_org_expiry", table_name="auth_sessions")
    op.drop_index("ix_auth_sessions_user", table_name="auth_sessions")
    op.drop_table("auth_sessions")
    op.drop_index("ix_auth_memberships_org_role", table_name="auth_memberships")
    op.drop_index("ix_auth_memberships_user_org", table_name="auth_memberships")
    op.drop_table("auth_memberships")
    op.drop_index("ix_auth_users_email", table_name="auth_users")
    op.drop_table("auth_users")
    op.drop_index("ix_auth_organizations_slug", table_name="auth_organizations")
    op.drop_table("auth_organizations")
