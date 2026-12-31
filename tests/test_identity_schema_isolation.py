"""Regression tests for authentication/durable SQL schema isolation."""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from core.identity import (
    AuthenticationError,
    IdentityStore,
    _hash_password,
    _token_hash,
)


def _create_legacy_identity_schema(db_path: Path) -> str:
    """Create the pre-migration identity schema and return a valid session token."""
    now = datetime.now(UTC)
    created = now.isoformat()
    token = "pre-migration-session-token"
    with sqlite3.connect(db_path) as db:
        db.execute("PRAGMA foreign_keys=ON")
        db.executescript(
            """
            CREATE TABLE organizations (
                org_id TEXT PRIMARY KEY,
                slug TEXT NOT NULL UNIQUE,
                name TEXT NOT NULL,
                created_utc TEXT NOT NULL
            );
            CREATE TABLE users (
                user_id TEXT PRIMARY KEY,
                email TEXT NOT NULL UNIQUE,
                display_name TEXT NOT NULL,
                password_hash TEXT NOT NULL DEFAULT '',
                created_utc TEXT NOT NULL
            );
            CREATE TABLE memberships (
                org_id TEXT NOT NULL,
                user_id TEXT NOT NULL,
                role TEXT NOT NULL,
                created_utc TEXT NOT NULL,
                PRIMARY KEY (org_id, user_id),
                FOREIGN KEY (org_id) REFERENCES organizations(org_id),
                FOREIGN KEY (user_id) REFERENCES users(user_id)
            );
            CREATE TABLE sessions (
                token_hash TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                org_id TEXT NOT NULL,
                created_utc TEXT NOT NULL,
                expires_utc TEXT NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY (user_id) REFERENCES users(user_id),
                FOREIGN KEY (org_id) REFERENCES organizations(org_id)
            );
            CREATE INDEX idx_sessions_user ON sessions(user_id);
            """
        )
        db.execute(
            "INSERT INTO organizations VALUES (?, ?, ?, ?)",
            ("org_existing", "acme", "Acme", created),
        )
        db.execute(
            "INSERT INTO users VALUES (?, ?, ?, ?, ?)",
            (
                "usr_existing",
                "owner@acme.example",
                "Acme Owner",
                _hash_password("existing-password-123"),
                created,
            ),
        )
        db.execute(
            "INSERT INTO memberships VALUES (?, ?, ?, ?)",
            ("org_existing", "usr_existing", "owner", created),
        )
        db.execute(
            "INSERT INTO sessions VALUES (?, ?, ?, ?, ?, 0)",
            (
                _token_hash(token),
                "usr_existing",
                "org_existing",
                created,
                (now + timedelta(hours=1)).isoformat(),
            ),
        )
    return token


def _create_durable_identity_name_tables(db_path: Path) -> None:
    """Create the SQLAlchemy/Alembic table names with the durable schema shape."""
    with sqlite3.connect(db_path) as db:
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS organizations (
                id TEXT PRIMARY KEY,
                slug TEXT NOT NULL UNIQUE,
                name TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                email TEXT NOT NULL UNIQUE,
                display_name TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )


def _columns(db_path: Path, table_name: str) -> set[str]:
    with sqlite3.connect(db_path) as db:
        return {str(row[1]) for row in db.execute(f'PRAGMA table_info("{table_name}")')}


def test_legacy_identity_tables_are_renamed_without_losing_accounts_or_sessions(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "opsforge.db"
    token = _create_legacy_identity_schema(db_path)

    store = IdentityStore(db_path)

    principal = store.authenticate(
        org_slug="acme",
        email="owner@acme.example",
        password="existing-password-123",
    )
    assert principal.user_id == "usr_existing"
    assert principal.org_id == "org_existing"
    assert principal.role == "owner"

    session_principal = store.resolve_session(token)
    assert session_principal.user_id == "usr_existing"
    assert session_principal.org_slug == "acme"

    with sqlite3.connect(db_path) as db:
        tables = {
            str(row[0])
            for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
        assert {
            "auth_organizations",
            "auth_users",
            "auth_memberships",
            "auth_sessions",
        }.issubset(tables)
        assert not {"memberships", "sessions"}.intersection(tables)

    # The SQLAlchemy/Alembic business tables may now use their original names.
    _create_durable_identity_name_tables(db_path)
    assert "id" in _columns(db_path, "organizations")
    assert "user_id" not in _columns(db_path, "users")

    # Authentication still works after the durable schema has been created.
    assert store.authenticate(
        org_slug="acme",
        email="owner@acme.example",
        password="existing-password-123",
    ).user_id == "usr_existing"

    store.revoke_session(token)
    with pytest.raises(AuthenticationError):
        store.resolve_session(token)


def test_identity_store_coexists_with_preexisting_durable_tables(tmp_path: Path) -> None:
    db_path = tmp_path / "opsforge.db"
    _create_durable_identity_name_tables(db_path)

    store = IdentityStore(db_path)

    assert "id" in _columns(db_path, "organizations")
    assert "org_id" not in _columns(db_path, "organizations")
    assert "id" in _columns(db_path, "users")
    assert "user_id" not in _columns(db_path, "users")
    assert store.organization_count() == 0

    principal = store.bootstrap_organization(
        org_name="New Tenant",
        org_slug="new-tenant",
        email="owner@new-tenant.example",
        password="new-tenant-password-123",
    )
    assert principal.role == "owner"
    assert store.organization_count() == 1
    assert "id" in _columns(db_path, "organizations")


def test_legacy_and_new_auth_tables_collision_fails_without_dropping_data(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "opsforge.db"
    _create_legacy_identity_schema(db_path)
    with sqlite3.connect(db_path) as db:
        db.execute(
            """
            CREATE TABLE auth_organizations (
                org_id TEXT PRIMARY KEY,
                slug TEXT NOT NULL UNIQUE,
                name TEXT NOT NULL,
                created_utc TEXT NOT NULL
            )
            """
        )

    with pytest.raises(RuntimeError, match="both 'organizations' and 'auth_organizations'"):
        IdentityStore(db_path)

    with sqlite3.connect(db_path) as db:
        assert db.execute("SELECT COUNT(*) FROM organizations").fetchone()[0] == 1
        assert db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 1
