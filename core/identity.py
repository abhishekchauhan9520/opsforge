"""Organization membership, sessions, and request principals for OpsForge.

This module is the single source of truth for "who is calling" and "which
organization do they belong to". Route handlers must derive roles from a
:class:`Principal` resolved here; client-supplied role headers are never read.

Three authentication modes are supported through ``OPSFORGE_AUTH_MODE``:

``session`` (default)
    First-run bootstrap creates an organization and owner account. Users sign
    in with email/password and receive an opaque, HttpOnly session cookie.

``oidc``
    A bearer access token is validated against an OIDC userinfo endpoint. The
    token is never logged or persisted. Membership must already exist unless
    JIT provisioning is explicitly enabled for a default organization.

``dev``
    Explicit local-development mode only. A single local principal is returned
    with no credential check. Never enable this in a shared deployment.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import time
import uuid
from collections import defaultdict, deque
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

SESSION_COOKIE = "opsforge_session"
DEFAULT_DEV_ORG_ID = "default"
_ORG_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,47}$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_SCRYPT_N = 2**14
_SCRYPT_R = 8
_SCRYPT_P = 1
_DURABLE_SYNCED_PATHS: set[str] = set()
_DURABLE_SYNC_LOCK = threading.Lock()


class AuthenticationError(RuntimeError):
    """The caller could not be authenticated (HTTP 401)."""


class AuthorizationError(RuntimeError):
    """The caller is authenticated but not allowed (HTTP 403)."""


class BootstrapError(RuntimeError):
    """First-run bootstrap is unavailable or invalid (HTTP 409/400)."""


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _db_path() -> Path:
    return Path(os.getenv("OPSFORGE_DB", "opsforge.db"))


def _hash_password(password: str, *, salt: bytes | None = None) -> str:
    if not password:
        raise ValueError("password is required")
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=32,
        maxmem=64 * 1024 * 1024,
    )
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${salt.hex()}${digest.hex()}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        scheme, n, r, p, salt_hex, digest_hex = encoded.split("$")
        if scheme != "scrypt":
            return False
        expected = bytes.fromhex(digest_hex)
        actual = hashlib.scrypt(
            password.encode("utf-8"),
            salt=bytes.fromhex(salt_hex),
            n=int(n),
            r=int(r),
            p=int(p),
            dklen=len(expected),
            maxmem=64 * 1024 * 1024,
        )
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Principal:
    user_id: str
    email: str
    display_name: str
    org_id: str
    org_slug: str
    role: str
    auth_method: str

    def public_dict(self) -> dict[str, Any]:
        return asdict(self)


class IdentityStore:
    """Backend-selected identity store for organization membership and sessions."""

    def __new__(cls, db_path: Path | str | None = None):
        backend = os.getenv("OPSFORGE_DB_BACKEND", "sqlite").strip().lower()
        if backend not in {"sqlite", "postgresql"}:
            raise ValueError("OPSFORGE_DB_BACKEND must be sqlite or postgresql")
        if cls is IdentityStore and backend == "postgresql":
            if db_path is not None:
                raise ValueError("db_path cannot be supplied when PostgreSQL is selected")
            from core.identity_postgres import PostgresIdentityStore

            return PostgresIdentityStore()
        return super().__new__(cls)

    def __init__(self, db_path: Path | str | None = None) -> None:
        self.db_path = (Path(db_path) if db_path is not None else _db_path()).resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.db_path, timeout=30)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA busy_timeout=30000")
        return connection

    @staticmethod
    def _table_columns(db: sqlite3.Connection, table_name: str) -> set[str]:
        """Return columns for an existing SQLite table, or an empty set."""
        rows = db.execute(f'PRAGMA table_info("{table_name}")').fetchall()
        return {str(row["name"]) for row in rows}

    def _move_legacy_auth_table(
        self,
        db: sqlite3.Connection,
        *,
        legacy_name: str,
        auth_name: str,
        identity_column: str,
    ) -> None:
        """Move an old authentication table out of the durable-data namespace.

        Older OpsForge versions stored identity tables as organizations/users/
        memberships/sessions. Those names now belong to the SQLAlchemy durable
        schema. A legacy table is identified by its legacy primary-key column,
        then renamed in place so foreign keys, indexes, password hashes, and
        active sessions remain intact.
        """
        legacy_columns = self._table_columns(db, legacy_name)
        if identity_column not in legacy_columns:
            return

        if self._table_columns(db, auth_name):
            raise RuntimeError(
                f"cannot migrate legacy {legacy_name!r}: both {legacy_name!r} and "
                f"{auth_name!r} already exist; back up the database and reconcile "
                "the duplicate authentication tables before starting OpsForge"
            )

        db.execute(f'ALTER TABLE "{legacy_name}" RENAME TO "{auth_name}"')

    def _sync_durable_identity(
        self,
        db: sqlite3.Connection,
        *,
        org_id: str | None = None,
        user_id: str | None = None,
    ) -> None:
        """Mirror identity IDs into ORM tenant tables when those tables exist.

        Authentication tables remain authoritative for credentials and
        membership resolution. Durable tenant rows reuse the same IDs so
        SQLAlchemy foreign keys never reference an identity-only organization
        or user. A process-level cache avoids a full reconciliation on every
        request; every in-process identity mutation performs a targeted sync.
        """
        database_key = str(self.db_path)
        full_sync = org_id is None and user_id is None
        with _DURABLE_SYNC_LOCK:
            if full_sync and database_key in _DURABLE_SYNCED_PATHS:
                return

        organization_columns = self._table_columns(db, "organizations")
        user_columns = self._table_columns(db, "users")
        membership_columns = self._table_columns(db, "organization_members")
        if not (
            {"id", "slug", "name", "created_at", "updated_at"} <= organization_columns
            and {"id", "email", "display_name", "password_hash", "created_at", "updated_at"}
            <= user_columns
            and {"id", "org_id", "user_id", "role", "created_at"} <= membership_columns
        ):
            return

        if org_id is None:
            organization_rows = db.execute(
                "SELECT org_id, slug, name, created_utc FROM auth_organizations"
            ).fetchall()
        else:
            organization_rows = db.execute(
                """
                SELECT org_id, slug, name, created_utc
                FROM auth_organizations WHERE org_id=?
                """,
                (org_id,),
            ).fetchall()

        for row in organization_rows:
            existing = db.execute(
                "SELECT slug, name FROM organizations WHERE id=?",
                (str(row["org_id"]),),
            ).fetchone()
            if existing is None:
                db.execute(
                    """
                    INSERT INTO organizations(id, slug, name, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        str(row["org_id"]),
                        str(row["slug"]),
                        str(row["name"]),
                        str(row["created_utc"]),
                        str(row["created_utc"]),
                    ),
                )
            elif str(existing["slug"]) != str(row["slug"]) or str(existing["name"]) != str(row["name"]):
                db.execute(
                    """
                    UPDATE organizations
                    SET slug=?, name=?, updated_at=?
                    WHERE id=?
                    """,
                    (
                        str(row["slug"]),
                        str(row["name"]),
                        utc_now_iso(),
                        str(row["org_id"]),
                    ),
                )

        if user_id is not None:
            user_rows = db.execute(
                """
                SELECT user_id, email, display_name, password_hash, created_utc
                FROM auth_users WHERE user_id=?
                """,
                (user_id,),
            ).fetchall()
        elif org_id is not None:
            user_rows = db.execute(
                """
                SELECT DISTINCT u.user_id, u.email, u.display_name,
                       u.password_hash, u.created_utc
                FROM auth_users u
                JOIN auth_memberships m ON m.user_id=u.user_id
                WHERE m.org_id=?
                """,
                (org_id,),
            ).fetchall()
        else:
            user_rows = db.execute(
                """
                SELECT user_id, email, display_name, password_hash, created_utc
                FROM auth_users
                """
            ).fetchall()

        for row in user_rows:
            existing = db.execute(
                "SELECT email, display_name, password_hash FROM users WHERE id=?",
                (str(row["user_id"]),),
            ).fetchone()
            if existing is None:
                db.execute(
                    """
                    INSERT INTO users(
                        id, email, display_name, password_hash, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        str(row["user_id"]),
                        str(row["email"]),
                        str(row["display_name"]),
                        str(row["password_hash"]),
                        str(row["created_utc"]),
                        str(row["created_utc"]),
                    ),
                )
            elif (
                str(existing["email"]) != str(row["email"])
                or str(existing["display_name"]) != str(row["display_name"])
                or str(existing["password_hash"]) != str(row["password_hash"])
            ):
                db.execute(
                    """
                    UPDATE users
                    SET email=?, display_name=?, password_hash=?, updated_at=?
                    WHERE id=?
                    """,
                    (
                        str(row["email"]),
                        str(row["display_name"]),
                        str(row["password_hash"]),
                        utc_now_iso(),
                        str(row["user_id"]),
                    ),
                )

        membership_sql = """
            SELECT org_id, user_id, role, created_utc
            FROM auth_memberships
        """
        membership_args: tuple[str, ...] = ()
        if org_id is not None and user_id is not None:
            membership_sql += " WHERE org_id=? AND user_id=?"
            membership_args = (org_id, user_id)
        elif org_id is not None:
            membership_sql += " WHERE org_id=?"
            membership_args = (org_id,)
        elif user_id is not None:
            membership_sql += " WHERE user_id=?"
            membership_args = (user_id,)
        membership_rows = db.execute(membership_sql, membership_args).fetchall()

        for row in membership_rows:
            membership_org = str(row["org_id"])
            membership_user = str(row["user_id"])
            existing = db.execute(
                """
                SELECT id, role FROM organization_members
                WHERE org_id=? AND user_id=?
                """,
                (membership_org, membership_user),
            ).fetchone()
            if existing is None:
                membership_digest = hashlib.sha256(
                    f"{membership_org}:{membership_user}".encode()
                ).hexdigest()[:24]
                db.execute(
                    """
                    INSERT INTO organization_members(
                        id, org_id, user_id, role, created_at
                    ) VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        f"of_{membership_digest}",
                        membership_org,
                        membership_user,
                        str(row["role"]),
                        str(row["created_utc"]),
                    ),
                )
            elif str(existing["role"]) != str(row["role"]):
                db.execute(
                    """
                    UPDATE organization_members SET role=?
                    WHERE org_id=? AND user_id=?
                    """,
                    (str(row["role"]), membership_org, membership_user),
                )

        if full_sync:
            with _DURABLE_SYNC_LOCK:
                _DURABLE_SYNCED_PATHS.add(database_key)

    def _initialize(self) -> None:
        with self._connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("BEGIN IMMEDIATE")
            try:
                # Move legacy identity tables first. SQLite updates their
                # foreign-key references automatically when a parent is renamed.
                self._move_legacy_auth_table(
                    db,
                    legacy_name="organizations",
                    auth_name="auth_organizations",
                    identity_column="org_id",
                )
                self._move_legacy_auth_table(
                    db,
                    legacy_name="users",
                    auth_name="auth_users",
                    identity_column="user_id",
                )
                self._move_legacy_auth_table(
                    db,
                    legacy_name="memberships",
                    auth_name="auth_memberships",
                    identity_column="org_id",
                )
                self._move_legacy_auth_table(
                    db,
                    legacy_name="sessions",
                    auth_name="auth_sessions",
                    identity_column="token_hash",
                )

                db.execute(
                    """
                    CREATE TABLE IF NOT EXISTS auth_organizations (
                        org_id TEXT PRIMARY KEY,
                        slug TEXT NOT NULL UNIQUE,
                        name TEXT NOT NULL,
                        created_utc TEXT NOT NULL
                    )
                    """
                )
                db.execute(
                    """
                    CREATE TABLE IF NOT EXISTS auth_users (
                        user_id TEXT PRIMARY KEY,
                        email TEXT NOT NULL UNIQUE,
                        display_name TEXT NOT NULL,
                        password_hash TEXT NOT NULL DEFAULT '',
                        created_utc TEXT NOT NULL
                    )
                    """
                )
                db.execute(
                    """
                    CREATE TABLE IF NOT EXISTS auth_memberships (
                        org_id TEXT NOT NULL,
                        user_id TEXT NOT NULL,
                        role TEXT NOT NULL,
                        created_utc TEXT NOT NULL,
                        PRIMARY KEY (org_id, user_id),
                        FOREIGN KEY (org_id) REFERENCES auth_organizations(org_id),
                        FOREIGN KEY (user_id) REFERENCES auth_users(user_id)
                    )
                    """
                )
                db.execute(
                    """
                    CREATE TABLE IF NOT EXISTS auth_sessions (
                        token_hash TEXT PRIMARY KEY,
                        user_id TEXT NOT NULL,
                        org_id TEXT NOT NULL,
                        created_utc TEXT NOT NULL,
                        expires_utc TEXT NOT NULL,
                        revoked INTEGER NOT NULL DEFAULT 0,
                        FOREIGN KEY (user_id) REFERENCES auth_users(user_id),
                        FOREIGN KEY (org_id) REFERENCES auth_organizations(org_id)
                    )
                    """
                )
                db.execute(
                    "CREATE INDEX IF NOT EXISTS idx_sessions_user ON auth_sessions(user_id)"
                )
                self._sync_durable_identity(db)
                db.commit()
            except Exception:
                db.rollback()
                raise

    # ------------------------------------------------------------------
    # Bootstrap and account management
    # ------------------------------------------------------------------
    def organization_count(self) -> int:
        with self._connect() as db:
            return int(db.execute("SELECT COUNT(*) FROM auth_organizations").fetchone()[0])

    def bootstrap_organization(
        self,
        *,
        org_name: str,
        org_slug: str,
        email: str,
        password: str,
        display_name: str = "",
    ) -> Principal:
        org_name = org_name.strip()
        org_slug = org_slug.strip().lower()
        email = email.strip().lower()
        display_name = display_name.strip() or email.split("@")[0]
        if not org_name:
            raise BootstrapError("organization name is required")
        if not _ORG_SLUG_RE.match(org_slug):
            raise BootstrapError("organization slug must be 2-48 lowercase letters, digits, or hyphens")
        if not _EMAIL_RE.match(email):
            raise BootstrapError("a valid email address is required")
        if len(password) < 12:
            raise BootstrapError("password must be at least 12 characters")

        now = utc_now_iso()
        org_id = f"org_{uuid.uuid4().hex[:12]}"
        user_id = f"usr_{uuid.uuid4().hex[:12]}"
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT COUNT(*) FROM auth_organizations").fetchone()[0] > 0:
                db.rollback()
                raise BootstrapError("bootstrap is only available before the first organization exists")
            db.execute(
                "INSERT INTO auth_organizations(org_id, slug, name, created_utc) VALUES (?, ?, ?, ?)",
                (org_id, org_slug, org_name, now),
            )
            db.execute(
                "INSERT INTO auth_users(user_id, email, display_name, password_hash, created_utc) VALUES (?, ?, ?, ?, ?)",
                (user_id, email, display_name, _hash_password(password), now),
            )
            db.execute(
                "INSERT INTO auth_memberships(org_id, user_id, role, created_utc) VALUES (?, ?, 'owner', ?)",
                (org_id, user_id, now),
            )
            self._sync_durable_identity(db, org_id=org_id, user_id=user_id)
            db.commit()
        return Principal(
            user_id=user_id,
            email=email,
            display_name=display_name,
            org_id=org_id,
            org_slug=org_slug,
            role="owner",
            auth_method="session",
        )

    def create_organization(
        self,
        *,
        org_name: str,
        org_slug: str,
        email: str,
        password: str,
        display_name: str = "",
        role: str = "owner",
    ) -> Principal:
        """Create an organization and its first member (provisioning/CLI path)."""
        org_name = org_name.strip()
        org_slug = org_slug.strip().lower()
        email = email.strip().lower()
        display_name = display_name.strip() or email.split("@")[0]
        if not org_name:
            raise BootstrapError("organization name is required")
        if not _ORG_SLUG_RE.match(org_slug):
            raise BootstrapError("organization slug must be 2-48 lowercase letters, digits, or hyphens")
        if not _EMAIL_RE.match(email):
            raise BootstrapError("a valid email address is required")
        if len(password) < 12:
            raise BootstrapError("password must be at least 12 characters")
        now = utc_now_iso()
        org_id = f"org_{uuid.uuid4().hex[:12]}"
        user_id = f"usr_{uuid.uuid4().hex[:12]}"
        with self._connect() as db:
            try:
                db.execute(
                    "INSERT INTO auth_organizations(org_id, slug, name, created_utc) VALUES (?, ?, ?, ?)",
                    (org_id, org_slug, org_name, now),
                )
            except sqlite3.IntegrityError as exc:
                raise BootstrapError("organization slug is already in use") from exc
            existing = db.execute("SELECT user_id FROM auth_users WHERE email=?", (email,)).fetchone()
            if existing is not None:
                user_id = str(existing["user_id"])
            else:
                db.execute(
                    "INSERT INTO auth_users(user_id, email, display_name, password_hash, created_utc) VALUES (?, ?, ?, ?, ?)",
                    (user_id, email, display_name, _hash_password(password), now),
                )
            db.execute(
                "INSERT INTO auth_memberships(org_id, user_id, role, created_utc) VALUES (?, ?, ?, ?)",
                (org_id, user_id, role, now),
            )
            self._sync_durable_identity(db, org_id=org_id, user_id=user_id)
        return Principal(
            user_id=user_id,
            email=email,
            display_name=display_name,
            org_id=org_id,
            org_slug=org_slug,
            role=role,
            auth_method="session",
        )

    def add_member(self, *, org_id: str, email: str, role: str, password: str = "", display_name: str = "") -> str:
        from core.rbac import ASSIGNABLE_ROLES

        email = email.strip().lower()
        role = role.strip().lower()
        if role not in ASSIGNABLE_ROLES:
            raise ValueError(f"role must be one of {sorted(ASSIGNABLE_ROLES)}")
        if not _EMAIL_RE.match(email):
            raise ValueError("a valid email address is required")
        now = utc_now_iso()
        with self._connect() as db:
            row = db.execute("SELECT user_id FROM auth_users WHERE email=?", (email,)).fetchone()
            if row is None:
                user_id = f"usr_{uuid.uuid4().hex[:12]}"
                db.execute(
                    "INSERT INTO auth_users(user_id, email, display_name, password_hash, created_utc) VALUES (?, ?, ?, ?, ?)",
                    (user_id, email, display_name.strip() or email.split("@")[0], _hash_password(password) if password else "", now),
                )
            else:
                user_id = str(row["user_id"])
            db.execute(
                """
                INSERT INTO auth_memberships(org_id, user_id, role, created_utc) VALUES (?, ?, ?, ?)
                ON CONFLICT(org_id, user_id) DO UPDATE SET role=excluded.role
                """,
                (org_id, user_id, role, now),
            )
            self._sync_durable_identity(db, org_id=org_id, user_id=user_id)
        return user_id

    # ------------------------------------------------------------------
    # Login and auth_sessions
    # ------------------------------------------------------------------
    def authenticate(self, *, org_slug: str, email: str, password: str) -> Principal:
        org_slug = org_slug.strip().lower()
        email = email.strip().lower()
        with self._connect() as db:
            row = db.execute(
                """
                SELECT u.user_id, u.email, u.display_name, u.password_hash,
                       o.org_id, o.slug AS org_slug, m.role
                FROM auth_organizations o
                JOIN auth_memberships m ON m.org_id = o.org_id
                JOIN auth_users u ON u.user_id = m.user_id
                WHERE o.slug = ? AND u.email = ?
                """,
                (org_slug, email),
            ).fetchone()
        if row is None or not row["password_hash"] or not verify_password(password, str(row["password_hash"])):
            raise AuthenticationError("invalid organization, email, or password")
        return Principal(
            user_id=str(row["user_id"]),
            email=str(row["email"]),
            display_name=str(row["display_name"]),
            org_id=str(row["org_id"]),
            org_slug=str(row["org_slug"]),
            role=str(row["role"]),
            auth_method="session",
        )

    def create_session(self, principal: Principal, ttl_seconds: int | None = None) -> str:
        ttl = ttl_seconds if ttl_seconds is not None else int(os.getenv("OPSFORGE_SESSION_TTL_SECONDS", "43200"))
        ttl = max(300, min(ttl, 7 * 24 * 3600))
        token = secrets.token_urlsafe(32)
        now = datetime.now(UTC)
        with self._connect() as db:
            db.execute(
                "INSERT INTO auth_sessions(token_hash, user_id, org_id, created_utc, expires_utc, revoked) VALUES (?, ?, ?, ?, ?, 0)",
                (_token_hash(token), principal.user_id, principal.org_id, now.isoformat(), (now + timedelta(seconds=ttl)).isoformat()),
            )
        return token

    def resolve_session(self, token: str) -> Principal:
        if not token or len(token) > 256:
            raise AuthenticationError("invalid session")
        with self._connect() as db:
            row = db.execute(
                """
                SELECT s.expires_utc, s.revoked, u.user_id, u.email, u.display_name,
                       o.org_id, o.slug AS org_slug, m.role
                FROM auth_sessions s
                JOIN auth_users u ON u.user_id = s.user_id
                JOIN auth_organizations o ON o.org_id = s.org_id
                JOIN auth_memberships m ON m.org_id = s.org_id AND m.user_id = s.user_id
                WHERE s.token_hash = ?
                """,
                (_token_hash(token),),
            ).fetchone()
        if row is None or int(row["revoked"]) != 0:
            raise AuthenticationError("invalid session")
        try:
            expires = datetime.fromisoformat(str(row["expires_utc"]))
        except ValueError as exc:
            raise AuthenticationError("invalid session") from exc
        if expires <= datetime.now(UTC):
            raise AuthenticationError("session expired")
        return Principal(
            user_id=str(row["user_id"]),
            email=str(row["email"]),
            display_name=str(row["display_name"]),
            org_id=str(row["org_id"]),
            org_slug=str(row["org_slug"]),
            role=str(row["role"]),
            auth_method="session",
        )

    def revoke_session(self, token: str) -> None:
        if not token:
            return
        with self._connect() as db:
            db.execute("UPDATE auth_sessions SET revoked=1 WHERE token_hash=?", (_token_hash(token),))

    # ------------------------------------------------------------------
    # OIDC membership resolution
    # ------------------------------------------------------------------
    def resolve_oidc_identity(self, claims: dict[str, Any]) -> Principal:
        email = str(claims.get("email") or "").strip().lower()
        if not _EMAIL_RE.match(email):
            raise AuthenticationError("OIDC identity did not provide an email address")
        org_slug = str(claims.get("org") or os.getenv("OPSFORGE_OIDC_DEFAULT_ORG", "")).strip().lower()
        if not org_slug:
            raise AuthenticationError("OIDC identity is not mapped to an organization")
        with self._connect() as db:
            row = db.execute(
                """
                SELECT u.user_id, u.email, u.display_name, o.org_id, o.slug AS org_slug, m.role
                FROM auth_organizations o
                JOIN auth_memberships m ON m.org_id = o.org_id
                JOIN auth_users u ON u.user_id = m.user_id
                WHERE o.slug = ? AND u.email = ?
                """,
                (org_slug, email),
            ).fetchone()
        if row is None:
            raise AuthorizationError("no OpsForge membership for this identity")
        return Principal(
            user_id=str(row["user_id"]),
            email=str(row["email"]),
            display_name=str(row["display_name"]),
            org_id=str(row["org_id"]),
            org_slug=str(row["org_slug"]),
            role=str(row["role"]),
            auth_method="oidc",
        )

    def dev_principal(self) -> Principal:
        org_slug = os.getenv("OPSFORGE_DEV_ORG_SLUG", "local").strip().lower() or "local"
        org_name = os.getenv("OPSFORGE_DEV_ORG_NAME", "Local Development")
        role = os.getenv("OPSFORGE_DEV_ROLE", "admin").strip().lower() or "admin"
        from core.rbac import ASSIGNABLE_ROLES

        if role not in ASSIGNABLE_ROLES | {"owner"}:
            role = "viewer"
        now = utc_now_iso()
        user_id = "usr_dev"
        with self._connect() as db:
            db.execute(
                "INSERT OR IGNORE INTO auth_organizations(org_id, slug, name, created_utc) VALUES (?, ?, ?, ?)",
                (DEFAULT_DEV_ORG_ID, org_slug, org_name, now),
            )
            db.execute(
                "INSERT OR IGNORE INTO auth_users(user_id, email, display_name, password_hash, created_utc) VALUES (?, ?, ?, '', ?)",
                (user_id, "dev@opsforge.local", "Local Developer", now),
            )
            db.execute(
                """
                INSERT INTO auth_memberships(org_id, user_id, role, created_utc) VALUES (?, ?, ?, ?)
                ON CONFLICT(org_id, user_id) DO UPDATE SET role=excluded.role
                """,
                (DEFAULT_DEV_ORG_ID, user_id, role, now),
            )
            self._sync_durable_identity(db, org_id=DEFAULT_DEV_ORG_ID, user_id=user_id)
        return Principal(
            user_id=user_id,
            email="dev@opsforge.local",
            display_name="Local Developer",
            org_id=DEFAULT_DEV_ORG_ID,
            org_slug=org_slug,
            role=role,
            auth_method="dev",
        )


# ----------------------------------------------------------------------
# OIDC userinfo verification with a short-lived in-process cache
# ----------------------------------------------------------------------
_OIDC_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_OIDC_LOCK = threading.Lock()
_OIDC_TTL_SECONDS = 60.0


def _oidc_userinfo(token: str) -> dict[str, Any]:
    url = os.getenv("OPSFORGE_OIDC_USERINFO_URL", "").strip()
    if not url:
        raise AuthenticationError("OIDC userinfo endpoint is not configured")
    now = time.monotonic()
    key = _token_hash(token)
    with _OIDC_LOCK:
        cached = _OIDC_CACHE.get(key)
        if cached and cached[0] > now:
            return cached[1]
    try:
        import httpx

        response = httpx.get(
            url,
            headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
            timeout=5.0,
            follow_redirects=False,
        )
    except Exception as exc:  # noqa: BLE001 - provider errors become 401 without detail leakage
        raise AuthenticationError("identity provider unavailable") from exc
    if response.status_code != 200:
        raise AuthenticationError("identity provider rejected the access token")
    try:
        claims = response.json()
    except ValueError as exc:
        raise AuthenticationError("identity provider returned an invalid response") from exc
    if not isinstance(claims, dict):
        raise AuthenticationError("identity provider returned an invalid response")
    with _OIDC_LOCK:
        if len(_OIDC_CACHE) > 2048:
            _OIDC_CACHE.clear()
        _OIDC_CACHE[key] = (now + _OIDC_TTL_SECONDS, claims)
    return claims


# ----------------------------------------------------------------------
# Login throttle: fixed-window failure counter per client/account tuple
# ----------------------------------------------------------------------
class _LoginThrottle:
    def __init__(self, max_failures: int = 8, window_seconds: int = 300) -> None:
        self._max = max_failures
        self._window = window_seconds
        self._failures: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, key: str) -> None:
        now = time.monotonic()
        with self._lock:
            bucket = self._failures[key]
            while bucket and bucket[0] < now - self._window:
                bucket.popleft()
            if len(bucket) >= self._max:
                raise AuthenticationError("too many failed sign-in attempts; try again later")

    def fail(self, key: str) -> None:
        with self._lock:
            self._failures[key].append(time.monotonic())

    def succeed(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)


LOGIN_THROTTLE = _LoginThrottle()


def auth_mode() -> str:
    mode = os.getenv("OPSFORGE_AUTH_MODE", "session").strip().lower() or "session"
    if mode not in {"session", "oidc", "dev"}:
        raise AuthenticationError("OPSFORGE_AUTH_MODE must be session, oidc, or dev")
    return mode


def bearer_token(authorization: str | None) -> str:
    if not authorization:
        return ""
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer":
        return ""
    return token.strip()


def resolve_request_principal(
    store: IdentityStore,
    *,
    cookie_token: str | None,
    authorization: str | None,
) -> Principal:
    mode = auth_mode()
    if mode == "dev":
        return store.dev_principal()
    if mode == "oidc":
        token = bearer_token(authorization)
        if not token:
            raise AuthenticationError("bearer token required")
        return store.resolve_oidc_identity(_oidc_userinfo(token))
    # session mode
    token = cookie_token or bearer_token(authorization)
    if not token:
        raise AuthenticationError("authentication required")
    return store.resolve_session(token)


def json_principal(principal: Principal) -> str:
    return json.dumps(principal.public_dict(), sort_keys=True)
