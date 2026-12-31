"""PostgreSQL identity storage adapter for OpsForge."""
from __future__ import annotations

import hashlib
import os
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, inspect, select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from core.database import engine as configured_engine
from core.identity import (
    _EMAIL_RE,
    DEFAULT_DEV_ORG_ID,
    AuthenticationError,
    AuthorizationError,
    BootstrapError,
    Principal,
    _hash_password,
    _token_hash,
    verify_password,
)
from core.models import (
    AuthMembership,
    AuthOrganization,
    AuthSession,
    AuthUser,
    Organization,
    OrganizationMember,
    User,
)


class PostgresIdentityStore:
    """SQLAlchemy identity adapter with same IDs mirrored into durable tenant rows."""

    def __init__(self, engine_override: Any | None = None) -> None:
        self._engine = engine_override or configured_engine()
        required = {
            "auth_organizations", "auth_users", "auth_memberships", "auth_sessions",
            "organizations", "users", "organization_members",
        }
        missing = sorted(name for name in required if not inspect(self._engine).has_table(name))
        if missing:
            raise RuntimeError(
                "PostgreSQL identity schema is missing. Run 'alembic upgrade head'. "
                f"Missing tables: {', '.join(missing)}"
            )
        self._sessions = sessionmaker(
            bind=self._engine, autoflush=False, expire_on_commit=False, class_=Session
        )

    @staticmethod
    def _now() -> datetime:
        return datetime.now(UTC)

    @staticmethod
    def _aware(value: datetime) -> datetime:
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)

    @staticmethod
    def _member_id(org_id: str, user_id: str) -> str:
        digest = hashlib.sha256(f"{org_id}:{user_id}".encode()).hexdigest()[:24]
        return f"of_{digest}"

    def _sync(self, session: Session, org_id: str, user_id: str) -> None:
        auth_org = session.get(AuthOrganization, org_id)
        auth_user = session.get(AuthUser, user_id)
        membership = session.get(AuthMembership, (org_id, user_id))
        if auth_org is None or auth_user is None or membership is None:
            raise RuntimeError("cannot mirror incomplete PostgreSQL identity membership")

        org = session.get(Organization, org_id)
        if org is None:
            session.add(Organization(
                id=org_id, slug=auth_org.slug, name=auth_org.name,
                created_at=auth_org.created_utc, updated_at=auth_org.created_utc,
            ))
        else:
            org.slug, org.name, org.updated_at = auth_org.slug, auth_org.name, self._now()

        user = session.get(User, user_id)
        if user is None:
            session.add(User(
                id=user_id, email=auth_user.email, display_name=auth_user.display_name,
                password_hash=auth_user.password_hash,
                created_at=auth_user.created_utc, updated_at=auth_user.created_utc,
            ))
        else:
            user.email = auth_user.email
            user.display_name = auth_user.display_name
            user.password_hash = auth_user.password_hash
            user.updated_at = self._now()

        durable_member = session.execute(
            select(OrganizationMember).where(
                OrganizationMember.org_id == org_id,
                OrganizationMember.user_id == user_id,
            )
        ).scalar_one_or_none()
        if durable_member is None:
            session.add(OrganizationMember(
                id=self._member_id(org_id, user_id), org_id=org_id,
                user_id=user_id, role=membership.role, created_at=membership.created_utc,
            ))
        else:
            durable_member.role = membership.role
        session.flush()

    def organization_count(self) -> int:
        with self._sessions() as session:
            return int(session.scalar(select(func.count()).select_from(AuthOrganization)) or 0)

    def bootstrap_organization(
        self, *, org_name: str, org_slug: str, email: str,
        password: str, display_name: str = "",
    ) -> Principal:
        org_name, org_slug, email = org_name.strip(), org_slug.strip().lower(), email.strip().lower()
        display_name = display_name.strip() or email.split("@")[0]
        from core.identity import _ORG_SLUG_RE
        if not org_name:
            raise BootstrapError("organization name is required")
        if not _ORG_SLUG_RE.match(org_slug):
            raise BootstrapError("organization slug must be 2-48 lowercase letters, digits, or hyphens")
        if not _EMAIL_RE.match(email):
            raise BootstrapError("a valid email address is required")
        if len(password) < 12:
            raise BootstrapError("password must be at least 12 characters")
        now, org_id, user_id = self._now(), f"org_{secrets.token_hex(6)}", f"usr_{secrets.token_hex(6)}"
        try:
            with self._sessions.begin() as session:
                if self._engine.dialect.name == "postgresql":
                    session.execute(text("LOCK TABLE auth_organizations IN EXCLUSIVE MODE"))
                if int(session.scalar(select(func.count()).select_from(AuthOrganization)) or 0):
                    raise BootstrapError("bootstrap is only available before the first organization exists")
                session.add(AuthOrganization(org_id=org_id, slug=org_slug, name=org_name, created_utc=now))
                session.add(AuthUser(
                    user_id=user_id, email=email, display_name=display_name,
                    password_hash=_hash_password(password), created_utc=now,
                ))
                session.add(AuthMembership(
                    org_id=org_id, user_id=user_id, role="owner", created_utc=now,
                ))
                session.flush()
                self._sync(session, org_id, user_id)
        except IntegrityError as exc:
            raise BootstrapError("organization slug or email is already in use") from exc
        return Principal(user_id, email, display_name, org_id, org_slug, "owner", "session")

    def create_organization(
        self, *, org_name: str, org_slug: str, email: str, password: str,
        display_name: str = "", role: str = "owner",
    ) -> Principal:
        org_name, org_slug, email = org_name.strip(), org_slug.strip().lower(), email.strip().lower()
        display_name = display_name.strip() or email.split("@")[0]
        from core.identity import _ORG_SLUG_RE
        if not org_name:
            raise BootstrapError("organization name is required")
        if not _ORG_SLUG_RE.match(org_slug):
            raise BootstrapError("organization slug must be 2-48 lowercase letters, digits, or hyphens")
        if not _EMAIL_RE.match(email):
            raise BootstrapError("a valid email address is required")
        if len(password) < 12:
            raise BootstrapError("password must be at least 12 characters")
        now, org_id, user_id = self._now(), f"org_{secrets.token_hex(6)}", f"usr_{secrets.token_hex(6)}"
        try:
            with self._sessions.begin() as session:
                session.add(AuthOrganization(org_id=org_id, slug=org_slug, name=org_name, created_utc=now))
                user = session.execute(select(AuthUser).where(AuthUser.email == email)).scalar_one_or_none()
                if user is None:
                    user = AuthUser(
                        user_id=user_id, email=email, display_name=display_name,
                        password_hash=_hash_password(password), created_utc=now,
                    )
                    session.add(user)
                else:
                    user_id = user.user_id
                session.add(AuthMembership(
                    org_id=org_id, user_id=user_id, role=role, created_utc=now,
                ))
                session.flush()
                self._sync(session, org_id, user_id)
        except IntegrityError as exc:
            raise BootstrapError("organization slug or email is already in use") from exc
        return Principal(user_id, email, display_name, org_id, org_slug, role, "session")

    def add_member(
        self, *, org_id: str, email: str, role: str,
        password: str = "", display_name: str = "",
    ) -> str:
        from core.rbac import ASSIGNABLE_ROLES
        email, role = email.strip().lower(), role.strip().lower()
        if role not in ASSIGNABLE_ROLES:
            raise ValueError(f"role must be one of {sorted(ASSIGNABLE_ROLES)}")
        if not _EMAIL_RE.match(email):
            raise ValueError("a valid email address is required")
        now = self._now()
        with self._sessions.begin() as session:
            if session.get(AuthOrganization, org_id) is None:
                raise ValueError("organization does not exist")
            user = session.execute(select(AuthUser).where(AuthUser.email == email)).scalar_one_or_none()
            if user is None:
                user_id = f"usr_{secrets.token_hex(6)}"
                user = AuthUser(
                    user_id=user_id, email=email,
                    display_name=display_name.strip() or email.split("@")[0],
                    password_hash=_hash_password(password) if password else "", created_utc=now,
                )
                session.add(user)
            else:
                user_id = user.user_id
            member = session.get(AuthMembership, (org_id, user_id))
            if member is None:
                session.add(AuthMembership(org_id=org_id, user_id=user_id, role=role, created_utc=now))
            else:
                member.role = role
            session.flush()
            self._sync(session, org_id, user_id)
        return user_id

    def authenticate(self, *, org_slug: str, email: str, password: str) -> Principal:
        stmt = (
            select(
                AuthUser.user_id, AuthUser.email, AuthUser.display_name, AuthUser.password_hash,
                AuthOrganization.org_id, AuthOrganization.slug.label("org_slug"), AuthMembership.role,
            )
            .select_from(AuthOrganization)
            .join(AuthMembership, AuthMembership.org_id == AuthOrganization.org_id)
            .join(AuthUser, AuthUser.user_id == AuthMembership.user_id)
            .where(AuthOrganization.slug == org_slug.strip().lower(), AuthUser.email == email.strip().lower())
        )
        with self._sessions() as session:
            row = session.execute(stmt).mappings().first()
        if row is None or not row["password_hash"] or not verify_password(password, str(row["password_hash"])):
            raise AuthenticationError("invalid organization, email, or password")
        return Principal(
            str(row["user_id"]), str(row["email"]), str(row["display_name"]),
            str(row["org_id"]), str(row["org_slug"]), str(row["role"]), "session",
        )

    def create_session(self, principal: Principal, ttl_seconds: int | None = None) -> str:
        ttl = ttl_seconds if ttl_seconds is not None else int(os.getenv("OPSFORGE_SESSION_TTL_SECONDS", "43200"))
        ttl = max(300, min(ttl, 7 * 24 * 3600))
        token, now = secrets.token_urlsafe(32), self._now()
        with self._sessions.begin() as session:
            session.add(AuthSession(
                token_hash=_token_hash(token), user_id=principal.user_id, org_id=principal.org_id,
                created_utc=now, expires_utc=now + timedelta(seconds=ttl), revoked=False,
            ))
        return token

    def resolve_session(self, token: str) -> Principal:
        if not token or len(token) > 256:
            raise AuthenticationError("invalid session")
        stmt = (
            select(
                AuthSession.expires_utc, AuthSession.revoked, AuthUser.user_id, AuthUser.email,
                AuthUser.display_name, AuthOrganization.org_id,
                AuthOrganization.slug.label("org_slug"), AuthMembership.role,
            )
            .select_from(AuthSession)
            .join(AuthUser, AuthUser.user_id == AuthSession.user_id)
            .join(AuthOrganization, AuthOrganization.org_id == AuthSession.org_id)
            .join(
                AuthMembership,
                (AuthMembership.org_id == AuthSession.org_id)
                & (AuthMembership.user_id == AuthSession.user_id),
            )
            .where(AuthSession.token_hash == _token_hash(token))
        )
        with self._sessions() as session:
            row = session.execute(stmt).mappings().first()
        if row is None or bool(row["revoked"]):
            raise AuthenticationError("invalid session")
        expires = self._aware(row["expires_utc"])
        if expires <= self._now():
            raise AuthenticationError("session expired")
        return Principal(
            str(row["user_id"]), str(row["email"]), str(row["display_name"]),
            str(row["org_id"]), str(row["org_slug"]), str(row["role"]), "session",
        )

    def revoke_session(self, token: str) -> None:
        if not token:
            return
        with self._sessions.begin() as session:
            session.execute(
                update(AuthSession).where(AuthSession.token_hash == _token_hash(token)).values(revoked=True)
            )

    def resolve_oidc_identity(self, claims: dict[str, Any]) -> Principal:
        email = str(claims.get("email") or "").strip().lower()
        if not _EMAIL_RE.match(email):
            raise AuthenticationError("OIDC identity did not provide an email address")
        org_slug = str(claims.get("org") or os.getenv("OPSFORGE_OIDC_DEFAULT_ORG", "")).strip().lower()
        if not org_slug:
            raise AuthenticationError("OIDC identity is not mapped to an organization")
        stmt = (
            select(
                AuthUser.user_id, AuthUser.email, AuthUser.display_name, AuthOrganization.org_id,
                AuthOrganization.slug.label("org_slug"), AuthMembership.role,
            )
            .select_from(AuthOrganization)
            .join(AuthMembership, AuthMembership.org_id == AuthOrganization.org_id)
            .join(AuthUser, AuthUser.user_id == AuthMembership.user_id)
            .where(AuthOrganization.slug == org_slug, AuthUser.email == email)
        )
        with self._sessions() as session:
            row = session.execute(stmt).mappings().first()
        if row is None:
            raise AuthorizationError("no OpsForge membership for this identity")
        return Principal(
            str(row["user_id"]), str(row["email"]), str(row["display_name"]),
            str(row["org_id"]), str(row["org_slug"]), str(row["role"]), "oidc",
        )

    def dev_principal(self) -> Principal:
        org_slug = os.getenv("OPSFORGE_DEV_ORG_SLUG", "local").strip().lower() or "local"
        org_name = os.getenv("OPSFORGE_DEV_ORG_NAME", "Local Development")
        role = os.getenv("OPSFORGE_DEV_ROLE", "admin").strip().lower() or "admin"
        from core.rbac import ASSIGNABLE_ROLES
        if role not in ASSIGNABLE_ROLES | {"owner"}:
            role = "viewer"
        now, user_id = self._now(), "usr_dev"
        with self._sessions.begin() as session:
            org = session.get(AuthOrganization, DEFAULT_DEV_ORG_ID)
            if org is None:
                org = AuthOrganization(
                    org_id=DEFAULT_DEV_ORG_ID, slug=org_slug, name=org_name, created_utc=now,
                )
                session.add(org)
            user = session.get(AuthUser, user_id)
            if user is None:
                user = AuthUser(
                    user_id=user_id, email="dev@opsforge.local", display_name="Local Developer",
                    password_hash="", created_utc=now,
                )
                session.add(user)
            membership = session.get(AuthMembership, (DEFAULT_DEV_ORG_ID, user_id))
            if membership is None:
                session.add(AuthMembership(
                    org_id=DEFAULT_DEV_ORG_ID, user_id=user_id, role=role, created_utc=now,
                ))
            else:
                membership.role = role
            session.flush()
            self._sync(session, DEFAULT_DEV_ORG_ID, user_id)
            resolved_slug = org.slug
        return Principal(
            user_id, "dev@opsforge.local", "Local Developer",
            DEFAULT_DEV_ORG_ID, str(resolved_slug), role, "dev",
        )
