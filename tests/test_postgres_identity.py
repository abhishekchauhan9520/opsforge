"""Contract tests for PostgreSQL identity semantics using an isolated SQLAlchemy engine."""

from __future__ import annotations

from pathlib import Path

import pytest

from core.identity import AuthenticationError, BootstrapError, IdentityStore
from core.identity_postgres import PostgresIdentityStore


@pytest.fixture
def identity_store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> PostgresIdentityStore:
    monkeypatch.setenv("OPSFORGE_DB_BACKEND", "sqlite")
    monkeypatch.setenv("OPSFORGE_DB", str(tmp_path / "identity-contract.db"))
    from core.database import Base, dispose, engine

    dispose()
    Base.metadata.create_all(engine())
    store = PostgresIdentityStore(engine_override=engine())
    yield store
    dispose()


def test_postgres_identity_bootstrap_mirrors_durable_tenant_rows(
    identity_store: PostgresIdentityStore,
) -> None:
    principal = identity_store.bootstrap_organization(
        org_name="Acme Operations",
        org_slug="acme-operations",
        email="owner@acme.example",
        password="long-test-password-123",
        display_name="Acme Owner",
    )

    assert principal.role == "owner"
    assert identity_store.organization_count() == 1

    from sqlalchemy import select

    from core.database import session_factory
    from core.models import Organization, OrganizationMember, User

    with session_factory()() as session:
        organization = session.get(Organization, principal.org_id)
        user = session.get(User, principal.user_id)
        member = session.execute(
            select(OrganizationMember).where(
                OrganizationMember.org_id == principal.org_id,
                OrganizationMember.user_id == principal.user_id,
            )
        ).scalar_one()
        assert organization is not None
        assert organization.slug == "acme-operations"
        assert user is not None
        assert user.email == "owner@acme.example"
        assert member.role == "owner"


def test_postgres_identity_login_oidc_and_session_lifecycle(
    identity_store: PostgresIdentityStore,
) -> None:
    owner = identity_store.bootstrap_organization(
        org_name="Acme Operations",
        org_slug="acme-operations",
        email="owner@acme.example",
        password="long-test-password-123",
    )
    logged_in = identity_store.authenticate(
        org_slug="acme-operations",
        email="owner@acme.example",
        password="long-test-password-123",
    )
    assert logged_in.user_id == owner.user_id
    assert logged_in.org_id == owner.org_id

    with pytest.raises(AuthenticationError):
        identity_store.authenticate(
            org_slug="acme-operations",
            email="owner@acme.example",
            password="incorrect-password",
        )

    token = identity_store.create_session(logged_in, ttl_seconds=3600)
    resolved = identity_store.resolve_session(token)
    assert resolved.user_id == owner.user_id
    assert resolved.org_id == owner.org_id

    oidc = identity_store.resolve_oidc_identity(
        {"email": "owner@acme.example", "org": "acme-operations"}
    )
    assert oidc.auth_method == "oidc"
    assert oidc.role == "owner"

    identity_store.revoke_session(token)
    with pytest.raises(AuthenticationError):
        identity_store.resolve_session(token)


def test_postgres_identity_add_member_updates_durable_role(
    identity_store: PostgresIdentityStore,
) -> None:
    owner = identity_store.bootstrap_organization(
        org_name="Acme Operations",
        org_slug="acme-operations",
        email="owner@acme.example",
        password="long-test-password-123",
    )
    member_id = identity_store.add_member(
        org_id=owner.org_id,
        email="viewer@acme.example",
        role="viewer",
        password="viewer-password-123",
    )

    from sqlalchemy import select

    from core.database import session_factory
    from core.models import OrganizationMember, User

    with session_factory()() as session:
        user = session.get(User, member_id)
        member = session.execute(
            select(OrganizationMember).where(
                OrganizationMember.org_id == owner.org_id,
                OrganizationMember.user_id == member_id,
            )
        ).scalar_one()
        assert user is not None
        assert user.email == "viewer@acme.example"
        assert member.role == "viewer"

    identity_store.add_member(
        org_id=owner.org_id,
        email="viewer@acme.example",
        role="operator",
    )
    with session_factory()() as session:
        member = session.execute(
            select(OrganizationMember).where(
                OrganizationMember.org_id == owner.org_id,
                OrganizationMember.user_id == member_id,
            )
        ).scalar_one()
        assert member.role == "operator"


def test_postgres_dev_principal_is_idempotent_and_mirrored(
    identity_store: PostgresIdentityStore,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OPSFORGE_DEV_ROLE", "admin")
    first = identity_store.dev_principal()
    second = identity_store.dev_principal()

    assert first.user_id == second.user_id
    assert first.org_id == second.org_id
    assert second.role == "admin"
    assert identity_store.organization_count() == 1


def test_postgres_identity_bootstrap_is_one_time(
    identity_store: PostgresIdentityStore,
) -> None:
    identity_store.bootstrap_organization(
        org_name="Acme Operations",
        org_slug="acme-operations",
        email="owner@acme.example",
        password="long-test-password-123",
    )

    with pytest.raises(BootstrapError, match="first organization"):
        identity_store.bootstrap_organization(
            org_name="Second Organization",
            org_slug="second-organization",
            email="other@acme.example",
            password="long-test-password-456",
        )


def test_identity_store_dispatches_to_postgresql_adapter(monkeypatch: pytest.MonkeyPatch) -> None:
    import core.identity_postgres as postgres_identity

    sentinel = object()
    monkeypatch.setenv("OPSFORGE_DB_BACKEND", "postgresql")
    monkeypatch.setenv("OPSFORGE_DATABASE_URL", "postgresql://localhost/opsforge")
    monkeypatch.setattr(postgres_identity, "PostgresIdentityStore", lambda: sentinel)

    assert IdentityStore() is sentinel
