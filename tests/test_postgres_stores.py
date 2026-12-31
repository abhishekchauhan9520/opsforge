"""PostgreSQL project-registry, delivery-ledger and Mission-queue contract tests."""

from __future__ import annotations

from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from core.mission_queue import MissionScopeConflict
from core.mission_queue_postgres import PostgresMissionQueue
from core.models import Base, Organization
from core.postgres_stores import PostgresProjectStore


@pytest.fixture
def postgres_engine(tmp_path: Path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'postgres-adapter-contract.db'}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        session.add_all(
            [
                Organization(id="org_acme", slug="acme", name="Acme"),
                Organization(id="org_other", slug="other", name="Other"),
            ]
        )
        session.commit()
    yield engine
    engine.dispose()


def test_postgres_project_registry_tenant_binding_and_repository_uniqueness(
    postgres_engine,
) -> None:
    store = PostgresProjectStore(engine_override=postgres_engine)
    store.upsert_project(
        "payments",
        "Payments",
        {
            "repository_scope": "services/payments/",
            "github_repository": "https://github.com/Acme/Payments.git",
        },
        org_id="org_acme",
    )

    project = store.find_project_by_github_repository("acme/payments")
    assert project is not None
    assert project["project_id"] == "payments"
    assert project["org_id"] == "org_acme"
    assert project["metadata"]["github_repository"] == "acme/payments"

    listed = store.list_projects(org_id="org_acme")
    assert len(listed) == 1
    assert listed[0]["name"] == "Payments"

    # An ordinary rename/scope update must not disconnect the repository.
    store.upsert_project(
        "payments",
        "Payments Platform",
        {"repository_scope": "apps/payments/"},
        org_id="org_acme",
    )
    still_connected = store.find_project_by_github_repository("acme/payments")
    assert still_connected is not None
    assert still_connected["name"] == "Payments Platform"

    with pytest.raises(ValueError, match="already connected"):
        store.upsert_project(
            "payments-copy",
            "Payments Copy",
            {"github_repository": "ACME/PAYMENTS"},
            org_id="org_other",
        )

    with pytest.raises(ValueError, match="already in use"):
        store.upsert_project(
            "payments",
            "Cross Tenant Rewrite",
            {"repository_scope": "."},
            org_id="org_other",
        )


def test_postgres_delivery_ledger_is_idempotent_and_checks_binding(
    postgres_engine,
) -> None:
    store = PostgresProjectStore(engine_override=postgres_engine)
    store.upsert_project(
        "payments",
        "Payments",
        {"github_repository": "acme/payments"},
        org_id="org_acme",
    )

    delivery = {
        "delivery_id": "12345678-1234-1234-1234-123456789012",
        "repository": "Acme/Payments",
        "org_id": "org_acme",
        "project_id": "payments",
        "mission_id": "mission_github_1",
        "event_fingerprint": "a" * 64,
    }
    created, first = store.register_github_delivery(**delivery)
    duplicate, second = store.register_github_delivery(**delivery)

    assert created is True
    assert duplicate is False
    assert first["mission_id"] == second["mission_id"]
    assert second["status"] == "queued"

    with pytest.raises(ValueError, match="different event data"):
        store.register_github_delivery(
            **(delivery | {"event_fingerprint": "b" * 64})
        )
    with pytest.raises(ValueError, match="not registered"):
        store.register_github_delivery(
            **(delivery | {"repository": "acme/another-repo"})
        )


def test_postgres_mission_queue_uses_durable_mission_and_tenant_scope(
    postgres_engine,
) -> None:
    projects = PostgresProjectStore(engine_override=postgres_engine)
    projects.upsert_project(
        "payments",
        "Payments",
        {"github_repository": "acme/payments"},
        org_id="org_acme",
    )
    queue = PostgresMissionQueue(engine_override=postgres_engine)

    payload = {
        "project_id": "payments",
        "user_goal": "Investigate a failed GitHub Actions workflow",
        "raw_input": "OOMKilled Exit Code 137",
        "max_inr": 2.0,
        "github_actions": {"repository": "acme/payments"},
    }
    first = queue.submit("mission_ci_1", payload, org_id="org_acme")
    duplicate = queue.submit("mission_ci_1", {"user_goal": "different"}, org_id="org_acme")

    assert first["mission_id"] == "mission_ci_1"
    assert duplicate["payload"]["user_goal"] == payload["user_goal"]
    assert first["payload"]["project_id"] == "payments"

    with pytest.raises(MissionScopeConflict):
        queue.submit("mission_ci_1", payload, org_id="org_other")

    assert queue.get("mission_ci_1", org_id="org_other") is None
    assert len(queue.list(org_id="org_acme")) == 1
    assert queue.update(
        "mission_ci_1",
        status="running",
        lifecycle_state="VALIDATING_INPUT",
        org_id="org_acme",
    )["status"] == "running"
    assert queue.cancel("mission_ci_1", org_id="org_acme")["cancelled"] is True
    assert queue.get("mission_ci_1", org_id="org_acme")["lifecycle_state"] == "CANCELLED"
