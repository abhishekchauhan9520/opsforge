"""Durable mission event store tests (tenant-scoped, append-only)."""

from __future__ import annotations

import pytest
from sqlalchemy.orm import Session

from core.database import Base, dispose, engine
from core.mission_events import (
    MissionNotFoundError,
    append_event,
    latest_sequence,
    list_events,
    mission_exists,
)
from core.models import Mission, Organization, User


@pytest.fixture
def db_session(tmp_path, monkeypatch):
    """Fresh SQLite database per test, with alembic-style tables created."""
    db_path = tmp_path / "opsforge.db"
    monkeypatch.setenv("OPSFORGE_DB", str(db_path))
    monkeypatch.setenv("OPSFORGE_DB_BACKEND", "sqlite")
    dispose()
    Base.metadata.create_all(engine())
    yield Session(engine())
    Session(engine()).close()
    dispose()


def _seed_org_and_mission(session: Session, org_slug: str = "acme") -> tuple[str, str]:
    org = Organization(id="org_acme", slug=org_slug, name="Acme")
    user = User(id="usr_alice", email="alice@acme.test", display_name="Alice", password_hash="x")
    session.add(org)
    session.add(user)
    session.flush()
    mission = Mission(
        id="mission_alpha",
        org_id=org.id,
        user_goal="Audit the payments service",
        lifecycle_state="RUNNING",
        status="running",
    )
    session.add(mission)
    session.commit()
    return org.id, mission.id


def test_append_event_increments_sequence_per_mission(db_session) -> None:
    org_id, mission_id = _seed_org_and_mission(db_session)

    e1 = append_event(
        mission_id=mission_id,
        org_id=org_id,
        event_type="trace_step",
        payload={"agent": "auditor", "action": "scan"},
        actor="alice@acme.test",
    )
    e2 = append_event(
        mission_id=mission_id,
        org_id=org_id,
        event_type="gate_verdict",
        payload={"verdict": "BLOCK"},
        actor="alice@acme.test",
        correlation_id="corr-1",
    )

    assert e1.sequence == 1
    assert e2.sequence == 2
    assert e1.event_type == "trace_step"
    assert e2.correlation_id == "corr-1"
    assert latest_sequence(mission_id, org_id) == 2


def test_list_events_returns_oldest_first(db_session) -> None:
    org_id, mission_id = _seed_org_and_mission(db_session)
    for i in range(1, 6):
        append_event(
            mission_id=mission_id,
            org_id=org_id,
            event_type="trace_step",
            payload={"step": i},
        )

    events = list_events(mission_id, org_id)
    assert [e.sequence for e in events] == [1, 2, 3, 4, 5]
    assert all(e.payload["step"] == e.sequence for e in events)


def test_after_sequence_resumes_without_duplicates(db_session) -> None:
    org_id, mission_id = _seed_org_and_mission(db_session)
    for i in range(1, 6):
        append_event(
            mission_id=mission_id,
            org_id=org_id,
            event_type="trace_step",
            payload={"step": i},
        )

    resume = list_events(mission_id, org_id, after_sequence=3)
    assert [e.sequence for e in resume] == [4, 5]


def test_tenant_isolation_blocks_other_org(db_session) -> None:
    org_a_id, mission_a_id = _seed_org_and_mission(db_session, org_slug="alpha")

    # Seed a second org and mission in the same session/database.
    org_b = Organization(id="org_beta", slug="beta", name="Beta")
    user_b = User(id="usr_bob", email="bob@beta.test", display_name="Bob", password_hash="x")
    db_session.add(org_b)
    db_session.add(user_b)
    db_session.flush()
    mission_b = Mission(
        id="mission_bravo",
        org_id=org_b.id,
        user_goal="Beta mission",
        lifecycle_state="RUNNING",
        status="running",
    )
    db_session.add(mission_b)
    db_session.commit()

    append_event(
        mission_id=mission_a_id,
        org_id=org_a_id,
        event_type="trace_step",
        payload={"org": "alpha"},
    )
    append_event(
        mission_id=mission_b.id,
        org_id=org_b.id,
        event_type="trace_step",
        payload={"org": "beta"},
    )

    alpha_events = list_events(mission_a_id, org_a_id)
    assert len(alpha_events) == 1
    assert alpha_events[0].payload["org"] == "alpha"

    # Org B cannot see Org A's mission or events.
    assert mission_exists(mission_b.id, org_b.id) is True
    assert mission_exists(mission_a_id, org_b.id) is False
    assert latest_sequence(mission_a_id, org_b.id) == 0


def test_mission_not_found_raises(db_session) -> None:
    with pytest.raises(MissionNotFoundError):
        append_event(
            mission_id="does_not_exist",
            org_id="does_not_exist",
            event_type="trace_step",
            payload={},
        )

    assert latest_sequence("does_not_exist", "does_not_exist") == 0
    assert mission_exists("does_not_exist", "does_not_exist") is False
