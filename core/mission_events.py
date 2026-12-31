"""Durable, tenant-scoped mission event store.

Mission events are append-only and never updated or deleted. Each mission has
its own monotonic sequence starting at 1, enabling reliable replay and
streaming reconnection without duplicated events.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import NoSuchTableError, OperationalError
from sqlalchemy.orm import Session

from core.database import session_factory
from core.models import Mission, MissionEvent


class MissionNotFoundError(RuntimeError):
    """The mission does not exist or is not visible to the caller's tenant."""


@contextmanager
def _session() -> Iterator[Session]:
    session = session_factory()()
    try:
        yield session
    finally:
        session.close()


def _require_mission_visible(session: Session, mission_id: str, org_id: str) -> Mission:
    mission = session.get(Mission, mission_id)
    if mission is None or mission.org_id != org_id:
        raise MissionNotFoundError(mission_id)
    return mission


def append_event(
    *,
    mission_id: str,
    org_id: str,
    event_type: str,
    payload: dict[str, Any],
    actor: str | None = None,
    correlation_id: str | None = None,
) -> MissionEvent:
    """Append one event to a mission's event stream.

    Returns the persisted :class:`MissionEvent`. Raises ``MissionNotFoundError``
    if the mission is not visible to the tenant.
    """
    with _session() as session:
        _require_mission_visible(session, mission_id, org_id)
        row = session.execute(
            select(MissionEvent.sequence)
            .where(MissionEvent.mission_id == mission_id)
            .order_by(MissionEvent.sequence.desc())
            .limit(1)
        ).scalar_one_or_none()
        next_sequence = (int(row) + 1) if row is not None else 1
        event = MissionEvent(
            mission_id=mission_id,
            org_id=org_id,
            event_type=event_type,
            sequence=next_sequence,
            payload=payload,
            actor=actor,
            correlation_id=correlation_id,
        )
        session.add(event)
        session.commit()
        session.refresh(event)
        return event


def get_event_count(mission_id: str, org_id: str) -> int:
    """Return the number of events stored for a mission (tenant-scoped)."""
    with _session() as session:
        _require_mission_visible(session, mission_id, org_id)
        return session.query(MissionEvent).filter(
            MissionEvent.mission_id == mission_id
        ).count()


def list_events(
    mission_id: str,
    org_id: str,
    *,
    after_sequence: int = 0,
    limit: int = 1000,
) -> list[MissionEvent]:
    """Return events for a mission, oldest first.

    ``after_sequence`` resumes streaming from the next sequence number, which
    makes reconnection duplicate-free: a client that last saw sequence N passes
    ``after_sequence=N`` and receives only events N+1 onward.
    """
    with _session() as session:
        _require_mission_visible(session, mission_id, org_id)
        query = (
            select(MissionEvent)
            .where(MissionEvent.mission_id == mission_id)
            .where(MissionEvent.sequence > after_sequence)
            .order_by(MissionEvent.sequence.asc())
            .limit(max(1, min(limit, 5000)))
        )
        return list(session.execute(query).scalars())


def latest_sequence(mission_id: str, org_id: str) -> int:
    """Return the highest stored sequence for a mission, or 0 if none.

    Unlike the mutating/streaming methods, this is a read-only probe and does
    not raise when the mission is absent; callers treat 0 as "no events yet".
    """
    with _session() as session:
        mission = session.get(Mission, mission_id)
        if mission is None or mission.org_id != org_id:
            return 0
        row = session.execute(
            select(MissionEvent.sequence)
            .where(MissionEvent.mission_id == mission_id)
            .order_by(MissionEvent.sequence.desc())
            .limit(1)
        ).scalar_one_or_none()
        return int(row or 0)


def mission_exists(mission_id: str, org_id: str) -> bool:
    try:
        with _session() as session:
            mission = session.get(Mission, mission_id)
            return mission is not None and mission.org_id == org_id
    except (OperationalError, NoSuchTableError):
        # The durable tables have not been migrated into this database yet.
        # Treat as absent so callers fall back to legacy storage.
        return False


def create_mission_record(
    *,
    mission_id: str,
    org_id: str,
    user_goal: str,
    lifecycle_state: str = "CREATED",
    status: str = "queued",
    project_id: str | None = None,
    language: str = "English",
    cloud_target: str = "AWS",
    max_inr: float = 5.0,
    autonomy_level: str = "L2",
) -> Mission | None:
    """Best-effort insert of a durable mission row.

    Returns None if the durable tables are not yet available (e.g. alembic
    migrations have not been run), so callers can fall back to legacy storage.
    """
    try:
        with _session() as session:
            existing = session.get(Mission, mission_id)
            if existing is not None:
                return existing
            mission = Mission(
                id=mission_id,
                org_id=org_id,
                project_id=project_id,
                user_goal=user_goal,
                language=language,
                cloud_target=cloud_target,
                lifecycle_state=lifecycle_state,
                status=status,
                max_inr=max_inr,
                autonomy_level=autonomy_level,
            )
            session.add(mission)
            session.commit()
            session.refresh(mission)
            return mission
    except (OperationalError, NoSuchTableError):
        return None
