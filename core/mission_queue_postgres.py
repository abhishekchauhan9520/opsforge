"""SQLAlchemy-backed tenant-scoped mission queue for PostgreSQL."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from sqlalchemy import inspect, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from core.database import engine as configured_engine
from core.mission_queue import LEGACY_ORG_ID, MissionScopeConflict
from core.models import Mission, Organization, Project


class PostgresMissionQueue:
    """PostgreSQL queue backed by the durable Mission table.

    Queue payload and execution state share the same mission row as durable
    events, findings, artifacts and tenant reports. The adapter keeps the
    public MissionQueue method contract so API and worker call sites remain
    backend-agnostic.
    """

    def __init__(self, engine_override: Any | None = None) -> None:
        self._engine = engine_override or configured_engine()
        if not inspect(self._engine).has_table(Mission.__tablename__):
            raise RuntimeError(
                "PostgreSQL mission schema is missing. Run 'alembic upgrade head' "
                "before starting the API or worker."
            )
        self._sessions = sessionmaker(
            bind=self._engine,
            autoflush=False,
            expire_on_commit=False,
            class_=Session,
        )

    @contextmanager
    def _session(self) -> Iterator[Session]:
        session = self._sessions()
        try:
            yield session
        finally:
            session.close()

    @staticmethod
    def _as_utc(value: Any) -> str:
        if value is None:
            return ""
        iso = getattr(value, "isoformat", None)
        return str(iso() if callable(iso) else value)

    @classmethod
    def _serialize(cls, mission: Mission) -> dict[str, Any]:
        return {
            "mission_id": mission.id,
            "org_id": mission.org_id,
            "status": mission.status,
            "payload": dict(mission.payload_json or {}),
            "lifecycle_state": mission.lifecycle_state,
            "created_utc": cls._as_utc(mission.created_at),
            "updated_utc": cls._as_utc(mission.updated_at),
            "error": str(mission.error or ""),
            "spend_inr": float(mission.spend_inr or 0.0),
            "worker_steps": int(mission.worker_steps or 0),
            "cancelled": bool(mission.cancelled),
            "done": bool(mission.done),
            "halt_reason": str(mission.halt_reason or ""),
        }

    def submit(
        self,
        mission_id: str,
        payload: dict[str, Any],
        org_id: str = LEGACY_ORG_ID,
    ) -> dict[str, Any]:
        """Insert a queued mission or return its original payload idempotently."""
        try:
            with self._sessions.begin() as session:
                existing = session.execute(
                    select(Mission)
                    .where(Mission.id == mission_id)
                    .with_for_update()
                ).scalar_one_or_none()
                if existing is not None:
                    if existing.org_id != org_id:
                        raise MissionScopeConflict("mission_id is already in use")
                    return self._serialize(existing)

                organization = session.get(Organization, org_id)
                if organization is None:
                    raise ValueError("organization does not exist")

                requested_project = str(payload.get("project_id", "") or "").strip()
                project_id: str | None = None
                if requested_project:
                    project = session.get(Project, requested_project)
                    if project is None or project.org_id != org_id:
                        raise ValueError("project does not exist in this organization")
                    project_id = requested_project

                user_goal = str(payload.get("user_goal", "") or "").strip()
                if not user_goal:
                    raise ValueError("mission user_goal is required")

                mission = Mission(
                    id=mission_id,
                    org_id=org_id,
                    project_id=project_id,
                    user_goal=user_goal,
                    language=str(payload.get("language", "English") or "English"),
                    cloud_target=str(payload.get("cloud_target", "AWS") or "AWS"),
                    raw_input=str(payload.get("raw_input", "") or ""),
                    max_inr=max(0.0, float(payload.get("max_inr", 5.0))),
                    autonomy_level=str(payload.get("autonomy_level", "L2") or "L2"),
                    lifecycle_state="CREATED",
                    status="queued",
                    payload_json=dict(payload),
                    error="",
                )
                session.add(mission)
                session.flush()
                return self._serialize(mission)
        except IntegrityError as exc:
            # A concurrent submit may win the primary-key race after both
            # callers observed that the mission ID was absent.
            with self._session() as session:
                existing = session.get(Mission, mission_id)
                if existing is not None:
                    if existing.org_id != org_id:
                        raise MissionScopeConflict("mission_id is already in use") from exc
                    return self._serialize(existing)
            raise

    def get(
        self,
        mission_id: str,
        org_id: str | None = None,
    ) -> dict[str, Any] | None:
        with self._session() as session:
            mission = session.get(Mission, mission_id)
            if mission is None or (org_id is not None and mission.org_id != org_id):
                return None
            return self._serialize(mission)

    def list(
        self,
        limit: int = 100,
        org_id: str | None = None,
    ) -> list[dict[str, Any]]:
        query = select(Mission).order_by(Mission.created_at.desc()).limit(
            max(1, min(int(limit), 10000))
        )
        if org_id is not None:
            query = query.where(Mission.org_id == org_id)
        with self._session() as session:
            rows = session.execute(query).scalars().all()
            return [self._serialize(row) for row in rows]

    def update(
        self,
        mission_id: str,
        *,
        status: str | None = None,
        lifecycle_state: str | None = None,
        error: str | None = None,
        org_id: str | None = None,
        spend_inr: float | None = None,
        worker_steps: int | None = None,
        cancelled: bool | None = None,
        done: bool | None = None,
        halt_reason: str | None = None,
    ) -> dict[str, Any] | None:
        """Update queue/execution fields without allowing cross-tenant writes."""
        with self._sessions.begin() as session:
            query = select(Mission).where(Mission.id == mission_id).with_for_update()
            if org_id is not None:
                query = query.where(Mission.org_id == org_id)
            mission = session.execute(query).scalar_one_or_none()
            if mission is None:
                return None
            if status is not None:
                mission.status = status
            if lifecycle_state is not None:
                mission.lifecycle_state = lifecycle_state
            if error is not None:
                mission.error = error
            if spend_inr is not None:
                mission.spend_inr = max(0.0, float(spend_inr))
            if worker_steps is not None:
                mission.worker_steps = max(0, int(worker_steps))
            if cancelled is not None:
                mission.cancelled = bool(cancelled)
            if done is not None:
                mission.done = bool(done)
            if halt_reason is not None:
                mission.halt_reason = halt_reason
            session.flush()
            return self._serialize(mission)

    def cancel(
        self,
        mission_id: str,
        org_id: str | None = None,
    ) -> dict[str, Any] | None:
        return self.update(
            mission_id,
            status="cancelled",
            lifecycle_state="CANCELLED",
            cancelled=True,
            done=True,
            halt_reason="cancelled via API",
            org_id=org_id,
        )
