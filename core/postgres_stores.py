"""PostgreSQL project registry and asynchronous mission queue adapters."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import func, inspect, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from core.database import engine as configured_engine
from core.models import (
    GitHubWebhookDelivery,
    Mission,
    MissionJobRecord,
    Organization,
    Project,
)


def _iso(value: datetime | None) -> str:
    return value.isoformat() if value is not None else ""


def _job_dict(row: MissionJobRecord) -> dict[str, Any]:
    return {
        "mission_id": row.mission_id,
        "org_id": row.org_id,
        "status": row.status,
        "payload": dict(row.payload or {}),
        "lifecycle_state": row.lifecycle_state,
        "created_utc": _iso(row.created_utc),
        "updated_utc": _iso(row.updated_utc),
        "error": row.error or "",
    }


class PostgresMissionQueue:
    """SQLAlchemy-backed implementation of the MissionQueue interface."""

    def __init__(self, engine_override: Any | None = None) -> None:
        self._engine = engine_override or configured_engine()
        if not inspect(self._engine).has_table("mission_jobs"):
            raise RuntimeError("PostgreSQL mission queue schema is missing; run 'alembic upgrade head'")
        self._sessions = sessionmaker(
            bind=self._engine, autoflush=False, expire_on_commit=False, class_=Session
        )

    def submit(
        self,
        mission_id: str,
        payload: dict[str, Any],
        org_id: str = "default",
    ) -> dict[str, Any]:
        from core.mission_queue import MissionScopeConflict, utc_now_iso

        now = datetime.now().astimezone()
        try:
            with self._sessions.begin() as session:
                existing = session.get(MissionJobRecord, mission_id)
                if existing is not None:
                    if existing.org_id != org_id:
                        raise MissionScopeConflict("mission_id is already in use")
                    return _job_dict(existing)
                if session.get(Organization, org_id) is None:
                    raise ValueError("organization does not exist")
                row = MissionJobRecord(
                    mission_id=mission_id,
                    org_id=org_id,
                    status="queued",
                    payload=dict(payload),
                    lifecycle_state="CREATED",
                    created_utc=now,
                    updated_utc=now,
                    error="",
                )
                session.add(row)
                session.flush()
                result = _job_dict(row)
        except IntegrityError:
            # Concurrent submitters with the same mission ID are idempotent;
            # an insert conflict is resolved by reading the winning row.
            with self._sessions() as session:
                existing = session.get(MissionJobRecord, mission_id)
                if existing is None:
                    raise
                if existing.org_id != org_id:
                    raise MissionScopeConflict("mission_id is already in use")
                result = _job_dict(existing)
        return result

    def get(self, mission_id: str, org_id: str | None = None) -> dict[str, Any] | None:
        statement = select(MissionJobRecord).where(MissionJobRecord.mission_id == mission_id)
        if org_id is not None:
            statement = statement.where(MissionJobRecord.org_id == org_id)
        with self._sessions() as session:
            row = session.execute(statement).scalar_one_or_none()
            return _job_dict(row) if row is not None else None

    def list(self, limit: int = 100, org_id: str | None = None) -> list[dict[str, Any]]:
        statement = select(MissionJobRecord).order_by(MissionJobRecord.created_utc.desc()).limit(
            max(1, int(limit))
        )
        if org_id is not None:
            statement = statement.where(MissionJobRecord.org_id == org_id)
        with self._sessions() as session:
            rows = session.execute(statement).scalars().all()
            return [_job_dict(row) for row in rows]

    def update(
        self,
        mission_id: str,
        *,
        status: str | None = None,
        lifecycle_state: str | None = None,
        error: str | None = None,
        org_id: str | None = None,
    ) -> dict[str, Any] | None:
        with self._sessions.begin() as session:
            statement = select(MissionJobRecord).where(MissionJobRecord.mission_id == mission_id)
            if org_id is not None:
                statement = statement.where(MissionJobRecord.org_id == org_id)
            row = session.execute(statement).scalar_one_or_none()
            if row is None:
                return None
            if status is not None:
                row.status = status
            if lifecycle_state is not None:
                row.lifecycle_state = lifecycle_state
            if error is not None:
                row.error = error
            row.updated_utc = datetime.now().astimezone()
            session.flush()
            result = _job_dict(row)
        return result

    def cancel(self, mission_id: str, org_id: str | None = None) -> dict[str, Any] | None:
        return self.update(
            mission_id,
            status="cancelled",
            lifecycle_state="CANCELLED",
            org_id=org_id,
        )


class PostgresProjectStore:
    """PostgreSQL-backed project registry and GitHub delivery ledger."""

    def __init__(self, engine_override: Any | None = None) -> None:
        self._engine = engine_override or configured_engine()
        required = {"organizations", "projects", "missions", "github_webhook_deliveries"}
        missing = sorted(name for name in required if not inspect(self._engine).has_table(name))
        if missing:
            raise RuntimeError(
                "PostgreSQL project registry schema is missing; run 'alembic upgrade head'. "
                f"Missing tables: {', '.join(missing)}"
            )
        self._sessions = sessionmaker(
            bind=self._engine, autoflush=False, expire_on_commit=False, class_=Session
        )

    @staticmethod
    def _normalize_repository(repository: str | None) -> str | None:
        from core.sqlite_memory import SQLiteMemory

        return SQLiteMemory.normalize_github_repository(repository)

    @staticmethod
    def _project_payload(row: Project) -> dict[str, Any]:
        scope = dict(row.repository_scope or {})
        metadata: dict[str, Any] = {
            "repository_scope": scope.get("scope", scope),
        }
        if row.github_repository:
            metadata["github_repository"] = row.github_repository
        return {
            "project_id": row.id,
            "org_id": row.org_id,
            "name": row.name,
            "metadata": metadata,
            "created_utc": _iso(row.created_at),
        }

    def upsert_project(
        self,
        project_id: str,
        name: str,
        metadata: dict[str, Any] | None = None,
        *,
        org_id: str = "default",
    ) -> None:
        from core.mission_queue import utc_now_iso

        if not project_id or len(project_id) > 64:
            raise ValueError("project_id must contain between 1 and 64 characters")
        clean_metadata = dict(metadata or {})
        github_repository = self._normalize_repository(
            str(clean_metadata.get("github_repository", "") or "")
        )
        if github_repository:
            clean_metadata["github_repository"] = github_repository
        else:
            clean_metadata.pop("github_repository", None)

        scope_value = clean_metadata.get("repository_scope", ".")
        repository_scope = (
            dict(scope_value)
            if isinstance(scope_value, dict)
            else {"scope": str(scope_value)}
        )
        now = datetime.now().astimezone()
        try:
            with self._sessions.begin() as session:
                if session.get(Organization, org_id) is None:
                    raise ValueError("organization does not exist")
                row = session.get(Project, project_id)
                if row is None:
                    row = Project(
                        id=project_id,
                        org_id=org_id,
                        name=name,
                        repository_scope=repository_scope,
                        github_repository=github_repository,
                        created_at=now,
                        updated_at=now,
                    )
                    session.add(row)
                else:
                    if row.org_id != org_id:
                        raise ValueError("project_id is already in use")
                    row.name = name
                    row.repository_scope = repository_scope
                    # Preserve an established connection when an unrelated
                    # settings update omits the GitHub repository field.
                    if github_repository:
                        row.github_repository = github_repository
                    row.updated_at = now
                session.flush()
        except IntegrityError as exc:
            raise ValueError(
                "GitHub repository is already connected to another OpsForge project"
            ) from exc

    def list_projects(self, *, org_id: str | None = None) -> list[dict[str, Any]]:
        statement = select(Project).order_by(Project.created_at.desc())
        if org_id is not None:
            statement = statement.where(Project.org_id == org_id)
        with self._sessions() as session:
            rows = session.execute(statement).scalars().all()
            return [self._project_payload(row) for row in rows]

    def find_project_by_github_repository(self, repository: str) -> dict[str, Any] | None:
        normalized = self._normalize_repository(repository)
        if normalized is None:
            return None
        with self._sessions() as session:
            row = session.execute(
                select(Project).where(Project.github_repository == normalized)
            ).scalar_one_or_none()
            return self._project_payload(row) if row is not None else None

    def delete_project(self, project_id: str, *, org_id: str | None = None) -> bool:
        with self._sessions.begin() as session:
            statement = select(Project).where(Project.id == project_id)
            if org_id is not None:
                statement = statement.where(Project.org_id == org_id)
            project = session.execute(statement).scalar_one_or_none()
            if project is None:
                return False

            mission_count = int(
                session.scalar(
                    select(func.count()).select_from(Mission).where(
                        Mission.project_id == project_id,
                        Mission.org_id == project.org_id,
                    )
                ) or 0
            )
            delivery_count = int(
                session.scalar(
                    select(func.count()).select_from(GitHubWebhookDelivery).where(
                        GitHubWebhookDelivery.project_id == project_id,
                        GitHubWebhookDelivery.org_id == project.org_id,
                    )
                ) or 0
            )
            if mission_count or delivery_count:
                return False
            session.delete(project)
            return True

    def register_github_delivery(
        self,
        *,
        delivery_id: str,
        repository: str,
        org_id: str,
        project_id: str,
        mission_id: str,
        event_fingerprint: str = "",
    ) -> tuple[bool, dict[str, Any]]:
        from core.github_actions import validate_github_delivery_id

        delivery = validate_github_delivery_id(delivery_id)
        normalized = self._normalize_repository(repository)
        if normalized is None:
            raise ValueError("GitHub repository is missing or invalid")

        def as_dict(row: GitHubWebhookDelivery) -> dict[str, Any]:
            return {
                "delivery_id": row.delivery_id,
                "repository": row.repository,
                "org_id": row.org_id,
                "project_id": row.project_id,
                "mission_id": row.mission_id,
                "event_fingerprint": row.event_fingerprint,
                "status": row.status,
                "created_utc": _iso(row.created_utc),
            }

        try:
            with self._sessions.begin() as session:
                project = session.get(Project, project_id)
                if project is None or project.org_id != org_id:
                    raise ValueError("GitHub repository project is not registered for this organization")
                existing = session.get(GitHubWebhookDelivery, delivery)
                if existing is not None:
                    expected = (normalized, org_id, project_id, mission_id, event_fingerprint)
                    actual = (
                        existing.repository,
                        existing.org_id,
                        existing.project_id,
                        existing.mission_id,
                        existing.event_fingerprint,
                    )
                    if actual != expected:
                        raise ValueError(
                            "GitHub delivery identifier was reused with different event data"
                        )
                    return False, as_dict(existing)
                row = GitHubWebhookDelivery(
                    delivery_id=delivery,
                    repository=normalized,
                    org_id=org_id,
                    project_id=project_id,
                    mission_id=mission_id,
                    event_fingerprint=event_fingerprint,
                    status="queued",
                    created_utc=datetime.now().astimezone(),
                )
                session.add(row)
                session.flush()
                result = as_dict(row)
            return True, result
        except IntegrityError:
            # Re-read a concurrently inserted delivery after the losing
            # transaction rolls back, then apply the same fingerprint check.
            with self._sessions() as session:
                existing = session.get(GitHubWebhookDelivery, delivery)
                if existing is None:
                    raise
                expected = (normalized, org_id, project_id, mission_id, event_fingerprint)
                actual = (
                    existing.repository,
                    existing.org_id,
                    existing.project_id,
                    existing.mission_id,
                    existing.event_fingerprint,
                )
                if actual != expected:
                    raise ValueError(
                        "GitHub delivery identifier was reused with different event data"
                    )
                return False, as_dict(existing)
