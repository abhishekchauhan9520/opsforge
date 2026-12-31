"""SQLAlchemy-backed tenant-scoped approval queue for PostgreSQL."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import inspect, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from core.approvals import ApprovalRequest, LEGACY_ORG_ID
from core.database import engine as configured_engine
from core.models import ApprovalModel, Mission


def _iso(value: datetime | None) -> str:
    if value is None:
        return ""
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.isoformat()


class PostgresApprovalQueue:
    """Approval requests share the durable PostgreSQL mission and tenant schema."""

    def __init__(self, engine_override: Any | None = None) -> None:
        self._engine = engine_override or configured_engine()
        if not inspect(self._engine).has_table(ApprovalModel.__tablename__):
            raise RuntimeError(
                "PostgreSQL approval schema is missing. Run 'alembic upgrade head' "
                "before starting the API or worker."
            )
        self._sessions = sessionmaker(
            bind=self._engine,
            autoflush=False,
            expire_on_commit=False,
            class_=Session,
        )

    @staticmethod
    def _serialize(row: ApprovalModel) -> dict[str, Any]:
        return {
            "request_id": row.request_id,
            "mission_id": row.mission_id,
            "task_id": row.task_id,
            "operation": row.operation,
            "scope_json": json.dumps(list(row.scope or []), ensure_ascii=False),
            "autonomy_level": row.autonomy_level,
            "risk_class": row.risk_class,
            "impact": row.impact,
            "validation_evidence_json": json.dumps(
                list(row.validation_evidence or []),
                ensure_ascii=False,
            ),
            "status": row.status,
            "created_utc": _iso(row.created_utc),
            "decided_utc": _iso(row.decided_utc) or None,
            "decision_reason": row.decision_reason or "",
            "org_id": row.org_id,
            "actor": row.actor or "",
        }

    @classmethod
    def _to_request(cls, row: ApprovalModel) -> ApprovalRequest:
        return ApprovalRequest(
            request_id=row.request_id,
            mission_id=row.mission_id,
            task_id=row.task_id,
            operation=row.operation,
            scope=list(row.scope or []),
            autonomy_level=row.autonomy_level,
            risk_class=row.risk_class,
            impact=row.impact,
            validation_evidence=list(row.validation_evidence or []),
            org_id=row.org_id,
            status=row.status,
            created_utc=_iso(row.created_utc),
        )

    @staticmethod
    def _append_audit(event: str, actor: str, **details: Any) -> None:
        try:
            from core.audit import shared_audit_log

            shared_audit_log().append(event, actor=actor, **details)
        except Exception:
            # Approval state is committed independently; the audit endpoint
            # surfaces any hash-chain or storage failures for operator review.
            pass

    def create(self, request: ApprovalRequest) -> ApprovalRequest:
        created = ApprovalRequest(
            request_id=request.request_id,
            mission_id=request.mission_id,
            task_id=request.task_id,
            operation=request.operation,
            scope=list(request.scope),
            autonomy_level=request.autonomy_level,
            risk_class=request.risk_class,
            impact=request.impact,
            validation_evidence=list(request.validation_evidence),
            org_id=request.org_id or LEGACY_ORG_ID,
            status="pending",
            created_utc=request.created_utc or datetime.now(UTC).isoformat(),
        )
        try:
            with self._sessions.begin() as session:
                existing = session.execute(
                    select(ApprovalModel)
                    .where(ApprovalModel.request_id == created.request_id)
                    .with_for_update()
                ).scalar_one_or_none()
                if existing is not None:
                    if existing.org_id != created.org_id:
                        raise ValueError("approval request id belongs to another organization")
                    return self._to_request(existing)

                mission = session.get(Mission, created.mission_id)
                if mission is None or mission.org_id != created.org_id:
                    raise ValueError("approval mission does not exist in this organization")

                row = ApprovalModel(
                    request_id=created.request_id,
                    mission_id=created.mission_id,
                    org_id=created.org_id,
                    task_id=created.task_id,
                    operation=created.operation,
                    scope=created.scope,
                    autonomy_level=created.autonomy_level,
                    risk_class=created.risk_class,
                    impact=created.impact,
                    validation_evidence=created.validation_evidence,
                    status="pending",
                    created_utc=datetime.fromisoformat(created.created_utc),
                    decision_reason="",
                )
                session.add(row)
                session.flush()
                result = self._to_request(row)
        except IntegrityError as exc:
            with self._sessions() as session:
                existing = session.execute(
                    select(ApprovalModel).where(
                        ApprovalModel.request_id == created.request_id
                    )
                ).scalar_one_or_none()
                if existing is None:
                    raise
                if existing.org_id != created.org_id:
                    raise ValueError(
                        "approval request id belongs to another organization"
                    ) from exc
                result = self._to_request(existing)

        self._append_audit(
            "approval_request_created",
            "opsforge",
            org_id=created.org_id,
            request_id=created.request_id,
            mission_id=created.mission_id,
            operation=created.operation,
            scope=list(created.scope),
            autonomy_level=created.autonomy_level,
            risk_class=created.risk_class,
        )
        return result

    def decide(
        self,
        request_id: str,
        decision: str,
        reason: str = "",
        *,
        actor: str = "operator",
        org_id: str | None = None,
    ) -> dict[str, Any]:
        if decision not in {"approved", "rejected", "cancelled"}:
            raise ValueError("decision must be approved, rejected, or cancelled")

        with self._sessions.begin() as session:
            query = (
                select(ApprovalModel)
                .where(ApprovalModel.request_id == request_id)
                .with_for_update()
            )
            if org_id is not None:
                query = query.where(ApprovalModel.org_id == org_id)
            row = session.execute(query).scalar_one_or_none()
            if row is None or row.status != "pending":
                raise RuntimeError("approval request not found or already decided")
            row.status = decision
            row.decided_utc = datetime.now(UTC)
            row.decision_reason = reason
            row.actor = actor
            session.flush()
            result = self._serialize(row)

        self._append_audit(
            "approval_decided",
            actor,
            org_id=result["org_id"],
            request_id=request_id,
            decision=decision,
            reason=reason,
            mission_id=result["mission_id"],
            operation=result["operation"],
        )
        return result

    def get(
        self,
        request_id: str,
        *,
        org_id: str | None = None,
    ) -> dict[str, Any] | None:
        query = select(ApprovalModel).where(ApprovalModel.request_id == request_id)
        if org_id is not None:
            query = query.where(ApprovalModel.org_id == org_id)
        with self._sessions() as session:
            row = session.execute(query).scalar_one_or_none()
            return self._serialize(row) if row is not None else None

    def pending(
        self,
        mission_id: str | None = None,
        *,
        org_id: str | None = None,
    ) -> list[dict[str, Any]]:
        query = (
            select(ApprovalModel)
            .where(ApprovalModel.status == "pending")
            .order_by(ApprovalModel.created_utc)
        )
        if mission_id:
            query = query.where(ApprovalModel.mission_id == mission_id)
        if org_id is not None:
            query = query.where(ApprovalModel.org_id == org_id)
        with self._sessions() as session:
            return [
                self._serialize(row)
                for row in session.execute(query).scalars().all()
            ]

    def recent_decisions(
        self,
        limit: int = 20,
        *,
        org_id: str | None = None,
    ) -> list[dict[str, Any]]:
        query = (
            select(ApprovalModel)
            .where(ApprovalModel.status != "pending")
            .order_by(ApprovalModel.decided_utc.desc())
            .limit(max(1, min(int(limit), 1000)))
        )
        if org_id is not None:
            query = query.where(ApprovalModel.org_id == org_id)
        with self._sessions() as session:
            return [
                self._serialize(row)
                for row in session.execute(query).scalars().all()
            ]
