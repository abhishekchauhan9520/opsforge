"""PostgreSQL-backed per-organization tamper-evident audit log."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import inspect, select, text
from sqlalchemy.orm import Session, sessionmaker

from core.database import engine as configured_engine
from core.models import AuditEventModel


def _canonical(payload: dict[str, Any]) -> bytes:
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def _timestamp_iso(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    else:
        value = value.astimezone(UTC)
    return value.isoformat()


def _advisory_key(org_id: str) -> int:
    """Stable signed 64-bit lock key derived from the organization identifier."""
    raw = int.from_bytes(hashlib.sha256(org_id.encode("utf-8")).digest()[:8], "big")
    return raw if raw < 2**63 else raw - 2**64


class PostgresAuditLog:
    """Append-only hash chain serialized independently for each organization."""

    def __init__(self, engine_override: Any | None = None) -> None:
        self._engine = engine_override or configured_engine()
        if not inspect(self._engine).has_table(AuditEventModel.__tablename__):
            raise RuntimeError(
                "PostgreSQL audit schema is missing. Run 'alembic upgrade head' "
                "before starting the API."
            )
        self._sessions = sessionmaker(
            bind=self._engine,
            autoflush=False,
            expire_on_commit=False,
            class_=Session,
        )

    @staticmethod
    def _payload(row: AuditEventModel) -> dict[str, Any]:
        details = dict(row.details or {})
        details.setdefault("org_id", row.org_id)
        return {
            "schema": "opsforge.audit.v1",
            "sequence": int(row.sequence),
            "timestamp": _timestamp_iso(row.timestamp),
            "event": str(row.event),
            "actor": str(row.actor),
            "details": details,
            "previous_hash": str(row.previous_hash),
        }

    @classmethod
    def _record(cls, row: AuditEventModel) -> dict[str, Any]:
        return {
            **cls._payload(row),
            "record_hash": str(row.record_hash),
        }

    def append(
        self,
        event: str,
        actor: str = "operator",
        **details: Any,
    ) -> dict[str, Any]:
        """Append one event, locking the tenant's hash chain in the transaction."""
        org_id = str(details.get("org_id", "") or "").strip()
        if not org_id:
            raise ValueError("PostgreSQL audit events require an organization id")

        now = datetime.now(UTC)
        with self._sessions.begin() as session:
            if self._engine.dialect.name == "postgresql":
                session.execute(
                    text("SELECT pg_advisory_xact_lock(:lock_key)"),
                    {"lock_key": _advisory_key(org_id)},
                )

            previous = session.execute(
                select(AuditEventModel)
                .where(AuditEventModel.org_id == org_id)
                .order_by(AuditEventModel.sequence.desc())
                .limit(1)
                .with_for_update()
            ).scalar_one_or_none()
            previous_hash = str(previous.record_hash) if previous is not None else "0" * 64
            sequence = int(previous.sequence) + 1 if previous is not None else 1

            record: dict[str, Any] = {
                "schema": "opsforge.audit.v1",
                "sequence": sequence,
                "timestamp": now.isoformat(),
                "event": str(event),
                "actor": str(actor),
                "details": details,
                "previous_hash": previous_hash,
            }
            record_hash = hashlib.sha256(_canonical(record)).hexdigest()
            session.add(
                AuditEventModel(
                    event=str(event),
                    actor=str(actor),
                    org_id=org_id,
                    request_id=(
                        str(details["request_id"])
                        if details.get("request_id") is not None
                        else None
                    ),
                    details=details,
                    previous_hash=previous_hash,
                    record_hash=record_hash,
                    sequence=sequence,
                    timestamp=now,
                )
            )
        return {**record, "record_hash": record_hash}

    def verify(self, org_id: str | None = None) -> dict[str, Any]:
        """Verify one tenant chain, or all tenant chains when no scope is given."""
        query = select(AuditEventModel).order_by(
            AuditEventModel.org_id,
            AuditEventModel.sequence,
        )
        if org_id is not None:
            query = query.where(AuditEventModel.org_id == org_id)

        with self._sessions() as session:
            rows = session.execute(query).scalars().all()

        records = 0
        current_org = ""
        previous_hash = "0" * 64
        expected_sequence = 1
        for row in rows:
            if row.org_id != current_org:
                current_org = row.org_id
                previous_hash = "0" * 64
                expected_sequence = 1

            records += 1
            if int(row.sequence) != expected_sequence:
                return {
                    "valid": False,
                    "records": records - 1,
                    "first_bad_line": int(row.sequence),
                    "reason": "sequence mismatch",
                }

            if row.previous_hash != previous_hash:
                return {
                    "valid": False,
                    "records": records - 1,
                    "first_bad_line": int(row.sequence),
                    "reason": "broken previous_hash",
                }

            expected_hash = hashlib.sha256(_canonical(self._payload(row))).hexdigest()
            if row.record_hash != expected_hash:
                return {
                    "valid": False,
                    "records": records - 1,
                    "first_bad_line": int(row.sequence),
                    "reason": "record hash mismatch",
                }

            previous_hash = str(row.record_hash)
            expected_sequence += 1

        return {
            "valid": True,
            "records": records,
            "first_bad_line": None,
            "reason": None,
        }

    def records(
        self,
        limit: int = 100,
        *,
        org_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return newest audit entries first, optionally scoped to one tenant."""
        query = select(AuditEventModel).order_by(
            AuditEventModel.timestamp.desc(),
            AuditEventModel.sequence.desc(),
        ).limit(max(1, min(int(limit), 10000)))
        if org_id is not None:
            query = query.where(AuditEventModel.org_id == org_id)

        with self._sessions() as session:
            rows = session.execute(query).scalars().all()
            return [self._record(row) for row in rows]
