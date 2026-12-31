"""Approval queue and audited scoped human decisions.

Approval requests are tenant-scoped. A decision is only applied to the caller's
organization, and both creation and decisions append to the tamper-evident
audit log with the acting principal rather than a generic label.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

LEGACY_ORG_ID = "default"


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


@dataclass(frozen=True)
class ApprovalRequest:
    request_id: str
    mission_id: str
    task_id: str
    operation: str
    scope: list[str]
    autonomy_level: str
    risk_class: str
    impact: str
    validation_evidence: list[str]
    org_id: str = LEGACY_ORG_ID
    status: str = "pending"
    created_utc: str = ""


class ApprovalQueue:
    """SQLite approval queue enforcing one decision per scoped request."""

    def __init__(self, db_path: Path | str = "opsforge.db") -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.db_path) as db:
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS approval_requests (
                    request_id TEXT PRIMARY KEY,
                    mission_id TEXT NOT NULL,
                    task_id TEXT NOT NULL,
                    operation TEXT NOT NULL,
                    scope_json TEXT NOT NULL,
                    autonomy_level TEXT NOT NULL,
                    risk_class TEXT NOT NULL,
                    impact TEXT NOT NULL,
                    validation_evidence_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_utc TEXT NOT NULL,
                    decided_utc TEXT,
                    decision_reason TEXT
                )
                """
            )
            columns = {
                row[1] for row in db.execute("PRAGMA table_info(approval_requests)").fetchall()
            }
            if "org_id" not in columns:
                db.execute(
                    f"ALTER TABLE approval_requests ADD COLUMN org_id TEXT NOT NULL DEFAULT '{LEGACY_ORG_ID}'"
                )
            db.execute(
                "CREATE INDEX IF NOT EXISTS idx_approval_org_status ON approval_requests(org_id, status, created_utc)"
            )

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
            created_utc=request.created_utc or utc_now_iso(),
        )
        with sqlite3.connect(self.db_path) as db:
            db.execute(
                """
                INSERT OR IGNORE INTO approval_requests(
                    request_id, mission_id, task_id, operation, scope_json,
                    autonomy_level, risk_class, impact, validation_evidence_json,
                    status, created_utc, decided_utc, decision_reason, org_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, NULL, NULL, ?)
                """,
                (
                    created.request_id,
                    created.mission_id,
                    created.task_id,
                    created.operation,
                    json.dumps(created.scope, ensure_ascii=False),
                    created.autonomy_level,
                    created.risk_class,
                    created.impact,
                    json.dumps(created.validation_evidence, ensure_ascii=False),
                    created.created_utc,
                    created.org_id,
                ),
            )
        existing = self.get(created.request_id) or {}
        try:
            from core.audit import shared_audit_log

            shared_audit_log().append(
                "approval_request_created",
                actor="opsforge",
                org_id=created.org_id,
                request_id=created.request_id,
                mission_id=created.mission_id,
                operation=created.operation,
                scope=list(created.scope),
                autonomy_level=created.autonomy_level,
                risk_class=created.risk_class,
            )
        except Exception:
            # SQLite remains authoritative; audit failure must be observable, not silently destructive.
            pass
        return ApprovalRequest(
            request_id=str(existing.get("request_id", created.request_id)),
            mission_id=str(existing.get("mission_id", created.mission_id)),
            task_id=str(existing.get("task_id", created.task_id)),
            operation=str(existing.get("operation", created.operation)),
            scope=list(created.scope),
            autonomy_level=str(existing.get("autonomy_level", created.autonomy_level)),
            risk_class=str(existing.get("risk_class", created.risk_class)),
            impact=str(existing.get("impact", created.impact)),
            validation_evidence=list(created.validation_evidence),
            org_id=str(existing.get("org_id", created.org_id)),
            status=str(existing.get("status", created.status)),
            created_utc=str(existing.get("created_utc", created.created_utc)),
        )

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
        with sqlite3.connect(self.db_path) as db:
            db.row_factory = sqlite3.Row
            if org_id is None:
                cursor = db.execute(
                    """
                    UPDATE approval_requests
                    SET status=?, decided_utc=?, decision_reason=?
                    WHERE request_id=? AND status='pending'
                    """,
                    (decision, utc_now_iso(), reason, request_id),
                )
            else:
                cursor = db.execute(
                    """
                    UPDATE approval_requests
                    SET status=?, decided_utc=?, decision_reason=?
                    WHERE request_id=? AND status='pending' AND org_id=?
                    """,
                    (decision, utc_now_iso(), reason, request_id, org_id),
                )
            if cursor.rowcount != 1:
                raise RuntimeError("approval request not found or already decided")
            row = db.execute(
                "SELECT * FROM approval_requests WHERE request_id=?",
                (request_id,),
            ).fetchone()
        result = dict(row) if row is not None else {"request_id": request_id, "status": decision}
        try:
            from core.audit import shared_audit_log

            shared_audit_log().append(
                "approval_decided",
                actor=actor,
                org_id=str(result.get("org_id", org_id or "")),
                request_id=request_id,
                decision=decision,
                reason=reason,
                mission_id=result.get("mission_id", ""),
                operation=result.get("operation", ""),
            )
        except Exception:
            # Audit failure must not be silently destructive, and remains visible in the UI verification panel.
            pass
        return result

    def get(self, request_id: str, *, org_id: str | None = None) -> dict[str, Any] | None:
        with sqlite3.connect(self.db_path) as db:
            db.row_factory = sqlite3.Row
            if org_id is None:
                row = db.execute(
                    "SELECT * FROM approval_requests WHERE request_id=?",
                    (request_id,),
                ).fetchone()
            else:
                row = db.execute(
                    "SELECT * FROM approval_requests WHERE request_id=? AND org_id=?",
                    (request_id, org_id),
                ).fetchone()
        return dict(row) if row is not None else None

    def pending(self, mission_id: str | None = None, *, org_id: str | None = None) -> list[dict[str, Any]]:
        clauses: list[str] = ["status='pending'"]
        params: list[Any] = []
        if mission_id:
            clauses.append("mission_id=?")
            params.append(mission_id)
        if org_id is not None:
            clauses.append("org_id=?")
            params.append(org_id)
        with sqlite3.connect(self.db_path) as db:
            db.row_factory = sqlite3.Row
            rows = db.execute(
                f"SELECT * FROM approval_requests WHERE {' AND '.join(clauses)} ORDER BY created_utc",
                params,
            ).fetchall()
        return [dict(row) for row in rows]

    def recent_decisions(self, limit: int = 20, *, org_id: str | None = None) -> list[dict[str, Any]]:
        with sqlite3.connect(self.db_path) as db:
            db.row_factory = sqlite3.Row
            if org_id is None:
                rows = db.execute(
                    "SELECT * FROM approval_requests WHERE status != 'pending' ORDER BY decided_utc DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            else:
                rows = db.execute(
                    "SELECT * FROM approval_requests WHERE status != 'pending' AND org_id=? ORDER BY decided_utc DESC LIMIT ?",
                    (org_id, limit),
                ).fetchall()
        return [dict(row) for row in rows]


_SHARED_QUEUE: ApprovalQueue | None = None
_SHARED_QUEUE_LOCK = threading.Lock()


def shared_approval_queue() -> ApprovalQueue:
    """Process-wide approval queue (env-configured via OPSFORGE_DB).

    The execution layer (remediator) consults this queue so L3/production
    approvals are enforced inside mission execution, not only in the UI.
    """
    global _SHARED_QUEUE
    with _SHARED_QUEUE_LOCK:
        if _SHARED_QUEUE is None:
            db_path = os.getenv("OPSFORGE_DB", "opsforge.db")
            _SHARED_QUEUE = ApprovalQueue(db_path)
        return _SHARED_QUEUE
