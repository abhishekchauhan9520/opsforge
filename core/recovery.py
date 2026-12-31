"""Mission rollback and recovery audit primitives."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


class RecoveryManager:
    """Record rollback points and safe partial-mutation recovery decisions."""

    def __init__(self, db_path: Path | str = "opsforge.db") -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.db_path) as db:
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS recovery_records (
                    recovery_id TEXT PRIMARY KEY,
                    mission_id TEXT NOT NULL,
                    task_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    rollback_artifact TEXT NOT NULL,
                    evidence_json TEXT NOT NULL,
                    created_utc TEXT NOT NULL
                )
                """
            )

    def record(
        self,
        *,
        recovery_id: str,
        mission_id: str,
        task_id: str,
        status: str,
        rollback_artifact: str,
        evidence: list[str] | None = None,
    ) -> dict[str, Any]:
        if status not in {"recovery_required", "rolled_back", "validation_stale", "safe_to_resume"}:
            raise ValueError("invalid recovery status")
        record = {
            "recovery_id": recovery_id,
            "mission_id": mission_id,
            "task_id": task_id,
            "status": status,
            "rollback_artifact": rollback_artifact,
            "evidence_json": json.dumps(evidence or [], ensure_ascii=False),
            "created_utc": utc_now_iso(),
        }
        with sqlite3.connect(self.db_path) as db:
            db.execute(
                """
                INSERT OR REPLACE INTO recovery_records(
                    recovery_id, mission_id, task_id, status,
                    rollback_artifact, evidence_json, created_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                tuple(record.values()),
            )
        return record

    def list_for_mission(self, mission_id: str) -> list[dict[str, Any]]:
        with sqlite3.connect(self.db_path) as db:
            db.row_factory = sqlite3.Row
            rows = db.execute(
                "SELECT * FROM recovery_records WHERE mission_id=? ORDER BY created_utc",
                (mission_id,),
            ).fetchall()
        return [dict(row) for row in rows]
