"""SQLite-backed asynchronous mission queue and cancellation state.

Every queued mission belongs to exactly one organization. Queries used by the
API must pass ``org_id`` so a mission identifier from another tenant is
indistinguishable from a missing mission.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

LEGACY_ORG_ID = "default"


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


class MissionScopeConflict(RuntimeError):
    """The mission id already exists in another organization."""


class MissionQueue:
    def __new__(cls, db_path: Path | str | None = None):
        backend = os.getenv("OPSFORGE_DB_BACKEND", "sqlite").strip().lower()
        if cls is MissionQueue and backend == "postgresql":
            from core.mission_queue_postgres import PostgresMissionQueue

            return PostgresMissionQueue()
        if backend not in {"sqlite", "postgresql"}:
            raise ValueError("OPSFORGE_DB_BACKEND must be sqlite or postgresql")
        return super().__new__(cls)

    def __init__(self, db_path: Path | str | None = None) -> None:
        self.db_path = Path(db_path or os.getenv("OPSFORGE_DB", "opsforge.db"))
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        with sqlite3.connect(self.db_path) as db:
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS mission_jobs (
                    mission_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    lifecycle_state TEXT NOT NULL,
                    created_utc TEXT NOT NULL,
                    updated_utc TEXT NOT NULL,
                    error TEXT NOT NULL DEFAULT '',
                    spend_inr REAL NOT NULL DEFAULT 0,
                    worker_steps INTEGER NOT NULL DEFAULT 0,
                    cancelled INTEGER NOT NULL DEFAULT 0,
                    done INTEGER NOT NULL DEFAULT 0,
                    halt_reason TEXT NOT NULL DEFAULT ''
                )
                """
            )
            columns = {row[1] for row in db.execute("PRAGMA table_info(mission_jobs)").fetchall()}
            if "org_id" not in columns:
                db.execute(
                    f"ALTER TABLE mission_jobs ADD COLUMN org_id TEXT NOT NULL DEFAULT '{LEGACY_ORG_ID}'"
                )
            for column, definition in (
                ("spend_inr", "REAL NOT NULL DEFAULT 0"),
                ("worker_steps", "INTEGER NOT NULL DEFAULT 0"),
                ("cancelled", "INTEGER NOT NULL DEFAULT 0"),
                ("done", "INTEGER NOT NULL DEFAULT 0"),
                ("halt_reason", "TEXT NOT NULL DEFAULT ''"),
            ):
                if column not in columns:
                    db.execute(f"ALTER TABLE mission_jobs ADD COLUMN {column} {definition}")
            db.execute("CREATE INDEX IF NOT EXISTS idx_mission_jobs_org ON mission_jobs(org_id, created_utc)")

    def submit(self, mission_id: str, payload: dict[str, Any], org_id: str = LEGACY_ORG_ID) -> dict[str, Any]:
        with self._lock, sqlite3.connect(self.db_path, timeout=30) as db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA busy_timeout=30000")
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute(
                "SELECT * FROM mission_jobs WHERE mission_id=?",
                (mission_id,),
            ).fetchone()
            if existing:
                if str(existing["org_id"]) != org_id:
                    db.rollback()
                    raise MissionScopeConflict("mission_id is already in use")
                result = dict(existing) | {
                    "payload": json.loads(existing["payload_json"])
                }
                db.commit()
                return result

            now = utc_now_iso()
            db.execute(
                """
                INSERT INTO mission_jobs(
                    mission_id, status, payload_json, lifecycle_state, created_utc, updated_utc, error, org_id
                ) VALUES (?, 'queued', ?, 'CREATED', ?, ?, '', ?)
                """,
                (mission_id, json.dumps(payload, ensure_ascii=False), now, now, org_id),
            )
            db.commit()
        return self.get(mission_id, org_id=org_id) or {}

    def get(self, mission_id: str, org_id: str | None = None) -> dict[str, Any] | None:
        with sqlite3.connect(self.db_path) as db:
            db.row_factory = sqlite3.Row
            if org_id is None:
                row = db.execute("SELECT * FROM mission_jobs WHERE mission_id=?", (mission_id,)).fetchone()
            else:
                row = db.execute(
                    "SELECT * FROM mission_jobs WHERE mission_id=? AND org_id=?",
                    (mission_id, org_id),
                ).fetchone()
        if row is None:
            return None
        result = dict(row)
        result["payload"] = json.loads(result.pop("payload_json"))
        return result

    def list(self, limit: int = 100, org_id: str | None = None) -> list[dict[str, Any]]:
        with sqlite3.connect(self.db_path) as db:
            db.row_factory = sqlite3.Row
            if org_id is None:
                rows = db.execute(
                    "SELECT * FROM mission_jobs ORDER BY created_utc DESC LIMIT ?",
                    (max(1, limit),),
                ).fetchall()
            else:
                rows = db.execute(
                    "SELECT * FROM mission_jobs WHERE org_id=? ORDER BY created_utc DESC LIMIT ?",
                    (org_id, max(1, limit)),
                ).fetchall()
        results: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["payload"] = json.loads(item.pop("payload_json"))
            results.append(item)
        return results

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
        with self._lock, sqlite3.connect(self.db_path) as db:
            db.row_factory = sqlite3.Row
            if org_id is None:
                row = db.execute("SELECT * FROM mission_jobs WHERE mission_id=?", (mission_id,)).fetchone()
            else:
                row = db.execute(
                    "SELECT * FROM mission_jobs WHERE mission_id=? AND org_id=?",
                    (mission_id, org_id),
                ).fetchone()
            if row is None:
                return None
            if org_id is None:
                db.execute(
                    """
                    UPDATE mission_jobs
                    SET status=COALESCE(?, status),
                        lifecycle_state=COALESCE(?, lifecycle_state),
                        error=COALESCE(?, error),
                        spend_inr=COALESCE(?, spend_inr),
                        worker_steps=COALESCE(?, worker_steps),
                        cancelled=COALESCE(?, cancelled),
                        done=COALESCE(?, done),
                        halt_reason=COALESCE(?, halt_reason),
                        updated_utc=?
                    WHERE mission_id=?
                    """,
                    (
                        status, lifecycle_state, error, spend_inr, worker_steps,
                        cancelled, done, halt_reason, utc_now_iso(), mission_id,
                    ),
                )
            else:
                db.execute(
                    """
                    UPDATE mission_jobs
                    SET status=COALESCE(?, status),
                        lifecycle_state=COALESCE(?, lifecycle_state),
                        error=COALESCE(?, error),
                        spend_inr=COALESCE(?, spend_inr),
                        worker_steps=COALESCE(?, worker_steps),
                        cancelled=COALESCE(?, cancelled),
                        done=COALESCE(?, done),
                        halt_reason=COALESCE(?, halt_reason),
                        updated_utc=?
                    WHERE mission_id=? AND org_id=?
                    """,
                    (
                        status, lifecycle_state, error, spend_inr, worker_steps,
                        cancelled, done, halt_reason, utc_now_iso(), mission_id, org_id,
                    ),
                )
        return self.get(mission_id, org_id=org_id)

    def cancel(self, mission_id: str, org_id: str | None = None) -> dict[str, Any] | None:
        return self.update(
            mission_id,
            status="cancelled",
            lifecycle_state="CANCELLED",
            cancelled=True,
            done=True,
            halt_reason="cancelled via API",
            org_id=org_id,
        )
