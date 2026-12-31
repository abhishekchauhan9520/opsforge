"""Durable idempotency keys for mission launch and approval decisions.

The first request with a key claims it synchronously, executes the action, and
stores the response. Replays with the same request payload receive the stored
response (HTTP 202/200 plus ``Idempotent-Replayed``). Reusing a key for a
different payload is rejected with a conflict instead of silently returning an
unrelated result.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

KeyAction = Callable[[], tuple[int, dict[str, Any]]]
_LOCK = threading.Lock()
MAX_KEY_LENGTH = 200


class IdempotencyConflict(RuntimeError):
    """The key was already used with a different request payload."""


class IdempotencyInProgress(RuntimeError):
    """A request with this key is currently executing."""


@dataclass(frozen=True)
class IdempotentResult:
    status_code: int
    body: dict[str, Any]
    replayed: bool


def _db_path(db_path: Path | str | None = None) -> Path:
    return Path(db_path) if db_path is not None else Path(os.getenv("OPSFORGE_DB", "opsforge.db"))


def _request_hash(payload: Any) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


class IdempotencyStore:
    def __init__(self, db_path: Path | str | None = None) -> None:
        self.db_path = _db_path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS idempotency_keys (
                    org_id TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    idem_key TEXT NOT NULL,
                    request_hash TEXT NOT NULL,
                    state TEXT NOT NULL,
                    status_code INTEGER,
                    response_json TEXT,
                    created_utc TEXT NOT NULL,
                    PRIMARY KEY (org_id, scope, idem_key)
                )
                """
            )

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.db_path, timeout=30)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout=30000")
        return connection

    def run(
        self,
        *,
        org_id: str,
        scope: str,
        key: str | None,
        payload: Any,
        action: KeyAction,
    ) -> IdempotentResult:
        if key is None or not key.strip():
            status, body = action()
            return IdempotentResult(status_code=status, body=body, replayed=False)
        key = key.strip()
        if len(key) > MAX_KEY_LENGTH:
            raise ValueError("Idempotency-Key is too long")
        request_hash = _request_hash(payload)
        now = datetime.now(UTC).isoformat()
        with _LOCK, self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT * FROM idempotency_keys WHERE org_id=? AND scope=? AND idem_key=?",
                (org_id, scope, key),
            ).fetchone()
            if row is not None:
                if row["request_hash"] != request_hash:
                    db.rollback()
                    raise IdempotencyConflict("Idempotency-Key was already used with a different request")
                if row["state"] == "completed":
                    db.commit()
                    return IdempotentResult(
                        status_code=int(row["status_code"]),
                        body=json.loads(row["response_json"]),
                        replayed=True,
                    )
                db.rollback()
                raise IdempotencyInProgress("a request with this Idempotency-Key is still in progress")
            db.execute(
                """
                INSERT INTO idempotency_keys(org_id, scope, idem_key, request_hash, state, created_utc)
                VALUES (?, ?, ?, ?, 'in_progress', ?)
                """,
                (org_id, scope, key, request_hash, now),
            )
            db.commit()

        try:
            status_code, body = action()
        except Exception:
            with _LOCK, self._connect() as db:
                db.execute(
                    "DELETE FROM idempotency_keys WHERE org_id=? AND scope=? AND idem_key=? AND state='in_progress'",
                    (org_id, scope, key),
                )
            raise

        with _LOCK, self._connect() as db:
            db.execute(
                """
                UPDATE idempotency_keys
                SET state='completed', status_code=?, response_json=?
                WHERE org_id=? AND scope=? AND idem_key=?
                """,
                (int(status_code), json.dumps(body, ensure_ascii=False), org_id, scope, key),
            )
        return IdempotentResult(status_code=int(status_code), body=body, replayed=False)
