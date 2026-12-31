"""Tamper-evident append-only audit log for OpsForge decisions."""

from __future__ import annotations

import hashlib
import json
import os
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_LOCK = threading.Lock()


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _canonical(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


class AuditLog:
    """SHA-256 hash-chain JSONL audit log.

    Each record links to the previous record's hash. Verification detects
    deletion, insertion, field mutation, reordered records, and line damage.
    """

    def __init__(self, path: Path | str | None = None) -> None:
        configured = os.getenv("OPSFORGE_AUDIT_LOG", "")
        self.path = Path(path or configured or "runs/audit.jsonl")
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _last_hash(self) -> str:
        if not self.path.exists():
            return "0" * 64
        try:
            with self.path.open("rb") as handle:
                last_line = None
                for line in handle:
                    if line.strip():
                        last_line = line
            if last_line is None:
                return "0" * 64
            record = json.loads(last_line.decode("utf-8"))
            value = record.get("record_hash")
            return value if isinstance(value, str) else "0" * 64
        except (OSError, json.JSONDecodeError, UnicodeDecodeError):
            return "0" * 64

    def append(self, event: str, actor: str = "operator", **details: Any) -> dict[str, Any]:
        """Atomically append one hashed record under a process lock."""
        with _LOCK:
            previous_hash = self._last_hash()
            record: dict[str, Any] = {
                "schema": "opsforge.audit.v1",
                "sequence": self._next_sequence_unlocked(),
                "timestamp": utc_now_iso(),
                "event": str(event),
                "actor": str(actor),
                "details": details,
                "previous_hash": previous_hash,
            }
            record_hash = hashlib.sha256(_canonical(record)).hexdigest()
            record["record_hash"] = record_hash
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
        return record

    def _next_sequence_unlocked(self) -> int:
        if not self.path.exists():
            return 1
        sequence = 0
        try:
            with self.path.open("rb") as handle:
                for line in handle:
                    if line.strip():
                        sequence += 1
        except OSError:
            return 1
        return sequence + 1

    def verify(self, org_id: str | None = None) -> dict[str, Any]:
        """Verify the installation-wide file chain and report a tenant-scoped count.

        The local JSONL store is one installation-wide hash chain, so integrity
        verification always walks the entire file even when records are viewed
        by one organization.
        """
        if not self.path.exists():
            return {"valid": True, "records": 0, "first_bad_line": None, "reason": None}

        previous_hash = "0" * 64
        records = 0
        visible_records = 0
        try:
            with self.path.open("rb") as handle:
                for line_number, raw_line in enumerate(handle, start=1):
                    if not raw_line.strip():
                        continue
                    try:
                        record = json.loads(raw_line.decode("utf-8"))
                    except (json.JSONDecodeError, UnicodeDecodeError):
                        return {
                            "valid": False,
                            "records": records,
                            "first_bad_line": line_number,
                            "reason": "malformed JSON",
                        }
                    stored_hash = record.pop("record_hash", None)
                    if record.get("sequence") != records + 1:
                        return {
                            "valid": False,
                            "records": records,
                            "first_bad_line": line_number,
                            "reason": "sequence mismatch",
                        }
                    if record.get("previous_hash") != previous_hash:
                        return {
                            "valid": False,
                            "records": records,
                            "first_bad_line": line_number,
                            "reason": "broken previous_hash",
                        }
                    if not isinstance(stored_hash, str):
                        return {
                            "valid": False,
                            "records": records,
                            "first_bad_line": line_number,
                            "reason": "missing record_hash",
                        }
                    expected_hash = hashlib.sha256(_canonical(record)).hexdigest()
                    if stored_hash != expected_hash:
                        return {
                            "valid": False,
                            "records": records,
                            "first_bad_line": line_number,
                            "reason": "record hash mismatch",
                        }
                    previous_hash = stored_hash
                    records += 1
                    details = record.get("details", {})
                    record_org = details.get("org_id") if isinstance(details, dict) else None
                    if (
                        org_id is None
                        or record_org == org_id
                        or (org_id == "default" and record_org is None)
                    ):
                        visible_records += 1
        except OSError as exc:
            return {"valid": False, "records": records, "first_bad_line": None, "reason": str(exc)}

        return {
            "valid": True,
            "records": visible_records if org_id is not None else records,
            "first_bad_line": None,
            "reason": None,
        }

    def records(
        self,
        limit: int = 100,
        *,
        org_id: str | None = None,
    ) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        from collections import deque

        matching_records: deque[dict[str, Any]] = deque(maxlen=max(1, int(limit)))
        try:
            with self.path.open("rb") as handle:
                for line in handle:
                    if not line.strip():
                        continue
                    record = json.loads(line.decode("utf-8"))
                    details = record.get("details", {})
                    record_org = details.get("org_id") if isinstance(details, dict) else None
                    if org_id is not None and not (
                        record_org == org_id or (org_id == "default" and record_org is None)
                    ):
                        continue
                    matching_records.append(record)
        except (OSError, json.JSONDecodeError, UnicodeDecodeError):
            return []
        return list(reversed(matching_records))


def shared_audit_log() -> Any:
    from core.persistence import persistence_profile

    if persistence_profile().backend == "postgresql":
        from core.postgres_audit import PostgresAuditLog

        return PostgresAuditLog()
    return AuditLog()
