"""SQLite export and PostgreSQL migration contract helpers."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

TABLES = (
    "mission_queue",
    "approval_requests",
    "projects",
    "repository_nodes",
)


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def export_sqlite_snapshot(db_path: Path | str = "opsforge.db", destination: Path | str = "migration-export.json") -> dict[str, object]:
    """Export known SQLite tables to a credential-free JSON snapshot."""
    source = Path(db_path)
    output = Path(destination)
    output.parent.mkdir(parents=True, exist_ok=True)
    if not source.exists():
        raise FileNotFoundError(f"SQLite database missing: {source}")

    snapshot: dict[str, list[dict[str, object]]] = {}
    with sqlite3.connect(source) as db:
        db.row_factory = sqlite3.Row
        tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        for table in TABLES:
            if table not in tables:
                snapshot[table] = []
                continue
            snapshot[table] = [dict(row) for row in db.execute(f'SELECT * FROM "{table}"')]

    document = {
        "format": "opsforge-sqlite-export-v1",
        "created_utc": utc_now_iso(),
        "source": source.name,
        "tables": snapshot,
    }
    output.write_text(json.dumps(document, indent=2, ensure_ascii=False), encoding="utf-8")
    return {"output": str(output), "counts": {name: len(rows) for name, rows in snapshot.items()}, "valid": True}


def validate_sqlite_snapshot(path: Path | str) -> dict[str, object]:
    """Validate an exported snapshot and return only safe aggregate metadata."""
    source = Path(path)
    try:
        document = json.loads(source.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return {"valid": False, "reason": "malformed JSON", "counts": {}}
    if document.get("format") != "opsforge-sqlite-export-v1":
        return {"valid": False, "reason": "unsupported export format", "counts": {}}
    tables = document.get("tables")
    if not isinstance(tables, dict):
        return {"valid": False, "reason": "missing tables", "counts": {}}
    counts = {name: len(rows) for name, rows in tables.items() if isinstance(rows, list)}
    return {"valid": True, "reason": None, "counts": counts}
