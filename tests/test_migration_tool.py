import sqlite3
from pathlib import Path


def test_export_and_validate_migration_snapshot(tmp_path: Path) -> None:
    from core.migration import export_sqlite_snapshot, validate_sqlite_snapshot

    db = tmp_path / "opsforge.db"
    with sqlite3.connect(db) as connection:
        connection.execute("CREATE TABLE mission_queue (mission_id TEXT PRIMARY KEY, status TEXT)")
        connection.execute("INSERT INTO mission_queue VALUES (?, ?)", ("mission_1", "queued"))

    export = tmp_path / "snapshot.json"
    result = export_sqlite_snapshot(db, export)
    assert result["valid"] is True

    verification = validate_sqlite_snapshot(export)
    assert verification["valid"] is True
    assert verification["counts"]["mission_queue"] == 1


def test_validate_migration_snapshot_rejects_unknown_format(tmp_path: Path) -> None:
    from core.migration import validate_sqlite_snapshot

    export = tmp_path / "snapshot.json"
    export.write_text('{"format":"other","tables":{}}', encoding="utf-8")
    assert validate_sqlite_snapshot(export)["valid"] is False
