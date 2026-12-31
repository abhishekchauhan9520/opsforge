from pathlib import Path


def test_postgres_import_requires_dsn(tmp_path: Path, monkeypatch) -> None:
    from core.postgres_migration import import_sqlite_snapshot

    monkeypatch.delenv("OPSFORGE_DATABASE_URL", raising=False)
    snapshot = tmp_path / "snapshot.json"
    snapshot.write_text('{"format":"opsforge-sqlite-export-v1","tables":{}}', encoding="utf-8")
    result = import_sqlite_snapshot(None, snapshot)
    assert result["imported"] is False
    assert "required" in str(result["reason"])


def test_postgres_import_rejects_unknown_format(tmp_path: Path) -> None:
    from core.postgres_migration import import_sqlite_snapshot

    snapshot = tmp_path / "snapshot.json"
    snapshot.write_text('{"format":"unknown","tables":{}}', encoding="utf-8")
    result = import_sqlite_snapshot("postgresql+psycopg://user:secret@db/opsforge", snapshot)
    assert result["imported"] is False
    assert "unsupported" in str(result["reason"])


def test_postgresql_dsn_uses_psycopg_v3_driver() -> None:
    from core.persistence import normalize_postgresql_dsn

    assert normalize_postgresql_dsn(
        "postgresql://user:secret@db.example/opsforge"
    ) == "postgresql+psycopg://user:secret@db.example/opsforge"
    assert normalize_postgresql_dsn(
        "postgres://user:secret@db.example/opsforge"
    ) == "postgresql+psycopg://user:secret@db.example/opsforge"
    assert normalize_postgresql_dsn(
        "postgresql+psycopg2://user:secret@db.example/opsforge"
    ) == "postgresql+psycopg://user:secret@db.example/opsforge"
    assert normalize_postgresql_dsn(
        "postgresql+psycopg://user:secret@db.example/opsforge"
    ) == "postgresql+psycopg://user:secret@db.example/opsforge"
