"""Alembic history must have one deterministic upgrade target."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
from alembic.config import Config
from alembic.script import ScriptDirectory

from alembic import command


def test_alembic_schema_has_one_merged_head() -> None:
    repository_root = Path(__file__).resolve().parents[1]
    config = Config(str(repository_root / "alembic.ini"))
    script = ScriptDirectory.from_config(config)

    heads = script.get_heads()

    assert heads == ["3a7f1d9c42e8"]
    merge_revision = script.get_revision(heads[0])
    assert merge_revision is not None
    assert set(merge_revision.down_revision) == {
        "4c2bf8d61e90",
        "c4d2b3a8e920",
    }


def test_fresh_sqlite_database_upgrades_to_merged_head(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository_root = Path(__file__).resolve().parents[1]
    database_path = tmp_path / "opsforge-migrations.db"
    monkeypatch.setenv("OPSFORGE_DB_BACKEND", "sqlite")
    monkeypatch.setenv("OPSFORGE_DB", str(database_path))
    monkeypatch.delenv("OPSFORGE_DATABASE_URL", raising=False)

    config = Config(str(repository_root / "alembic.ini"))
    command.upgrade(config, "head")

    with sqlite3.connect(database_path) as db:
        revision = db.execute("SELECT version_num FROM alembic_version").fetchone()[0]
        assert revision == "3a7f1d9c42e8"

        auth_org_columns = {
            row[1] for row in db.execute("PRAGMA table_info(auth_organizations)").fetchall()
        }
        assert {"org_id", "slug", "name"} <= auth_org_columns

        mission_columns = {
            row[1] for row in db.execute("PRAGMA table_info(missions)").fetchall()
        }
        assert {"payload_json", "error"} <= mission_columns

        project_columns = {
            row[1] for row in db.execute("PRAGMA table_info(projects)").fetchall()
        }
        assert "github_repository" in project_columns

        tables = {
            row[0]
            for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        assert "github_webhook_deliveries" in tables
        assert "memory_github_webhook_deliveries" in tables
