"""Alembic history must have one deterministic upgrade target."""

from __future__ import annotations

from pathlib import Path

from alembic.config import Config
from alembic.script import ScriptDirectory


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
