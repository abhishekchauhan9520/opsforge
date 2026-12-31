"""Phase 15 persistence, RBAC, metrics, and multi-repo tests."""

from pathlib import Path

import pytest

from core.multi_repo import RepositoryScopeViolation, validate_repository_roots
from core.persistence import persistence_profile, persistence_status
from core.rbac import require_permission


def test_sqlite_persistence_default(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("OPSFORGE_DB_BACKEND", "sqlite")
    monkeypatch.setenv("OPSFORGE_DB", str(tmp_path / "opsforge.db"))
    profile = persistence_profile()
    assert profile.backend == "sqlite"
    assert profile.migrations == "sqlite-direct"


def test_postgresql_requires_explicit_dsn(monkeypatch) -> None:
    monkeypatch.setenv("OPSFORGE_DB_BACKEND", "postgresql")
    monkeypatch.delenv("OPSFORGE_DATABASE_URL", raising=False)
    with pytest.raises(ValueError, match="DATABASE_URL"):
        persistence_profile()
    assert persistence_status()["valid"] is False


def test_postgresql_profile_masks_location(monkeypatch) -> None:
    monkeypatch.setenv("OPSFORGE_DB_BACKEND", "postgresql")
    monkeypatch.setenv("OPSFORGE_DATABASE_URL", "postgresql+psycopg://user:secret@db:5432/opsforge")
    profile = persistence_profile()
    assert profile.backend == "postgresql"
    assert "secret" not in profile.location


def test_release_backup_manifest_and_tamper_detection(tmp_path: Path) -> None:
    from core.platform_ops import create_release_backup, verify_release_backup

    root = tmp_path / "root"
    root.mkdir()
    (root / "opsforge.db").write_bytes(b"sqlite-backup")
    runs = root / "runs"
    runs.mkdir()
    (runs / "mission_1.json").write_text('{"mission_id":"mission_1"}', encoding="utf-8")

    result = create_release_backup(root, tmp_path / "backups")
    assert verify_release_backup(result["bundle"])["valid"] is True

    tampered = Path(result["bundle"])
    (tampered / "opsforge.db").write_bytes(b"tampered")
    verify = verify_release_backup(tampered)
    assert verify["valid"] is False
    assert "checksum mismatch" in str(verify["reason"])


def test_release_summary_and_docker_profile() -> None:
    from core.release import LOCAL_PROFILE, release_summary

    summary = release_summary("1.0.0")
    assert summary["version"] == "1.0.0"
    assert summary["deterministic_gate"] is True
    assert LOCAL_PROFILE.hosted_default is False


def test_rbac_mutation_matrix() -> None:
    assert require_permission("viewer", "read") is True
    assert require_permission("viewer", "submit") is False
    assert require_permission("operator", "submit") is True
    assert require_permission("operator", "approve") is False
    assert require_permission("approver", "approve") is True
    assert require_permission("admin", "settings_write") is True


def test_multi_repo_scope_allowlist(tmp_path: Path) -> None:
    allowed = tmp_path / "payments"
    outside = tmp_path / "finance"
    allowed.mkdir()
    outside.mkdir()

    assert validate_repository_roots([str(allowed)], [str(allowed)]) == [str(allowed)]
    with pytest.raises(RepositoryScopeViolation):
        validate_repository_roots([str(outside)], [str(allowed)])
    with pytest.raises(RepositoryScopeViolation):
        validate_repository_roots([str(tmp_path / "missing")])
