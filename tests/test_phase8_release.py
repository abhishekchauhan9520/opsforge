"""Phase 8 startup, health, packaging, and release tests."""

from pathlib import Path

from core.config_validation import validate_startup_config
from core.health import database_health, operational_snapshot
from core.release import LOCAL_PROFILE, release_summary


def test_startup_config_is_valid_without_hosted_credentials() -> None:
    report = validate_startup_config({"OLLAMA_ENABLED": "0"})
    assert report.valid is True
    assert any("Sarvam is optional" in warning for warning in report.warnings)


def test_invalid_ollama_url_and_db_health(tmp_path: Path) -> None:
    invalid = validate_startup_config({"OLLAMA_ENABLED": "1", "OLLAMA_BASE_URL": "not-a-url"})
    assert invalid.valid is False

    db_health = database_health(tmp_path / "missing.db")
    assert db_health["status"] == "UNINITIALIZED"


def test_operational_snapshot_and_release_profile(tmp_path: Path) -> None:
    snapshot = operational_snapshot(providers=[], db_path=tmp_path / "missing.db", mission_count=0)
    assert snapshot["deterministic_governance"] == "AVAILABLE"
    assert snapshot["database"]["status"] == "UNINITIALIZED"

    assert LOCAL_PROFILE.hosted_default is False
    assert release_summary()["default_hosted"] is False


def test_release_artifacts_exist() -> None:
    root = Path(__file__).resolve().parent.parent
    assert (root / "Dockerfile").exists()
    assert (root / "docker-compose.yml").exists()
    assert (root / ".github" / "workflows" / "release.yml").exists()
    assert (root / "verify_environment.py").exists()


def test_runtime_environment_imports_cleanly() -> None:
    from core.health import verify_runtime_environment

    report = verify_runtime_environment()
    assert report["valid"] is True, report
    assert report["dependencies"]["streamlit"]["status"] == "OK"
    assert report["dependencies"]["pyyaml"]["status"] == "OK"
