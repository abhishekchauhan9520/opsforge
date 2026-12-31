from pathlib import Path


def test_release_manifest_detects_tamper(tmp_path: Path) -> None:
    from core.signed_release import create_release_manifest, verify_release_manifest

    artifact = tmp_path / "artifact.txt"
    artifact.write_text("release-content", encoding="utf-8")
    manifest = tmp_path / "release.json"
    create_release_manifest(tmp_path, manifest, [artifact])

    assert verify_release_manifest(tmp_path, manifest)["valid"] is True
    artifact.write_text("tampered", encoding="utf-8")
    verification = verify_release_manifest(tmp_path, manifest)
    assert verification["valid"] is False
    assert "checksum mismatch" in str(verification["reason"])
