"""Phase 15 backup, migration, release, and multi-repo operational helpers."""

from __future__ import annotations

import hashlib
import json
import shutil
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def sha256_file(path: Path | str) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def create_release_backup(root: Path | str, destination: Path | str) -> dict[str, Any]:
    """Create a copied SQLite/runs/audit backup bundle with SHA-256 manifest."""
    root_path = Path(root).resolve()
    dest = Path(destination).resolve()
    dest.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    bundle = dest / f"opsforge-backup-{timestamp}"
    bundle.mkdir(parents=True)

    copied: list[dict[str, str]] = []
    sources = [root_path / "opsforge.db", root_path / "runs", root_path / "MIGRATIONS.md"]
    for source in sources:
        if not source.exists():
            continue
        target = bundle / source.name
        if source.is_dir():
            shutil.copytree(source, target)
            for file in sorted(target.rglob("*")):
                if file.is_file():
                    copied.append({"path": file.relative_to(bundle).as_posix(), "sha256": sha256_file(file)})
        else:
            shutil.copy2(source, target)
            copied.append({"path": target.relative_to(bundle).as_posix(), "sha256": sha256_file(target)})

    manifest = {
        "created_utc": utc_now_iso(),
        "files": copied,
    }
    manifest_path = bundle / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    return {"bundle": str(bundle), "manifest": str(manifest_path), "files": len(copied)}


def verify_release_backup(bundle: Path | str) -> dict[str, Any]:
    bundle_path = Path(bundle).resolve()
    manifest_path = bundle_path / "manifest.json"
    if not manifest_path.exists():
        return {"valid": False, "reason": "missing manifest.json", "checked": 0}
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return {"valid": False, "reason": "malformed manifest.json", "checked": 0}
    checked = 0
    for record in manifest.get("files", []) or []:
        if not isinstance(record, dict):
            return {"valid": False, "reason": "malformed manifest record", "checked": checked}
        relative = str(record.get("path", ""))
        expected = str(record.get("sha256", ""))
        file = bundle_path / relative
        if not file.exists() or sha256_file(file) != expected:
            return {"valid": False, "reason": f"checksum mismatch: {relative}", "checked": checked}
        checked += 1
    return {"valid": True, "reason": None, "checked": checked}
