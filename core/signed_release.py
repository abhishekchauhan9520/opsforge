"""Deterministic release manifest and optional GPG signature helpers."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path


def sha256_file(path: Path | str) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def create_release_manifest(root: Path | str, output: Path | str, files: Iterable[Path | str]) -> dict[str, object]:
    root_path = Path(root).resolve()
    manifest_path = Path(output).resolve()
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    records = []
    for item in files:
        path = Path(item)
        absolute = path if path.is_absolute() else root_path / path
        if not absolute.is_file():
            raise FileNotFoundError(str(absolute))
        records.append({"path": absolute.relative_to(root_path).as_posix(), "sha256": sha256_file(absolute)})
    document = {"schema": "opsforge-release-v1", "created_utc": datetime.now(UTC).isoformat(), "files": records}
    manifest_path.write_text(json.dumps(document, indent=2, ensure_ascii=False), encoding="utf-8")
    document["manifest_sha256"] = sha256_file(manifest_path)
    manifest_path.write_text(json.dumps(document, indent=2, ensure_ascii=False), encoding="utf-8")
    return document


def verify_release_manifest(root: Path | str, manifest_path: Path | str) -> dict[str, object]:
    root_path = Path(root).resolve()
    path = Path(manifest_path)
    document = json.loads(path.read_text(encoding="utf-8"))
    if document.get("schema") != "opsforge-release-v1":
        return {"valid": False, "reason": "unsupported manifest schema", "checked": 0}
    checked = 0
    for record in document.get("files", []):
        relative = str(record.get("path", ""))
        expected = str(record.get("sha256", ""))
        file = root_path / relative
        if not file.is_file() or sha256_file(file) != expected:
            return {"valid": False, "reason": f"checksum mismatch: {relative}", "checked": checked}
        checked += 1
    return {"valid": True, "reason": None, "checked": checked}


def sign_manifest(manifest_path: Path | str, secret_key: str | None = None) -> dict[str, object]:
    gpg = shutil.which("gpg")
    if not gpg:
        return {"signed": False, "reason": "gpg unavailable"}
    command = [gpg, "--batch", "--yes", "--armor", "--detach-sign", str(manifest_path)]
    if secret_key:
        command.extend(["--local-user", secret_key])
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        return {"signed": False, "reason": result.stderr.strip() or "gpg signing failed"}
    return {"signed": True, "signature": f"{manifest_path}.asc"}
