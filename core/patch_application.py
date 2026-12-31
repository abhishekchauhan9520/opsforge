"""Scoped patch application and rollback evidence helpers."""

from __future__ import annotations

import re
import tempfile
from pathlib import Path
from typing import Any

from core.tool_registry import ControlledCommandRunner

PATCH_PATH_RE = re.compile(r"^(?:diff --git a/([^ ]+) b/([^ ]+)|--- a/([^ ]+)|\+\+\+ b/([^ ]+))$")


def extract_patch_paths(patch_text: str) -> list[str]:
    paths: set[str] = set()
    for line in patch_text.splitlines():
        match = PATCH_PATH_RE.match(line)
        if not match:
            continue
        for value in match.groups():
            if value and value != "/dev/null":
                paths.add(value)
    return sorted(paths)


def apply_patch_in_scope(
    worktree: Path | str,
    patch_text: str,
    allowed_paths: list[str] | None = None,
    runner: ControlledCommandRunner | None = None,
) -> dict[str, Any]:
    """Validate patch scope, run git apply --check, and return traceable evidence."""
    root = Path(worktree).resolve()
    if not root.exists():
        return {"status": "error", "applied": False, "reason": "worktree does not exist"}

    paths = extract_patch_paths(patch_text)
    allowed = set(allowed_paths or [])
    if allowed:
        outside = sorted(path for path in paths if path not in allowed)
        if outside:
            return {"status": "BLOCK", "applied": False, "outside_scope": outside}

    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".patch", encoding="utf-8", newline="", delete=False
    ) as handle:
        handle.write(patch_text)
        patch_path = Path(handle.name)

    try:
        if runner is None:
            import shutil

            git_executable = shutil.which("git")
            controlled = ControlledCommandRunner(
                allowed_executables={"git": git_executable} if git_executable else {},
                timeout_seconds=60,
            )
        else:
            controlled = runner
        check = controlled.run("git", ["apply", "--check", str(patch_path)], cwd=root)
        if check["status"] != "ok":
            return {"status": check["status"], "applied": False, "check": check, "paths": paths}
        applied = controlled.run("git", ["apply", str(patch_path)], cwd=root)
        return {"status": applied["status"], "applied": applied["status"] == "ok", "check": check, "paths": paths}
    finally:
        patch_path.unlink(missing_ok=True)
