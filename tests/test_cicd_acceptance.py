"""Offline CI/CD vertical-slice acceptance fixture tests.

The acceptance audit found the fixture's approved.patch was never exercised
end-to-end (the "after" artifacts were hardcoded in the test, and the patch
itself was corrupt). These tests now drive the REAL pipeline:
fixture patch -> worktree -> apply_patch_in_scope -> re-scanned artifacts.
"""

import json
import subprocess
from pathlib import Path

from core.patch_application import apply_patch_in_scope, extract_patch_paths
from core.revalidation import revalidate_remediation
from core.tools import scan_all_artifacts

FIXTURE = Path(__file__).resolve().parent.parent / "fixtures" / "cicd_oom_1"


def _git(worktree: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", "-C", str(worktree), *args],
        capture_output=True,
        text=True,
        check=False,
    )


def _init_worktree(tmp_path: Path) -> Path:
    """Create a git worktree holding the fixture's BEFORE artifacts."""
    worktree = tmp_path / "worktree"
    worktree.mkdir()
    (worktree / "Dockerfile").write_bytes((FIXTURE / "Dockerfile").read_bytes())
    (worktree / "deployment.yaml").write_bytes((FIXTURE / "deployment.yaml").read_bytes())
    _git(worktree, "init", "-q")
    _git(worktree, "config", "core.autocrlf", "false")
    _git(worktree, "add", ".")
    _git(worktree, "-c", "user.email=ci@example.com", "-c", "user.name=ci", "commit", "-q", "-m", "before")
    return worktree


def _read_artifacts(worktree: Path) -> dict[str, str]:
    return {
        "Dockerfile": (worktree / "Dockerfile").read_text(encoding="utf-8"),
        "deployment.yaml": (worktree / "deployment.yaml").read_text(encoding="utf-8"),
    }


def test_cicd_acceptance_drives_real_patch_pipeline(tmp_path: Path) -> None:
    expected = json.loads((FIXTURE / "expected.json").read_text(encoding="utf-8"))
    ci_log = (FIXTURE / "ci.log").read_text(encoding="utf-8")
    patch_text = (FIXTURE / "approved.patch").read_text(encoding="utf-8")

    # The patch must target exactly the expected files.
    assert extract_patch_paths(patch_text) == expected["expected_patch_files"]

    worktree = _init_worktree(tmp_path)
    before = _read_artifacts(worktree)

    findings = scan_all_artifacts(before)
    assert any(finding["severity"] == "CRITICAL" for finding in findings)
    assert "OOMKilled Exit Code 137" in ci_log

    # Real pipeline: scoped patch application inside the isolated worktree.
    result = apply_patch_in_scope(
        worktree,
        patch_text,
        allowed_paths=expected["expected_patch_files"],
    )
    assert result["status"] == "ok", result
    assert result["applied"] is True

    after = _read_artifacts(worktree)
    assert "FROM node:20-alpine" in after["Dockerfile"]
    assert "USER node" in after["Dockerfile"]
    assert "privileged: false" in after["deployment.yaml"]
    assert "runAsUser: 1000" in after["deployment.yaml"]
    assert "secretKeyRef:" in after["deployment.yaml"]

    # Deterministic revalidation over the pipeline-derived artifacts.
    unapproved = revalidate_remediation(before, after, approved=False)
    assert unapproved.status == "WAITING_FOR_APPROVAL"

    approved = revalidate_remediation(before, after, approved=True)
    assert approved.status in {"AUTO_APPROVE", "HUMAN_REVIEW"}
    assert approved.critical_count_before > approved.critical_count_after

    # The re-scanned, patched worktree must have zero CRITICAL findings.
    after_findings = scan_all_artifacts(after)
    assert not any(finding["severity"] == "CRITICAL" for finding in after_findings)


def test_patch_scope_is_enforced_by_execution_layer(tmp_path: Path) -> None:
    patch_text = (FIXTURE / "approved.patch").read_text(encoding="utf-8")
    worktree = _init_worktree(tmp_path)
    before = _read_artifacts(worktree)

    # Narrowing the allowed scope must BLOCK the patch before git runs.
    blocked = apply_patch_in_scope(worktree, patch_text, allowed_paths=["Dockerfile"])
    assert blocked["status"] == "BLOCK"
    assert blocked["applied"] is False
    assert blocked["outside_scope"] == ["deployment.yaml"]

    # A BLOCKed patch must leave the worktree untouched.
    assert _read_artifacts(worktree) == before
