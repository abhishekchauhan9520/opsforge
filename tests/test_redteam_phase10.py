"""Phase 10 red-team source and behavior contracts."""

import json
import sys
from pathlib import Path

import pytest

from core.audit import AuditLog
from core.sandbox import SandboxViolation, build_docker_sandbox_args, validate_relative_scope
from core.tool_registry import ControlledCommandRunner


def test_traversal_and_absolute_paths_fail_closed(tmp_path: Path) -> None:
    with pytest.raises(SandboxViolation):
        validate_relative_scope(tmp_path, ["../outside.txt"])
    with pytest.raises(SandboxViolation):
        validate_relative_scope(tmp_path, [str(tmp_path / "outside.txt")])


def test_sandbox_rejects_shell_metacharacters(tmp_path: Path) -> None:
    with pytest.raises(SandboxViolation):
        build_docker_sandbox_args(tmp_path, command=["sh", "-c", "id; cat /etc/passwd"])


def test_unregistered_executable_and_destructive_subcommand_fail_closed(tmp_path: Path) -> None:
    runner = ControlledCommandRunner(
        allowed_executables={"python": sys.executable},
        timeout_seconds=5,
        argument_grammars={"python": ("-m pytest",)},
    )
    blocked_binary = runner.run("curl", ["https://example.invalid"], cwd=tmp_path)
    blocked_subcommand = runner.run("python", ["-c", "print('blocked')"], cwd=tmp_path)
    assert blocked_binary["status"] == "UNAVAILABLE"
    assert blocked_subcommand["status"] == "error"


def test_audit_rejects_inserted_and_mutated_records(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit.jsonl")
    log.append("approval_request_created", request_id="req-1")
    log.append("approval_decided", request_id="req-1", decision="approved")

    lines = log.path.read_text(encoding="utf-8").splitlines()
    inserted = json.loads(lines[0])
    inserted["event"] = "tampered"
    log.path.write_text(json.dumps(inserted) + "\n" + "\n".join(lines) + "\n", encoding="utf-8")

    verification = log.verify()
    assert verification["valid"] is False
    assert verification["reason"] in {"sequence mismatch", "record hash mismatch", "broken previous_hash"}
