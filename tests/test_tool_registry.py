"""Controlled tool registry and execution boundary tests."""

from pathlib import Path

from core.tool_registry import (
    ControlledCommandRunner,
    ToolDeclaration,
    ToolRegistry,
    WorktreeManager,
    build_default_tool_registry,
)


def test_registry_requires_mutating_approval() -> None:
    registry = ToolRegistry()
    registry.register(
        ToolDeclaration(
            name="git_patch",
            version="1",
            description="Apply patch",
            input_schema={"type": "object"},
            output_schema={"type": "object"},
            required_permissions=("write:worktree",),
            risk_class="high",
            mutating=True,
            filesystem_scope="isolated-worktree",
            network_scope="none",
            timeout_seconds=30,
            cancellation_supported=True,
            approval_required=True,
        ),
        lambda: {"applied": True},
    )

    try:
        registry.execute("git_patch")
    except PermissionError:
        pass
    else:
        raise AssertionError("approval was not enforced")

    assert registry.execute("git_patch", approved=True) == {"applied": True}


def test_default_registry_and_unavailable_command(tmp_path: Path) -> None:
    registry = build_default_tool_registry()
    assert registry.get("scan_secrets").mutating is False

    runner = ControlledCommandRunner(timeout_seconds=1)
    result = runner.run("opsforge-tool-that-does-not-exist", [], cwd=tmp_path)
    assert result["status"] == "UNAVAILABLE"


def test_controlled_runner_never_auto_resolves_path(tmp_path: Path) -> None:
    runner = ControlledCommandRunner(timeout_seconds=1)
    result = runner.run("python", ["-c", "print('secret')"], cwd=tmp_path)
    assert result["status"] == "UNAVAILABLE"
    assert "controlled allowlist" in result["stderr"]


def test_controlled_runner_argument_grammar(tmp_path: Path) -> None:
    import sys

    runner = ControlledCommandRunner(
        allowed_executables={"python": sys.executable},
        timeout_seconds=5,
        argument_grammars={"python": ("-m pytest",)},
    )
    rejected = runner.run("python", ["-c", "print('blocked')"], cwd=tmp_path)
    assert rejected["status"] == "error"
    assert "controlled grammar" in rejected["stderr"]


def test_controlled_runner_truncates_output(tmp_path: Path) -> None:
    import sys

    runner = ControlledCommandRunner(
        allowed_executables={"python": sys.executable},
        timeout_seconds=5,
        max_output_chars=8,
    )
    result = runner.run("python", ["-c", "print('123456789')"], cwd=tmp_path)
    assert result["status"] == "ok"
    assert len(result["stdout"].strip()) <= 8
    assert result["truncated"] is True


def test_controlled_runner_passes_explicit_allowlist(tmp_path: Path) -> None:
    import sys

    runner = ControlledCommandRunner(
        allowed_executables={"python": sys.executable},
        timeout_seconds=5,
    )
    result = runner.run("python", ["-c", "print('ok')"], cwd=tmp_path)
    assert result["status"] == "ok"
    assert result["stdout"].strip() == "ok"


def test_app_access_gate_is_present_when_configured() -> None:
    source = Path("app.py").read_text(encoding="utf-8")
    assert "OPSFORGE_ACCESS_CODE" in source
    assert 'type="password"' in source
    assert "verify_access_code(supplied)" in source


def test_worktree_manager_returns_runner_status(tmp_path: Path) -> None:
    runner = ControlledCommandRunner(timeout_seconds=1)
    manager = WorktreeManager(runner)
    result = manager.diff(tmp_path)
    assert result["status"] in {"ok", "error", "UNAVAILABLE", "TIMEOUT"}
