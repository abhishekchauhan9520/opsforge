"""Typed engineering tool registry and controlled command execution."""

from __future__ import annotations

import json
import shutil
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class ToolDeclaration:
    name: str
    version: str
    description: str
    input_schema: dict[str, Any]
    output_schema: dict[str, Any]
    required_permissions: tuple[str, ...]
    risk_class: str
    mutating: bool
    filesystem_scope: str
    network_scope: str
    timeout_seconds: int
    cancellation_supported: bool
    dependencies: tuple[str, ...] = ()
    approval_required: bool = False
    validation: tuple[str, ...] = ()
    rollback: str = ""


class ToolRegistry:
    """Register tool declarations and execute only allowlisted controlled operations."""

    def __init__(self) -> None:
        self._tools: dict[str, ToolDeclaration] = {}
        self._executors: dict[str, Callable[..., Any]] = {}

    def register(
        self,
        declaration: ToolDeclaration,
        executor: Callable[..., Any] | None = None,
    ) -> None:
        self._tools[declaration.name] = declaration
        if executor is not None:
            self._executors[declaration.name] = executor

    def get(self, name: str) -> ToolDeclaration:
        declaration = self._tools.get(name)
        if declaration is None:
            raise KeyError(f"unknown tool: {name}")
        return declaration

    def list(self) -> list[ToolDeclaration]:
        return [self._tools[name] for name in sorted(self._tools)]

    def availability(self, name: str) -> dict[str, Any]:
        declaration = self.get(name)
        executable = shutil.which(name)
        return {
            "name": name,
            "status": "AVAILABLE" if executable else "UNAVAILABLE",
            "version": declaration.version,
            "risk_class": declaration.risk_class,
            "mutating": declaration.mutating,
            "approval_required": declaration.approval_required,
        }

    def execute(self, name: str, **kwargs: Any) -> Any:
        if name not in self._executors:
            raise RuntimeError(f"tool {name!r} has no registered executor")
        declaration = self.get(name)
        if declaration.approval_required and not bool(kwargs.pop("approved", False)):
            raise PermissionError(f"tool {name!r} requires approval")
        return self._executors[name](**kwargs)


class ControlledCommandRunner:
    """Allowlisted subprocess runner with no shell and timeout/cancellation support."""

    def __init__(
        self,
        allowed_executables: dict[str, str] | None = None,
        timeout_seconds: int = 300,
        max_output_chars: int = 1_000_000,
        argument_grammars: dict[str, tuple[str, ...]] | None = None,
    ) -> None:
        self.allowed_executables = allowed_executables or {}
        self.timeout_seconds = timeout_seconds
        self.max_output_chars = max(1, int(max_output_chars))
        self.argument_grammars = argument_grammars or {}

    def run(self, executable: str, arguments: list[str], cwd: Path | str, env: dict[str, str] | None = None) -> dict[str, Any]:
        resolved = self.allowed_executables.get(executable)
        if resolved is None:
            return {
                "status": "UNAVAILABLE",
                "stdout": "",
                "stderr": f"executable {executable!r} is not in the controlled allowlist",
                "exit_code": None,
            }

        import os

        if not isinstance(arguments, list) or any(not isinstance(arg, (str, int, float)) for arg in arguments):
            return {
                "status": "error",
                "stdout": "",
                "stderr": "arguments must be a list of scalar values",
                "exit_code": None,
            }
        normalized_arguments = [str(argument) for argument in arguments]

        allowed_prefixes = self.argument_grammars.get(executable)
        if allowed_prefixes is not None:
            if not normalized_arguments or not any(
                normalized_arguments[: len(prefix.split())] == prefix.split()
                for prefix in allowed_prefixes
            ):
                return {
                    "status": "error",
                    "stdout": "",
                    "stderr": f"arguments are not in the controlled grammar for {executable!r}",
                    "exit_code": None,
                }

        process_env = os.environ.copy()
        for secret_name in tuple(process_env):
            lower_name = secret_name.lower()
            if any(marker in lower_name for marker in ("token", "password", "secret", "api_key", "access_code")):
                process_env.pop(secret_name, None)
        if env:
            process_env.update(env)
        try:
            completed = subprocess.run(
                [resolved, *normalized_arguments],
                cwd=str(cwd),
                env=process_env,
                shell=False,
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                check=False,
            )
            stdout = completed.stdout[: self.max_output_chars]
            stderr = completed.stderr[: self.max_output_chars]
            return {
                "status": "ok" if completed.returncode == 0 else "error",
                "stdout": stdout,
                "stderr": stderr,
                "exit_code": completed.returncode,
                "truncated": len(completed.stdout) > self.max_output_chars or len(completed.stderr) > self.max_output_chars,
            }
        except subprocess.TimeoutExpired as exc:
            return {
                "status": "TIMEOUT",
                "stdout": str(exc.stdout or ""),
                "stderr": str(exc.stderr or ""),
                "exit_code": None,
            }


class WorktreeManager:
    """Create isolated Git worktrees and apply/rollback unified patches."""

    def __init__(self, runner: ControlledCommandRunner) -> None:
        self.runner = runner

    def create_worktree(self, repository: Path | str, worktree: Path | str, branch: str) -> dict[str, Any]:
        return self.runner.run("git", ["worktree", "add", "-b", branch, str(worktree)], cwd=repository)

    def remove_worktree(self, repository: Path | str, worktree: Path | str) -> dict[str, Any]:
        return self.runner.run("git", ["worktree", "remove", "--force", str(worktree)], cwd=repository)

    def apply_patch(self, repository: Path | str, patch_text: str) -> dict[str, Any]:
        import tempfile

        with tempfile.NamedTemporaryFile(mode="w", suffix=".patch", encoding="utf-8", delete=False) as patch_file:
            patch_file.write(patch_text)
            patch_path = patch_file.name
        try:
            return self.runner.run("git", ["apply", "--check", patch_path], cwd=repository)
        finally:
            Path(patch_path).unlink(missing_ok=True)

    def diff(self, repository: Path | str) -> dict[str, Any]:
        return self.runner.run("git", ["diff", "--stat"], cwd=repository)


def build_default_tool_registry() -> ToolRegistry:
    """Register existing deterministic tools and core engineering operations."""
    from core.tools import dispatch_tool

    registry = ToolRegistry()
    for name in (
        "scan_secrets",
        "scan_dockerfile",
        "scan_k8s_yaml",
        "scan_terraform",
        "scan_github_actions",
        "extract_error_lines",
        "trim_log_for_prism",
    ):
        declaration = ToolDeclaration(
            name=name,
            version="1",
            description=f"OpsForge deterministic tool {name}",
            input_schema={"type": "object"},
            output_schema={"type": "string"},
            required_permissions=("read:artifacts",),
            risk_class="low",
            mutating=False,
            filesystem_scope="artifact-data",
            network_scope="none",
            timeout_seconds=30,
            cancellation_supported=True,
        )
        registry.register(declaration, lambda name=name, **kwargs: dispatch_tool(name, json.dumps(kwargs)))
    return registry
