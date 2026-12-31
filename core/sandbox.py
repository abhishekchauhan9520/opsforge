"""Filesystem and command scope validation for isolated execution."""

from __future__ import annotations

import os
from pathlib import Path


class SandboxViolation(RuntimeError):
    pass


def host_tools_allowed() -> bool:
    """Host execution is explicit and fail-open only in the requested opt-in case."""
    return os.getenv("OPSFORGE_ALLOW_HOST_TOOLS", "0").strip().lower() in {"1", "true", "yes", "on"}


def build_docker_sandbox_args(
    repository: Path | str,
    *,
    command: list[str],
    cpu_limit: str = "1",
    memory_limit: str = "512m",
    network_disabled: bool = True,
) -> list[str]:
    """Build Docker run args for a non-root, read-only, network-disabled sandbox."""
    root = Path(repository).resolve()
    if not root.is_dir():
        raise SandboxViolation(f"sandbox root is not a directory: {root}")
    if not command:
        raise SandboxViolation("sandbox command must not be empty")
    if any("\x00" in str(part) for part in command):
        raise SandboxViolation("sandbox command contains NUL")

    args = [
        "run",
        "--rm",
        "--network",
        "none" if network_disabled else "bridge",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges:true",
        "--cpus",
        str(cpu_limit),
        "--memory",
        str(memory_limit),
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=64m",
        "--mount",
        f"type=bind,src={root},dst=/workspace,readonly",
        "--workdir",
        "/workspace",
        "--entrypoint",
        "/bin/sh",
    ]
    forbidden = {";", "&&", "||", "|", "`", "$", "\n", "\r"}
    for part in command:
        text = str(part)
        if any(token in text for token in forbidden):
            raise SandboxViolation("sandbox command contains shell metacharacters")

    args.extend(["opsforge-sandbox:latest", *[str(part) for part in command]])
    return args


def validate_relative_scope(repository: Path | str, scope_paths: list[str]) -> list[str]:
    """Normalize and validate mutation paths against the repository boundary."""
    root = Path(repository).resolve()
    clean: list[str] = []
    for raw in scope_paths:
        relative = Path(raw)
        if relative.is_absolute() or ".." in relative.parts:
            raise SandboxViolation(f"path outside repository scope: {raw}")
        target = (root / relative).resolve()
        try:
            target.relative_to(root)
        except ValueError as exc:
            raise SandboxViolation(f"path outside repository scope: {raw}") from exc
        clean.append(relative.as_posix())
    return clean
