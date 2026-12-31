"""Controlled Docker, Kubernetes, Terraform, test, and CI engineering tools."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from core.tool_registry import ControlledCommandRunner


class EngineeringTools:
    """Run allowlisted engineering validation commands and normalize outcomes."""

    def __init__(self, runner: ControlledCommandRunner | None = None) -> None:
        if runner is not None:
            self.runner = runner
            return

        import shutil

        allowlist_names = (
            "docker", "kubectl", "terraform", "pytest", "python", "npm",
            "pnpm", "yarn", "dotnet", "go", "cargo", "maven", "gradle",
        )
        allowlist = {
            name: resolved
            for name in allowlist_names
            if (resolved := shutil.which(name)) is not None
        }
        self.runner = ControlledCommandRunner(
            allowed_executables=allowlist,
            timeout_seconds=300,
            argument_grammars={
                "docker": ("build", "compose config"),
                "kubectl": ("apply --dry-run=client --validate=true",),
                "terraform": ("fmt -check", "validate", "plan -input=false"),
                "pytest": ("-q", "-k", "tests",),
                "python": ("-m pytest", "-m compileall",),
                "npm": ("test", "run"),
                "pnpm": ("test", "run"),
                "yarn": ("test", "run"),
            },
        )

    def docker_build(self, cwd: Path | str, dockerfile: str = "Dockerfile", tag: str = "opsforge-validation:local") -> dict[str, Any]:
        return self.runner.run("docker", ["build", "-f", dockerfile, "-t", tag, "."], cwd=cwd)

    def docker_compose_config(self, cwd: Path | str, file: str | None = None) -> dict[str, Any]:
        arguments = ["compose"]
        if file:
            arguments.extend(["-f", file])
        arguments.append("config")
        return self.runner.run("docker", arguments, cwd=cwd)

    def kubernetes_validate(self, cwd: Path | str, manifest: str) -> dict[str, Any]:
        kubectl = self.runner.run("kubectl", ["apply", "--dry-run=client", "--validate=true", "-f", manifest], cwd=cwd)
        if kubectl["status"] == "UNAVAILABLE":
            return kubectl
        return kubectl

    def terraform_format_check(self, cwd: Path | str) -> dict[str, Any]:
        return self.runner.run("terraform", ["fmt", "-check", "-recursive"], cwd=cwd)

    def terraform_validate(self, cwd: Path | str) -> dict[str, Any]:
        return self.runner.run("terraform", ["validate", "-json"], cwd=cwd)

    def terraform_plan(self, cwd: Path | str) -> dict[str, Any]:
        return self.runner.run("terraform", ["plan", "-input=false", "-detailed-exitcode", "-json"], cwd=cwd)

    def run_test_command(self, cwd: Path | str, command: str, args: list[str] | None = None) -> dict[str, Any]:
        allowed = {"pytest", "python", "npm", "pnpm", "yarn", "dotnet", "go", "cargo", "maven", "gradle"}
        if command not in allowed:
            return {"status": "error", "stdout": "", "stderr": f"test command not allowlisted: {command}", "exit_code": None}
        return self.runner.run(command, args or [], cwd=cwd)

    def ci_status(self, cwd: Path | str) -> dict[str, Any]:
        workflow_dir = Path(cwd) / ".github" / "workflows"
        if not workflow_dir.exists():
            return {"status": "UNAVAILABLE", "message": "No .github/workflows directory", "workflows": []}
        workflows = sorted(path.relative_to(cwd).as_posix() for path in workflow_dir.glob("*.yml"))
        workflows += sorted(path.relative_to(cwd).as_posix() for path in workflow_dir.glob("*.yaml"))
        return {"status": "ok", "workflows": workflows}

    def ingestion_summary(self, logs: str) -> dict[str, Any]:
        lines = logs.splitlines()
        failures = [line for line in lines if any(token in line.lower() for token in ("error", "failed", "failure", "oomkilled", "exit code"))]
        return {
            "status": "ok" if not failures else "error",
            "line_count": len(lines),
            "failure_lines": failures[:200],
            "has_ci_logs": bool(lines),
        }
