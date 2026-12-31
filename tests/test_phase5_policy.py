"""Phase 5 policy, autonomy, credential, and sandbox tests."""

from pathlib import Path

import pytest

from core.credential_control import build_safe_environment, redacted_environment_names
from core.policy import PolicyKernel
from core.sandbox import (
    SandboxViolation,
    build_docker_sandbox_args,
    host_tools_allowed,
    validate_relative_scope,
)


def test_policy_block_and_budget_precedence() -> None:
    kernel = PolicyKernel("L2")

    secret = kernel.evaluate(
        operation="patch",
        mutating=True,
        findings=[{"rule_id": "OF-SEC-001", "severity": "CRITICAL"}],
        scope_paths=["Dockerfile"],
    )
    assert secret.decision == "BLOCK"

    cancelled = kernel.evaluate(operation="patch", mutating=True, cancelled=True)
    assert cancelled.decision == "BLOCK"

    exhausted = kernel.evaluate(operation="patch", mutating=True, budget_exhausted=True)
    assert exhausted.decision == "BUDGET_EXHAUSTED"


def test_autonomy_l0_and_l3_approval() -> None:
    kernel = PolicyKernel()

    l0 = kernel.evaluate(operation="write", mutating=True, autonomy_level="L0")
    assert l0.decision == "BLOCK"

    l3 = kernel.evaluate(
        operation="terraform destroy",
        mutating=True,
        autonomy_level="L3",
        destructive=True,
        scope_paths=["infra/main.tf"],
    )
    assert l3.decision == "HUMAN_REVIEW"
    assert l3.required_approval is True


def test_docker_sandbox_is_read_only_networkless_and_limited(tmp_path: Path) -> None:
    args = build_docker_sandbox_args(
        tmp_path,
        command=["python", "-m", "pytest", "-q"],
        cpu_limit="0.5",
        memory_limit="256m",
    )

    assert "--read-only" in args
    assert "none" in args
    assert "ALL" in args
    assert "no-new-privileges:true" in args
    assert "0.5" in args
    assert "256m" in args
    assert any("/workspace,readonly" in arg for arg in args)


def test_docker_sandbox_rejects_shell_and_activates_host_opt_in(tmp_path: Path, monkeypatch) -> None:
    with pytest.raises(SandboxViolation):
        build_docker_sandbox_args(tmp_path, command=["python", ";", "cat", "/etc/passwd"])

    monkeypatch.delenv("OPSFORGE_ALLOW_HOST_TOOLS", raising=False)
    assert host_tools_allowed() is False
    monkeypatch.setenv("OPSFORGE_ALLOW_HOST_TOOLS", "true")
    assert host_tools_allowed() is True


def test_secret_environment_allowlist_and_sandbox(tmp_path: Path) -> None:
    safe = build_safe_environment(
        {"PATH": "/usr/bin", "SARVAM_API_KEY": "secret", "OPSFORGE_ACCESS_CODE": "secret"},
        allowed_secret_names={"SARVAM_API_KEY"},
    )
    assert "SARVAM_API_KEY" in safe
    assert "OPSFORGE_ACCESS_CODE" not in safe
    assert redacted_environment_names({"SARVAM_API_KEY": "value"}) == ["SARVAM_API_KEY"]

    assert validate_relative_scope(tmp_path, ["Dockerfile", "k8s/deployment.yaml"]) == ["Dockerfile", "k8s/deployment.yaml"]
    with pytest.raises(SandboxViolation):
        validate_relative_scope(tmp_path, ["../outside.txt"])
