"""Phase 4 engineering tool and patch application tests."""

from core.engineering_tools import EngineeringTools
from core.patch_application import apply_patch_in_scope, extract_patch_paths


def test_engineering_tools_allowlist_and_ci(tmp_path) -> None:
    tools = EngineeringTools()

    blocked = tools.run_test_command(tmp_path, "rm", ["-rf", "/"])
    assert blocked["status"] == "error"

    allowed = tools.run_test_command(tmp_path, "pytest", ["-q"])
    assert allowed["status"] in {"ok", "error", "UNAVAILABLE", "TIMEOUT"}

    ci = tools.ci_status(tmp_path)
    assert ci["status"] == "UNAVAILABLE"


def test_ci_workflow_discovery(tmp_path) -> None:
    workflow = tmp_path / ".github" / "workflows"
    workflow.mkdir(parents=True)
    (workflow / "ci.yml").write_text("name: CI\n", encoding="utf-8")

    result = EngineeringTools().ci_status(tmp_path)
    assert result["status"] == "ok"
    assert ".github/workflows/ci.yml" in result["workflows"]


def test_patch_scope_and_path_extraction(tmp_path) -> None:
    patch = "diff --git a/Dockerfile b/Dockerfile\n--- a/Dockerfile\n+++ b/Dockerfile\n@@ -1 +1 @@\n-FROM node:latest\n+FROM node:20-alpine\n"

    assert extract_patch_paths(patch) == ["Dockerfile"]
    result = apply_patch_in_scope(tmp_path, patch, allowed_paths=["Dockerfile"])
    assert result["status"] in {"UNAVAILABLE", "ok", "error", "TIMEOUT"}

    blocked = apply_patch_in_scope(tmp_path, patch, allowed_paths=["deployment.yaml"])
    assert blocked["status"] == "BLOCK"
