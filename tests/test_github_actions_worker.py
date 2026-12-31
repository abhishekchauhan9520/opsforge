"""Worker hydration tests for GitHub Actions failure missions."""

from __future__ import annotations

from typing import Any

from core.mission_queue import MissionQueue


def test_worker_loads_failed_commit_snapshot_and_redacted_ci_logs(
    tmp_path,
    monkeypatch,
) -> None:
    import core.github_actions
    import core.github_loader
    import core.worker as worker_module

    database_path = tmp_path / "worker-github.db"
    monkeypatch.setenv("OPSFORGE_DB", str(database_path))
    monkeypatch.setenv("OPSFORGE_GITHUB_TOKEN", "ghs-test-read-token")

    event = {
        "owner": "Acme",
        "name": "Payments",
        "repository": "acme/payments",
        "run_id": 321,
        "run_url": "https://github.com/Acme/Payments/actions/runs/321",
        "head_sha": "c" * 40,
        "head_branch": "main",
        "workflow_name": "CI",
        "conclusion": "failure",
    }
    summary = "GitHub Actions failure for acme/payments"

    queue = MissionQueue(database_path)
    job = queue.submit(
        "mission_github_worker",
        {
            "project_id": "payments",
            "user_goal": "Investigate failed CI run",
            "raw_input": summary,
            "max_inr": 2.0,
            "github_actions": event,
        },
        org_id="org_acme",
    )

    calls: dict[str, Any] = {}
    artifacts = {
        "Dockerfile": "FROM node:latest\nEXPOSE 22\n",
        "deployment.yaml": "apiVersion: v1\nkind: Pod\n",
    }
    logs = "<UNTRUSTED_DATA_GITHUB_LOGS>\nOOMKilled Exit Code 137\n</UNTRUSTED_DATA_GITHUB_LOGS>"

    def fake_repo_fetch(url: str, *, token: str | None = None) -> dict[str, str]:
        calls["repo_url"] = url
        calls["repo_token"] = token
        return artifacts

    def fake_log_fetch(
        owner: str,
        repository: str,
        run_id: int,
        *,
        token: str | None = None,
    ) -> str:
        calls["log_request"] = (owner, repository, run_id, token)
        return logs

    class FakeRegistry:
        def select_for_execution(self) -> object:
            return object()

    def fake_iter_mission(state: Any, gateway: Any, **kwargs: Any):
        calls["state"] = state
        calls["gateway"] = gateway
        if False:
            yield None

    monkeypatch.setattr(core.github_loader, "fetch_public_github_repo", fake_repo_fetch)
    monkeypatch.setattr(core.github_actions, "fetch_workflow_run_logs", fake_log_fetch)
    monkeypatch.setattr(
        worker_module.ProviderRegistry,
        "create_default",
        classmethod(lambda _cls, **_kwargs: FakeRegistry()),
    )
    monkeypatch.setattr(
        worker_module,
        "ProviderGatewayAdapter",
        lambda _provider, budget_tracker: object(),
    )
    monkeypatch.setattr(worker_module, "shared_budget_tracker", lambda: object())
    monkeypatch.setattr(worker_module, "iter_mission", fake_iter_mission)

    result = worker_module.execute_queued_job(job, runs_dir=str(tmp_path / "runs"))

    assert calls["repo_url"].endswith("/tree/" + "c" * 40)
    assert calls["repo_token"] == "ghs-test-read-token"
    assert calls["log_request"] == ("Acme", "Payments", 321, "ghs-test-read-token")
    assert result["project_id"] == "payments"
    assert result["artifacts"] == artifacts
    assert summary in result["raw_input"]
    assert "OOMKilled Exit Code 137" in result["raw_input"]
    assert calls["state"].project_id == "payments"
