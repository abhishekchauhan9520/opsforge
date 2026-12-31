"""Async/worker execution bridge for queued OpsForge missions."""

from __future__ import annotations

import os
from typing import Any

from core.budget import shared_budget_tracker
from core.mission_events import append_event
from core.mission_queue import MissionQueue
from core.orchestrator import iter_mission
from core.providers import ProviderGatewayAdapter, ProviderRegistry
from core.state import OpsState, TraceEvent


def _emit_durable_event(mission_id: str, org_id: str, event: TraceEvent) -> None:
    """Mirror a TraceEvent into the durable mission event store.

    Best-effort: if the alembic tables are not yet available (legacy DB), the
    JSONL trace remains authoritative and execution continues unaffected.
    """
    try:
        append_event(
            mission_id=mission_id,
            org_id=org_id,
            event_type="trace_step",
            payload={
                "step": event.step,
                "agent": event.agent,
                "action": event.action,
                "status": event.status,
                "note": event.note,
                "latency_ms": event.latency_ms,
                "estimated_inr": event.estimated_inr,
                "redactions_applied": event.redactions_applied,
                "tool_calls": event.tool_calls,
            },
        )
    except Exception:
        # Durable tables not migrated yet; JSONL remains authoritative.
        pass


def execute_queued_job(job: dict[str, Any], runs_dir: str = "runs") -> dict[str, Any]:
    """Execute one queued mission synchronously inside a worker process.

    The public API remains the submission/cancel boundary; this function is
    deliberately kept separate so hosted execution can be run by a supervised
    worker with no silent fallback.
    """
    queue = MissionQueue(os.getenv("OPSFORGE_DB", "opsforge.db"))
    mission_id = str(job["mission_id"])
    org_id = str(job.get("org_id", "default") or "default")
    payload = job.get("payload", {})
    queue.update(mission_id, status="running", lifecycle_state="VALIDATING_INPUT", org_id=org_id)

    state = OpsState(
        mission_id=mission_id,
        org_id=org_id,
        project_id=str(payload.get("project_id", "")),
        github_actions=(
            dict(payload.get("github_actions", {}))
            if isinstance(payload.get("github_actions"), dict)
            else {}
        ),
        user_goal=str(payload.get("user_goal", "")).strip(),
        language=str(payload.get("language", "English")),
        cloud_target=str(payload.get("cloud_target", "AWS")),
        raw_input=str(payload.get("raw_input", "")),
        max_inr=float(payload.get("max_inr", 5.0)),
        autonomy_level=str(payload.get("autonomy_level", "L2")),
    )

    try:
        github_event = payload.get("github_actions")
        if isinstance(github_event, dict):
            from core.github_actions import fetch_workflow_run_logs
            from core.github_loader import fetch_public_github_repo

            owner = str(github_event.get("owner", "")).strip()
            repository = str(github_event.get("name", "")).strip()
            commit_sha = str(github_event.get("head_sha", "")).strip()
            run_id = int(github_event.get("run_id", 0) or 0)
            if not owner or not repository or not commit_sha or run_id <= 0:
                raise ValueError("GitHub workflow mission context is incomplete")

            token = os.getenv("OPSFORGE_GITHUB_TOKEN", "").strip() or None
            repository_url = f"https://github.com/{owner}/{repository}/tree/{commit_sha}"
            repository_artifacts = fetch_public_github_repo(
                repository_url,
                token=token,
            )
            if not repository_artifacts:
                raise RuntimeError("GitHub repository snapshot contains no supported text artifacts")
            state.artifacts.update(repository_artifacts)

            workflow_logs = fetch_workflow_run_logs(
                owner,
                repository,
                run_id,
                token=token,
            )
            if workflow_logs:
                state.raw_input = (
                    f"{state.raw_input}\n\n{workflow_logs}"
                    if state.raw_input
                    else workflow_logs
                )
            else:
                state.raw_input = (
                    f"{state.raw_input}\n\nGitHub workflow log archive was unavailable to the "
                    "configured GitHub token. Use the run URL for manual log review."
                )
            state.raw_input = state.raw_input[:120_000]

        api_key = os.getenv("SARVAM_API_KEY", "").strip()
        registry = ProviderRegistry.create_default(include_sarvam=bool(api_key))
        gateway = ProviderGatewayAdapter(
            registry.select_for_execution(),
            budget_tracker=shared_budget_tracker(),
        )

        for _event in iter_mission(
            state,
            gateway,
            write_jsonl=True,
            runs_dir=runs_dir,
            on_event=lambda event: _emit_durable_event(mission_id, org_id, event),
        ):
            if state.cancelled:
                break
        queue.update(
            mission_id,
            status="cancelled" if state.cancelled else ("completed" if state.done else "running"),
            lifecycle_state=state.lifecycle_state,
            error=state.halt_reason,
            org_id=org_id,
            spend_inr=state.total_inr(),
            worker_steps=state.worker_steps,
            cancelled=state.cancelled,
            done=state.done,
            halt_reason=state.halt_reason,
        )
    except Exception as exc:
        from core.client import mask_secrets

        safe_error = mask_secrets(str(exc))[:500]
        error_note = f"{type(exc).__name__}: {safe_error}" if safe_error else type(exc).__name__
        state.lifecycle_state = "FAILED"
        state.done = True
        state.halt_reason = error_note
        queue.update(
            mission_id,
            status="failed",
            lifecycle_state="FAILED",
            error=error_note,
            org_id=org_id,
            spend_inr=state.total_inr(),
            worker_steps=state.worker_steps,
            cancelled=False,
            done=True,
            halt_reason=error_note,
        )

    return state.to_dict()
