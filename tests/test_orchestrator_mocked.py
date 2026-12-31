"""Offline end-to-end mocked orchestrator tests and zero-streamlit-import assertion."""

from __future__ import annotations

import ast
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

from core.orchestrator import run_mission
from core.state import OpsState, TraceEvent


def _make_prism_choice(choice: str, probs: dict[str, float]) -> SimpleNamespace:
    return SimpleNamespace(
        answers={
            "next_agent": SimpleNamespace(type="choice", choice=choice, probabilities=probs, confidence=probs[choice])
        },
        usage=SimpleNamespace(input_tokens=120, output_tokens=0),
    )


def _make_auditor_prism(choice: str, probs: dict[str, float], secret: float, cost: float, sev: float) -> SimpleNamespace:
    return SimpleNamespace(
        answers={
            "secret_or_iam_risk": SimpleNamespace(type="noul", noul=secret),
            "cost_waste_risk": SimpleNamespace(type="noul", noul=cost),
            "release_decision": SimpleNamespace(type="choice", choice=choice, probabilities=probs, confidence=probs[choice]),
            "security_severity": SimpleNamespace(type="score", score=sev, probabilities={}, legend={}, confidence=0.9),
        },
        usage=SimpleNamespace(input_tokens=300, output_tokens=0),
    )


def _make_judge_prism() -> SimpleNamespace:
    return SimpleNamespace(
        answers={
            "task_success": SimpleNamespace(type="noul", noul=0.95),
            "needs_human_review": SimpleNamespace(type="noul", noul=0.25),
            "responsible_agent": SimpleNamespace(
                type="choice",
                choice="none",
                probabilities={"none": 0.92},
                confidence=0.92,
            ),
            "overall_quality": SimpleNamespace(
                type="score",
                score=3.6,
                probabilities={},
                legend={"3": "good", "4": "excellent"},
                confidence=0.9,
            ),
        },
        usage=SimpleNamespace(input_tokens=400, output_tokens=0),
    )


def test_zero_streamlit_imports_in_core_and_agents() -> None:
    root = Path(__file__).resolve().parent.parent
    for pkg in ("core", "agents"):
        for py_file in (root / pkg).rglob("*.py"):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        assert "streamlit" not in alias.name, f"Forbidden streamlit import in {py_file}"
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    assert "streamlit" not in mod, f"Forbidden streamlit import in {py_file}"


def test_orchestrator_mocked_audit_remediate_comms_judge_flow(tmp_path: Path) -> None:
    gw = MagicMock()
    gw.decide.side_effect = [
        _make_prism_choice("auditor", {"auditor": 0.95}),
        # Round 0 dual gate: sarvam-prism + clef
        _make_auditor_prism("BLOCK", {"BLOCK": 0.9, "HUMAN_REVIEW": 0.1, "AUTO_APPROVE": 0.0}, 0.8, 0.2, 3.5),
        _make_auditor_prism("BLOCK", {"BLOCK": 0.92, "HUMAN_REVIEW": 0.08, "AUTO_APPROVE": 0.0}, 0.85, 0.2, 3.6),
        _make_prism_choice("remediator", {"remediator": 0.92}),
        # Round 1 dual gate: sarvam-prism + clef
        _make_auditor_prism("AUTO_APPROVE", {"AUTO_APPROVE": 0.96, "HUMAN_REVIEW": 0.04, "BLOCK": 0.0}, 0.05, 0.05, 0.2),
        _make_auditor_prism("AUTO_APPROVE", {"AUTO_APPROVE": 0.95, "HUMAN_REVIEW": 0.05, "BLOCK": 0.0}, 0.05, 0.05, 0.2),
        _make_judge_prism(),
    ]

    patched_dockerfile = (
        "FROM node:20-alpine\n"
        "WORKDIR /app\n"
        "COPY . .\n"
        "USER node\n"
        "EXPOSE 3000\n"
        "HEALTHCHECK CMD wget -qO- http://localhost:3000/health || exit 1\n"
    )
    gw.chat_v2.side_effect = [
        SimpleNamespace(
            choices=[
                SimpleNamespace(
                    message=SimpleNamespace(
                        content=(
                            '{"summary": "hardened", "patched_files": {"Dockerfile": '
                            + repr(patched_dockerfile).replace("'", '"')
                            + '}}'
                        ),
                        tool_calls=None,
                    ),
                    finish_reason="stop",
                )
            ]
        ),
        SimpleNamespace(
            choices=[
                SimpleNamespace(
                    message=SimpleNamespace(content="## Change Summary\nFixed Dockerfile.\n"),
                    finish_reason="stop",
                )
            ]
        ),
    ]

    state = OpsState(
        user_goal="Fix Dockerfile",
        artifacts={"Dockerfile": "FROM node:latest\nEXPOSE 22\n"},
    )
    streamed: list[TraceEvent] = []
    final_state = run_mission(state, gw, on_event=streamed.append, runs_dir=tmp_path)

    assert final_state.done is True
    assert [e.agent for e in streamed if e.agent != "supervisor"] == [
        "auditor",
        "remediator",
        "auditor",
        "comms",
        "judge",
    ]
    assert final_state.gate_history[0]["decision"] == "BLOCK"
    assert final_state.gate_history[-1]["decision"] == "AUTO_APPROVE"
    assert len(final_state.diffs) == 1
    assert final_state.runbook.startswith("## Change Summary")
    assert final_state.judge_report["task_success"] == 0.95
    assert (tmp_path / f"{final_state.mission_id}.jsonl").exists()


def test_incident_supervisor_order_is_debugger_auditor_remediator() -> None:
    from agents.supervisor import _apply_pre_guards

    state = OpsState(
        mission_id="mission_ci_order",
        user_goal="Investigate failed GitHub Actions workflow",
        github_actions={"repository": "acme/payments", "run_id": 123},
        raw_input="OOMKilled Exit Code 137",
        artifacts={"Dockerfile": "FROM node:latest\\nEXPOSE 22\\n"},
    )

    choice, _ = _apply_pre_guards(state)
    assert choice == "debugger"

    state.rca = {"root_cause": "OOMKilled Exit Code 137"}
    state.trace.append(
        TraceEvent(step=1, agent="debugger", action="diagnose_ci_failure", status="ok")
    )
    choice, _ = _apply_pre_guards(state)
    assert choice == "auditor"

    state.static_findings = [
        {"rule_id": "OF-DOCKER-001", "severity": "CRITICAL", "file": "Dockerfile"}
    ]
    state.gate_history = [{"decision": "BLOCK"}]
    state.trace.append(
        TraceEvent(step=2, agent="auditor", action="audit_repository", status="blocked")
    )
    choice, _ = _apply_pre_guards(state)
    assert choice == "remediator"

    state.trace.append(
        TraceEvent(step=3, agent="remediator", action="remediate_repository", status="approval_required")
    )
    choice, _ = _apply_pre_guards(state)
    assert choice == "auditor"
