"""Supervisor routing agent using Sarvam Prism (System One) + deterministic guards."""

from __future__ import annotations

import time
from typing import Any

from agents._json_utils import hash_artifacts
from core.state import AgentMessage, OpsState, TraceEvent
from core.tools import redact_sensitive_text

ROUTING_OPTIONS = ["architect", "auditor", "remediator", "debugger", "comms", "finish"]
MIN_PRISM_CONFIDENCE = 0.55

SUPERVISOR_QUESTIONS: dict[str, dict[str, Any]] = {
    "next_agent": {
        "type": "choice",
        "instructions": (
            "Choose the single best next DevOps agent to execute based on the current mission state. "
            "Follow OpsForge lifecycle: "
            "1) If raw_input contains runtime logs/CrashLoopBackOff/OOMKilled and no RCA exists, pick debugger. "
            "2) If artifacts are empty and user wants infra/configs generated, pick architect. "
            "3) If artifacts exist and have not been audited after the latest change, pick auditor. "
            "4) If the latest gate is BLOCK or HUMAN_REVIEW with fixable CRITICAL/HIGH findings and rounds remain, pick remediator. "
            "5) If RCA is complete or remediation finished/stopped and runbook is empty, pick comms. "
            "6) If runbook is already written, pick finish."
        ),
        "criteria": {
            "architect": "Generate missing Dockerfile, Kubernetes, Terraform, or GitHub Actions artifacts.",
            "auditor": "Run deterministic security scanners and Prism release gate on current artifacts.",
            "remediator": "Patch flagged security/reliability issues in existing artifacts.",
            "debugger": "Analyze runtime/Kubernetes crash logs to produce structured RCA.",
            "comms": "Write English or Hinglish change summary, post-mortem, and on-call runbook.",
            "finish": "Mission deliverables are complete or hard budget/step limit reached.",
        },
    }
}


def _last_worker_agent(state: OpsState) -> str:
    for ev in reversed(state.trace):
        if ev.agent not in {"supervisor", "judge"}:
            return ev.agent
    return ""


def _has_blocking_findings(state: OpsState) -> bool:
    if not state.gate_history:
        return False
    latest = state.gate_history[-1]
    decision = latest.get("decision", "")
    return decision in {"BLOCK", "HUMAN_REVIEW"}


def _artifacts_stagnated(state: OpsState) -> bool:
    """Return True if remediation produced zero artifact hash change or no improvement for 2 rounds."""
    if state.remediation_round == 0:
        return False
    if len(state.gate_history) >= 2:
        prev_hash = state.gate_history[-2].get("artifact_hash", "")
        curr_hash = state.gate_history[-1].get("artifact_hash", "")
        if prev_hash and curr_hash and prev_hash == curr_hash and _last_worker_agent(state) == "auditor":
            return True
    if len(state.gate_history) >= 3:
        counts = [
            g.get("critical_count", 0) + g.get("high_count", 0)
            for g in state.gate_history[-3:]
        ]
        # No reduction across 2 consecutive rounds
        if counts[1] >= counts[0] and counts[2] >= counts[1]:
            return True
    return False


def _deterministic_fallback(state: OpsState) -> str:
    """Deterministic state-machine transition when Prism probability < 0.55."""
    if state.github_actions:
        if state.runbook:
            return "finish"
        last_worker = _last_worker_agent(state)
        if state.raw_input and not state.rca and last_worker != "debugger":
            return "debugger"
        if state.artifacts and not state.static_findings and last_worker != "auditor":
            return "auditor"
        if not state.artifacts:
            return "comms" if state.rca else "architect"
        if not state.gate_history or last_worker in {"architect", "remediator"}:
            return "auditor"
        if (
            last_worker == "auditor"
            and state.gate_history[-1].get("decision") in {"BLOCK", "HUMAN_REVIEW"}
            and _has_blocking_findings(state)
            and state.remediation_round < state.max_remediation_rounds
            and not _artifacts_stagnated(state)
        ):
            return "remediator"
        if _has_blocking_findings(state) and state.remediation_round < state.max_remediation_rounds:
            if not _artifacts_stagnated(state):
                return "remediator"
        return "comms"

    if state.runbook:
        return "finish"
    if state.raw_input and not state.artifacts and not state.rca:
        return "debugger"
    if state.rca and not state.runbook:
        return "comms"
    if not state.artifacts:
        return "architect"
    last_worker = _last_worker_agent(state)
    if not state.gate_history or last_worker in {"architect", "remediator"}:
        return "auditor"
    if _has_blocking_findings(state) and state.remediation_round < state.max_remediation_rounds:
        if not _artifacts_stagnated(state):
            return "remediator"
    return "comms"


def _flag_unaudited_patches_if_needed(state: OpsState, reason: str) -> None:
    """Force HUMAN_REVIEW if a cap halts the mission immediately after architect/remediator."""
    if _last_worker_agent(state) in {"architect", "remediator"} and state.artifacts:
        already_flagged = (
            bool(state.gate_history)
            and state.gate_history[-1].get("decision") == "HUMAN_REVIEW"
            and state.gate_history[-1].get("unaudited_halt") is True
        )
        if not already_flagged:
            state.gate_history.append(
                {
                    "round": state.remediation_round,
                    "decision": "HUMAN_REVIEW",
                    "unaudited_halt": True,
                    "reasons": [f"unaudited changes at halt: {reason}"],
                    "escalation_reasons": [f"unaudited changes at halt: {reason}"],
                    "critical_count": sum(
                        1 for f in state.static_findings if f.get("severity") == "CRITICAL"
                    ),
                    "high_count": sum(
                        1 for f in state.static_findings if f.get("severity") == "HIGH"
                    ),
                    "total_findings": len(state.static_findings),
                    "artifact_hash": hash_artifacts(state.artifacts),
                }
            )


def _apply_pre_guards(state: OpsState) -> tuple[str | None, str]:
    """Hard deterministic pre-call guards that bypass Prism entirely."""
    if state.worker_steps >= state.max_steps:
        reason = f"worker_steps ({state.worker_steps}) >= max_steps ({state.max_steps})"
        _flag_unaudited_patches_if_needed(state, reason)
        return "finish", reason
    if state.total_inr() >= state.max_inr:
        reason = f"total_inr ({state.total_inr():.4f}) >= max_inr ({state.max_inr:.4f})"
        _flag_unaudited_patches_if_needed(state, reason)
        return "finish", reason
    if state.runbook:
        return "finish", "runbook already generated; finishing mission"

    last_worker = _last_worker_agent(state)
    if state.github_actions:
        if state.raw_input and not state.rca and last_worker != "debugger":
            return "debugger", "raw CI/incident logs require root-cause analysis before artifact review"
        if state.artifacts and not state.static_findings and last_worker != "auditor":
            return "auditor", "repository artifacts require deterministic scanning before routing continues"
        if last_worker == "comms":
            return "finish", "no consecutive comms allowed"
        if last_worker in {"architect", "remediator"} and state.artifacts:
            return "auditor", f"must re-audit artifacts after {last_worker}"
        if (
            last_worker == "auditor"
            and state.gate_history
            and state.gate_history[-1].get("decision") in {"BLOCK", "HUMAN_REVIEW"}
            and _has_blocking_findings(state)
            and state.remediation_round < state.max_remediation_rounds
            and not _artifacts_stagnated(state)
        ):
            return "remediator", "unresolved CI findings require policy-controlled remediation"
        if (
            last_worker == "auditor"
            and state.gate_history
            and state.gate_history[-1].get("decision") == "AUTO_APPROVE"
            and not state.runbook
        ):
            return "comms", "latest gate is AUTO_APPROVE; proceeding to comms"
        if state.remediation_round >= state.max_remediation_rounds and _has_blocking_findings(state):
            return "comms", f"remediation_round ({state.remediation_round}) reached cap while still blocking"
        if _artifacts_stagnated(state) and _has_blocking_findings(state):
            return "comms", "artifact SHA-256 unchanged or no improvement across 2 rounds"
        return None, ""

    if last_worker == "comms":
        return "finish", "no consecutive comms allowed"
    if last_worker in {"architect", "remediator"} and state.artifacts:
        return "auditor", f"must re-audit artifacts after {last_worker}"
    if (
        last_worker == "auditor"
        and state.gate_history
        and state.gate_history[-1].get("decision") == "AUTO_APPROVE"
        and not state.runbook
    ):
        return "comms", "latest gate is AUTO_APPROVE; proceeding to comms"
    if state.remediation_round >= state.max_remediation_rounds and _has_blocking_findings(state):
        return "comms", f"remediation_round ({state.remediation_round}) reached cap while still blocking"
    if _artifacts_stagnated(state) and _has_blocking_findings(state):
        return "comms", "artifact SHA-256 unchanged or no improvement across 2 rounds"
    return None, ""


def _apply_post_guards(state: OpsState, chosen: str) -> tuple[str, str]:
    """Enforce hard preconditions on whatever Prism selected."""
    if chosen not in ROUTING_OPTIONS:
        return _deterministic_fallback(state), f"invalid choice {chosen!r}; fallback"
    if chosen == "auditor" and not state.artifacts:
        return _deterministic_fallback(state), "guard: cannot audit empty artifacts"
    if chosen == "remediator" and not state.gate_history:
        target = "auditor" if state.artifacts else "architect"
        return target, "guard: cannot remediate with empty gate_history"
    if chosen == "comms" and _last_worker_agent(state) == "comms":
        return "finish", "guard: no consecutive comms"
    if chosen == "remediator" and state.remediation_round >= state.max_remediation_rounds:
        return "comms", "guard: remediation round cap reached"
    if chosen == "remediator" and _artifacts_stagnated(state):
        return "comms", "guard: remediation stagnated"
    if chosen == "remediator" and not _has_blocking_findings(state):
        return "comms", "guard: latest gate already AUTO_APPROVE"
    if state.github_actions:
        if chosen == "debugger" and not state.raw_input:
            return _deterministic_fallback(state), "guard: no raw_input logs to debug"
        if chosen == "debugger" and _last_worker_agent(state) == "debugger":
            target = "auditor" if state.artifacts else "comms"
            return target, "guard: debugger already completed its one-pass RCA"
        if chosen == "comms" and state.artifacts and not state.static_findings:
            return "auditor", "guard: repository artifacts must be scanned before reporting"
    return chosen, ""


def route(state: OpsState, gateway: Any) -> tuple[str, TraceEvent]:
    """Choose the next agent via deterministic guards + Sarvam Prism."""
    t0 = time.perf_counter()
    step = len(state.trace) + 1
    cost_before = state.total_inr()

    # Deterministic pre-guards
    pre_choice, pre_reason = _apply_pre_guards(state)
    if pre_choice is not None:
        ev = TraceEvent(
            step=step,
            agent="supervisor",
            action=f"route->{pre_choice}",
            status="guard",
            decision_probs={},
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            estimated_inr=0.0,
            redactions_applied=0,
            note=pre_reason,
        )
        state.trace.append(ev)
        state.messages.append(
            AgentMessage(
                sender="supervisor",
                recipient=pre_choice,
                intent="route",
                summary=pre_reason,
            )
        )
        return pre_choice, ev

    # Build redacted routing digest for Sarvam Prism
    raw_digest = (
        f"user_goal: {state.user_goal}\n"
        f"language: {state.language}\n"
        f"cloud_target: {state.cloud_target}\n"
        f"has_raw_logs: {bool(state.raw_input)} (len={len(state.raw_input)})\n"
        f"artifact_files: {sorted(state.artifacts.keys())}\n"
        f"artifact_hash: {hash_artifacts(state.artifacts)[:12] if state.artifacts else 'none'}\n"
        f"static_findings_count: {len(state.static_findings)}\n"
        f"gate_history_len: {len(state.gate_history)}\n"
        f"latest_gate: {state.gate_history[-1].get('decision', 'none') if state.gate_history else 'none'}\n"
        f"has_rca: {bool(state.rca)}\n"
        f"has_runbook: {bool(state.runbook)}\n"
        f"last_worker: {_last_worker_agent(state) or 'none'}\n"
        f"worker_steps: {state.worker_steps}/{state.max_steps}\n"
        f"remediation_round: {state.remediation_round}/{state.max_remediation_rounds}\n"
        f"spend_inr: {state.total_inr():.4f}/{state.max_inr:.2f}\n"
    )
    redacted_digest, redactions = redact_sensitive_text(raw_digest)

    resp = gateway.decide(
        state_payload=redacted_digest,
        questions=SUPERVISOR_QUESTIONS,
        model="sarvam-prism",
        agent="supervisor",
        ops_state=state,
    )

    ans = resp.answers["next_agent"]
    raw_choice = str(getattr(ans, "choice", ""))
    probs = {str(k): float(v) for k, v in (getattr(ans, "probabilities", {}) or {}).items()}
    raw_prob = probs.get(raw_choice, 0.0)

    note = f"prism raw_choice={raw_choice} p={raw_prob:.3f}"
    if raw_prob < MIN_PRISM_CONFIDENCE:
        fb = _deterministic_fallback(state)
        chosen, guard_note = _apply_post_guards(state, fb)
        note += f" < {MIN_PRISM_CONFIDENCE}; fallback->{fb}"
        if guard_note:
            note += f"; {guard_note}->{chosen}"
    else:
        chosen, guard_note = _apply_post_guards(state, raw_choice)
        if guard_note:
            note += f"; {guard_note}->{chosen}"

    ev = TraceEvent(
        step=step,
        agent="supervisor",
        action=f"route->{chosen}",
        status="ok",
        decision_probs=probs,
        latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        estimated_inr=round(state.total_inr() - cost_before, 8),
        redactions_applied=redactions,
        note=note,
    )
    state.trace.append(ev)
    state.messages.append(
        AgentMessage(
            sender="supervisor",
            recipient=chosen,
            intent="route",
            summary=note,
            payload={"probabilities": probs},
        )
    )
    return chosen, ev
