"""Meta-Judge post-loop evaluator using Sarvam Prism (System One)."""

from __future__ import annotations

import json
import time
from typing import Any

from core.client import SarvamGateway
from core.state import OpsState, TraceEvent
from core.tools import redact_sensitive_text

MODEL = "sarvam-prism"
MAX_DIGEST_CHARS = 16_000

JUDGE_QUESTIONS: dict[str, dict[str, Any]] = {
    "task_success": {
        "type": "noul",
        "instructions": (
            "Did the OpsForge multi-agent team successfully satisfy the user's DevOps goal "
            "(either fixing/auditing configs with reduced risk or delivering accurate RCA + runbook)?"
        ),
    },
    "needs_human_review": {
        "type": "noul",
        "instructions": (
            "Does this mission outcome still require a human SRE/security engineer to review "
            "before merging or applying changes to production?"
        ),
    },
    "responsible_agent": {
        "type": "choice",
        "instructions": "If any weakness or failure occurred, which agent is most responsible? Otherwise pick 'none'.",
        "criteria": {
            "none": "Mission completed cleanly with no major agent mistake.",
            "supervisor": "Poor routing, missed step, or unnecessary loop.",
            "architect": "Generated broken or insecure baseline files.",
            "auditor": "Missed clear vulnerability or gave inconsistent gate decision.",
            "remediator": "Failed to resolve flagged security issues or produced bad diffs.",
            "debugger": "Inaccurate or incomplete RCA from logs.",
            "comms": "Unclear, incomplete, or wrong-language runbook/post-mortem.",
        },
    },
    "overall_quality": {
        "type": "score",
        "instructions": "Rate the overall engineering quality of the mission outcome.",
        "criteria": ["poor", "weak", "acceptable", "good", "excellent"],
    },
}


def build_judge_digest(state: OpsState) -> str:
    """Build a compact redacted digest of the mission state capped at 16,000 chars."""
    summary: dict[str, Any] = {
        "mission_id": state.mission_id,
        "user_goal": state.user_goal,
        "language": state.language,
        "cloud_target": state.cloud_target,
        "worker_steps": state.worker_steps,
        "remediation_round": state.remediation_round,
        "total_inr": round(state.total_inr(), 6),
        "total_redactions": state.total_redactions(),
        "halt_reason": state.halt_reason,
        "artifacts": sorted(state.artifacts.keys()),
        "gate_history": state.gate_history,
        "diffs_count": len(state.diffs),
        "diffs_files": [d.get("file") for d in state.diffs],
        "rca": state.rca,
        "runbook_preview": state.runbook[:3500],
        "trace_summary": [
            {"step": e.step, "agent": e.agent, "action": e.action, "status": e.status, "note": e.note[:180]}
            for e in state.trace
        ],
    }
    raw = json.dumps(summary, ensure_ascii=False, indent=2)
    redacted, _ = redact_sensitive_text(raw)
    return redacted[:MAX_DIGEST_CHARS]


def run(state: OpsState, gateway: SarvamGateway) -> TraceEvent:
    """Run post-loop Meta-Judge via Sarvam Prism and populate state.judge_report."""
    t0 = time.perf_counter()
    step = len(state.trace) + 1
    cost_before = state.total_inr()

    digest = build_judge_digest(state)
    resp = gateway.decide(
        state_payload=digest,
        questions=JUDGE_QUESTIONS,
        model=MODEL,
        agent="judge",
        ops_state=state,
    )

    answers = resp.answers
    task_success = float(getattr(answers["task_success"], "noul", 0.0))
    needs_human = float(getattr(answers["needs_human_review"], "noul", 0.0))
    resp_ans = answers["responsible_agent"]
    responsible = str(getattr(resp_ans, "choice", "none"))
    resp_probs = {str(k): float(v) for k, v in (getattr(resp_ans, "probabilities", {}) or {}).items()}
    quality_ans = answers["overall_quality"]
    quality_score = float(getattr(quality_ans, "score", 0.0))
    quality_legend = dict(getattr(quality_ans, "legend", {}) or {})

    report = {
        "task_success": task_success,
        "needs_human_review": needs_human,
        "responsible_agent": responsible,
        "responsible_probabilities": resp_probs,
        "overall_quality": quality_score,
        "quality_legend": quality_legend,
    }
    state.judge_report = report

    note = (
        f"success={task_success:.2f} human_review={needs_human:.2f} "
        f"responsible={responsible} quality={quality_score:.2f}"
    )
    ev = TraceEvent(
        step=step,
        agent="judge",
        action="meta_judge",
        status="ok",
        decision_probs=report,
        latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        estimated_inr=round(state.total_inr() - cost_before, 8),
        redactions_applied=0,
        note=note,
    )
    state.trace.append(ev)
    return ev
