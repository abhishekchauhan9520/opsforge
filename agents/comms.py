"""Comms worker agent: English/Hinglish change summary, blameless post-mortem & runbook via sarvam-105b."""

from __future__ import annotations

import json
import time
from typing import Any

from agents._json_utils import extract_message_content
from core.client import SarvamGateway
from core.state import AgentMessage, OpsState, TraceEvent
from core.tools import redact_sensitive_text

MODEL = "sarvam-105b"


def _build_system_prompt(language: str) -> str:
    lang_instruction = (
        "Write in natural, clear Hinglish (Roman Hindi + English technical terms like Deployment, OOMKilled, Exit Code 137, kubectl)."
        if language.lower() == "hinglish"
        else "Write in crisp, clear engineering English."
    )
    return (
        f"You are OpsForge Comms, an SRE incident communications lead.\n"
        f"{lang_instruction}\n"
        "Be concise (under 450 words total) and do NOT output lengthy preamble.\n"
        "Produce three crisp markdown sections:\n"
        "1. ## Change Summary\n"
        "2. ## Blameless SRE Post-Mortem\n"
        "3. ## On-Call Runbook (step-by-step commands & verification)"
    )


def run(state: OpsState, gateway: SarvamGateway) -> TraceEvent:
    """Execute Comms worker agent using sarvam-105b (reasoning_effort=None, falling back to 'low')."""
    t0 = time.perf_counter()
    step = len(state.trace) + 1
    cost_before = state.total_inr()
    state.worker_steps += 1

    context_dict: dict[str, Any] = {
        "user_goal": state.user_goal,
        "language": state.language,
        "cloud_target": state.cloud_target,
        "artifacts": sorted(state.artifacts.keys()),
        "gate_history": [
            {
                "round": g.get("round"),
                "decision": g.get("decision"),
                "critical": g.get("critical_count"),
                "high": g.get("high_count"),
                "reasons": g.get("reasons"),
            }
            for g in state.gate_history
        ],
        "diffs_files": [d.get("file") for d in state.diffs],
        "diffs_preview": [d.get("diff", "")[:1200] for d in state.diffs[-3:]],
        "rca": state.rca,
        "static_findings_remaining": state.static_findings[:15],
    }
    raw_context = json.dumps(context_dict, ensure_ascii=False, indent=2)
    redacted_context, redactions = redact_sensitive_text(raw_context)

    messages: list[dict[str, Any]] = [
        {"role": "system", "content": _build_system_prompt(state.language)},
        {"role": "user", "content": f"Mission state summary:\n{redacted_context}"},
    ]

    effort_used = "low"
    finish_reason = ""
    try:
        resp = gateway.chat_v2(
            model=MODEL,
            messages=messages,
            agent="comms",
            state=state,
            max_tokens=6144,
            reasoning_effort="low",
        )
        content, finish_reason = extract_message_content(resp)
    except Exception:
        content = ""

    if not content.strip():
        # One concise retry if reasoning tokens consumed the first budget or timed out
        messages.append(
            {
                "role": "user",
                "content": (
                    "Keep reasoning minimal and immediately write the concise markdown runbook "
                    "(Change Summary, Blameless SRE Post-Mortem, On-Call Runbook) under 350 words."
                ),
            }
        )
        resp2 = gateway.chat_v2(
            model=MODEL,
            messages=messages,
            agent="comms",
            state=state,
            max_tokens=4096,
            reasoning_effort="low",
        )
        content, finish_reason = extract_message_content(resp2)
    state.runbook = content.strip()
    note = f"model={MODEL} lang={state.language} effort={effort_used} chars={len(state.runbook)} fr={finish_reason}"

    ev = TraceEvent(
        step=step,
        agent="comms",
        action="write_runbook",
        status="ok" if state.runbook else "warn",
        latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        estimated_inr=round(state.total_inr() - cost_before, 8),
        redactions_applied=redactions,
        note=note,
    )
    state.trace.append(ev)
    state.messages.append(
        AgentMessage(
            sender="comms",
            recipient="supervisor",
            intent="runbook_ready",
            summary=note,
        )
    )
    return ev
