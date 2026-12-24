"""Architect worker agent: generates multi-file DevOps bundles using glm5.3-flash."""

from __future__ import annotations

import time
from typing import Any

from agents._json_utils import extract_message_content, normalize_posix_text, parse_json_4layer
from core.client import SarvamGateway
from core.state import AgentMessage, OpsState, TraceEvent
from core.tools import redact_sensitive_text, validate_artifact_path

MODEL = "glm5.3-flash"

SYSTEM_PROMPT = """You are OpsForge Architect, a principal cloud/DevOps engineer.
Generate production-hardened DevOps configuration files for the user's goal.
Follow strict security defaults:
- Pin base images (never :latest), run as non-root USER, include HEALTHCHECK, use COPY over ADD.
- Kubernetes: pinned images, non-root securityContext, resources.requests & limits, livenessProbe & readinessProbe, no privileged/hostNetwork.
- Terraform: least-privilege SG (no 0.0.0.0/0 on sensitive ports), encryption enabled, pinned providers, tags block.
- GitHub Actions: explicit least-privilege permissions, pin actions to 40-char commit SHA placeholders if unknown, never interpolate untrusted github.event.* inside run:.

Return ONLY a valid JSON object matching this exact schema (no markdown commentary outside JSON):
{
  "summary": "short description",
  "files": {
    "Dockerfile": "...",
    "k8s/deployment.yaml": "..."
  }
}"""


def _extract_valid_files(parsed: dict[str, Any]) -> tuple[dict[str, str], list[str]]:
    raw_files = parsed.get("files") if isinstance(parsed.get("files"), dict) else {}
    valid: dict[str, str] = {}
    rejected: list[str] = []
    for path, content in raw_files.items():
        if not isinstance(content, str):
            continue
        try:
            clean_path = validate_artifact_path(str(path))
        except ValueError as exc:
            rejected.append(f"{path}: {exc}")
            continue
        valid[clean_path] = normalize_posix_text(content)
    return valid, rejected


def run(state: OpsState, gateway: SarvamGateway) -> TraceEvent:
    """Execute Architect worker agent and populate state.artifacts."""
    t0 = time.perf_counter()
    step = len(state.trace) + 1
    cost_before = state.total_inr()
    state.worker_steps += 1

    redacted_goal, redactions = redact_sensitive_text(state.user_goal)
    user_prompt = (
        f"Goal: {redacted_goal}\n"
        f"Cloud target: {state.cloud_target}\n"
        f"Language for notes: {state.language}\n"
        "Generate a clean, secure multi-file DevOps bundle as JSON."
    )
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": user_prompt},
    ]

    resp = gateway.chat_v2(
        model=MODEL,
        messages=messages,
        agent="architect",
        state=state,
        max_tokens=8192,
        reasoning_effort="low",
    )
    content, finish_reason = extract_message_content(resp)
    parsed = parse_json_4layer(content)
    repaired = False

    # At most 1 repair call if JSON parsing failed or output was truncated
    if parsed is None or finish_reason == "length":
        repaired = True
        messages.append({"role": "assistant", "content": content[:4000]})
        messages.append(
            {
                "role": "user",
                "content": (
                    "Your previous response was invalid or truncated JSON. "
                    "Return ONLY a complete, compact, valid JSON object with keys 'summary' and 'files'."
                ),
            }
        )
        resp2 = gateway.chat_v2(
            model=MODEL,
            messages=messages,
            agent="architect",
            state=state,
            max_tokens=8192,
            reasoning_effort="low",
        )
        content2, _ = extract_message_content(resp2)
        parsed = parse_json_4layer(content2)

    if parsed is None:
        ev = TraceEvent(
            step=step,
            agent="architect",
            action="generate_artifacts",
            status="error",
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            estimated_inr=round(state.total_inr() - cost_before, 8),
            redactions_applied=redactions,
            note="failed to parse JSON artifact bundle after repair attempt",
        )
        state.trace.append(ev)
        return ev

    valid_files, rejected = _extract_valid_files(parsed)
    state.artifacts.update(valid_files)
    summary = str(parsed.get("summary", f"Generated {len(valid_files)} artifacts"))
    note = f"generated={len(valid_files)} files"
    if repaired:
        note += " (repaired)"
    if rejected:
        note += f" rejected={len(rejected)}"

    ev = TraceEvent(
        step=step,
        agent="architect",
        action="generate_artifacts",
        status="ok" if valid_files else "warn",
        latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        estimated_inr=round(state.total_inr() - cost_before, 8),
        redactions_applied=redactions,
        note=f"{note}: {sorted(valid_files.keys())}",
    )
    state.trace.append(ev)
    state.messages.append(
        AgentMessage(
            sender="architect",
            recipient="supervisor",
            intent="artifacts_ready",
            summary=summary,
            payload={"files": sorted(valid_files.keys()), "rejected": rejected},
        )
    )
    return ev
