"""Remediator worker agent: patches ONLY flagged files with inner scan_* tool verification."""

from __future__ import annotations

import json
import time
from typing import Any

import yaml

from agents._json_utils import extract_message_content, normalize_posix_text, parse_json_4layer
from core.client import SarvamGateway
from core.state import AgentMessage, OpsState, TraceEvent
from core.tools import (
    compute_unified_diff,
    dispatch_tool,
    get_tool_schemas,
    redact_sensitive_text,
    validate_artifact_path,
)

MODEL = "glm5.3-flash"
MAX_TOOL_TURNS = 2

REMEDIATOR_TOOLS = [
    "scan_secrets",
    "scan_dockerfile",
    "scan_k8s_yaml",
    "scan_terraform",
    "scan_github_actions",
]

SYSTEM_PROMPT = """You are OpsForge Remediator, a senior DevSecOps engineer.
Fix ALL deterministic OpsForge OF-* security and reliability findings in the flagged files.
Rules:
1. Patch ONLY the flagged files provided. Do NOT invent unrelated files.
2. Preserve application functionality (ports, names, env variable names using secretKeyRef/env vars instead of hardcoded secrets).
3. You may call scan_* tools (up to 2 turns) to verify your patched files have zero CRITICAL/HIGH findings.
4. Return ONLY a valid JSON object matching:
{
  "summary": "what was fixed",
  "patched_files": {
    "<exact flagged file path>": "<complete updated file content>"
  },
  "justification": "optional reason if large deletion is required"
}
Ensure Dockerfile has pinned base image tag (e.g. node:20-alpine), non-root USER, no sensitive EXPOSE ports, HEALTHCHECK, COPY instead of ADD, and no hardcoded secrets.
Ensure K8s YAML has valid YAML syntax, pinned image, privileged: false, non-root runAsUser, resources.requests & limits, livenessProbe & readinessProbe.
Ensure Terraform restricts 0.0.0.0/0 on sensitive ports, enables encryption, avoids IAM wildcard Allow, pins provider version, and adds tags.
Ensure GitHub Actions has explicit permissions: (e.g. contents: read), pins actions to a 40-char hex SHA (e.g. actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683), and moves untrusted github.event.* expressions into env: variables rather than direct interpolation inside run:."""


def check_patch_safety(
    filename: str,
    old_text: str,
    new_text: str,
    justification: str = "",
) -> tuple[bool, str]:
    """Validate patched file against >80% line deletion guard and YAML syntax validity."""
    old_lines = [ln for ln in old_text.splitlines() if ln.strip()]
    new_lines = [ln for ln in new_text.splitlines() if ln.strip()]
    if len(old_lines) >= 5:
        deleted_ratio = max(0.0, (len(old_lines) - len(new_lines)) / len(old_lines))
        if deleted_ratio > 0.80 and not justification.strip():
            return False, f"blocked >80% line deletion ({deleted_ratio:.0%}) without justification"

    lower = filename.lower()
    if lower.endswith(".yml") or lower.endswith(".yaml"):
        try:
            list(yaml.safe_load_all(new_text))
        except yaml.YAMLError as exc:
            return False, f"invalid YAML syntax after patch: {exc}"
    return True, ""


def run(state: OpsState, gateway: SarvamGateway) -> TraceEvent:
    """Execute Remediator worker agent with up to 2 inner scan_* verification tool turns."""
    t0 = time.perf_counter()
    step = len(state.trace) + 1
    cost_before = state.total_inr()
    state.worker_steps += 1

    flagged_files = sorted({str(f.get("file", "")) for f in state.static_findings if f.get("file") in state.artifacts})
    if not flagged_files:
        flagged_files = sorted(state.artifacts.keys())

    total_redactions = 0
    file_blocks: list[str] = []
    for path in flagged_files:
        rtext, rcount = redact_sensitive_text(state.artifacts[path])
        total_redactions += rcount
        file_blocks.append(f"=== FILE: {path} ===\n{rtext}")

    findings_for_flagged = [f for f in state.static_findings if f.get("file") in flagged_files]
    user_prompt = (
        f"Flagged files ONLY: {flagged_files}\n"
        f"Deterministic findings:\n{json.dumps(findings_for_flagged, ensure_ascii=False, indent=2)}\n\n"
        f"Current file contents (redacted):\n" + "\n\n".join(file_blocks)
    )

    messages: list[dict[str, Any]] = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": user_prompt},
    ]
    tool_schemas = get_tool_schemas(REMEDIATOR_TOOLS)
    tools_used: list[str] = []
    final_content = ""
    finish_reason = ""

    # Max 2 inner tool turns + 1 final synthesis call if needed
    for turn in range(MAX_TOOL_TURNS + 1):
        allow_tools = turn < MAX_TOOL_TURNS
        resp = gateway.chat_v2(
            model=MODEL,
            messages=messages,
            agent="remediator",
            state=state,
            max_tokens=8192,
            reasoning_effort="low",
            tools=tool_schemas if allow_tools else None,
            parallel_tool_calls=False if allow_tools else None,
        )
        msg = resp.choices[0].message
        final_content, finish_reason = extract_message_content(resp)
        tool_calls = getattr(msg, "tool_calls", None) or []

        if not tool_calls or not allow_tools:
            break

        messages.append(
            {
                "role": "assistant",
                "content": final_content or "",
                "tool_calls": [
                    {
                        "id": tc.id,
                        "type": "function",
                        "function": {
                            "name": tc.function.name,
                            "arguments": tc.function.arguments,
                        },
                    }
                    for tc in tool_calls
                ],
            }
        )
        for tc in tool_calls:
            tname = tc.function.name
            tools_used.append(tname)
            tool_out = dispatch_tool(tname, tc.function.arguments)
            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": tc.id,
                    "content": tool_out,
                }
            )

    parsed = parse_json_4layer(final_content)
    if parsed is None or not isinstance(parsed.get("patched_files"), dict) or not parsed.get("patched_files") or finish_reason == "length":
        messages.append({"role": "assistant", "content": final_content[:4000]})
        messages.append(
            {
                "role": "user",
                "content": (
                    "Return ONLY a valid JSON object (no markdown fences) with keys "
                    "'summary', 'patched_files' (mapping each flagged file path to its COMPLETE hardened file text), "
                    "and 'justification'."
                ),
            }
        )
        resp_repair = gateway.chat_v2(
            model=MODEL,
            messages=messages,
            agent="remediator",
            state=state,
            max_tokens=8192,
            reasoning_effort="low",
            response_format={"type": "json_object"},
        )
        repaired_content, _ = extract_message_content(resp_repair)
        parsed = parse_json_4layer(repaired_content)

    state.remediation_round += 1
    applied_files: list[str] = []
    rejected_files: list[str] = []

    if parsed and isinstance(parsed.get("patched_files"), dict):
        justification = str(parsed.get("justification", ""))
        for raw_path, new_content in parsed["patched_files"].items():
            if not isinstance(new_content, str):
                continue
            try:
                clean_path = validate_artifact_path(str(raw_path))
            except ValueError as exc:
                rejected_files.append(f"{raw_path}: {exc}")
                continue
            if clean_path not in flagged_files:
                rejected_files.append(f"{clean_path}: not a flagged file")
                continue
            old_text = state.artifacts.get(clean_path, "")
            normalized_new = normalize_posix_text(new_content)
            safe, reason = check_patch_safety(clean_path, old_text, normalized_new, justification)
            if not safe:
                rejected_files.append(f"{clean_path}: {reason}")
                continue
            diff_text = compute_unified_diff(clean_path, old_text, normalized_new)
            if diff_text:
                state.artifacts[clean_path] = normalized_new
                state.diffs.append(
                    {
                        "round": state.remediation_round,
                        "file": clean_path,
                        "diff": diff_text,
                    }
                )
                applied_files.append(clean_path)

    note = f"round={state.remediation_round} patched={applied_files}"
    if rejected_files:
        note += f" rejected={rejected_files}"

    ev = TraceEvent(
        step=step,
        agent="remediator",
        action=f"remediate_r{state.remediation_round}",
        status="ok" if applied_files else "warn",
        tool_calls=tools_used,
        latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        estimated_inr=round(state.total_inr() - cost_before, 8),
        redactions_applied=total_redactions,
        note=note,
    )
    state.trace.append(ev)
    state.messages.append(
        AgentMessage(
            sender="remediator",
            recipient="supervisor",
            intent="remediation_complete",
            summary=note,
            payload={"patched": applied_files, "rejected": rejected_files},
        )
    )
    return ev
