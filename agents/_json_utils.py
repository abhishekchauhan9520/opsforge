"""Shared JSON parsing, nonce fencing, and message extraction utilities for OpsForge agents."""

from __future__ import annotations

import hashlib
import json
import re
import secrets
from typing import Any


def make_nonce_fence(content: str) -> tuple[str, str]:
    """Wrap untrusted content in a per-call cryptographic nonce fence."""
    nonce = secrets.token_hex(8)
    tag = f"UNTRUSTED_DATA_{nonce}"
    fenced = f"<{tag}>\n{content}\n</{tag}>"
    return fenced, tag


def hash_artifacts(artifacts: dict[str, str]) -> str:
    """Compute a stable SHA-256 hash of all artifact paths and contents."""
    h = hashlib.sha256()
    for path in sorted(artifacts.keys()):
        h.update(path.encode("utf-8"))
        h.update(b"\x00")
        h.update(artifacts[path].replace("\r\n", "\n").encode("utf-8"))
        h.update(b"\x00")
    return h.hexdigest()


def extract_message_content(resp: Any) -> tuple[str, str]:
    """Read message.content strictly (ignore reasoning_content) and return (content, finish_reason)."""
    choices = getattr(resp, "choices", None) or []
    if not choices:
        return "", ""
    choice = choices[0]
    msg = getattr(choice, "message", None)
    content = getattr(msg, "content", None) if msg is not None else None
    finish_reason = str(getattr(choice, "finish_reason", "") or "")
    if isinstance(content, str):
        return content, finish_reason
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text":
                parts.append(str(item.get("text", "")))
        return "".join(parts), finish_reason
    return "", finish_reason


def _strip_markdown_fences(text: str) -> str:
    stripped = text.strip()
    m = re.search(r"```(?:json|JSON)?\s*\n([\s\S]*?)```", stripped)
    if m:
        return m.group(1).strip()
    if stripped.startswith("```"):
        stripped = re.sub(r"^```[a-zA-Z]*\s*", "", stripped)
        stripped = re.sub(r"\s*```$", "", stripped)
    return stripped.strip()


def _extract_outermost_json_object(text: str) -> str | None:
    start = text.find("{")
    if start == -1:
        return None
    depth = 0
    in_string = False
    escape = False
    for idx in range(start, len(text)):
        ch = text[idx]
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start : idx + 1]
    return None


def parse_json_4layer(raw_text: str) -> dict[str, Any] | None:
    """4-layer defensive JSON object parser: direct -> fence strip -> balanced brace -> cleaned."""
    if not raw_text or not raw_text.strip():
        return None

    # Layer 1: Direct parse
    try:
        parsed = json.loads(raw_text.strip())
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    # Layer 2: Strip markdown code fences
    unfenced = _strip_markdown_fences(raw_text)
    try:
        parsed = json.loads(unfenced)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    # Layer 3: Outermost balanced {...}
    candidate = _extract_outermost_json_object(unfenced) or _extract_outermost_json_object(raw_text)
    if candidate:
        try:
            parsed = json.loads(candidate)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            # Layer 4: Remove trailing commas before closing braces/brackets
            cleaned = re.sub(r",\s*([}\]])", r"\1", candidate)
            try:
                parsed = json.loads(cleaned)
                if isinstance(parsed, dict):
                    return parsed
            except json.JSONDecodeError:
                pass

    return None


def normalize_posix_text(text: str) -> str:
    """Normalize line endings to LF (\\n) for generated Linux/DevOps artifacts."""
    return text.replace("\r\n", "\n").replace("\r", "\n")
