"""Terraform plan JSON normalization for deterministic OpsForge evidence."""

from __future__ import annotations

import json
from typing import Any


def parse_terraform_plan_json(raw: str) -> dict[str, Any]:
    """Normalize terraform show -json payloads without executing Terraform."""
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        return {"valid": False, "total_changes": 0, "creates": [], "updates": [], "deletes": [], "replacements": [], "reason": "malformed JSON"}
    if not isinstance(payload, dict):
        return {"valid": False, "total_changes": 0, "creates": [], "updates": [], "deletes": [], "replacements": [], "reason": "unexpected payload shape"}

    creates: list[str] = []
    updates: list[str] = []
    deletes: list[str] = []
    replacements: list[str] = []

    for change in payload.get("resource_changes", []) or []:
        if not isinstance(change, dict):
            continue
        address = str(change.get("address", "unknown.resource"))
        actions = change.get("change", {}).get("actions", []) if isinstance(change.get("change"), dict) else []
        actions = [str(action) for action in actions] if isinstance(actions, list) else []
        if "delete" in actions and "create" in actions:
            replacements.append(address)
        elif "create" in actions:
            creates.append(address)
        elif "delete" in actions:
            deletes.append(address)
        elif "update" in actions:
            updates.append(address)

    destructive = bool(deletes or replacements)
    total = len(creates) + len(updates) + len(deletes) + len(replacements)
    return {
        "valid": True,
        "total_changes": total,
        "creates": creates,
        "updates": updates,
        "deletes": deletes,
        "replacements": replacements,
        "destructive": destructive,
        "human_review_required": destructive,
    }
