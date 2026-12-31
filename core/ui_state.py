"""Streamlit-independent UI state and navigation definitions."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

PRIMARY_VIEWS = (
    "Overview",
    "Projects",
    "Missions",
    "Approvals",
    "Evidence",
    "Memory",
    "Providers",
    "Budget & Usage",
    "Audit",
    "Settings",
)


@dataclass
class UIState:
    active_view: str = "Overview"
    active_project_id: str = ""
    active_mission_id: str = ""
    provider_name: str = "noop"
    provider_status: str = "available"
    approval_count: int = 0
    notice: str = ""
    filters: dict[str, Any] = field(default_factory=dict)


def normalize_view(view: str) -> str:
    return view if view in PRIMARY_VIEWS else "Overview"


def provider_status_summary(registry: Any) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for name in registry.list_available():
        provider = registry.get(name)
        info = getattr(provider, "info", None)
        rows.append({
            "name": name,
            "model": getattr(info, "model", "") or "",
            "health_status": getattr(info, "health_status", "unknown"),
            "capabilities": sorted(getattr(info, "capabilities", set()) or set()),
            "privacy_classification": getattr(info, "privacy_classification", "unknown"),
            "cost_category": getattr(info, "cost_category", "unknown"),
        })
    return rows
