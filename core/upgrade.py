"""Upgrade and migration verification primitives."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class UpgradeReport:
    compatible: bool
    migration_required: bool
    reasons: list[str]


def verify_upgrade(from_version: str, to_version: str) -> UpgradeReport:
    """Conservative upgrade verifier; data migrations require explicit replay."""
    if not from_version or not to_version:
        return UpgradeReport(False, True, ["source or target version missing"])
    if from_version == to_version:
        return UpgradeReport(True, False, ["already current"])
    return UpgradeReport(True, True, ["run backup, migration replay, and restore verification"])
