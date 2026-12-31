"""Release metadata and upgrade/backup verification primitives."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ReleaseProfile:
    name: str
    python: str
    database: str
    inference: str
    hosted_default: bool


LOCAL_PROFILE = ReleaseProfile("local", "3.14", "sqlite", "ollama-or-noop", False)
SINGLE_HOST_PROFILE = ReleaseProfile("single-host", "3.14", "sqlite/postgresql", "local-or-sarvam", False)


def release_summary(version: str = "0.1.0") -> dict[str, str | bool]:
    return {
        "version": version,
        "python": "3.14",
        "database": "sqlite",
        "default_hosted": False,
        "deterministic_gate": True,
    }
