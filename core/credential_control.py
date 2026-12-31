"""Credential separation and secret-safe environment assembly."""

from __future__ import annotations

import os
import re
from collections.abc import Iterable, Mapping

SECRET_NAME_RE = re.compile(r"(?i)(secret|token|password|api[_-]?key|credential|access[_-]?code)")


def is_secret_name(name: str) -> bool:
    return bool(SECRET_NAME_RE.search(name))


def build_safe_environment(
    source: Mapping[str, str] | None = None,
    allowed_secret_names: Iterable[str] = (),
) -> dict[str, str]:
    """Build an environment with only explicitly allowlisted secret variables."""
    current = dict(source or os.environ)
    allowlist = set(allowed_secret_names)
    safe: dict[str, str] = {}
    for name, value in current.items():
        if is_secret_name(name) and name not in allowlist:
            continue
        safe[name] = value
    return safe


def redacted_environment_names(environment: Mapping[str, str]) -> list[str]:
    """Return names of secret-shaped variables without exposing values."""
    return sorted(name for name in environment if is_secret_name(name))
