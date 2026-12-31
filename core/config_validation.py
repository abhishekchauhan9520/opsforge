"""Startup configuration validation for local and hosted deployments."""

from __future__ import annotations

import os
from dataclasses import dataclass, field


@dataclass(frozen=True)
class ConfigurationReport:
    valid: bool
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def validate_startup_config(env: dict[str, str] | None = None) -> ConfigurationReport:
    """Validate configuration without requiring hosted credentials or model servers."""
    values = env if env is not None else dict(os.environ)
    errors: list[str] = []
    warnings: list[str] = []

    if values.get("OLLAMA_ENABLED", "") == "1":
        base_url = values.get("OLLAMA_BASE_URL", "http://127.0.0.1:11434/v1")
        if not (base_url.startswith("http://") or base_url.startswith("https://")):
            errors.append("OLLAMA_BASE_URL must use http:// or https://")

    if values.get("OPSFORGE_ACCESS_CODE", "").strip():
        if len(values["OPSFORGE_ACCESS_CODE"].strip()) < 8:
            warnings.append("OPSFORGE_ACCESS_CODE should be at least 8 characters")

    if not values.get("SARVAM_API_KEY", "").strip():
        warnings.append("Sarvam is optional; hosted and voice modalities are unavailable")

    return ConfigurationReport(valid=not errors, warnings=warnings, errors=errors)
