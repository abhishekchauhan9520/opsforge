"""Provider registry and configuration."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any


class ProviderRegistry:
    """Discover and manage capability providers by name."""

    def __init__(self, config_path: str | None = None) -> None:
        self._providers: dict[str, Any] = {}
        self._config_path = config_path or os.getenv("OPSFORGE_PROVIDERS", "")
        self._load_config()

    def _load_config(self) -> None:
        if not self._config_path or not Path(self._config_path).exists():
            return
        try:
            with open(self._config_path, encoding="utf-8") as f:
                self._config = json.load(f)
        except Exception:
            self._config = {}

    def register(
        self,
        name: str,
        provider: Any,
    ) -> None:
        self._providers[name] = provider

    def get(self, name: str) -> Any | None:
        return self._providers.get(name)

    def list_available(self) -> list[str]:
        return list(self._providers.keys())

    def capability_match(
        self,
        required: list[str],
    ) -> list[str]:
        """Return provider names that satisfy all required capabilities."""
        available = []
        for name, provider in self._providers.items():
            info = getattr(provider, "info", None)
            caps = set(getattr(info, "capabilities", set()))
            if all(cap in caps for cap in required):
                available.append(name)
        return available

    def first_for(self, required: list[str]) -> Any | None:
        """Return the first registered provider matching every capability."""
        for name in self.capability_match(required):
            provider = self.get(name)
            if provider is not None:
                return provider
        return None

    def select_for_execution(self) -> Any:
        """Select the configured execution provider without silent hosted fallback.

        Precedence:
        1. Explicit OPSFORGE_PROVIDER selection.
        2. Ollama when OLLAMA_ENABLED=1 (local-first).
        3. Configured Sarvam provider.
        4. Explicit mock provider.
        5. Noop provider for offline/deterministic operation.

        An explicitly requested but unavailable provider is an error. A selected
        provider outage is handled by the gateway/orchestrator; it is never
        silently replaced by a different provider.
        """
        requested = os.getenv("OPSFORGE_PROVIDER", "").strip().lower()
        if requested:
            provider = self.get(requested)
            if provider is None:
                raise RuntimeError(
                    f"OPSFORGE_PROVIDER={requested!r} is not available; "
                    f"registered providers: {', '.join(self.list_available()) or 'none'}"
                )
            return provider

        if os.getenv("OLLAMA_ENABLED", "").strip() == "1":
            provider = self.get("ollama")
            if provider is None:
                raise RuntimeError(
                    "OLLAMA_ENABLED=1 but the Ollama provider was not registered"
                )
            return provider

        for name in ("sarvam", "mock", "noop"):
            provider = self.get(name)
            if provider is not None:
                return provider

        raise RuntimeError("no OpsForge execution provider is configured")

    @classmethod
    def create_default(cls, include_sarvam: bool = True) -> ProviderRegistry:
        """Create a local-first registry; Sarvam is opt-in via SARVAM_API_KEY."""
        from core.providers.noop import NoopProvider

        registry = cls()
        registry.register("noop", NoopProvider())
        requested_provider = os.getenv("OPSFORGE_PROVIDER", "").strip().lower()

        if (
            os.getenv("OLLAMA_ENABLED", "").strip() == "1"
            or requested_provider == "ollama"
        ):
            from core.providers.ollama import OllamaProvider

            registry.register("ollama", OllamaProvider())

        if (
            os.getenv("OPSFORGE_MOCK_PROVIDER", "").strip() == "1"
            or requested_provider == "mock"
        ):
            from core.providers.mock import MockProvider

            registry.register("mock", MockProvider())

        if include_sarvam:
            api_key = os.getenv("SARVAM_API_KEY", "").strip()
            if api_key:
                from core.providers.sarvam import SarvamProvider

                registry.register("sarvam", SarvamProvider(api_key=api_key))
        return registry
