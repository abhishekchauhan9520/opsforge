"""Deterministic no-op providers for offline missions and tests."""

from __future__ import annotations

from typing import Any

from core.providers.base import ProviderInfo


class NoopProvider:
    """Offline provider that intentionally performs no hosted inference."""

    def __init__(self) -> None:
        self._info = ProviderInfo(
            name="noop",
            model="deterministic",
            capabilities={
                "text_generation",
                "structured_output",
                "tool_calling",
                "embedding",
                "decision",
            },
            health_status="available",
            privacy_classification="local",
            cost_category="free",
        )

    @property
    def info(self) -> ProviderInfo:
        return self._info

    async def generate(self, messages: list[dict[str, Any]], cancellation: Any | None = None) -> str:
        return ""

    async def generate_structured(
        self,
        schema: dict[str, Any],
        messages: list[dict[str, Any]],
        cancellation: Any | None = None,
    ) -> dict[str, Any]:
        return {}

    async def generate_with_tools(
        self,
        tools: list[dict[str, Any]],
        messages: list[dict[str, Any]],
        cancellation: Any | None = None,
    ) -> list[dict[str, Any]]:
        return []

    async def embed(self, texts: list[str]) -> list[list[float]]:
        return []

    async def transcribe(self, audio: bytes, language: str | None = None) -> str:
        return ""

    async def synthesize(self, text: str, language: str | None = None) -> bytes:
        return b""

    async def decide(
        self,
        state: dict[str, Any],
        questions: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        return []
