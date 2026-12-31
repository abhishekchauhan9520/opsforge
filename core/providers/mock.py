"""Deterministic mock provider for CI and offline provider tests."""

from __future__ import annotations

from typing import Any

from core.providers.base import ProviderInfo


class MockProvider:
    """Predictable provider for capability and failure-mode tests."""

    def __init__(self, *, fail: str | None = None) -> None:
        self.fail = fail
        self._info = ProviderInfo(
            name="mock",
            model="mock-model",
            capabilities={
                "text_generation",
                "structured_output",
                "tool_calling",
                "embedding",
                "decision",
            },
            health_status="available",
            context_limit=32_768,
            timeout=30,
            max_concurrency=1,
            structured_output=True,
            tool_calling=True,
            cancellation=True,
            privacy_classification="local",
            cost_category="free",
        )

    @property
    def info(self) -> ProviderInfo:
        return self._info

    def _raise_if_configured(self) -> None:
        if self.fail:
            raise RuntimeError(f"mock provider failure: {self.fail}")

    async def generate(self, messages: list[dict[str, Any]], cancellation: Any | None = None) -> str:
        self._raise_if_configured()
        return "mock response"

    async def generate_structured(
        self,
        schema: dict[str, Any],
        messages: list[dict[str, Any]],
        cancellation: Any | None = None,
    ) -> dict[str, Any]:
        self._raise_if_configured()
        properties = schema.get("properties", {}) if isinstance(schema, dict) else {}
        if isinstance(properties, dict):
            return {key: False if value.get("type") == "boolean" else 0.0 if value.get("type") == "number" else "" for key, value in properties.items()}
        return {}

    async def generate_with_tools(
        self,
        tools: list[dict[str, Any]],
        messages: list[dict[str, Any]],
        cancellation: Any | None = None,
    ) -> list[dict[str, Any]]:
        self._raise_if_configured()
        return []

    async def embed(self, texts: list[str]) -> list[list[float]]:
        self._raise_if_configured()
        return [[float(index + 1), 0.0] for index, _ in enumerate(texts)]

    async def decide(
        self,
        state: dict[str, Any],
        questions: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        self._raise_if_configured()
        return [{"id": str(question), "noul": 0.0} for question in questions]
