"""Capability-oriented provider interfaces for provider-independent inference."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


class ProviderUnavailableError(RuntimeError):
    """A provider is temporarily unreachable (connection/timeout/5xx).

    Missions park in WAITING_FOR_MODEL instead of failing: the outage may
    clear, and the mission can be resumed without losing completed work.
    """


class ToolUnavailableError(RuntimeError):
    """The active provider lacks a capability required by an agent.

    Missions park in WAITING_FOR_TOOL (e.g. a tool-calling request against a
    provider without the tool_calling capability).
    """


@dataclass(frozen=True)
class ProviderInfo:
    """Static metadata about a provider."""
    name: str
    model: str | None = None
    capabilities: set[str] = field(default_factory=set)
    health_status: str = "unknown"
    context_limit: int | None = None
    timeout: int | None = None
    max_concurrency: int | None = None
    structured_output: bool = False
    tool_calling: bool = False
    cancellation: bool = False
    privacy_classification: str = "unknown"
    cost_category: str = "unknown"


class TextGenerationProvider(ABC):
    """Generate free-form text responses."""

    @abstractmethod
    async def generate(
        self,
        messages: list[dict[str, Any]],
        cancellation: Any | None = None,
    ) -> str:
        ...

    @property
    @abstractmethod
    def info(self) -> ProviderInfo:
        ...


class StructuredOutputProvider(ABC):
    """Generate structured JSON output against a schema."""

    @abstractmethod
    async def generate_structured(
        self,
        schema: dict[str, Any],
        messages: list[dict[str, Any]],
        cancellation: Any | None = None,
    ) -> dict[str, Any]:
        ...

    @property
    @abstractmethod
    def info(self) -> ProviderInfo:
        ...


class ToolCallingProvider(ABC):
    """Generate tool calls and optional free-form text."""

    @abstractmethod
    async def generate_with_tools(
        self,
        tools: list[dict[str, Any]],
        messages: list[dict[str, Any]],
        cancellation: Any | None = None,
    ) -> list[dict[str, Any]]:
        ...

    @property
    @abstractmethod
    def info(self) -> ProviderInfo:
        ...


class EmbeddingProvider(ABC):
    """Produce vector embeddings for retrieval."""

    @abstractmethod
    async def embed(self, texts: list[str]) -> list[list[float]]:
        ...

    @property
    @abstractmethod
    def info(self) -> ProviderInfo:
        ...


class SpeechToTextProvider(ABC):
    """Transcribe audio to text."""

    @abstractmethod
    async def transcribe(
        self,
        audio: bytes,
        language: str | None = None,
    ) -> str:
        ...

    @property
    @abstractmethod
    def info(self) -> ProviderInfo:
        ...


class TextToSpeechProvider(ABC):
    """Synthesize text to audio."""

    @abstractmethod
    async def synthesize(
        self,
        text: str,
        language: str | None = None,
    ) -> bytes:
        ...

    @property
    @abstractmethod
    def info(self) -> ProviderInfo:
        ...


class DecisionProvider(ABC):
    """Structured yes/no or choice decisions for release gates."""

    @abstractmethod
    async def decide(
        self,
        state: dict[str, Any],
        questions: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        ...

    @property
    @abstractmethod
    def info(self) -> ProviderInfo:
        ...
