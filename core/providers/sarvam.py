"""Optional capability-oriented adapter for Sarvam-hosted inference."""

from __future__ import annotations

import os
from typing import Any

from core.providers.base import ProviderInfo

try:
    from openai import OpenAI
    from sarvamai import SarvamAI
except ImportError:  # pragma: no cover
    SarvamAI = None  # type: ignore[misc,assignment]
    OpenAI = None  # type: ignore[misc,assignment]


class SarvamProvider:
    """Lazy Sarvam adapter implementing the provider capability interfaces."""

    def __init__(
        self,
        api_key: str | None = None,
        openai_client: Any | None = None,
        sarvam_client: Any | None = None,
    ) -> None:
        self.api_key = api_key or os.getenv("SARVAM_API_KEY", "").strip()
        self._openai = openai_client
        self._sarvam = sarvam_client

        if not self.api_key:
            raise RuntimeError("SARVAM_API_KEY is required to initialize SarvamProvider")

        self._info = ProviderInfo(
            name="sarvam",
            model=os.getenv("SARVAM_MODEL", "sarvam-105b"),
            capabilities={
                "text_generation",
                "structured_output",
                "tool_calling",
                "embedding",
                "speech_to_text",
                "text_to_speech",
                "decision",
            },
            health_status="available",
            context_limit=8192,
            timeout=120,
            max_concurrency=1,
            structured_output=True,
            tool_calling=True,
            cancellation=False,
            privacy_classification="hosted",
            cost_category="per_request",
        )

    @property
    def info(self) -> ProviderInfo:
        return self._info

    def _get_openai(self) -> Any:
        if self._openai is None:
            if OpenAI is None:
                raise RuntimeError("The optional 'openai' SDK is not installed")
            self._openai = OpenAI(
                base_url="https://api.sarvam.ai/v2",
                api_key=self.api_key,
                timeout=65.0,
                max_retries=0,
            )
        return self._openai

    def _get_sarvam(self) -> Any:
        if self._sarvam is None:
            if SarvamAI is None:
                raise RuntimeError("The optional 'sarvamai' SDK is not installed")
            self._sarvam = SarvamAI(api_subscription_key=self.api_key, timeout=65.0)
        return self._sarvam

    async def generate(
        self,
        messages: list[dict[str, Any]],
        cancellation: Any | None = None,
    ) -> str:
        response = self._get_openai().chat.completions.create(
            model=os.getenv("SARVAM_MODEL", "sarvam-105b"),
            messages=messages,
            max_tokens=4096,
        )
        return str(getattr(response.choices[0].message, "content", "") or "")

    async def generate_structured(
        self,
        schema: dict[str, Any],
        messages: list[dict[str, Any]],
        cancellation: Any | None = None,
    ) -> dict[str, Any]:
        response = self._get_openai().chat.completions.create(
            model=os.getenv("SARVAM_MODEL", "sarvam-105b"),
            messages=messages,
            max_tokens=4096,
            response_format={"type": "json_object", "schema": schema},
        )
        content = getattr(response.choices[0].message, "content", "") or "{}"
        import json

        parsed = json.loads(content)
        return parsed if isinstance(parsed, dict) else {}

    async def generate_with_tools(
        self,
        tools: list[dict[str, Any]],
        messages: list[dict[str, Any]],
        cancellation: Any | None = None,
    ) -> list[dict[str, Any]]:
        response = self._get_openai().chat.completions.create(
            model=os.getenv("SARVAM_MODEL", "glm5.3-flash"),
            messages=messages,
            tools=tools,
            parallel_tool_calls=False,
            max_tokens=4096,
        )
        calls = getattr(response.choices[0].message, "tool_calls", None) or []
        return [
            {
                "id": str(getattr(call, "id", "")),
                "name": str(getattr(getattr(call, "function", None), "name", "")),
                "arguments": str(getattr(getattr(call, "function", None), "arguments", "")),
            }
            for call in calls
        ]

    async def embed(self, texts: list[str]) -> list[list[float]]:
        if not texts:
            return []
        response = self._get_openai().embeddings.create(
            model="embeddinggemma-2",
            input=texts,
        )
        return [
            [float(value) for value in (getattr(item, "embedding", []) or [])]
            for item in (getattr(response, "data", []) or [])
        ]

    async def transcribe(self, audio: bytes, language: str | None = None) -> str:
        from core.voice import transcribe_voice_command

        result = transcribe_voice_command(
            audio,
            self._get_sarvam(),
            language_code=language or "unknown",
        )
        return str(result.get("transcript", ""))

    async def synthesize(self, text: str, language: str | None = None) -> bytes:
        from core.voice import synthesize_p0_briefing

        return synthesize_p0_briefing(
            text,
            self._get_sarvam(),
            language_code=language or "en-IN",
        )

    async def decide(
        self,
        state: dict[str, Any],
        questions: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        response = self._get_sarvam().decisions.create(
            model="sarvam-prism",
            state=state,
            questions=questions,
        )
        answers = getattr(response, "answers", {}) or {}
        return [
            {
                "id": question_id,
                "choice": getattr(answer, "choice", None),
                "noul": getattr(answer, "noul", None),
                "score": getattr(answer, "score", None),
                "probabilities": getattr(answer, "probabilities", None) or {},
            }
            for question_id, answer in answers.items()
        ]
