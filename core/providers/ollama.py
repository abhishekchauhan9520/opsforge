"""Ollama local OpenAI-compatible provider adapter."""

from __future__ import annotations

import json
import os
from typing import Any
from urllib import request

from core.providers.base import ProviderInfo


class OllamaProvider:
    """Local Ollama provider using the OpenAI-compatible chat and embedding APIs."""

    def __init__(
        self,
        base_url: str | None = None,
        model: str | None = None,
        embedding_model: str | None = None,
        timeout: float = 120.0,
    ) -> None:
        self.base_url = (base_url or os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434/v1")).rstrip("/")
        if not (self.base_url.startswith("http://") or self.base_url.startswith("https://")):
            raise ValueError("OLLAMA_BASE_URL must use http:// or https://")
        self.model = (model or os.getenv("OLLAMA_MODEL", "")).strip()
        if not self.model:
            raise ValueError(
                "OLLAMA_MODEL must name an installed local model; "
                "OpsForge does not assume a default model."
            )
        self.embedding_model = (
            embedding_model or os.getenv("OLLAMA_EMBEDDING_MODEL", "nomic-embed-text")
        ).strip()
        self.timeout = timeout

        try:
            with request.urlopen(f"{self.base_url.rsplit('/v1', 1)[0]}/api/tags", timeout=2.0) as response:
                health_status = "available" if response.status == 200 else "unavailable"
        except Exception:
            health_status = "unavailable"

        self._info = ProviderInfo(
            name="ollama",
            model=self.model,
            capabilities={"text_generation", "structured_output", "tool_calling", "embedding"},
            health_status=health_status,
            context_limit=32_768,
            timeout=int(timeout),
            max_concurrency=1,
            structured_output=True,
            tool_calling=True,
            cancellation=True,
            privacy_classification="local",
            cost_category="local_compute",
        )

    @property
    def info(self) -> ProviderInfo:
        return self._info

    def refresh_health(self) -> dict[str, Any]:
        """Probe Ollama and list installed models without hosted fallback."""
        tags_url = f"{self.base_url.rsplit('/v1', 1)[0]}/api/tags"
        try:
            with request.urlopen(tags_url, timeout=2.0) as response:
                payload = json.loads(response.read().decode("utf-8"))
        except Exception as exc:
            return {"status": "unavailable", "reason": str(exc), "models": []}

        models = [str(model.get("name", "")) for model in payload.get("models", [])]
        model_installed = self.model in models
        embedding_installed = self.embedding_model in models
        status = "available" if model_installed else "model_missing"
        reason = "" if model_installed else f"configured model missing: {self.model}"
        if not embedding_installed:
            reason = f"{reason}; embedding model missing: {self.embedding_model}".strip("; ")
        return {
            "status": status,
            "reason": reason,
            "models": models,
            "model_installed": model_installed,
            "embedding_model_installed": embedding_installed,
        }

    def require_available(self) -> None:
        health = self.refresh_health()
        if health["status"] != "available":
            raise RuntimeError(f"Ollama unavailable: {health['reason']}")

    def _post(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        body = json.dumps(payload).encode("utf-8")
        req = request.Request(
            f"{self.base_url}/{path.lstrip('/')}",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with request.urlopen(req, timeout=self.timeout) as response:
            return json.loads(response.read().decode("utf-8"))

    async def generate(self, messages: list[dict[str, Any]], cancellation: Any | None = None) -> str:
        self.require_available()
        response = self._post("chat/completions", {
            "model": self.model,
            "messages": messages,
            "stream": False,
            "temperature": 0,
        })
        return str(response.get("choices", [{}])[0].get("message", {}).get("content", "") or "")

    async def generate_structured(
        self,
        schema: dict[str, Any],
        messages: list[dict[str, Any]],
        cancellation: Any | None = None,
    ) -> dict[str, Any]:
        self.require_available()
        response = self._post("chat/completions", {
            "model": self.model,
            "messages": messages,
            "stream": False,
            "temperature": 0,
            "response_format": {"type": "json_object", "schema": schema},
        })
        content = response.get("choices", [{}])[0].get("message", {}).get("content", "{}")
        parsed = json.loads(content)
        return parsed if isinstance(parsed, dict) else {}

    async def generate_with_tools(
        self,
        tools: list[dict[str, Any]],
        messages: list[dict[str, Any]],
        cancellation: Any | None = None,
    ) -> list[dict[str, Any]]:
        self.require_available()
        response = self._post("chat/completions", {
            "model": self.model,
            "messages": messages,
            "tools": tools,
            "tool_choice": "auto",
            "stream": False,
            "temperature": 0,
        })
        calls = response.get("choices", [{}])[0].get("message", {}).get("tool_calls", []) or []
        return [
            {
                "id": str(call.get("id", "")),
                "name": str(call.get("function", {}).get("name", "")),
                "arguments": str(call.get("function", {}).get("arguments", "")),
            }
            for call in calls
        ]

    async def embed(self, texts: list[str]) -> list[list[float]]:
        if not texts:
            return []
        self.require_available()
        response = self._post("embeddings", {"model": self.embedding_model, "input": texts})
        return [[float(value) for value in item.get("embedding", [])] for item in response.get("data", [])]
