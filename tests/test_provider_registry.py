"""Offline provider-registry tests."""

import asyncio

import pytest

from core.providers import MockProvider, NoopProvider, ProviderRegistry


def test_noop_provider_and_registry() -> None:
    registry = ProviderRegistry()
    noop = NoopProvider()
    registry.register("noop", noop)

    assert registry.get("noop") is noop
    assert registry.list_available() == ["noop"]
    assert registry.capability_match(["text_generation", "decision"] ) == ["noop"]
    assert registry.first_for(["embedding"]) is noop


def test_mock_provider_structured_output_and_failure() -> None:
    mock = MockProvider()
    result = asyncio.run(mock.generate_structured(
        {"properties": {"approved": {"type": "boolean"}, "score": {"type": "number"}}},
        [{"role": "user", "content": "test"}],
    ))
    assert result == {"approved": False, "score": 0.0}

    failed = MockProvider(fail="timeout")
    try:
        asyncio.run(failed.generate([], None))
    except RuntimeError as exc:
        assert "timeout" in str(exc)
    else:
        raise AssertionError("mock failure was not raised")


def test_ollama_rejects_invalid_base_url() -> None:
    from core.providers.ollama import OllamaProvider

    with pytest.raises(ValueError, match="http://"):
        OllamaProvider(base_url="localhost:11434/v1", model="qwen3:14b")


def test_ollama_model_missing_does_not_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    from core.providers.ollama import OllamaProvider

    def missing_health(*args: object, **kwargs: object) -> object:
        raise RuntimeError("offline")

    monkeypatch.setattr("urllib.request.urlopen", missing_health)
    provider = OllamaProvider(
        base_url="http://127.0.0.1:11434/v1",
        model="qwen3:14b",
        embedding_model="nomic-embed-text",
    )

    health = provider.refresh_health()
    assert health["status"] == "unavailable"

    with pytest.raises(RuntimeError, match="Ollama unavailable"):
        provider.require_available()
