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
        OllamaProvider(base_url="localhost:11434/v1", model="test-model")


def test_ollama_requires_an_explicit_model(monkeypatch: pytest.MonkeyPatch) -> None:
    from core.providers.ollama import OllamaProvider

    monkeypatch.delenv("OLLAMA_MODEL", raising=False)
    with pytest.raises(ValueError, match="OLLAMA_MODEL"):
        OllamaProvider()


def test_ollama_model_missing_does_not_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    from core.providers.ollama import OllamaProvider

    def missing_health(*args: object, **kwargs: object) -> object:
        raise RuntimeError("offline")

    monkeypatch.setattr("urllib.request.urlopen", missing_health)
    provider = OllamaProvider(
        base_url="http://127.0.0.1:11434/v1",
        model="test-model",
        embedding_model="nomic-embed-text",
    )

    health = provider.refresh_health()
    assert health["status"] == "unavailable"

    with pytest.raises(RuntimeError, match="Ollama unavailable"):
        provider.require_available()



def test_execution_provider_prefers_local_ollama(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OLLAMA_ENABLED", "1")
    monkeypatch.delenv("OPSFORGE_PROVIDER", raising=False)
    registry = ProviderRegistry()
    local = object()
    hosted = object()
    registry.register("ollama", local)
    registry.register("sarvam", hosted)

    assert registry.select_for_execution() is local


def test_explicit_execution_provider_overrides_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OLLAMA_ENABLED", "1")
    monkeypatch.setenv("OPSFORGE_PROVIDER", "sarvam")
    registry = ProviderRegistry()
    local = object()
    hosted = object()
    registry.register("ollama", local)
    registry.register("sarvam", hosted)

    assert registry.select_for_execution() is hosted


def test_missing_explicit_execution_provider_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OPSFORGE_PROVIDER", "ollama")
    registry = ProviderRegistry()
    with pytest.raises(RuntimeError, match="not available"):
        registry.select_for_execution()


def test_create_default_registers_explicit_ollama_without_enable_flag(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from core.providers.ollama import OllamaProvider

    class HealthyOllamaResponse:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

    monkeypatch.setenv("OPSFORGE_PROVIDER", "ollama")
    monkeypatch.delenv("OLLAMA_ENABLED", raising=False)
    monkeypatch.setenv("OLLAMA_MODEL", "local-test-model")
    monkeypatch.setattr(
        "urllib.request.urlopen",
        lambda *_args, **_kwargs: HealthyOllamaResponse(),
    )

    registry = ProviderRegistry.create_default(include_sarvam=False)

    assert isinstance(registry.get("ollama"), OllamaProvider)
    assert registry.select_for_execution() is registry.get("ollama")
