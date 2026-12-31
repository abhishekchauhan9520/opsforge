"""Phase 7 optional modality and hosted-adapter tests."""

from pathlib import Path

import pytest

from core.gateway_http import SarvamHTTPError
from core.modalities import ModalityRegistry
from core.optional_adapters import DocumentAIAdapter, MayuraAdapter


def test_modality_registry_requires_explicit_configuration() -> None:
    registry = ModalityRegistry()
    statuses = {item.name: item for item in registry.status()}

    assert statuses["stt"].enabled is False
    assert statuses["tts"].enabled is False
    assert statuses["translation"].enabled is False

    with pytest.raises(RuntimeError):
        registry.require("stt")


def test_configured_modality_status_but_no_silent_fallback() -> None:
    registry = ModalityRegistry(sarvam_api_key="test-key")
    assert registry.require("dictate").model == "dictate-v1-2026-11-05"


def test_optional_adapters_never_fabricate_success() -> None:
    translation = MayuraAdapter().translate("hello", "en-IN", "hi-IN")
    document = DocumentAIAdapter().parse(b"pdf bytes", "report.pdf")

    assert translation.status == "UNAVAILABLE"
    assert document.status == "UNAVAILABLE"


def test_mayura_adapter_success_payload_and_request_shape() -> None:
    class FakeTranslationClient:
        def __init__(self) -> None:
            self.request = None

        def post(self, path: str, *, json: dict[str, object], base_url: str | None = None) -> dict[str, object]:
            self.request = (path, json, base_url)
            return {"translated_text": "नमस्ते"}

    client = FakeTranslationClient()
    result = MayuraAdapter(client).translate("hello", "en-IN", "hi-IN")

    assert result.status == "SUCCESS"
    assert result.payload == {"translated_text": "नमस्ते"}
    # The authoritative endpoint is POST https://api.sarvam.ai/translate (NOT /v2/...).
    assert client.request == (
        "/translate",
        {
            "input": "hello",
            "source_language_code": "en-IN",
            "target_language_code": "hi-IN",
            "model": "mayura:v1",
        },
        "https://api.sarvam.ai",
    )


def test_mayura_adapter_enforces_1000_char_limit() -> None:
    class FakeTranslationClient:
        def post(self, path: str, *, json: dict[str, object], base_url: str | None = None) -> dict[str, object]:
            return {"translated_text": "ok"}

    with pytest.raises(ValueError, match="1000 characters"):
        MayuraAdapter(FakeTranslationClient()).translate("x" * 1001, "en-IN", "hi-IN")


def test_build_optional_adapters_factory_wires_real_client() -> None:
    from core.optional_adapters import build_optional_adapters

    with pytest.raises(RuntimeError, match="SARVAM_API_KEY"):
        build_optional_adapters("")
        build_optional_adapters("   ")

    mayura, docai = build_optional_adapters("test-key")
    assert mayura.sarvam_client is not None
    assert docai.sarvam_client is not None
    # Mayura targets the root API origin, not the /v2 Token Factory base.
    assert mayura.sarvam_client.base_url == "https://api.sarvam.ai"
    assert mayura.sarvam_client.api_key == "test-key"


def test_document_ai_endpoints_match_official_api_reference() -> None:
    """Live verification found /download 404s; the official route is /download-url."""
    source = (Path(__file__).resolve().parent.parent / "core" / "optional_adapters.py").read_text(
        encoding="utf-8"
    )

    assert "/doc-ai/v1/job/{job_id}/download-url" in source
    assert "/doc-ai/v1/job/{job_id}/download\"" not in source
    assert "/doc-ai/v1/job/parse" in source
    assert "/doc-ai/v1/job/{job_id}/status" in source
    assert "/doc-ai/v1/job/{job_id}/results" in source


def test_document_ai_fetch_output_text_extracts_markdown_from_zip() -> None:
    import io
    import zipfile
    from unittest.mock import patch

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("output.md", "# Parsed runbook\nOOMKilled Exit Code 137")
        archive.writestr("pages/metadata.json", "{}")

    class FakeResponse:
        def __init__(self, payload: bytes) -> None:
            self._payload = payload

        def read(self) -> bytes:
            return self._payload

        def __enter__(self) -> "FakeResponse":
            return self

        def __exit__(self, *args: object) -> None:
            return None

    fake_open = lambda url, timeout=0: FakeResponse(buffer.getvalue())  # noqa: E731

    adapter = DocumentAIAdapter(object(), poll_interval=0, max_polls=2)
    with patch("urllib.request.urlopen", fake_open):
        text = adapter.fetch_output_text({"url": "https://example.invalid/output.zip"})

    assert "OOMKilled" in text

    # A payload without an https URL must be rejected, never silently accepted.
    with pytest.raises(SarvamHTTPError, match="https"):
        adapter.fetch_output_text({"url": "http://insecure.example/output.zip"})


def test_document_ai_parse_success_and_payload_shape() -> None:
    class FakeDocumentClient:
        def __init__(self) -> None:
            self.multipart = None

        def post_multipart(self, path: str, **kwargs: object) -> dict[str, object]:
            self.multipart = (path, kwargs)
            return {"job_id": "job-123"}

        def get(self, path: str, **kwargs: object) -> dict[str, object]:
            if path.endswith("/status"):
                return {"status": "completed"}
            return {"method": "GET", "url": "https://example.invalid/results.zip"}

    client = FakeDocumentClient()
    result = DocumentAIAdapter(client, poll_interval=0, max_polls=2).parse(
        b"pdf-data", "report.pdf", language="hi-IN", output_format="md"
    )

    assert result.status == "SUCCESS"
    assert result.payload["job_id"] == "job-123"
    assert client.multipart is not None
    assert client.multipart[0] == "/doc-ai/v1/job/parse"


def test_document_ai_validation_and_terminal_failure() -> None:
    class RejectedDocumentClient:
        def post_multipart(self, path: str, **kwargs: object) -> dict[str, object]:
            return {"job_id": "job-rejected"}

        def get(self, path: str, **kwargs: object) -> dict[str, object]:
            return {"status": "rejected"}

    rejected = DocumentAIAdapter(RejectedDocumentClient(), poll_interval=0, max_polls=2)
    result = rejected.parse(b"pdf-data", "report.pdf")

    assert result.status == "ERROR"
    assert result.payload["job_id"] == "job-rejected"

    with pytest.raises(ValueError, match="output_format"):
        rejected.parse(b"pdf-data", "report.pdf", output_format="markdown")


def test_document_ai_extract_requires_schema_or_config() -> None:
    class FakeDocumentClient:
        def post_multipart(self, path: str, **kwargs: object) -> dict[str, object]:
            return {"job_id": "job-456"}

    adapter = DocumentAIAdapter(FakeDocumentClient(), poll_interval=0, max_polls=2)
    with pytest.raises(ValueError, match="schema or config_id"):
        adapter.extract(b"pdf-data", "invoice.pdf")


def test_mayura_adapter_validation_and_missing_text() -> None:
    class FakeTranslationClient:
        def post(self, path: str, *, json: dict[str, object]) -> dict[str, object]:
            return {"translated_text": "ok"}

    with pytest.raises(ValueError, match="non-empty"):
        MayuraAdapter(FakeTranslationClient()).translate("  ", "en-IN", "hi-IN")
