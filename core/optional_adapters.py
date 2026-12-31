"""Optional Mayura, Document AI, and voice adapter boundary classes."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

from core.gateway_http import SarvamHTTPError


@dataclass(frozen=True)
class AdapterResult:
    status: str
    provider: str
    model: str
    payload: dict[str, Any]


class MayuraAdapter:
    """Explicitly configured translation adapter boundary (POST https://api.sarvam.ai/translate)."""

    BASE_URL = "https://api.sarvam.ai"
    MAX_INPUT_CHARS = 1000  # mayura:v1 limit per the Sarvam translate API reference

    def __init__(self, sarvam_client: Any | None = None) -> None:
        self.sarvam_client = sarvam_client

    def translate(self, text: str, source_language: str, target_language: str) -> AdapterResult:
        if self.sarvam_client is None:
            return AdapterResult("UNAVAILABLE", "sarvam", "mayura", {"reason": "Sarvam provider not configured"})
        if not text.strip():
            raise ValueError("translation text must be non-empty")
        if len(text) > self.MAX_INPUT_CHARS:
            raise ValueError(
                f"mayura:v1 input exceeds {self.MAX_INPUT_CHARS} characters "
                f"(got {len(text)}); translate a shorter excerpt"
            )
        if not target_language.strip():
            raise ValueError("target_language must be a non-empty BCP-47 code")

        request = {
            "input": text,
            "source_language_code": source_language or "auto",
            "target_language_code": target_language,
            "model": "mayura:v1",
        }
        try:
            response = self.sarvam_client.post("/translate", json=request, base_url=self.BASE_URL)
            if hasattr(response, "raise_for_status"):
                response.raise_for_status()
            payload = response.json() if hasattr(response, "json") else response
            translated = payload.get("translated_text") if isinstance(payload, dict) else None
            if not isinstance(translated, str):
                raise SarvamHTTPError("translation response missing translated_text")
            return AdapterResult("SUCCESS", "sarvam", "mayura:v1", {"translated_text": translated})
        except SarvamHTTPError as exc:
            return AdapterResult("ERROR", "sarvam", "mayura:v1", {"reason": str(exc)})


class DocumentAIAdapter:
    """Explicitly configured Sarvam Vision document parsing boundary."""

    BASE_URL = "https://api.sarvam.ai"
    TERMINAL_STATES = {"completed", "partially_completed", "failed", "rejected"}

    def __init__(
        self,
        sarvam_client: Any | None = None,
        *,
        poll_interval: float = 5.0,
        max_polls: int = 120,
        download_timeout: float = 65.0,
    ) -> None:
        self.sarvam_client = sarvam_client
        self.poll_interval = poll_interval
        self.max_polls = max_polls
        self.download_timeout = download_timeout

    def parse(
        self,
        document_bytes: bytes,
        filename: str,
        *,
        language: str = "en-IN",
        output_format: str = "md",
    ) -> AdapterResult:
        if self.sarvam_client is None:
            return AdapterResult("UNAVAILABLE", "sarvam", "sarvam-vision", {"reason": "Sarvam provider not configured"})
        if not document_bytes:
            raise ValueError("document bytes must be non-empty")
        if output_format not in {"html", "md", "json"}:
            raise ValueError("output_format must be one of: html, md, json")

        fields = {"language": language, "output_format": output_format}
        try:
            submitted = self.sarvam_client.post_multipart(
                "/doc-ai/v1/job/parse",
                fields=fields,
                file_bytes=document_bytes,
                filename=filename,
                base_url=self.BASE_URL,
            )
            job_id = submitted.get("job_id")
            if not isinstance(job_id, str) or not job_id:
                raise SarvamHTTPError("Document AI response missing job_id")

            status = self._wait_for_terminal(job_id)
            if status["status"].lower() not in {"completed", "partially_completed"}:
                return AdapterResult("ERROR", "sarvam", "sarvam-vision", {"job_id": job_id, "status": status})

            download = self.sarvam_client.get(
                f"/doc-ai/v1/job/{job_id}/download-url",
                base_url=self.BASE_URL,
            )
            return AdapterResult(
                "SUCCESS",
                "sarvam",
                "sarvam-vision",
                {"job_id": job_id, "status": status, "download": download},
            )
        except SarvamHTTPError as exc:
            return AdapterResult("ERROR", "sarvam", "sarvam-vision", {"reason": str(exc), "endpoint": "parse"})

    def classify(
        self,
        document_bytes: bytes,
        filename: str,
        *,
        categories: list[dict[str, str]] | None = None,
        language: str = "en-IN",
    ) -> AdapterResult:
        if self.sarvam_client is None:
            return AdapterResult("UNAVAILABLE", "sarvam", "sarvam-vision", {"reason": "Sarvam provider not configured"})
        if not document_bytes:
            raise ValueError("document bytes must be non-empty")

        import json

        request = {"config": {"categories": categories}} if categories else {"config": {}}
        fields = {"language": language, "request": json.dumps(request)}
        try:
            submitted = self.sarvam_client.post_multipart(
                "/doc-ai/v1/job/classify",
                fields=fields,
                file_bytes=document_bytes,
                filename=filename,
                base_url=self.BASE_URL,
            )
            job_id = submitted.get("job_id")
            if not isinstance(job_id, str) or not job_id:
                raise SarvamHTTPError("Document AI response missing job_id")
            status = self._wait_for_terminal(job_id)
            if status["status"].lower() not in {"completed", "partially_completed"}:
                return AdapterResult("ERROR", "sarvam", "sarvam-vision", {"job_id": job_id, "status": status})
            results = self.sarvam_client.get(
                f"/doc-ai/v1/job/{job_id}/results",
                base_url=self.BASE_URL,
            )
            return AdapterResult("SUCCESS", "sarvam", "sarvam-vision", {"job_id": job_id, "status": status, "result": results})
        except SarvamHTTPError as exc:
            return AdapterResult("ERROR", "sarvam", "sarvam-vision", {"reason": str(exc)})

    def split(
        self,
        document_bytes: bytes,
        filename: str,
        *,
        categories: list[dict[str, str]] | None = None,
        classify_segments: bool = False,
        language: str = "en-IN",
    ) -> AdapterResult:
        if self.sarvam_client is None:
            return AdapterResult("UNAVAILABLE", "sarvam", "sarvam-vision", {"reason": "Sarvam provider not configured"})
        if not document_bytes:
            raise ValueError("document bytes must be non-empty")
        if classify_segments and not categories:
            raise ValueError("categories are required when classify_segments is true")

        import json

        config: dict[str, Any] = {"classify_segments": classify_segments}
        if categories:
            config["categories"] = categories
        try:
            submitted = self.sarvam_client.post_multipart(
                "/doc-ai/v1/job/split",
                fields={"language": language, "request": json.dumps({"config": config})},
                file_bytes=document_bytes,
                filename=filename,
                base_url=self.BASE_URL,
            )
            job_id = submitted.get("job_id")
            if not isinstance(job_id, str) or not job_id:
                raise SarvamHTTPError("Document AI response missing job_id")
            status = self._wait_for_terminal(job_id)
            if status["status"].lower() not in {"completed", "partially_completed"}:
                return AdapterResult("ERROR", "sarvam", "sarvam-vision", {"job_id": job_id, "status": status})
            results = self.sarvam_client.get(
                f"/doc-ai/v1/job/{job_id}/results",
                base_url=self.BASE_URL,
            )
            return AdapterResult("SUCCESS", "sarvam", "sarvam-vision", {"job_id": job_id, "status": status, "result": results})
        except SarvamHTTPError as exc:
            return AdapterResult("ERROR", "sarvam", "sarvam-vision", {"reason": str(exc)})

    def extract(
        self,
        document_bytes: bytes,
        filename: str,
        *,
        schema: dict[str, Any] | None = None,
        config_id: str | None = None,
        language: str = "en-IN",
        output_format: str = "json",
        mode: str = "basic",
    ) -> AdapterResult:
        if self.sarvam_client is None:
            return AdapterResult("UNAVAILABLE", "sarvam", "sarvam-vision", {"reason": "Sarvam provider not configured"})
        if not document_bytes:
            raise ValueError("document bytes must be non-empty")
        if schema is None and not config_id:
            raise ValueError("schema or config_id is required")
        if output_format not in {"json", "csv", "xlsx"}:
            raise ValueError("output_format must be one of: json, csv, xlsx")
        if mode not in {"basic", "advanced"}:
            raise ValueError("mode must be one of: basic, advanced")

        import json

        fields = {
            "language": language,
            "output_format": output_format,
            "mode": mode,
        }
        if schema is not None:
            fields["schema"] = json.dumps(schema)
        if config_id:
            fields["config_id"] = config_id

        try:
            submitted = self.sarvam_client.post_multipart(
                "/doc-ai/v1/job/extract",
                fields=fields,
                file_bytes=document_bytes,
                filename=filename,
                base_url=self.BASE_URL,
            )
            job_id = submitted.get("job_id")
            if not isinstance(job_id, str) or not job_id:
                raise SarvamHTTPError("Document AI response missing job_id")
            status = self._wait_for_terminal(job_id)
            if status["status"].lower() not in {"completed", "partially_completed"}:
                return AdapterResult("ERROR", "sarvam", "sarvam-vision", {"job_id": job_id, "status": status})
            results = self.sarvam_client.get(
                f"/doc-ai/v1/job/{job_id}/results",
                base_url=self.BASE_URL,
            )
            return AdapterResult("SUCCESS", "sarvam", "sarvam-vision", {"job_id": job_id, "status": status, "result": results})
        except SarvamHTTPError as exc:
            return AdapterResult("ERROR", "sarvam", "sarvam-vision", {"reason": str(exc)})

    def _wait_for_terminal(self, job_id: str) -> dict[str, object]:
        for _ in range(self.max_polls):
            status = self.sarvam_client.get(
                f"/doc-ai/v1/job/{job_id}/status",
                base_url=self.BASE_URL,
            )
            value = status.get("status")
            if isinstance(value, str) and value.lower() in self.TERMINAL_STATES:
                return status
            time.sleep(self.poll_interval)
        raise SarvamHTTPError("Document AI job did not reach a terminal state")

    def fetch_output_text(self, download_payload: dict[str, Any]) -> str:
        """Download a completed Parse job's output ZIP and extract its text.

        The Document AI parse output is a ZIP containing the primary converted
        document (Markdown/HTML/JSON) plus per-page metadata. This returns the
        text of the primary output file, preferring Markdown.
        """
        import io
        import zipfile
        from urllib.request import urlopen

        url = str((download_payload or {}).get("url", ""))
        if not url.startswith("https://"):
            raise SarvamHTTPError("parse output download payload missing a https URL")

        try:
            with urlopen(url, timeout=self.download_timeout) as response:
                archive_bytes = response.read()
        except Exception as exc:
            raise SarvamHTTPError(f"failed to download parse output: {exc}") from exc

        try:
            with zipfile.ZipFile(io.BytesIO(archive_bytes)) as archive:
                names = archive.namelist()
                candidates = [
                    name
                    for name in names
                    if "metadata" not in name.lower()
                    and any(name.lower().endswith(suffix) for suffix in (".md", ".markdown", ".html", ".json"))
                ]
                if not candidates:
                    raise SarvamHTTPError("parse output ZIP contains no text output file")
                preferred = candidates[0]
                return archive.read(preferred).decode("utf-8", errors="replace")
        except SarvamHTTPError:
            raise
        except Exception as exc:
            raise SarvamHTTPError(f"failed to read parse output ZIP: {exc}") from exc


def build_optional_adapters(api_key: str) -> tuple[MayuraAdapter, DocumentAIAdapter]:
    """Construct the optional adapters with a real stdlib REST client.

    The acceptance audit found SarvamHTTPClient was never instantiated, leaving
    Mayura/Document AI unreachable at runtime. This is the single call site that
    turns the adapters into working integrations; it raises without a key so
    no silent hosted call can ever be attempted.
    """
    key = (api_key or "").strip()
    if not key:
        raise RuntimeError("SARVAM_API_KEY required for optional Mayura and Document AI adapters")

    from core.gateway_http import SarvamHTTPClient

    client = SarvamHTTPClient(api_key=key, base_url=MayuraAdapter.BASE_URL)
    return MayuraAdapter(client), DocumentAIAdapter(client)

