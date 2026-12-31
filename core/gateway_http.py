"""Stdlib HTTP transport for optional Sarvam REST capabilities."""

from __future__ import annotations

import json
import mimetypes
import uuid
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


class SarvamHTTPError(RuntimeError):
    """Safe, redacted transport error for Sarvam HTTP calls."""


class SarvamHTTPClient:
    """Minimal API-subscription-key HTTP client for REST endpoints."""

    def __init__(
        self,
        api_key: str,
        base_url: str = "https://api.sarvam.ai/v2",
        timeout: float = 65.0,
    ) -> None:
        if not api_key.strip():
            raise SarvamHTTPError("Sarvam API key not configured")
        self.api_key = api_key.strip()
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def post(self, path: str, *, json: dict[str, object] | None = None, base_url: str | None = None) -> dict[str, object]:
        url = f"{(base_url or self.base_url).rstrip('/')}/{path.lstrip('/')}"
        body = json_module.dumps(json or {}).encode("utf-8")
        request = Request(
            url,
            data=body,
            method="POST",
            headers={
                "api-subscription-key": self.api_key,
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
        )
        try:
            with urlopen(request, timeout=self.timeout) as response:
                payload = response.read()
        except HTTPError as exc:
            try:
                detail = exc.read().decode("utf-8", errors="replace")
            except Exception:
                detail = ""
            raise SarvamHTTPError(f"Sarvam HTTP {exc.code}: {detail or exc.reason}") from exc
        except URLError as exc:
            raise SarvamHTTPError(f"Sarvam connection failed: {exc.reason}") from exc

        try:
            decoded = json_module.loads(payload.decode("utf-8"))
        except json_module.JSONDecodeError as exc:
            raise SarvamHTTPError("Sarvam returned invalid JSON") from exc
        if not isinstance(decoded, dict):
            raise SarvamHTTPError("Sarvam returned an unexpected JSON shape")
        return decoded

    def post_multipart(
        self,
        path: str,
        *,
        fields: dict[str, str],
        file_bytes: bytes,
        filename: str,
        content_type: str | None = None,
        base_url: str | None = None,
    ) -> dict[str, object]:
        boundary = f"opsforge-{uuid.uuid4().hex}"
        body = bytearray()

        for name, value in fields.items():
            body.extend(f"--{boundary}\r\n".encode())
            body.extend(f'Content-Disposition: form-data; name="{name}"\r\n\r\n'.encode())
            body.extend(value.encode("utf-8") + b"\r\n")

        mime = content_type or mimetypes.guess_type(filename)[0] or "application/octet-stream"
        body.extend(f"--{boundary}\r\n".encode())
        body.extend(
            f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'.encode()
        )
        body.extend(f"Content-Type: {mime}\r\n\r\n".encode())
        body.extend(file_bytes + b"\r\n")
        body.extend(f"--{boundary}--\r\n".encode())

        origin = (base_url or self.base_url).rstrip("/")
        url = f"{origin}/{path.lstrip('/')}"
        request = Request(
            url,
            data=bytes(body),
            method="POST",
            headers={
                "api-subscription-key": self.api_key,
                "Content-Type": f"multipart/form-data; boundary={boundary}",
                "Accept": "application/json",
            },
        )
        try:
            with urlopen(request, timeout=self.timeout) as response:
                payload = response.read()
        except HTTPError as exc:
            try:
                detail = exc.read().decode("utf-8", errors="replace")
            except Exception:
                detail = ""
            raise SarvamHTTPError(f"Sarvam HTTP {exc.code}: {detail or exc.reason}") from exc
        except URLError as exc:
            raise SarvamHTTPError(f"Sarvam connection failed: {exc.reason}") from exc

        try:
            decoded = json_module.loads(payload.decode("utf-8"))
        except json_module.JSONDecodeError as exc:
            raise SarvamHTTPError("Sarvam returned invalid JSON") from exc
        if not isinstance(decoded, dict):
            raise SarvamHTTPError("Sarvam returned an unexpected JSON shape")
        return decoded

    def get(self, path: str, *, base_url: str | None = None) -> dict[str, object]:
        origin = (base_url or self.base_url).rstrip("/")
        url = f"{origin}/{path.lstrip('/')}"
        request = Request(
            url,
            method="GET",
            headers={
                "api-subscription-key": self.api_key,
                "Accept": "application/json",
            },
        )
        try:
            with urlopen(request, timeout=self.timeout) as response:
                payload = response.read()
        except HTTPError as exc:
            try:
                detail = exc.read().decode("utf-8", errors="replace")
            except Exception:
                detail = ""
            raise SarvamHTTPError(f"Sarvam HTTP {exc.code}: {detail or exc.reason}") from exc
        except URLError as exc:
            raise SarvamHTTPError(f"Sarvam connection failed: {exc.reason}") from exc

        try:
            decoded = json_module.loads(payload.decode("utf-8"))
        except json_module.JSONDecodeError as exc:
            raise SarvamHTTPError("Sarvam returned invalid JSON") from exc
        if not isinstance(decoded, dict):
            raise SarvamHTTPError("Sarvam returned an unexpected JSON shape")
        return decoded


json_module = json
