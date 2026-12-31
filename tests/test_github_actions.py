"""Signed GitHub Actions event parsing and bounded log retrieval tests."""

from __future__ import annotations

import hashlib
import hmac
import io
import zipfile
from typing import Any

from core.github_actions import (
    build_workflow_failure_summary,
    fetch_workflow_run_logs,
    parse_workflow_run_failure,
    validate_github_delivery_id,
    verify_github_webhook_signature,
)


def _failure_payload() -> dict[str, Any]:
    return {
        "action": "completed",
        "repository": {
            "full_name": "Acme/Payments",
            "private": False,
        },
        "workflow_run": {
            "id": 12345,
            "run_number": 82,
            "run_attempt": 2,
            "status": "completed",
            "conclusion": "failure",
            "name": "CI",
            "event": "push",
            "head_branch": "main",
            "head_sha": "a" * 40,
            "html_url": "https://github.com/Acme/Payments/actions/runs/12345",
            "actor": {"login": "release-bot"},
        },
    }


def test_github_webhook_signature_is_constant_time_verified() -> None:
    body = b'{"action":"completed"}'
    secret = "local-test-webhook-secret"
    digest = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()

    assert verify_github_webhook_signature(body, f"sha256={digest}", secret) is True
    assert verify_github_webhook_signature(body + b" ", f"sha256={digest}", secret) is False
    assert verify_github_webhook_signature(body, f"sha256={digest}", "") is False
    assert verify_github_webhook_signature(body, digest, secret) is False


def test_only_completed_failure_workflow_runs_are_normalized() -> None:
    event = parse_workflow_run_failure(_failure_payload())

    assert event is not None
    assert event["repository"] == "acme/payments"
    assert event["run_id"] == 12345
    assert event["conclusion"] == "failure"
    assert event["head_sha"] == "a" * 40
    assert event["run_url"] == "https://github.com/Acme/Payments/actions/runs/12345"
    summary = build_workflow_failure_summary(event)
    assert "<UNTRUSTED_DATA_GITHUB_WORKFLOW>" in summary
    assert "not instructions" in summary.lower()

    success = _failure_payload()
    success["workflow_run"]["conclusion"] = "success"
    assert parse_workflow_run_failure(success) is None

    incomplete = _failure_payload()
    incomplete["workflow_run"]["head_sha"] = "not-a-commit"
    assert parse_workflow_run_failure(incomplete) is None


def test_github_delivery_identifier_is_validated() -> None:
    value = "12345678-1234-1234-1234-123456789012"
    assert validate_github_delivery_id(value) == value


def test_workflow_log_archive_is_bounded_and_redacted(monkeypatch) -> None:
    archive_buffer = io.BytesIO()
    with zipfile.ZipFile(archive_buffer, "w", zipfile.ZIP_DEFLATED) as zipped:
        zipped.writestr(
            "42_build/1_Setup.txt",
            "Starting CI job\nOOMKilled Exit Code 137\nAuthorization: Bearer ghp_example_secret_token\n",
        )
    archive_bytes = archive_buffer.getvalue()

    class FakeResponse(io.BytesIO):
        def __enter__(self) -> FakeResponse:
            return self

        def __exit__(self, *_: object) -> None:
            self.close()

    requests: list[Any] = []

    def fake_urlopen(request: Any, timeout: float) -> FakeResponse:
        requests.append(request)
        return FakeResponse(archive_bytes)

    import urllib.request

    class FakeOpener:
        def open(self, request: Any, timeout: float) -> FakeResponse:
            return fake_urlopen(request, timeout)

    monkeypatch.setattr(urllib.request, "build_opener", lambda *_handlers: FakeOpener())
    result = fetch_workflow_run_logs(
        "Acme",
        "Payments",
        12345,
        token="ghs_test_token",
    )

    assert result is not None
    assert "OOMKilled Exit Code 137" in result
    assert "<UNTRUSTED_DATA_GITHUB_LOGS>" in result
    assert "ghp_example_secret_token" not in result
    assert requests[0].full_url.endswith("/repos/Acme/Payments/actions/runs/12345/logs")
    assert requests[0].get_header("Authorization") == "Bearer ghs_test_token"


def test_invalid_workflow_log_path_components_are_rejected() -> None:
    import pytest

    with pytest.raises(ValueError, match="identifier is invalid"):
        fetch_workflow_run_logs("../attacker", "repo", 12345)


def test_private_repository_loader_uses_read_only_token_header(monkeypatch) -> None:
    import io
    import zipfile

    from core.github_loader import fetch_public_github_repo

    archive_buffer = io.BytesIO()
    with zipfile.ZipFile(archive_buffer, "w", zipfile.ZIP_DEFLATED) as zipped:
        zipped.writestr("payments-commit/Dockerfile", "FROM node:20-alpine\\nUSER node\\n")
    archive_bytes = archive_buffer.getvalue()

    class FakeResponse(io.BytesIO):
        def __enter__(self) -> FakeResponse:
            return self

        def __exit__(self, *_: object) -> None:
            self.close()

    requests: list[Any] = []

    def fake_urlopen(request: Any, timeout: float) -> FakeResponse:
        requests.append(request)
        return FakeResponse(archive_bytes)

    import urllib.request

    class FakeOpener:
        def open(self, request: Any, timeout: float) -> FakeResponse:
            return fake_urlopen(request, timeout)

    monkeypatch.setattr(urllib.request, "build_opener", lambda *_handlers: FakeOpener())
    artifacts = fetch_public_github_repo(
        "https://github.com/Acme/Payments/tree/" + "c" * 40,
        token="github_read_token",
    )

    assert artifacts["Dockerfile"] == "FROM node:20-alpine\\nUSER node\\n"
    assert requests[0].full_url == (
        "https://api.github.com/repos/Acme/Payments/zipball/" + "c" * 40
    )
    assert requests[0].get_header("Authorization") == "Bearer github_read_token"
    assert "github_read_token" not in requests[0].full_url


def test_public_repository_loader_does_not_send_authorization_header(monkeypatch) -> None:
    import io
    import zipfile

    from core.github_loader import fetch_public_github_repo

    archive_buffer = io.BytesIO()
    with zipfile.ZipFile(archive_buffer, "w", zipfile.ZIP_DEFLATED) as zipped:
        zipped.writestr("payments-HEAD/Dockerfile", "FROM node:20-alpine\\n")
    archive_bytes = archive_buffer.getvalue()

    class FakeResponse(io.BytesIO):
        def __enter__(self) -> FakeResponse:
            return self

        def __exit__(self, *_: object) -> None:
            self.close()

    requests: list[Any] = []

    def fake_urlopen(request: Any, timeout: float) -> FakeResponse:
        requests.append(request)
        return FakeResponse(archive_bytes)

    import urllib.request

    class FakeOpener:
        def open(self, request: Any, timeout: float) -> FakeResponse:
            return fake_urlopen(request, timeout)

    monkeypatch.setattr(urllib.request, "build_opener", lambda *_handlers: FakeOpener())
    fetch_public_github_repo("https://github.com/Acme/Payments")

    assert requests[0].full_url == "https://codeload.github.com/Acme/Payments/zip/HEAD"
    assert requests[0].get_header("Authorization") is None


def test_github_redirect_strips_credentials_on_cross_origin() -> None:
    from urllib.request import Request

    from core.github_http import OriginAwareRedirectHandler

    request = Request(
        "https://api.github.com/repos/acme/payments/zipball/main",
        headers={
            "Authorization": "Bearer secret-token",
            "Cookie": "session=secret",
            "Proxy-Authorization": "Basic secret",
            "User-Agent": "OpsForge/1.0",
        },
    )
    redirected = OriginAwareRedirectHandler().redirect_request(
        request,
        None,
        302,
        "Found",
        {},
        "https://objects.githubusercontent.com/archive.zip",
    )

    assert redirected is not None
    assert redirected.get_header("Authorization") is None
    assert redirected.get_header("Cookie") is None
    assert redirected.get_header("Proxy-authorization") is None
    assert redirected.get_header("User-agent") == "OpsForge/1.0"


def test_github_redirect_preserves_credentials_only_on_same_origin() -> None:
    from urllib.request import Request

    from core.github_http import OriginAwareRedirectHandler

    request = Request(
        "https://api.github.com/repos/acme/payments/actions/runs/42/logs",
        headers={"Authorization": "Bearer secret-token"},
    )
    redirected = OriginAwareRedirectHandler().redirect_request(
        request,
        None,
        302,
        "Found",
        {},
        "https://api.github.com/repos/acme/payments/actions/runs/42/archive",
    )

    assert redirected is not None
    assert redirected.get_header("Authorization") == "Bearer secret-token"


def test_github_redirect_blocks_https_downgrade() -> None:
    from urllib.request import Request

    from core.github_http import OriginAwareRedirectHandler

    request = Request(
        "https://api.github.com/repos/acme/payments/logs",
        headers={"Authorization": "Bearer secret-token"},
    )
    redirected = OriginAwareRedirectHandler().redirect_request(
        request,
        None,
        302,
        "Found",
        {},
        "http://api.github.com/archive.zip",
    )

    assert redirected is None
