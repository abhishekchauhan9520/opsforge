"""Credential-safe HTTP redirects for GitHub API downloads."""

from __future__ import annotations

import urllib.request
from urllib.parse import urlsplit


class OriginAwareRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Do not forward credentials across origins or downgrade HTTPS redirects."""

    _SENSITIVE_HEADERS = (
        "Authorization",
        "Proxy-Authorization",
        "Cookie",
        "Cookie2",
    )

    @staticmethod
    def _origin(url: str) -> tuple[str, str, int | None]:
        parsed = urlsplit(url)
        return (
            parsed.scheme.lower(),
            (parsed.hostname or "").lower(),
            parsed.port,
        )

    def redirect_request(
        self,
        request: urllib.request.Request,
        response: object,
        code: int,
        message: str,
        headers: object,
        new_url: str,
    ) -> urllib.request.Request | None:
        source = urlsplit(request.full_url)
        target = urlsplit(new_url)
        if target.scheme.lower() not in {"http", "https"} or not target.hostname:
            return None
        if source.scheme.lower() == "https" and target.scheme.lower() != "https":
            return None

        redirected = super().redirect_request(
            request,
            response,
            code,
            message,
            headers,
            new_url,
        )
        if redirected is None:
            return None

        if self._origin(request.full_url) != self._origin(new_url):
            sensitive = {header.lower() for header in self._SENSITIVE_HEADERS}
            for header_store in (redirected.headers, redirected.unredirected_hdrs):
                for existing_header in tuple(header_store):
                    if existing_header.lower() in sensitive:
                        header_store.pop(existing_header, None)
        return redirected


def safe_github_urlopen(
    request: urllib.request.Request,
    *,
    timeout: float = 20.0,
):
    """Open a GitHub request with credentials stripped on cross-origin redirects."""
    opener = urllib.request.build_opener(OriginAwareRedirectHandler())
    return opener.open(request, timeout=timeout)
