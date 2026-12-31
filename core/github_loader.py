"""Safe public GitHub repository zipball loader with strict caps and traversal guards."""

from __future__ import annotations

import io
import re
import urllib.request
import zipfile
from pathlib import PurePosixPath
from urllib.parse import quote

from core.github_http import safe_github_urlopen
from core.tools import validate_artifact_path

MAX_ZIP_BYTES = 10 * 1024 * 1024  # 10 MB zipball cap
MAX_FILES = 60
MAX_SINGLE_FILE_BYTES = 200 * 1024  # 200 KB per file

IGNORED_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    ".next",
    ".terraform",
    "vendor",
}

_GITHUB_URL_RE = re.compile(
    r"^https?://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?(?:/tree/([A-Za-z0-9_./-]+))?/?$"
)


def parse_github_repo_url(url: str) -> tuple[str, str, str]:
    """Validate and parse a public GitHub repo URL into (owner, repo, ref)."""
    cleaned = (url or "").strip()
    match = _GITHUB_URL_RE.match(cleaned)
    if not match:
        raise ValueError(
            f"Invalid public GitHub repository URL: {url!r}. Expected https://github.com/<owner>/<repo>."
        )
    owner, repo, ref = match.group(1), match.group(2), match.group(3) or "HEAD"
    return owner, repo, ref


def extract_safe_repo_files(
    zip_bytes: bytes,
    *,
    max_files: int = MAX_FILES,
    max_single_file_bytes: int = MAX_SINGLE_FILE_BYTES,
) -> dict[str, str]:
    """Extract DevOps text files safely from a GitHub zipball buffer."""
    if len(zip_bytes) > MAX_ZIP_BYTES:
        raise ValueError(f"Repository archive exceeds {MAX_ZIP_BYTES // (1024 * 1024)} MB safety cap.")

    artifacts: dict[str, str] = {}
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            if len(artifacts) >= max_files:
                break
            if info.file_size > max_single_file_bytes:
                continue

            parts = PurePosixPath(info.filename).parts
            # GitHub zipballs wrap files inside a single top-level "<repo>-<sha>/" folder
            rel_parts = parts[1:] if len(parts) > 1 else parts
            if not rel_parts:
                continue
            if any(p in IGNORED_DIRS for p in rel_parts):
                continue

            rel_path = "/".join(rel_parts)
            try:
                clean_path = validate_artifact_path(rel_path)
            except ValueError:
                continue

            with zf.open(info) as member:
                raw = member.read(max_single_file_bytes + 1)
            if len(raw) > max_single_file_bytes:
                continue
            if b"\x00" in raw:
                # Skip binary files
                continue
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                continue
            artifacts[clean_path] = text.replace("\r\n", "\n").replace("\r", "\n")

    return artifacts


def fetch_public_github_repo(
    url: str,
    *,
    timeout: float = 20.0,
    token: str | None = None,
) -> dict[str, str]:
    """Fetch a GitHub repo zipball over HTTPS with strict size and path limits.

    Without a token, only public repositories can be fetched from codeload.
    With a token, the authenticated GitHub API zipball endpoint also supports
    private repositories; the token is never included in URLs or error text.
    """
    owner, repo, ref = parse_github_repo_url(url)
    if token and token.strip():
        zip_url = (
            f"https://api.github.com/repos/{owner}/{repo}/zipball/"
            f"{quote(ref, safe='/')}"
        )
        headers = {
            "User-Agent": "OpsForge/1.0",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "Authorization": f"Bearer {token.strip()}",
        }
    else:
        zip_url = f"https://codeload.github.com/{owner}/{repo}/zip/{quote(ref, safe='/')}"
        headers = {"User-Agent": "OpsForge/1.0"}
    req = urllib.request.Request(zip_url, headers=headers)
    with safe_github_urlopen(req, timeout=timeout) as resp:
        data = resp.read(MAX_ZIP_BYTES + 1)
    if len(data) > MAX_ZIP_BYTES:
        raise ValueError(
            f"Repository zipball exceeded {MAX_ZIP_BYTES // (1024 * 1024)} MB safety cap."
        )
    return extract_safe_repo_files(data)
