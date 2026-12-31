"""Multi-repository mission scope validation."""

from __future__ import annotations

from pathlib import Path


class RepositoryScopeViolation(RuntimeError):
    pass


def validate_repository_roots(roots: list[str], allowed_roots: list[str] | None = None) -> list[str]:
    """Normalize repository roots and optionally reject roots outside the deployment allowlist."""
    normalized: list[str] = []
    allowlist = {str(Path(root).resolve()) for root in (allowed_roots or [])}
    for raw in roots:
        if not raw.strip():
            continue
        path = Path(raw).expanduser().resolve()
        if allowlist and str(path) not in allowlist:
            raise RepositoryScopeViolation(f"repository outside deployment scope: {raw}")
        if not path.exists():
            raise RepositoryScopeViolation(f"repository root does not exist: {raw}")
        if not path.is_dir():
            raise RepositoryScopeViolation(f"repository root is not a directory: {raw}")
        normalized.append(str(path))
    return normalized
