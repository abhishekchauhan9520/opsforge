"""Local repository graph and context assembly primitives."""

from __future__ import annotations

import re
import sqlite3
from pathlib import Path
from typing import Any


class RepositoryGraph:
    """Index repository files and lightweight relationships for focused context assembly."""

    EXCLUDED_DIRS = {".git", ".venv", "node_modules", "dist", "build", "__pycache__", "runs"}
    MAX_FILE_BYTES = 1_000_000

    def __init__(self, db_path: Path | str = "opsforge.db") -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.db_path, timeout=30)
        connection.row_factory = sqlite3.Row
        return connection

    def _initialize(self) -> None:
        with self._connect() as db:
            db.execute("PRAGMA foreign_keys=ON")
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS repository_nodes (
                    project_id TEXT NOT NULL,
                    path TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    byte_count INTEGER NOT NULL,
                    summary TEXT NOT NULL DEFAULT '',
                    PRIMARY KEY(project_id, path)
                )
                """
            )
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS repository_edges (
                    project_id TEXT NOT NULL,
                    source_path TEXT NOT NULL,
                    target_path TEXT NOT NULL,
                    edge_type TEXT NOT NULL,
                    PRIMARY KEY(project_id, source_path, target_path, edge_type)
                )
                """
            )

    @staticmethod
    def _kind(path: Path) -> str:
        name = path.name.lower()
        if name == "dockerfile" or name.startswith("dockerfile"):
            return "docker"
        if path.suffix.lower() in {".yaml", ".yml"}:
            return "yaml"
        if path.suffix.lower() in {".tf", ".tfvars"}:
            return "terraform"
        if path.suffix.lower() in {".py", ".js", ".ts", ".tsx", ".jsx"}:
            return "code"
        if name in {"makefile", "jenkinsfile"}:
            return "automation"
        if "workflows" in path.parts:
            return "ci"
        return "file"

    def index_repository(self, repository: Path | str, project_id: str) -> dict[str, int]:
        root = Path(repository).resolve()
        import hashlib

        nodes: list[tuple[str, str, str, str, int, str]] = []
        edges: list[tuple[str, str, str, str]] = []
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            if any(part in self.EXCLUDED_DIRS for part in path.relative_to(root).parts):
                continue
            try:
                data = path.read_bytes()
            except OSError:
                continue
            if len(data) > self.MAX_FILE_BYTES:
                continue
            relative = path.relative_to(root).as_posix()
            text = data.decode("utf-8", errors="replace")
            sha = hashlib.sha256(data).hexdigest()
            kind = self._kind(path)
            summary = " | ".join(text.splitlines()[:20])[:500]
            nodes.append((project_id, relative, kind, sha, len(data), summary))

            if kind == "code":
                for match in re.findall(r"(?:from|import)\s+[\w.]+", text):
                    edges.append((project_id, relative, match.strip(), "import"))

        with self._connect() as db:
            db.execute("BEGIN")
            db.execute("DELETE FROM repository_edges WHERE project_id=?", (project_id,))
            db.execute("DELETE FROM repository_nodes WHERE project_id=?", (project_id,))
            db.executemany(
                """
                INSERT INTO repository_nodes(project_id, path, kind, sha256, byte_count, summary)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                nodes,
            )
            db.executemany(
                """
                INSERT OR IGNORE INTO repository_edges(project_id, source_path, target_path, edge_type)
                VALUES (?, ?, ?, ?)
                """,
                edges,
            )
        return {"nodes": len(nodes), "edges": len(edges)}

    def assemble_context(
        self,
        project_id: str,
        query: str,
        repository: Path | str,
        max_chars: int = 24_000,
    ) -> dict[str, Any]:
        root = Path(repository).resolve()
        terms = {term.lower() for term in re.findall(r"[a-z0-9_.-/]{3,}", query.lower())}
        relevant: list[tuple[int, str, str]] = []

        with self._connect() as db:
            rows = db.execute(
                "SELECT path, kind, summary FROM repository_nodes WHERE project_id=?",
                (project_id,),
            ).fetchall()

        for row in rows:
            haystack = f"{row['path']} {row['summary']}".lower()
            score = sum(1 for term in terms if term in haystack)
            if score:
                relevant.append((score, row["kind"], row["path"]))

        relevant.sort(key=lambda item: (-item[0], item[2]))
        blocks: list[str] = []
        used = 0
        sources: list[str] = []
        for _, kind, relative in relevant:
            path = root / relative
            if not path.is_file():
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            block = f"=== {kind.upper()}: {relative} ===\n{text}\n"
            if used + len(block) > max_chars:
                remaining = max_chars - used
                if remaining < 200:
                    break
                block = block[:remaining]
            blocks.append(block)
            sources.append(relative)
            used += len(block)

        return {
            "text": "\n".join(blocks),
            "sources": sources,
            "char_count": used,
        }
