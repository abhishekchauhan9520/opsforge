"""Lightweight semantic incident memory using stdlib cosine similarity (zero numpy)."""

from __future__ import annotations

import json
import math
import re
from pathlib import Path
from typing import Any

from core.state import OpsState
from core.tools import redact_sensitive_text

INDEX_FILENAME = "memory_index.json"
MAX_EMBED_WORDS = 5000  # Well below the ~6,500-word / 8,192-token pre-estimation limit.
QUERY_PREFIX = "task: search result | query: "
DOC_PREFIX_TEMPLATE = "title: {title} | text: "

_STOPWORDS = {
    "the", "and", "for", "with", "that", "this", "from", "into", "was", "were",
    "are", "has", "have", "had", "not", "but", "our", "you", "your", "can",
    "will", "been", "being", "over", "under", "after", "before", "when", "where",
    "what", "which", "who", "how", "why", "all", "any", "one", "two", "out",
    "due", "per", "via", "also", "then", "than", "more", "some", "such", "only",
}


def cosine_similarity(vec_a: list[float], vec_b: list[float]) -> float:
    """Compute pure-stdlib cosine similarity between two equal-length float vectors."""
    if not vec_a or not vec_b or len(vec_a) != len(vec_b):
        return 0.0
    dot = 0.0
    norm_a = 0.0
    norm_b = 0.0
    for a, b in zip(vec_a, vec_b, strict=True):
        dot += a * b
        norm_a += a * a
        norm_b += b * b
    if norm_a <= 0.0 or norm_b <= 0.0:
        return 0.0
    return dot / (math.sqrt(norm_a) * math.sqrt(norm_b))


def _tokenize(text: str) -> set[str]:
    tokens = re.findall(r"[a-z0-9][a-z0-9_/-]{2,}", text.lower())
    return {t for t in tokens if t not in _STOPWORDS}


def keyword_overlap_score(query: str, candidate: str) -> float:
    """Fallback lexical similarity score in [0.0, 1.0] based on token overlap."""
    q_tokens = _tokenize(query)
    c_tokens = _tokenize(candidate)
    if not q_tokens or not c_tokens:
        return 0.0
    overlap = len(q_tokens & c_tokens)
    denom = math.sqrt(len(q_tokens) * len(c_tokens))
    return overlap / denom if denom > 0 else 0.0


def truncate_for_embedding(text: str, max_words: int = MAX_EMBED_WORDS) -> str:
    """Safely truncate text below the embeddinggemma-2 ~6,500-word pre-tokenization cap."""
    words = text.split()
    if len(words) <= max_words:
        return text.strip()
    return " ".join(words[:max_words])


def format_query_for_embedding(query_text: str) -> str:
    """Apply required embeddinggemma-2 retrieval query task prefix."""
    body = truncate_for_embedding(query_text)
    if body.startswith(QUERY_PREFIX):
        return body
    return f"{QUERY_PREFIX}{body}"


def format_document_for_embedding(text: str, title: str = "none") -> str:
    """Apply required embeddinggemma-2 document indexing prefix."""
    clean_title = (title or "none").strip() or "none"
    body = truncate_for_embedding(text)
    prefix = DOC_PREFIX_TEMPLATE.format(title=clean_title)
    if body.startswith("title: ") and " | text: " in body[:80]:
        return body
    return f"{prefix}{body}"


def _build_summary_text(record: dict[str, Any]) -> str:
    parts = [
        str(record.get("affected_resource", "")),
        str(record.get("root_cause", "")),
        " ".join(str(c) for c in (record.get("fix_commands") or [])),
    ]
    raw = " | ".join(p for p in parts if p).strip()
    redacted, _ = redact_sensitive_text(raw)
    return redacted


def _extract_mission_records(data: Any) -> list[dict[str, Any]]:
    """Extract redacted incident records with populated RCA from run JSON files."""
    candidates: list[dict[str, Any]] = []
    if isinstance(data, dict):
        if isinstance(data.get("missions"), dict):
            for mdata in data["missions"].values():
                if isinstance(mdata, dict) and isinstance(mdata.get("state"), dict):
                    candidates.append(mdata["state"])
        elif isinstance(data.get("state"), dict):
            candidates.append(data["state"])
        else:
            candidates.append(data)

    records: list[dict[str, Any]] = []
    for st in candidates:
        rca = st.get("rca")
        if not isinstance(rca, dict):
            continue
        root_cause = str(rca.get("root_cause", "")).strip()
        if not root_cause:
            continue
        mission_id = str(st.get("mission_id", "")).strip()
        if not mission_id:
            continue
        red_rc, _ = redact_sensitive_text(root_cause)
        red_res, _ = redact_sensitive_text(str(rca.get("affected_resource", "")))
        red_fixes = [
            redact_sensitive_text(str(cmd))[0]
            for cmd in (rca.get("fix_commands") or [])
        ]
        rec = {
            "mission_id": mission_id,
            "root_cause": red_rc,
            "affected_resource": red_res,
            "fix_commands": red_fixes,
        }
        rec["summary_text"] = _build_summary_text(rec)
        records.append(rec)
    return records


class IncidentMemory:
    """Scans past runs/*.json artifacts and recalls similar RCA incidents."""

    def __init__(self, runs_dir: Path | str = "runs") -> None:
        self.runs_dir = Path(runs_dir)
        self.index_path = self.runs_dir / INDEX_FILENAME

    def _load_index(self) -> dict[str, list[float]]:
        if not self.index_path.exists():
            return {}
        try:
            raw = json.loads(self.index_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}
        if not isinstance(raw, dict):
            return {}
        cleaned: dict[str, list[float]] = {}
        for k, v in raw.items():
            if isinstance(k, str) and isinstance(v, list):
                cleaned[k] = [float(x) for x in v]
        return cleaned

    def _save_index(self, index: dict[str, list[float]]) -> None:
        try:
            self.runs_dir.mkdir(parents=True, exist_ok=True)
            self.index_path.write_text(
                json.dumps(index, ensure_ascii=False),
                encoding="utf-8",
            )
        except OSError:
            pass

    def load_records(self, exclude_mission_id: str | None = None) -> list[dict[str, Any]]:
        """Scan runs/*.json for past missions with a populated RCA (redacted)."""
        if not self.runs_dir.exists():
            return []
        seen: set[str] = set()
        results: list[dict[str, Any]] = []
        for path in sorted(self.runs_dir.glob("*.json")):
            if path.name == INDEX_FILENAME:
                continue
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            for rec in _extract_mission_records(data):
                mid = rec["mission_id"]
                if exclude_mission_id and mid == exclude_mission_id:
                    continue
                if mid in seen:
                    continue
                seen.add(mid)
                results.append(rec)
        return results

    def find_similar(
        self,
        query_text: str,
        gateway: Any | None = None,
        *,
        top_k: int = 2,
        min_score: float = 0.55,
        state: OpsState | None = None,
        exclude_mission_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return up to top_k redacted past incidents similar to query_text.

        Uses Sarvam embeddinggemma-2 cosine similarity with cached embeddings in
        runs/memory_index.json, falling back cleanly to keyword overlap if
        embeddings are unavailable or offline.
        """
        red_query, _ = redact_sensitive_text(query_text or "")
        if not red_query.strip():
            return []

        records = self.load_records(exclude_mission_id=exclude_mission_id)
        if not records:
            return []

        used_embeddings = False
        scored: list[tuple[float, dict[str, Any]]] = []

        if gateway is not None and hasattr(gateway, "embed"):
            index = self._load_index()
            missing = [r for r in records if r["mission_id"] not in index]
            if missing:
                texts_to_embed = [
                    format_document_for_embedding(r["summary_text"], title=r["mission_id"])
                    for r in missing
                ]
                new_vecs = gateway.embed(
                    texts=texts_to_embed,
                    model="embeddinggemma-2",
                    agent="memory",
                    state=state,
                )
                if new_vecs and len(new_vecs) == len(missing):
                    for rec, vec in zip(missing, new_vecs, strict=True):
                        index[rec["mission_id"]] = vec
                    self._save_index(index)

            # Only proceed with vector scoring if every candidate has an embedding
            if all(r["mission_id"] in index for r in records):
                prefixed_query = format_query_for_embedding(red_query)
                q_vecs = gateway.embed(
                    texts=[prefixed_query],
                    model="embeddinggemma-2",
                    agent="memory",
                    state=state,
                )
                if q_vecs and len(q_vecs) == 1:
                    q_vec = q_vecs[0]
                    used_embeddings = True
                    for rec in records:
                        sim = cosine_similarity(q_vec, index[rec["mission_id"]])
                        scored.append((sim, rec))

        if not used_embeddings:
            # Keyword-overlap fallback (offline / endpoint unavailable)
            fallback_min = min(min_score, 0.15)
            for rec in records:
                sim = keyword_overlap_score(red_query, rec["summary_text"])
                if sim >= fallback_min:
                    scored.append((sim, rec))
        else:
            scored = [(s, r) for s, r in scored if s >= min_score]

        scored.sort(key=lambda pair: pair[0], reverse=True)
        out: list[dict[str, Any]] = []
        for sim, rec in scored[:top_k]:
            out.append(
                {
                    "mission_id": rec["mission_id"],
                    "score": round(float(sim), 4),
                    "root_cause": rec["root_cause"],
                    "affected_resource": rec["affected_resource"],
                    "fix_commands": rec["fix_commands"],
                    "method": "embeddinggemma-2" if used_embeddings else "keyword_fallback",
                }
            )
        return out
