"""Offline unit tests for core/memory.py (cosine similarity, keyword fallback, caching, redaction)."""

from __future__ import annotations

import json
import math
from pathlib import Path
from unittest.mock import MagicMock

from core.memory import IncidentMemory, cosine_similarity, keyword_overlap_score


def test_cosine_similarity_math() -> None:
    assert math.isclose(cosine_similarity([1.0, 0.0], [1.0, 0.0]), 1.0, rel_tol=1e-6)
    assert math.isclose(cosine_similarity([1.0, 0.0], [0.0, 1.0]), 0.0, abs_tol=1e-6)
    assert math.isclose(cosine_similarity([1.0, 0.0], [-1.0, 0.0]), -1.0, rel_tol=1e-6)
    assert cosine_similarity([], []) == 0.0
    assert cosine_similarity([1.0], [1.0, 2.0]) == 0.0


def test_empty_runs_dir_returns_empty(tmp_path: Path) -> None:
    mem = IncidentMemory(runs_dir=tmp_path)
    assert mem.find_similar("OOMKilled Exit Code 137", gateway=None) == []


def test_keyword_fallback_and_redacted_indexing(tmp_path: Path) -> None:
    dummy_akia = "AKIA" + "IOSFODNN7EXAMPLE"
    sample = {
        "mission_id": "mission_oom_01",
        "rca": {
            "root_cause": f"payments-worker OOMKilled Exit Code 137 limit 512Mi leaked {dummy_akia}",
            "affected_resource": "deployment/payments-worker",
            "fix_commands": ["kubectl set resources deployment/payments-worker --limits=memory=1Gi"],
        },
    }
    (tmp_path / "mission_oom_01.json").write_text(
        json.dumps(sample, ensure_ascii=False),
        encoding="utf-8",
    )

    mem = IncidentMemory(runs_dir=tmp_path)
    # Offline (no gateway) -> keyword fallback
    hits = mem.find_similar("Container OOMKilled Exit Code 137 on payments-worker", gateway=None, top_k=2)
    assert len(hits) == 1
    assert hits[0]["mission_id"] == "mission_oom_01"
    assert hits[0]["method"] == "keyword_fallback"
    assert dummy_akia not in hits[0]["root_cause"]
    assert "[REDACTED_AWS_AKIA]" in hits[0]["root_cause"]

    # Exclude self mission_id
    assert mem.find_similar("OOMKilled", gateway=None, exclude_mission_id="mission_oom_01") == []


def test_embedding_similarity_and_index_caching(tmp_path: Path) -> None:
    m1 = {
        "mission_id": "m_oom",
        "rca": {
            "root_cause": "OOMKilled Exit Code 137 heap leak",
            "affected_resource": "pod/worker-1",
            "fix_commands": ["kubectl scale"],
        },
    }
    m2 = {
        "mission_id": "m_dns",
        "rca": {
            "root_cause": "CoreDNS timeout NXDOMAIN",
            "affected_resource": "svc/coredns",
            "fix_commands": ["kubectl rollout restart deploy/coredns"],
        },
    }
    (tmp_path / "m_oom.json").write_text(json.dumps(m1), encoding="utf-8")
    (tmp_path / "m_dns.json").write_text(json.dumps(m2), encoding="utf-8")

    gw = MagicMock()
    # First call embeds the 2 incident summaries in sorted filename order (m_dns, m_oom)
    gw.embed.side_effect = [
        [[0.0, 1.0], [1.0, 0.0]],
        [[0.98, 0.02]],
    ]
    mem = IncidentMemory(runs_dir=tmp_path)
    hits = mem.find_similar("memory limit OOMKilled", gateway=gw, top_k=1, min_score=0.55)
    assert len(hits) == 1
    assert hits[0]["mission_id"] == "m_oom"
    assert hits[0]["method"] == "embeddinggemma-2"
    assert (tmp_path / "memory_index.json").exists()

    # Second query should hit cached index (only 1 embed call for the query)
    gw2 = MagicMock()
    gw2.embed.return_value = [[0.01, 0.99]]
    hits2 = mem.find_similar("DNS lookup timeout", gateway=gw2, top_k=1, min_score=0.55)
    assert gw2.embed.call_count == 1
    assert hits2[0]["mission_id"] == "m_dns"


def test_keyword_overlap_score_bounds() -> None:
    assert keyword_overlap_score("", "anything") == 0.0
    assert keyword_overlap_score("alpha beta", "gamma delta") == 0.0
    score = keyword_overlap_score("oomkilled exit code 137", "oomkilled exit code 137 worker")
    assert 0.5 < score <= 1.0
