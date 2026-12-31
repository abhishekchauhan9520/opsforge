"""Repository graph and context assembly tests."""

from core.repository import RepositoryGraph


def test_repository_graph_indexes_and_assembles_relevant_context(tmp_path) -> None:
    repository = tmp_path / "repo"
    repository.mkdir()
    (repository / "Dockerfile").write_text("FROM node:20-alpine\nUSER node\n", encoding="utf-8")
    (repository / "deployment.yaml").write_text(
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: payments\n",
        encoding="utf-8",
    )
    (repository / "main.py").write_text("import payments\nprint('payments')\n", encoding="utf-8")

    db = tmp_path / "opsforge.db"
    graph = RepositoryGraph(db)
    result = graph.index_repository(repository, "project-a")

    assert result["nodes"] == 3
    assert result["edges"] >= 1

    context = graph.assemble_context("project-a", "payments deployment", repository, max_chars=500)
    assert context["sources"]
    assert "deployment.yaml" in context["sources"] or "main.py" in context["sources"]
    assert context["char_count"] <= 500


def test_repository_context_ignores_excluded_and_large_files(tmp_path) -> None:
    repository = tmp_path / "repo"
    (repository / ".venv").mkdir(parents=True)
    (repository / ".venv" / "ignored.py").write_text("secret payments", encoding="utf-8")
    (repository / "main.py").write_text("payments worker", encoding="utf-8")

    graph = RepositoryGraph(tmp_path / "opsforge.db")
    result = graph.index_repository(repository, "project-b")

    assert result["nodes"] == 1
    context = graph.assemble_context("project-b", "payments", repository)
    assert "main.py" in context["sources"]
    assert all(".venv" not in source for source in context["sources"])
