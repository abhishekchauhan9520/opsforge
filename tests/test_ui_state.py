"""Phase 6 UI state and provider status tests."""

from core.providers import NoopProvider, ProviderRegistry
from core.ui_state import PRIMARY_VIEWS, normalize_view, provider_status_summary


def test_primary_views_and_normalization() -> None:
    assert "Overview" in PRIMARY_VIEWS
    # The dead "AI Engineer" view was removed in P2: every listed view must render.
    assert "AI Engineer" not in PRIMARY_VIEWS
    assert normalize_view("AI Engineer") == "Overview"
    assert normalize_view("Unknown") == "Overview"
    assert normalize_view("Approvals") == "Approvals"


def test_provider_status_summary() -> None:
    registry = ProviderRegistry()
    registry.register("noop", NoopProvider())

    rows = provider_status_summary(registry)
    assert rows[0]["name"] == "noop"
    assert rows[0]["health_status"] == "available"
    assert "text_generation" in rows[0]["capabilities"]
