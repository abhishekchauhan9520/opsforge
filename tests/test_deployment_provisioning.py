import json
from pathlib import Path

import yaml


def test_compose_defines_ga_services() -> None:
    compose = yaml.safe_load(Path("docker-compose.yml").read_text(encoding="utf-8"))
    services = set(compose["services"])
    assert {"api", "worker", "streamlit", "next", "prometheus", "grafana"} <= services


def test_prometheus_targets_api_service() -> None:
    config = yaml.safe_load(Path("prometheus.yml").read_text(encoding="utf-8"))
    targets = config["scrape_configs"][0]["static_configs"][0]["targets"]
    assert targets == ["api:8000"]


def test_grafana_dashboard_is_valid_json() -> None:
    dashboard = json.loads(Path("grafana/dashboards/opsforge-production.json").read_text(encoding="utf-8"))
    assert dashboard["uid"] == "opsforge-production"
    assert len(dashboard["panels"]) == 3
