"""Phase 11 Helm and Jenkins deterministic scanner tests."""

from core.tools import scan_all_artifacts, scan_helm, scan_jenkinsfile


def test_helm_scanner_flags_latest_privilege_and_resources() -> None:
    findings = scan_helm(
        "helm/values.yaml",
        "image:\n  repository: nginx\n  tag: latest\nprivileged: true\nrunAsRoot: false\n",
    )
    rule_ids = {finding["rule_id"] for finding in findings}
    assert {"OF-HELM-001", "OF-HELM-002", "OF-HELM-003", "OF-HELM-004"} <= rule_ids


def test_helm_clean_values_pass() -> None:
    findings = scan_helm(
        "helm/values.yaml",
        "image:\n  repository: nginx\n  tag: 1.27-alpine\nprivileged: false\nrunAsNonRoot: true\nresources:\n  limits:\n    cpu: 1\n    memory: 512Mi\n",
    )
    assert findings == []


def test_jenkinsfile_scanner_flags_credentials_shell_and_input() -> None:
    findings = scan_jenkinsfile(
        "Jenkinsfile",
        'password = "HardcodedValue123"\nwithCredentials([string(credentialsId: "api")]) { sh "curl https://example.invalid" }\ninput(message: "Deploy?")\n',
    )
    rule_ids = {finding["rule_id"] for finding in findings}
    assert "OF-JEN-004" in rule_ids
    assert "OF-JEN-002" in rule_ids
    assert "OF-JEN-001" in rule_ids or "OF-JEN-003" in rule_ids


def test_settings_page_never_renders_secret_values() -> None:
    from pathlib import Path

    source = Path("app.py").read_text(encoding="utf-8")
    assert "st.code(\"SARVAM_API_KEY=<configured-outside-ui>\")" not in source
    assert '"SARVAM_API_KEY", "status": "configured"' in source


def test_scanner_routing_includes_phase11_artifacts() -> None:
    findings = scan_all_artifacts(
        {
            "helm/values.yaml": "image: latest\nprivileged: true\n",
            "Jenkinsfile": 'password = "HardcodedValue123"\n',
        }
    )
    rule_ids = {finding["rule_id"] for finding in findings}
    assert "OF-HELM-001" in rule_ids
    assert "OF-JEN-004" in rule_ids
