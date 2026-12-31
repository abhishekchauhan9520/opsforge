"""External scanner availability and normalization tests."""

from core.scanner_integrations import (
    detect_all_scanners,
    normalize_external_output,
    run_scanner_json,
)


def test_trivy_normalization_and_malformed_output() -> None:
    raw = '{"Results":[{"Target":"Dockerfile","Vulnerabilities":[{"VulnerabilityID":"CVE-123","Severity":"CRITICAL","Title":"Known issue"}]}]}'
    findings = normalize_external_output("trivy", raw)

    assert len(findings) == 1
    assert findings[0]["rule_id"] == "CVE-123"
    assert findings[0]["severity"] == "CRITICAL"
    assert findings[0]["source"] == "trivy"

    malformed = normalize_external_output("trivy", "not-json")
    assert malformed[0]["severity"] == "UNKNOWN"
    assert malformed[0]["confidence"] == "malformed"


def test_unknown_scanner_never_fabricates_clean_output() -> None:
    findings = normalize_external_output("made-up-scanner", '{"anything": true}')
    assert findings[0]["confidence"] == "malformed"
    assert "Unsupported scanner" in findings[0]["message"]


def test_shape_mismatch_is_reported_not_clean() -> None:
    # semgrep emits a dict; a list payload is a shape mismatch
    findings = normalize_external_output("semgrep", '[{"check_id": "x"}]')
    assert findings[0]["confidence"] == "malformed"
    assert "Unexpected semgrep JSON shape" in findings[0]["message"]


def test_severity_unknown_values_are_normalized() -> None:
    raw = '{"Results":[{"Target":"Dockerfile","Vulnerabilities":[{"VulnerabilityID":"CVE-9","Severity":"WeirdSev","Title":"x"}]}]}'
    findings = normalize_external_output("trivy", raw)
    assert findings[0]["severity"] == "UNKNOWN"


def test_valid_empty_results_stay_clean() -> None:
    findings = normalize_external_output("gitleaks", "[]")
    assert findings == []


def test_detect_all_scanners_reports_every_supported_scanner() -> None:
    report = detect_all_scanners()
    names = {entry["name"] for entry in report}
    assert {"trivy", "semgrep", "gitleaks", "checkov"} <= names
    assert all(entry["status"] in {"AVAILABLE", "UNAVAILABLE"} for entry in report)


def test_scanner_execution_is_controlled_not_direct_subprocess() -> None:
    from pathlib import Path

    source = Path("core/scanner_integrations.py").read_text(encoding="utf-8")
    assert "ControlledCommandRunner" in source
    assert "argument_grammars" in source
    assert "subprocess.run(" not in source


def test_unavailable_scanner_is_explicit(tmp_path) -> None:
    result = run_scanner_json("opsforge-never-installed", tmp_path, ["--format", "json"])
    assert result["status"] == "UNAVAILABLE"
    assert result["findings"] == []
