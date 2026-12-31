"""Terraform plan and SBOM normalization tests."""

from core.sbom import parse_sbom_or_vulnerability_json
from core.terraform_plan import parse_terraform_plan_json


def test_terraform_destroy_and_replace_require_human_review() -> None:
    plan = parse_terraform_plan_json(
        '{"resource_changes":[{"address":"aws_instance.api","change":{"actions":["delete","create"]}},{"address":"aws_s3_bucket.logs","change":{"actions":["delete"]}},{"address":"aws_s3_bucket.assets","change":{"actions":["update"]}}]}'
    )
    assert plan["valid"] is True
    assert plan["replacements"] == ["aws_instance.api"]
    assert plan["deletes"] == ["aws_s3_bucket.logs"]
    assert plan["updates"] == ["aws_s3_bucket.assets"]
    assert plan["destructive"] is True
    assert plan["human_review_required"] is True


def test_terraform_malformed_plan_never_reports_clean() -> None:
    plan = parse_terraform_plan_json("not-json")
    assert plan["valid"] is False
    assert plan["total_changes"] == 0


def test_trivy_sbom_normalization_and_gate_block() -> None:
    sbom = parse_sbom_or_vulnerability_json(
        '{"Results":[{"Target":"payments:latest","Packages":[{}],"Vulnerabilities":[{"VulnerabilityID":"CVE-123","Severity":"CRITICAL","Title":"Known issue"}]}]}',
        source="trivy",
    )
    assert sbom["valid"] is True
    assert sbom["components"] == 1
    assert sbom["critical_count"] == 1
    assert sbom["gate_block"] is True
