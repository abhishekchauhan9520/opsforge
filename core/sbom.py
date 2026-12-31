"""Normalized SBOM and image finding helpers."""

from __future__ import annotations

import json
from typing import Any


def parse_sbom_or_vulnerability_json(raw: str, source: str = "sbom") -> dict[str, Any]:
    """Normalize common SBOM/vulnerability payload shapes without fabricating clean status."""
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        return {"valid": False, "components": 0, "vulnerabilities": [], "reason": "malformed JSON"}
    if not isinstance(payload, dict) and not isinstance(payload, list):
        return {"valid": False, "components": 0, "vulnerabilities": [], "reason": "unexpected payload shape"}

    findings: list[dict[str, Any]] = []
    component_count = 0

    if isinstance(payload, dict) and isinstance(payload.get("bomFormat"), str):
        components = payload.get("components", []) or []
        component_count = len(components) if isinstance(components, list) else 0
        for component in components:
            if not isinstance(component, dict):
                continue
            if component.get("vulnerabilities"):
                for vulnerability in component["vulnerabilities"]:
                    if isinstance(vulnerability, dict):
                        findings.append({
                            "rule_id": str(vulnerability.get("id", "SBOM-VULNERABILITY")),
                            "severity": str(vulnerability.get("severity", "UNKNOWN")).upper(),
                            "source": source,
                            "file": str(component.get("name", "unknown-component")),
                            "message": str(vulnerability.get("description", "SBOM vulnerability")),
                            "confidence": "deterministic",
                        })

    if isinstance(payload, dict) and isinstance(payload.get("Results"), list):
        for result in payload["Results"]:
            if not isinstance(result, dict):
                continue
            component_count += len(result.get("Packages", []) or []) if isinstance(result.get("Packages"), list) else 0
            for vulnerability in result.get("Vulnerabilities", []) or []:
                if not isinstance(vulnerability, dict):
                    continue
                findings.append({
                    "rule_id": str(vulnerability.get("VulnerabilityID", "TRIVY-VULNERABILITY")),
                    "severity": str(vulnerability.get("Severity", "UNKNOWN")).upper(),
                    "source": source,
                    "file": str(result.get("Target", "unknown-image")),
                    "message": str(vulnerability.get("Title", vulnerability.get("Description", "Image vulnerability"))),
                    "confidence": "deterministic",
                })

    critical = [finding for finding in findings if finding["severity"] == "CRITICAL"]
    high = [finding for finding in findings if finding["severity"] == "HIGH"]
    return {
        "valid": True,
        "components": component_count,
        "vulnerabilities": findings,
        "critical_count": len(critical),
        "high_count": len(high),
        "gate_block": bool(critical),
    }
