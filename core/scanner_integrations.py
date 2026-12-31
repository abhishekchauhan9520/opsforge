"""Availability and output normalization for external security scanners."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

SCANNER_NAMES = ("trivy", "semgrep", "gitleaks", "checkov")

SEVERITY_ORDER = {"UNKNOWN": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def detect_scanner(name: str) -> dict[str, Any]:
    """Detect executable availability and best-effort version without fabricating success."""
    executable = shutil.which(name)
    if executable is None:
        return {"name": name, "status": "UNAVAILABLE", "version": None, "executable": None}

    try:
        from core.tool_registry import ControlledCommandRunner

        runner = ControlledCommandRunner(
            allowed_executables={name: executable},
            timeout_seconds=15,
            argument_grammars={name: ("--version",)},
        )
        result = runner.run(name, ["--version"], cwd=".")
        if result["status"] != "ok":
            return {"name": name, "status": "UNAVAILABLE", "version": None, "executable": executable}
        version = (result["stdout"] or result["stderr"]).strip().splitlines()[0] if (result["stdout"] or result["stderr"]).strip() else None
        return {"name": name, "status": "AVAILABLE", "version": version, "executable": executable}
    except (OSError, TimeoutError):
        return {"name": name, "status": "UNAVAILABLE", "version": None, "executable": executable}


def detect_all_scanners() -> list[dict[str, Any]]:
    """Report availability for every supported scanner without running scans."""
    return [detect_scanner(name) for name in SCANNER_NAMES]


def _malformed(scanner: str, reason: str) -> list[dict[str, Any]]:
    return [{
        "rule_id": f"EXT-{scanner.upper()}-MALFORMED",
        "severity": "UNKNOWN",
        "confidence": "malformed",
        "message": reason,
        "source": scanner,
    }]


def normalize_external_output(scanner: str, raw_output: str) -> list[dict[str, Any]]:
    """Parse supported JSON output into normalized OpsForge findings.

    Unknown scanners and unexpected payload shapes NEVER report an empty
    (clean) result; they are reported as malformed so a missing parser
    cannot fabricate a passing scan.
    """
    if scanner not in SCANNER_NAMES:
        return _malformed(scanner, f"Unsupported scanner: {scanner}")

    try:
        payload = json.loads(raw_output)
    except json.JSONDecodeError:
        return _malformed(scanner, "Malformed scanner output")

    findings: list[dict[str, Any]] = []
    if scanner == "trivy" and isinstance(payload, dict):
        for result in payload.get("Results", []) or []:
            target = str(result.get("Target", ""))
            for vulnerability in result.get("Vulnerabilities", []) or []:
                findings.append({
                    "rule_id": str(vulnerability.get("VulnerabilityID", f"EXT-{scanner.upper()}")),
                    "severity": str(vulnerability.get("Severity", "UNKNOWN")).upper(),
                    "confidence": "deterministic",
                    "file": target,
                    "message": str(vulnerability.get("Title", vulnerability.get("Description", "External finding"))),
                    "source": scanner,
                })
    elif scanner == "semgrep" and isinstance(payload, dict):
        for result in payload.get("results", []) or []:
            findings.append({
                "rule_id": str(result.get("check_id", f"EXT-{scanner.upper()}")),
                "severity": str(result.get("extra", {}).get("severity", "UNKNOWN")).upper(),
                "confidence": "deterministic",
                "file": str(result.get("path", "")),
                "message": str(result.get("extra", {}).get("message", "External finding")),
                "source": scanner,
            })
    elif scanner == "gitleaks" and isinstance(payload, list):
        for result in payload:
            findings.append({
                "rule_id": str(result.get("RuleID", f"EXT-{scanner.upper()}")),
                "severity": "CRITICAL",
                "confidence": "deterministic",
                "file": str(result.get("File", "")),
                "message": str(result.get("Description", "Secret detected")),
                "source": scanner,
            })
    elif scanner == "checkov" and isinstance(payload, dict):
        failed = payload.get("results", {}).get("failed_checks", []) or []
        for result in failed:
            findings.append({
                "rule_id": str(result.get("check_id", f"EXT-{scanner.upper()}")),
                "severity": str(result.get("severity", "HIGH")).upper(),
                "confidence": "deterministic",
                "file": str(result.get("repo_file_path", result.get("file_path", ""))),
                "message": str(result.get("check_name", "External finding")),
                "source": scanner,
            })
    else:
        return _malformed(scanner, f"Unexpected {scanner} JSON shape")

    for finding in findings:
        finding["severity"] = finding["severity"].upper() if finding["severity"].upper() in SEVERITY_ORDER else "UNKNOWN"
    return findings


def run_scanner_json(
    scanner: str,
    cwd: Path | str,
    arguments: list[str],
    timeout_seconds: int = 300,
) -> dict[str, Any]:
    """Run a detected scanner with JSON output and normalize its result."""
    detected = detect_scanner(scanner)
    if detected["status"] != "AVAILABLE":
        return {"status": "UNAVAILABLE", "findings": [], "version": None, "message": f"{scanner} executable unavailable"}

    from core.tool_registry import ControlledCommandRunner

    runner = ControlledCommandRunner(
        allowed_executables={scanner: detected["executable"]},
        timeout_seconds=timeout_seconds,
        argument_grammars={
            "trivy": ("fs --format json", "image --format json"),
            "semgrep": ("scan --json",),
            "gitleaks": ("detect --report-format json", "detect --format json"),
            "checkov": ("-d", "--directory"),
        },
    )
    result = runner.run(scanner, arguments, cwd=cwd)
    if result["status"] in {"UNAVAILABLE", "TIMEOUT", "error"}:
        normalized = {
            "status": result["status"],
            "findings": [],
            "version": detected["version"],
            "exit_code": result.get("exit_code"),
            "stderr": result.get("stderr", ""),
        }
        if result["status"] == "TIMEOUT":
            normalized["message"] = f"{scanner} exceeded {timeout_seconds}s timeout"
        return normalized

    findings = normalize_external_output(scanner, result["stdout"])
    return {
        "status": "ok" if result["exit_code"] in {0, 1} else "error",
        "findings": findings,
        "version": detected["version"],
        "exit_code": result["exit_code"],
        "stderr": result["stderr"],
    }
