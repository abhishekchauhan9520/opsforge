"""Offline unit tests for deterministic scanners, redaction, log trimmer, diffs, and path validation."""

from __future__ import annotations

import pytest

from core.tools import (
    MAX_YAML_BYTES,
    compute_unified_diff,
    extract_error_lines,
    redact_sensitive_text,
    scan_dockerfile,
    scan_github_actions,
    scan_k8s_yaml,
    scan_secrets,
    scan_terraform,
    trim_log_for_prism,
    validate_artifact_path,
)


def _rule_ids(findings: list[dict]) -> set[str]:
    return {f["rule_id"] for f in findings}


# --- Redaction & scan_secrets ---
def test_redact_sensitive_text_covers_all_patterns() -> None:
    dummy_akia = "AKIA" + "IOSFODNN7EXAMPLE"
    dummy_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV"
    dummy_sk = "sk_" + "test_1234567890abcdef"
    dummy_ghp = "ghp_" + "1234567890abcdefghijklmno"
    dummy_xoxb = "xoxb-" + "1234567890-abcdef"
    dummy_url = "postgres://admin:supersecret@db.internal:5432/app"
    dummy_pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
    dummy_pw = 'password = "MySecretPassword123"'

    raw = "\n".join(
        [dummy_akia, f"Bearer {dummy_jwt}", dummy_sk, dummy_ghp, dummy_xoxb, dummy_url, dummy_pem, dummy_pw]
    )
    redacted, count = redact_sensitive_text(raw)
    assert count >= 7
    assert dummy_akia not in redacted
    assert dummy_jwt not in redacted
    assert dummy_sk not in redacted
    assert dummy_ghp not in redacted
    assert dummy_xoxb not in redacted
    assert "supersecret" not in redacted
    assert "BEGIN RSA PRIVATE KEY" not in redacted
    assert "MySecretPassword123" not in redacted


def test_scan_secrets_tp_and_clean() -> None:
    dummy_akia = "AKIA" + "IOSFODNN7EXAMPLE"
    tp = scan_secrets("Dockerfile", f"ENV KEY={dummy_akia}\n")
    assert "OF-SEC-001" in _rule_ids(tp)
    assert all(f["severity"] == "CRITICAL" for f in tp)

    clean = scan_secrets("Dockerfile", "ENV NODE_ENV=production\n")
    assert clean == []


# --- Path validation ---
@pytest.mark.parametrize(
    "bad_path",
    [
        "/etc/passwd",
        "C:\\Windows\\System32\\cmd.exe",
        "C:/foo/bar.yaml",
        "../secret.yaml",
        "k8s/../../evil.yml",
        "script.exe",
        "binary.dll",
        "",
    ],
)
def test_validate_artifact_path_rejects_bad_paths(bad_path: str) -> None:
    with pytest.raises(ValueError):
        validate_artifact_path(bad_path)


@pytest.mark.parametrize(
    "good_path",
    [
        "Dockerfile",
        "k8s/deployment.yaml",
        "infra/main.tf",
        ".github/workflows/ci.yml",
    ],
)
def test_validate_artifact_path_accepts_valid_posix_paths(good_path: str) -> None:
    assert validate_artifact_path(good_path) == good_path


# --- Dockerfile ---
def test_scan_dockerfile_tp_and_clean() -> None:
    bad = (
        "FROM node:latest\n"
        "RUN curl -sSL https://example.com/install.sh | sh\n"
        "ADD app.tar.gz /app\n"
        "EXPOSE 22\n"
    )
    rules = _rule_ids(scan_dockerfile("Dockerfile", bad))
    assert {"OF-DOC-001", "OF-DOC-002", "OF-DOC-003", "OF-DOC-004"}.issubset(rules)

    good = (
        "FROM node:20-alpine\n"
        "WORKDIR /app\n"
        "COPY . .\n"
        "USER node\n"
        "EXPOSE 3000\n"
        "HEALTHCHECK CMD wget -qO- http://localhost:3000/health || exit 1\n"
    )
    assert scan_dockerfile("Dockerfile", good) == []


# --- K8s YAML ---
def test_scan_k8s_yaml_all_rules_and_clean() -> None:
    assert "OF-K8S-001" in _rule_ids(scan_k8s_yaml("bad.yaml", "apiVersion: [\nunclosed"))
    oversized = "a: b\n" * (MAX_YAML_BYTES // 4)
    assert "OF-K8S-001" in _rule_ids(scan_k8s_yaml("huge.yaml", oversized))

    bad_k8s = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  template:
    spec:
      hostNetwork: true
      containers:
        - name: web
          image: org/web:latest
          imagePullPolicy: Always
          securityContext:
            privileged: true
          env:
            - name: DB_PASSWORD
              value: hunter2
"""
    rules = _rule_ids(scan_k8s_yaml("k8s/deployment.yaml", bad_k8s))
    assert {"OF-K8S-002", "OF-K8S-003", "OF-K8S-004", "OF-K8S-005", "OF-K8S-006"}.issubset(rules)

    good_k8s = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  template:
    spec:
      securityContext:
        runAsUser: 1000
      containers:
        - name: web
          image: org/web:1.2.3
          imagePullPolicy: IfNotPresent
          resources:
            requests:
              cpu: 100m
              memory: 128Mi
            limits:
              cpu: 500m
              memory: 512Mi
          livenessProbe:
            httpGet:
              path: /health
              port: 3000
          readinessProbe:
            httpGet:
              path: /ready
              port: 3000
"""
    assert scan_k8s_yaml("k8s/deployment.yaml", good_k8s) == []


# --- Terraform ---
def test_scan_terraform_all_rules_and_heuristic_flag() -> None:
    bad_tf = """
provider "aws" {
  region = "ap-south-1"
}

resource "aws_security_group" "sg" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_db_instance" "db" {
  publicly_accessible = true
  storage_encrypted   = false
}

resource "aws_iam_policy" "p" {
  policy = <<EOF
  { "Effect": "Allow", "Action": "*", "Resource": "*" }
EOF
}
"""
    findings = scan_terraform("infra/main.tf", bad_tf)
    rules = _rule_ids(findings)
    assert {"OF-TF-001", "OF-TF-002", "OF-TF-003", "OF-TF-004"}.issubset(rules)
    assert all(f["confidence"] == "heuristic" and f["needs_llm_verification"] is True for f in findings)

    good_tf = """
provider "aws" {
  region  = "ap-south-1"
  version = "~> 5.0"
}

resource "aws_security_group" "sg" {
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
  tags = {
    env = "prod"
  }
}
"""
    assert scan_terraform("infra/main.tf", good_tf) == []


# --- GitHub Actions ---
def test_scan_github_actions_all_rules_and_clean() -> None:
    assert "OF-GHA-001" in _rule_ids(scan_github_actions(".github/workflows/ci.yml", "jobs: [broken"))
    oversized = "k: v\n" * (MAX_YAML_BYTES // 4)
    assert "OF-GHA-001" in _rule_ids(scan_github_actions(".github/workflows/ci.yml", oversized))

    bad_gha = """
name: CI
on: issues
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: echo "${{ github.event.issue.title }}"
"""
    rules = _rule_ids(scan_github_actions(".github/workflows/ci.yml", bad_gha))
    assert {"OF-GHA-002", "OF-GHA-003", "OF-GHA-004"}.issubset(rules)

    good_gha = """
name: CI
on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - name: Echo safely
        env:
          TITLE: ${{ github.event.head_commit.message }}
        run: echo "$TITLE"
"""
    assert scan_github_actions(".github/workflows/ci.yml", good_gha) == []


# --- Log extraction, trimming, diff ---
def test_extract_error_lines_and_trimmer_15_65_20() -> None:
    lines = [f"INFO line {i} " + ("x" * 60) for i in range(600)]
    lines[300] = "FATAL kubelet OOMKilled Exit Code 137 on payments-worker"
    log_text = "\n".join(lines)

    errors = extract_error_lines(log_text)
    assert any("OOMKilled" in e for e in errors)

    trimmed = trim_log_for_prism(log_text, max_chars=4000)
    assert len(trimmed) <= 4000
    assert "INFO line 0" in trimmed
    assert "OOMKilled" in trimmed
    assert "omitted by OpsForge trimmer" in trimmed
    assert "INFO line 599" in trimmed


def test_compute_unified_diff() -> None:
    diff = compute_unified_diff("Dockerfile", "FROM node:latest\n", "FROM node:20-alpine\n")
    assert "--- a/Dockerfile" in diff
    assert "+++ b/Dockerfile" in diff
    assert "-FROM node:latest" in diff
    assert "+FROM node:20-alpine" in diff
