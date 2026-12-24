"""Deterministic DevOps security scanners, redaction, log trimming, diffs, and tool schemas."""

from __future__ import annotations

import difflib
import json
import re
from pathlib import PurePosixPath
from typing import Any

import yaml

MAX_YAML_BYTES = 1_048_576  # 1 MB cap

ALLOWED_DEVOPS_EXTENSIONS = {
    ".yaml",
    ".yml",
    ".tf",
    ".tfvars",
    ".json",
    ".sh",
    ".py",
    ".js",
    ".ts",
    ".toml",
    ".env",
    ".ini",
    ".cfg",
    ".conf",
    ".md",
    ".txt",
    ".dockerignore",
    ".gitignore",
}
ALLOWED_DEVOPS_BASENAMES = {
    "Dockerfile",
    "Makefile",
    "Procfile",
    ".dockerignore",
    ".gitignore",
    "Jenkinsfile",
}

SENSITIVE_PORTS = {22, 3389, 5432, 3306, 27017, 6379}

# --- Redaction patterns ---
_REDACTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "PEM_KEY",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.MULTILINE,
        ),
    ),
    ("AWS_AKIA", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    (
        "JWT",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    ),
    ("BEARER", re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)),
    ("SK_KEY", re.compile(r"\bsk[-_][A-Za-z0-9_-]{12,}\b")),
    ("GHP_KEY", re.compile(r"\bghp_[A-Za-z0-9]{20,}\b")),
    ("XOXB_KEY", re.compile(r"\bxoxb-[A-Za-z0-9-]{12,}\b")),
    ("URL_CREDS", re.compile(r"(://)([^:/\s@]+):([^@\s/]+)(@)")),
    (
        "SECRET_ASSIGN",
        re.compile(
            r"(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|aws_secret_access_key)\b"
            r"(\s*[:=]\s*)(['\"]?)([^\s'\",;\n\r]{6,})(\3)"
        ),
    ),
]


def redact_sensitive_text(text: str) -> tuple[str, int]:
    """Redact secrets before any outbound Sarvam call. Returns (redacted_text, count)."""
    if not text:
        return text, 0
    total = 0
    redacted = text
    for label, pattern in _REDACTION_PATTERNS:
        if label == "URL_CREDS":
            def _sub_url(m: re.Match[str]) -> str:
                nonlocal total
                total += 1
                return f"{m.group(1)}[REDACTED]:[REDACTED]{m.group(4)}"
            redacted = pattern.sub(_sub_url, redacted)
        elif label == "SECRET_ASSIGN":
            def _sub_assign(m: re.Match[str]) -> str:
                nonlocal total
                val = m.group(4)
                if val.startswith("${") or val.startswith("<REDACTED") or val.startswith("[REDACTED"):
                    return m.group(0)
                total += 1
                return f"{m.group(1)}{m.group(2)}{m.group(3)}[REDACTED_SECRET]{m.group(5)}"
            redacted = pattern.sub(_sub_assign, redacted)
        else:
            def _sub_generic(m: re.Match[str], lbl: str = label) -> str:
                nonlocal total
                total += 1
                if lbl == "BEARER":
                    return "Bearer [REDACTED_TOKEN]"
                return f"[REDACTED_{lbl}]"
            redacted = pattern.sub(_sub_generic, redacted)
    return redacted, total


def validate_artifact_path(path: str) -> str:
    """Validate and normalize a relative POSIX artifact path for DevOps bundles."""
    if not path or not isinstance(path, str):
        raise ValueError("Artifact path must be a non-empty string.")
    if "\\" in path:
        raise ValueError(f"Backslashes not allowed in artifact path: {path!r}")
    if ":" in path:
        raise ValueError(f"Drive letters or colons not allowed in artifact path: {path!r}")
    if path.startswith("/"):
        raise ValueError(f"Leading slash not allowed in artifact path: {path!r}")
    pure = PurePosixPath(path)
    if pure.is_absolute():
        raise ValueError(f"Absolute path not allowed: {path!r}")
    if any(part == ".." for part in pure.parts):
        raise ValueError(f"Path traversal '..' not allowed: {path!r}")
    name = pure.name
    if not name or name in {".", ".."}:
        raise ValueError(f"Invalid artifact filename: {path!r}")
    if name not in ALLOWED_DEVOPS_BASENAMES and not name.startswith("Dockerfile"):
        ext = pure.suffix.lower()
        if ext not in ALLOWED_DEVOPS_EXTENSIONS:
            raise ValueError(f"Disallowed non-DevOps extension {ext!r} for path: {path!r}")
    return pure.as_posix()


def _finding(
    rule_id: str,
    severity: str,
    file: str,
    line: int,
    message: str,
    confidence: str = "deterministic",
    needs_llm_verification: bool = False,
) -> dict[str, Any]:
    item: dict[str, Any] = {
        "rule_id": rule_id,
        "severity": severity,
        "file": file,
        "line": line,
        "message": message,
        "confidence": confidence,
    }
    if needs_llm_verification:
        item["needs_llm_verification"] = True
    return item


def scan_secrets(filename: str, content: str) -> list[dict[str, Any]]:
    """Scan text for hardcoded secrets (OF-SEC-001 CRITICAL)."""
    findings: list[dict[str, Any]] = []
    if not content:
        return findings
    lines = content.splitlines()
    for idx, line in enumerate(lines, start=1):
        # Skip already-redacted lines
        if "[REDACTED" in line:
            continue
        for label, pat in _REDACTION_PATTERNS:
            if label == "PEM_KEY":
                continue
            match = pat.search(line)
            if match:
                if label == "SECRET_ASSIGN":
                    val = match.group(4)
                    if val.startswith("${") or val.startswith("$"):
                        continue
                findings.append(
                    _finding(
                        "OF-SEC-001",
                        "CRITICAL",
                        filename,
                        idx,
                        f"Potential hardcoded secret detected ({label}).",
                    )
                )
                break
    # Multi-line PEM check
    if "-----BEGIN" in content and "PRIVATE KEY-----" in content:
        for idx, line in enumerate(lines, start=1):
            if "BEGIN" in line and "PRIVATE KEY" in line:
                findings.append(
                    _finding(
                        "OF-SEC-001",
                        "CRITICAL",
                        filename,
                        idx,
                        "Hardcoded PEM private key detected.",
                    )
                )
                break
    return findings


def scan_dockerfile(filename: str, content: str) -> list[dict[str, Any]]:
    """Deterministic Dockerfile security scanner (OF-DOC-001..004)."""
    findings: list[dict[str, Any]] = []
    if not content:
        return findings
    lines = content.splitlines()
    has_user = False
    user_is_root = False
    has_healthcheck = False
    last_from_line = 0

    for idx, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        upper = line.upper()

        if upper.startswith("FROM "):
            last_from_line = idx
            has_user = False
            user_is_root = False
            parts = line.split()
            image = parts[1] if len(parts) > 1 else ""
            if image.lower() == "scratch":
                continue
            if ":" not in image and "@" not in image:
                findings.append(
                    _finding(
                        "OF-DOC-001",
                        "HIGH",
                        filename,
                        idx,
                        f"Base image '{image}' is untagged (implicit :latest).",
                    )
                )
            elif image.endswith(":latest"):
                findings.append(
                    _finding(
                        "OF-DOC-001",
                        "HIGH",
                        filename,
                        idx,
                        f"Base image '{image}' uses mutable :latest tag.",
                    )
                )

        elif upper.startswith("USER "):
            has_user = True
            user_val = line.split(None, 1)[1].strip().split(":")[0].lower()
            user_is_root = user_val in {"root", "0"}
            if user_is_root:
                findings.append(
                    _finding(
                        "OF-DOC-002",
                        "HIGH",
                        filename,
                        idx,
                        "Container explicitly runs as root USER.",
                    )
                )

        elif upper.startswith("EXPOSE "):
            for token in line.split()[1:]:
                port_str = token.split("/")[0]
                if port_str.isdigit() and int(port_str) in SENSITIVE_PORTS:
                    findings.append(
                        _finding(
                            "OF-DOC-003",
                            "MEDIUM",
                            filename,
                            idx,
                            f"Exposes sensitive port {port_str}.",
                        )
                    )

        elif upper.startswith("RUN "):
            if re.search(r"\b(curl|wget)\b.*\|\s*(sh|bash|zsh)\b", line, re.IGNORECASE):
                findings.append(
                    _finding(
                        "OF-DOC-003",
                        "MEDIUM",
                        filename,
                        idx,
                        "Pipes remote download directly into shell (curl|sh / wget|sh).",
                    )
                )

        elif upper.startswith("HEALTHCHECK "):
            if "NONE" not in upper:
                has_healthcheck = True

        elif upper.startswith("ADD "):
            findings.append(
                _finding(
                    "OF-DOC-004",
                    "LOW",
                    filename,
                    idx,
                    "Prefer COPY over ADD unless archive auto-extraction is required.",
                )
            )

    if last_from_line and not has_user:
        findings.append(
            _finding(
                "OF-DOC-002",
                "HIGH",
                filename,
                last_from_line,
                "Missing non-root USER instruction; container defaults to root.",
            )
        )
    if last_from_line and not has_healthcheck:
        findings.append(
            _finding(
                "OF-DOC-004",
                "LOW",
                filename,
                last_from_line,
                "Missing HEALTHCHECK instruction.",
            )
        )
    return findings


def _check_image_tag(image: str, filename: str) -> str | None:
    if not image or not isinstance(image, str):
        return None
    if image.endswith(":latest"):
        return f"Container image '{image}' uses :latest tag."
    if ":" not in image and "@" not in image:
        return f"Container image '{image}' has no explicit tag (implicit :latest)."
    return None


def scan_k8s_yaml(filename: str, content: str) -> list[dict[str, Any]]:
    """Deterministic Kubernetes YAML scanner (OF-K8S-001..006), capped at 1 MB."""
    findings: list[dict[str, Any]] = []
    if not content:
        return findings
    if len(content.encode("utf-8")) > MAX_YAML_BYTES:
        return [
            _finding(
                "OF-K8S-001",
                "CRITICAL",
                filename,
                1,
                f"YAML file exceeds 1 MB size cap ({len(content.encode('utf-8'))} bytes).",
            )
        ]

    try:
        docs = [d for d in yaml.safe_load_all(content) if d is not None]
    except yaml.YAMLError as exc:
        return [
            _finding(
                "OF-K8S-001",
                "CRITICAL",
                filename,
                1,
                f"Invalid Kubernetes YAML: {exc}",
            )
        ]

    secret_env_name = re.compile(r"(PASSWORD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY)", re.IGNORECASE)

    for doc in docs:
        if not isinstance(doc, dict):
            continue
        spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
        template = spec.get("template") if isinstance(spec.get("template"), dict) else None
        pod_spec = (
            template.get("spec")
            if template and isinstance(template.get("spec"), dict)
            else spec
        )
        if not isinstance(pod_spec, dict):
            continue

        if pod_spec.get("hostNetwork") is True:
            findings.append(
                _finding("OF-K8S-002", "CRITICAL", filename, 1, "Pod enables hostNetwork: true.")
            )
        if pod_spec.get("hostPID") is True:
            findings.append(
                _finding("OF-K8S-002", "CRITICAL", filename, 1, "Pod enables hostPID: true.")
            )
        pod_sc = pod_spec.get("securityContext") if isinstance(pod_spec.get("securityContext"), dict) else {}
        if pod_sc.get("runAsUser") == 0:
            findings.append(
                _finding("OF-K8S-002", "CRITICAL", filename, 1, "Pod securityContext sets runAsUser: 0.")
            )

        containers = pod_spec.get("containers")
        if not isinstance(containers, list):
            continue
        for c in containers:
            if not isinstance(c, dict):
                continue
            cname = c.get("name", "container")
            sc = c.get("securityContext") if isinstance(c.get("securityContext"), dict) else {}
            if sc.get("privileged") is True:
                findings.append(
                    _finding(
                        "OF-K8S-002",
                        "CRITICAL",
                        filename,
                        1,
                        f"Container '{cname}' runs with privileged: true.",
                    )
                )
            if sc.get("runAsUser") == 0:
                findings.append(
                    _finding(
                        "OF-K8S-002",
                        "CRITICAL",
                        filename,
                        1,
                        f"Container '{cname}' sets runAsUser: 0.",
                    )
                )

            image = str(c.get("image", ""))
            tag_msg = _check_image_tag(image, filename)
            if tag_msg:
                findings.append(_finding("OF-K8S-003", "HIGH", filename, 1, f"{cname}: {tag_msg}"))

            resources = c.get("resources") if isinstance(c.get("resources"), dict) else {}
            if not resources.get("requests") or not resources.get("limits"):
                findings.append(
                    _finding(
                        "OF-K8S-004",
                        "HIGH",
                        filename,
                        1,
                        f"Container '{cname}' is missing resources.requests and/or resources.limits.",
                    )
                )

            if not c.get("livenessProbe") or not c.get("readinessProbe"):
                findings.append(
                    _finding(
                        "OF-K8S-005",
                        "MEDIUM",
                        filename,
                        1,
                        f"Container '{cname}' is missing livenessProbe and/or readinessProbe.",
                    )
                )

            pull_policy = c.get("imagePullPolicy")
            if pull_policy == "Always" and (":latest" in image or (":" not in image and "@" not in image)):
                findings.append(
                    _finding(
                        "OF-K8S-006",
                        "MEDIUM",
                        filename,
                        1,
                        f"Container '{cname}' uses imagePullPolicy: Always with unpinned image.",
                    )
                )
            elif pull_policy == "Never":
                findings.append(
                    _finding(
                        "OF-K8S-006",
                        "MEDIUM",
                        filename,
                        1,
                        f"Container '{cname}' uses imagePullPolicy: Never.",
                    )
                )

            env_list = c.get("env")
            if isinstance(env_list, list):
                for env_item in env_list:
                    if not isinstance(env_item, dict):
                        continue
                    ename = str(env_item.get("name", ""))
                    if "value" in env_item and "valueFrom" not in env_item and secret_env_name.search(ename):
                        findings.append(
                            _finding(
                                "OF-K8S-006",
                                "MEDIUM",
                                filename,
                                1,
                                f"Container '{cname}' sets plaintext env secret '{ename}'; use secretKeyRef.",
                            )
                        )
    return findings


def scan_terraform(filename: str, content: str) -> list[dict[str, Any]]:
    """Heuristic brace-depth Terraform HCL scanner (OF-TF-001..004)."""
    findings: list[dict[str, Any]] = []
    if not content:
        return findings
    lines = content.splitlines()

    def _emit(rule_id: str, severity: str, line: int, msg: str) -> None:
        findings.append(
            _finding(
                rule_id,
                severity,
                filename,
                line,
                msg,
                confidence="heuristic",
                needs_llm_verification=True,
            )
        )

    depth = 0
    block_stack: list[tuple[str, int, list[str]]] = []

    for idx, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if stripped.startswith("#") or stripped.startswith("//"):
            continue

        # Detect block opening headers
        if "{" in stripped:
            header = stripped.split("{", 1)[0].strip()
            block_stack.append((header, idx, []))

        for entry in block_stack:
            entry[2].append(stripped)

        opens = stripped.count("{")
        closes = stripped.count("}")
        depth += opens - closes

        while closes > 0 and block_stack:
            header, start_line, body_lines = block_stack.pop()
            body = "\n".join(body_lines)
            closes -= 1

            # OF-TF-001: Security group ingress open to world on sensitive ports or all ports
            if header.startswith("ingress"):
                has_world = "0.0.0.0/0" in body or "::/0" in body
                if has_world:
                    from_m = re.search(r"from_port\s*=\s*(-?\d+)", body)
                    to_m = re.search(r"to_port\s*=\s*(-?\d+)", body)
                    proto_m = re.search(r'protocol\s*=\s*"([^"]+)"', body)
                    proto = proto_m.group(1) if proto_m else ""
                    if proto == "-1":
                        _emit(
                            "OF-TF-001",
                            "CRITICAL",
                            start_line,
                            "Ingress allows all protocols (-1) from 0.0.0.0/0 or ::/0.",
                        )
                    elif from_m and to_m:
                        fp, tp = int(from_m.group(1)), int(to_m.group(1))
                        if (fp == 0 and tp in {0, 65535}) or any(fp <= p <= tp for p in SENSITIVE_PORTS):
                            _emit(
                                "OF-TF-001",
                                "CRITICAL",
                                start_line,
                                f"Ingress allows 0.0.0.0/0 or ::/0 on sensitive/wide port range ({fp}-{tp}).",
                            )

            # OF-TF-002: Publicly accessible / missing encryption
            if re.search(r"publicly_accessible\s*=\s*true", body):
                _emit(
                    "OF-TF-002",
                    "HIGH",
                    start_line,
                    f"Block '{header}' sets publicly_accessible = true.",
                )
            if re.search(r"storage_encrypted\s*=\s*false", body) or re.search(
                r"\bencrypted\s*=\s*false", body
            ):
                _emit(
                    "OF-TF-002",
                    "HIGH",
                    start_line,
                    f"Block '{header}' disables encryption at rest.",
                )
            if header.startswith('resource "aws_db_instance"') or header.startswith(
                'resource "aws_ebs_volume"'
            ):
                if "encrypted" not in body and "storage_encrypted" not in body:
                    _emit(
                        "OF-TF-002",
                        "HIGH",
                        start_line,
                        f"Resource '{header}' appears to lack encryption configuration.",
                    )

            # OF-TF-003: IAM Allow wildcard or unpinned provider
            if '"Allow"' in body and (
                re.search(r'Action\s*[:=]\s*["\[]?\s*"?\*"?', body)
                or re.search(r'Resource\s*[:=]\s*["\[]?\s*"?\*"?', body)
            ):
                _emit(
                    "OF-TF-003",
                    "HIGH",
                    start_line,
                    "IAM policy Allow statement uses wildcard Action or Resource '*'.",
                )
            if header.startswith("provider ") and "version" not in body:
                _emit(
                    "OF-TF-003",
                    "HIGH",
                    start_line,
                    f"Provider '{header}' is missing an explicit version constraint.",
                )

            # OF-TF-004: Missing tags on taggable AWS resources
            if re.match(r'^resource\s+"aws_(security_group|instance|s3_bucket|db_instance|vpc)"', header):
                if "tags" not in body:
                    _emit(
                        "OF-TF-004",
                        "LOW",
                        start_line,
                        f"Resource '{header}' is missing tags block.",
                    )

    return findings


_SHA40_RE = re.compile(r"^[0-9a-f]{40}$", re.IGNORECASE)
_UNTRUSTED_GHA_EXPR = re.compile(
    r"\$\{\{\s*github\.event\.(issue|pull_request|comment|review|discussion|head_commit)\.|"
    r"\$\{\{\s*github\.head_ref\s*\}\}"
)


def scan_github_actions(filename: str, content: str) -> list[dict[str, Any]]:
    """Deterministic GitHub Actions workflow scanner (OF-GHA-001..004), capped at 1 MB."""
    findings: list[dict[str, Any]] = []
    if not content:
        return findings
    if len(content.encode("utf-8")) > MAX_YAML_BYTES:
        return [
            _finding(
                "OF-GHA-001",
                "CRITICAL",
                filename,
                1,
                f"Workflow YAML exceeds 1 MB size cap ({len(content.encode('utf-8'))} bytes).",
            )
        ]

    try:
        data = yaml.safe_load(content)
    except yaml.YAMLError as exc:
        return [
            _finding("OF-GHA-001", "CRITICAL", filename, 1, f"Invalid workflow YAML: {exc}")
        ]

    if not isinstance(data, dict):
        return findings

    # OF-GHA-003: Missing or overly broad permissions
    perms = data.get("permissions")
    if perms is None:
        findings.append(
            _finding(
                "OF-GHA-003",
                "HIGH",
                filename,
                1,
                "Workflow is missing explicit least-privilege 'permissions:' block.",
            )
        )
    elif isinstance(perms, str) and perms.lower() in {"write-all"}:
        findings.append(
            _finding(
                "OF-GHA-003",
                "HIGH",
                filename,
                1,
                f"Workflow sets overly broad permissions: '{perms}'.",
            )
        )

    jobs = data.get("jobs")
    if not isinstance(jobs, dict):
        return findings

    for job_name, job in jobs.items():
        if not isinstance(job, dict):
            continue
        job_perms = job.get("permissions")
        if isinstance(job_perms, str) and job_perms.lower() == "write-all":
            findings.append(
                _finding(
                    "OF-GHA-003",
                    "HIGH",
                    filename,
                    1,
                    f"Job '{job_name}' sets overly broad permissions: write-all.",
                )
            )
        steps = job.get("steps")
        if not isinstance(steps, list):
            continue
        for step in steps:
            if not isinstance(step, dict):
                continue
            uses = step.get("uses")
            if isinstance(uses, str) and not uses.startswith("./") and not uses.startswith("docker://"):
                if "@" not in uses:
                    findings.append(
                        _finding(
                            "OF-GHA-002",
                            "HIGH",
                            filename,
                            1,
                            f"Action '{uses}' is not pinned to a 40-char commit SHA.",
                        )
                    )
                else:
                    ref = uses.split("@", 1)[1]
                    if not _SHA40_RE.match(ref):
                        findings.append(
                            _finding(
                                "OF-GHA-002",
                                "HIGH",
                                filename,
                                1,
                                f"Action '{uses}' uses mutable ref '{ref}' instead of 40-char commit SHA.",
                            )
                        )
            run_cmd = step.get("run")
            if isinstance(run_cmd, str) and _UNTRUSTED_GHA_EXPR.search(run_cmd):
                findings.append(
                    _finding(
                        "OF-GHA-004",
                        "HIGH",
                        filename,
                        1,
                        f"Job '{job_name}' interpolates untrusted github.event.*/head_ref directly inside run:.",
                    )
                )
    return findings


def scan_artifact(filename: str, content: str) -> list[dict[str, Any]]:
    """Route an artifact to the appropriate deterministic OpsForge scanner(s)."""
    findings: list[dict[str, Any]] = []
    findings.extend(scan_secrets(filename, content))

    lower = filename.lower()
    base = PurePosixPath(filename).name.lower()

    if base == "dockerfile" or base.startswith("dockerfile.") or lower.endswith(".dockerfile"):
        findings.extend(scan_dockerfile(filename, content))
    elif lower.endswith(".tf") or lower.endswith(".tfvars"):
        findings.extend(scan_terraform(filename, content))
    elif ".github/workflows/" in lower and (lower.endswith(".yml") or lower.endswith(".yaml")):
        findings.extend(scan_github_actions(filename, content))
    elif lower.endswith(".yml") or lower.endswith(".yaml"):
        if "apiversion:" in content.lower() and "kind:" in content.lower():
            findings.extend(scan_k8s_yaml(filename, content))
        elif "on:" in content and "jobs:" in content:
            findings.extend(scan_github_actions(filename, content))
        else:
            # Still validate YAML syntax
            findings.extend(scan_k8s_yaml(filename, content))
    return findings


def scan_all_artifacts(artifacts: dict[str, str]) -> list[dict[str, Any]]:
    """Run deterministic scanners across every artifact in the bundle."""
    all_findings: list[dict[str, Any]] = []
    for fname, content in sorted(artifacts.items()):
        all_findings.extend(scan_artifact(fname, content))
    return all_findings


# --- Log analysis & trimming ---
_ERROR_LINE_RE = re.compile(
    r"(ERROR|FATAL|CRITICAL|PANIC|EXCEPTION|TRACEBACK|OOMKILLED|CRASHLOOPBACKOFF|"
    r"EXIT CODE\s*(?:137|[1-9]\d*)|KILLED|SEGFAULT|REFUSED|TIMEOUT|FAILED|BACK-OFF|"
    r"UNHEALTHY|OUT OF MEMORY)",
    re.IGNORECASE,
)


def extract_error_lines(log_text: str, max_lines: int = 80) -> list[str]:
    """Return notable error/fatal lines with 1-based line numbers."""
    if not log_text:
        return []
    hits: list[str] = []
    for idx, line in enumerate(log_text.splitlines(), start=1):
        if _ERROR_LINE_RE.search(line):
            hits.append(f"L{idx}: {line}")
            if len(hits) >= max_lines:
                break
    return hits


def trim_log_for_prism(log_text: str, max_chars: int = 24000) -> str:
    """Trim logs using 15% head, 65% merged +-5 error windows (latest fatal first), 20% tail."""
    if not log_text or len(log_text) <= max_chars:
        return log_text

    lines = log_text.splitlines()
    n = len(lines)
    if n == 0:
        return ""

    head_budget = int(max_chars * 0.15)
    mid_budget = int(max_chars * 0.65)
    tail_budget = max_chars - head_budget - mid_budget

    # Head lines
    head_lines: list[int] = []
    used = 0
    for i in range(n):
        line_len = len(lines[i]) + 1
        if used + line_len > head_budget and head_lines:
            break
        head_lines.append(i)
        used += line_len
    head_end = head_lines[-1] if head_lines else -1

    # Tail lines
    tail_lines: list[int] = []
    used = 0
    for i in range(n - 1, head_end, -1):
        line_len = len(lines[i]) + 1
        if used + line_len > tail_budget and tail_lines:
            break
        tail_lines.append(i)
        used += line_len
    tail_lines.reverse()
    tail_start = tail_lines[0] if tail_lines else n

    # Error windows (+-5 lines) strictly between head and tail
    raw_windows: list[tuple[int, int]] = []
    for i in range(head_end + 1, tail_start):
        if _ERROR_LINE_RE.search(lines[i]):
            start = max(head_end + 1, i - 5)
            end = min(tail_start - 1, i + 5)
            raw_windows.append((start, end))

    # Merge overlapping/adjacent windows
    merged: list[tuple[int, int]] = []
    for start, end in raw_windows:
        if merged and start <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))

    # Prioritize latest fatal clusters first within mid_budget
    chosen_ranges: list[tuple[int, int]] = []
    mid_used = 0
    for start, end in reversed(merged):
        chunk_len = sum(len(lines[k]) + 1 for k in range(start, end + 1))
        if mid_used + chunk_len <= mid_budget or not chosen_ranges:
            chosen_ranges.append((start, end))
            mid_used += chunk_len
        if mid_used >= mid_budget:
            break
    chosen_ranges.sort()

    # Build ordered index ranges and insert omission markers
    all_ranges: list[tuple[int, int]] = []
    if head_lines:
        all_ranges.append((head_lines[0], head_lines[-1]))
    all_ranges.extend(chosen_ranges)
    if tail_lines:
        all_ranges.append((tail_lines[0], tail_lines[-1]))

    out: list[str] = []
    prev_end = -1
    for start, end in all_ranges:
        if start > prev_end + 1:
            omitted = start - (prev_end + 1)
            out.append(f"[... {omitted} lines omitted by OpsForge trimmer ...]")
        out.extend(lines[start : end + 1])
        prev_end = max(prev_end, end)

    result = "\n".join(out)
    if len(result) > max_chars:
        result = result[:max_chars]
    return result


def compute_unified_diff(filename: str, old_text: str, new_text: str) -> str:
    """Compute a unified diff with POSIX paths and \\n line endings."""
    old_lines = old_text.replace("\r\n", "\n").splitlines(keepends=True)
    new_lines = new_text.replace("\r\n", "\n").splitlines(keepends=True)
    diff = difflib.unified_diff(
        old_lines,
        new_lines,
        fromfile=f"a/{filename}",
        tofile=f"b/{filename}",
        lineterm="\n",
    )
    return "".join(diff)


# --- OpenAI JSON tool schemas & dispatcher ---
TOOL_SCHEMAS: dict[str, dict[str, Any]] = {
    "scan_secrets": {
        "type": "function",
        "function": {
            "name": "scan_secrets",
            "description": "Scan text for hardcoded secrets (OF-SEC-001).",
            "parameters": {
                "type": "object",
                "properties": {
                    "filename": {"type": "string"},
                    "content": {"type": "string"},
                },
                "required": ["filename", "content"],
            },
        },
    },
    "scan_dockerfile": {
        "type": "function",
        "function": {
            "name": "scan_dockerfile",
            "description": "Scan a Dockerfile for security/reliability issues (OF-DOC-001..004).",
            "parameters": {
                "type": "object",
                "properties": {
                    "filename": {"type": "string"},
                    "content": {"type": "string"},
                },
                "required": ["filename", "content"],
            },
        },
    },
    "scan_k8s_yaml": {
        "type": "function",
        "function": {
            "name": "scan_k8s_yaml",
            "description": "Scan Kubernetes YAML manifests for security/reliability issues (OF-K8S-001..006).",
            "parameters": {
                "type": "object",
                "properties": {
                    "filename": {"type": "string"},
                    "content": {"type": "string"},
                },
                "required": ["filename", "content"],
            },
        },
    },
    "scan_terraform": {
        "type": "function",
        "function": {
            "name": "scan_terraform",
            "description": "Heuristic scan of Terraform HCL for security issues (OF-TF-001..004).",
            "parameters": {
                "type": "object",
                "properties": {
                    "filename": {"type": "string"},
                    "content": {"type": "string"},
                },
                "required": ["filename", "content"],
            },
        },
    },
    "scan_github_actions": {
        "type": "function",
        "function": {
            "name": "scan_github_actions",
            "description": "Scan GitHub Actions workflow YAML for supply-chain and injection issues (OF-GHA-001..004).",
            "parameters": {
                "type": "object",
                "properties": {
                    "filename": {"type": "string"},
                    "content": {"type": "string"},
                },
                "required": ["filename", "content"],
            },
        },
    },
    "extract_error_lines": {
        "type": "function",
        "function": {
            "name": "extract_error_lines",
            "description": "Extract notable error/fatal lines with line numbers from log text.",
            "parameters": {
                "type": "object",
                "properties": {
                    "log_text": {"type": "string"},
                    "max_lines": {"type": "integer", "default": 80},
                },
                "required": ["log_text"],
            },
        },
    },
    "trim_log_for_prism": {
        "type": "function",
        "function": {
            "name": "trim_log_for_prism",
            "description": "Trim large logs using 15% head / 65% merged error windows / 20% tail.",
            "parameters": {
                "type": "object",
                "properties": {
                    "log_text": {"type": "string"},
                    "max_chars": {"type": "integer", "default": 24000},
                },
                "required": ["log_text"],
            },
        },
    },
}


def get_tool_schemas(names: list[str]) -> list[dict[str, Any]]:
    """Return OpenAI tool schema dicts for the requested tool names."""
    return [TOOL_SCHEMAS[n] for n in names if n in TOOL_SCHEMAS]


def dispatch_tool(name: str, arguments_json: str) -> str:
    """Execute a registered deterministic tool and return JSON-encoded output."""
    try:
        args = json.loads(arguments_json) if arguments_json else {}
    except json.JSONDecodeError as exc:
        return json.dumps({"error": f"Invalid tool arguments JSON: {exc}"})

    try:
        if name == "scan_secrets":
            res: Any = scan_secrets(args.get("filename", "unknown"), args.get("content", ""))
        elif name == "scan_dockerfile":
            res = scan_dockerfile(args.get("filename", "Dockerfile"), args.get("content", ""))
        elif name == "scan_k8s_yaml":
            res = scan_k8s_yaml(args.get("filename", "deployment.yaml"), args.get("content", ""))
        elif name == "scan_terraform":
            res = scan_terraform(args.get("filename", "main.tf"), args.get("content", ""))
        elif name == "scan_github_actions":
            res = scan_github_actions(args.get("filename", "ci.yml"), args.get("content", ""))
        elif name == "extract_error_lines":
            res = extract_error_lines(args.get("log_text", ""), int(args.get("max_lines", 80)))
        elif name == "trim_log_for_prism":
            res = trim_log_for_prism(args.get("log_text", ""), int(args.get("max_chars", 24000)))
        else:
            return json.dumps({"error": f"Unknown tool: {name}"})
        return json.dumps(res, ensure_ascii=False)
    except Exception as exc:
        return json.dumps({"error": str(exc)}, ensure_ascii=False)
