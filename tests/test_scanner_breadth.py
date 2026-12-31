"""P2 scanner breadth tests: K8s RBAC/NetworkPolicy rules and GitLab CI scanning.

The acceptance audit found RBAC/NetworkPolicy checks and GitLab CI validation
absent. These tests pin the new OF-K8S-007/008, OF-XFILE-005, and OF-GL-* rules.
"""

from __future__ import annotations

from core.tools import scan_all_artifacts, scan_artifact, scan_gitlab_ci, scan_k8s_yaml

DANGEROUS_ROLE = """\
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: super-user
rules:
  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["*"]
"""

CLUSTER_ADMIN_BINDING = """\
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: dev-admin
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-admin
subjects:
  - kind: User
    name: dev
"""

LEAST_PRIVILEGE_ROLE = """\
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: pod-reader
rules:
  - apiGroups: [""]
    resources: ["pods"]
    verbs: ["get", "list", "watch"]
"""

ALLOW_ALL_NETPOL = """\
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-all-ingress
spec:
  podSelector: {}
  ingress:
    - {}
"""

RESTRICTED_NETPOL = """\
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny
spec:
  podSelector: {}
  policyTypes: ["Ingress"]
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: frontend
"""

DEPLOYMENT_MANIFEST = """\
apiVersion: apps/v1
kind: Deployment
metadata:
  name: payments-api
spec:
  template:
    spec:
      containers:
        - name: payments-api
          image: myorg/payments-api:v1.0.0
          ports:
            - containerPort: 3000
"""

GITLAB_INSECURE = """\
image: node
variables:
  DB_PASSWORD: "hunter2-secret"
include:
  - http://ci.example.com/shared.yml
build:
  image: {name: python, tag: "3.12"}
  script:
    - echo "deploying with $DEPLOY_TOKEN"
"""

GITLAB_CLEAN = """\
image: node:20-alpine
variables:
  LOG_LEVEL: info
build:
  image: {name: python, tag: "3.12"}
  script:
    - npm ci
"""


def _rule_ids(findings: list[dict], rule: str) -> list[dict]:
    return [f for f in findings if f.get("rule_id") == rule]


def test_k8s_rbac_wildcards_and_cluster_admin_are_critical() -> None:
    role = scan_k8s_yaml("rbac.yaml", DANGEROUS_ROLE)
    assert len(_rule_ids(role, "OF-K8S-007")) == 2  # wildcard verbs + wildcard resources
    assert all(f["severity"] == "CRITICAL" for f in _rule_ids(role, "OF-K8S-007"))

    binding = scan_k8s_yaml("binding.yaml", CLUSTER_ADMIN_BINDING)
    assert len(_rule_ids(binding, "OF-K8S-007")) == 1

    clean = scan_k8s_yaml("role.yaml", LEAST_PRIVILEGE_ROLE)
    assert _rule_ids(clean, "OF-K8S-007") == []


def test_k8s_network_policy_allow_all_is_flagged_and_restricted_is_clean() -> None:
    allow_all = scan_k8s_yaml("netpol.yaml", ALLOW_ALL_NETPOL)
    assert len(_rule_ids(allow_all, "OF-K8S-008")) == 1
    assert allow_all[0]["severity"] == "HIGH"

    restricted = scan_k8s_yaml("netpol.yaml", RESTRICTED_NETPOL)
    assert _rule_ids(restricted, "OF-K8S-008") == []


def test_cross_file_workload_without_netpol() -> None:
    findings = scan_all_artifacts({"k8s/deployment.yaml": DEPLOYMENT_MANIFEST, "Dockerfile": "FROM node:20\n"})
    xfile = _rule_ids(findings, "OF-XFILE-005")
    assert len(xfile) == 1
    assert xfile[0]["severity"] == "MEDIUM"

    with_policy = scan_all_artifacts(
        {"k8s/deployment.yaml": DEPLOYMENT_MANIFEST, "k8s/netpol.yaml": RESTRICTED_NETPOL}
    )
    assert _rule_ids(with_policy, "OF-XFILE-005") == []


def test_gitlab_ci_scanner_rules() -> None:
    findings = scan_gitlab_ci(".gitlab-ci.yml", GITLAB_INSECURE)
    rule_ids = {f["rule_id"] for f in findings}
    assert "OF-GL-002" in rule_ids  # unpinned default image 'node'
    assert "OF-GL-003" in rule_ids  # plaintext DB_PASSWORD
    assert "OF-GL-004" in rule_ids  # echo $DEPLOY_TOKEN
    assert "OF-GL-005" in rule_ids  # http:// include
    for f in findings:
        if f["rule_id"] == "OF-GL-003":
            assert f["severity"] == "CRITICAL"

    clean = scan_gitlab_ci(".gitlab-ci.yml", GITLAB_CLEAN)
    assert clean == []


def test_gitlab_ci_invalid_yaml_is_critical() -> None:
    findings = scan_gitlab_ci(".gitlab-ci.yml", "jobs: [unclosed")
    assert findings and findings[0]["rule_id"] == "OF-GL-001"
    assert findings[0]["severity"] == "CRITICAL"


def test_gitlab_ci_dispatch_by_basename() -> None:
    findings = scan_artifact(".gitlab-ci.yml", GITLAB_INSECURE)
    assert any(f["rule_id"] == "OF-GL-003" for f in findings)
