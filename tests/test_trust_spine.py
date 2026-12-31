"""Trust-spine tests: session auth, RBAC, tenant isolation, idempotency, audit."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from core.approvals import ApprovalQueue, ApprovalRequest
from core.identity import (
    SESSION_COOKIE,
    AuthenticationError,
    BootstrapError,
    IdentityStore,
)
from core.mission_queue import MissionQueue

PASSWORD = "correct-horse-battery-staple"


@pytest.fixture
def api_env(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("OPSFORGE_DB", str(tmp_path / "opsforge.db"))
    monkeypatch.setenv("OPSFORGE_AUTH_MODE", "session")
    monkeypatch.delenv("OPSFORGE_ALLOW_BOOTSTRAP", raising=False)
    import api
    import core.approvals

    monkeypatch.setattr(api, "_queue", MissionQueue(tmp_path / "opsforge.db"))
    monkeypatch.setattr(core.approvals, "_SHARED_QUEUE", None)
    return tmp_path


def _login(client: TestClient, org_slug: str, email: str, password: str = PASSWORD) -> None:
    response = client.post(
        "/api/auth/login",
        json={"org_slug": org_slug, "email": email, "password": password},
    )
    assert response.status_code == 200, response.text


def _new_org(tmp_path, slug: str, email: str):
    return IdentityStore(tmp_path / "opsforge.db").create_organization(
        org_name=slug.title(),
        org_slug=slug,
        email=email,
        password=PASSWORD,
        role="owner",
    )


def test_identity_store_bootstrap_sessions_and_revocation(tmp_path) -> None:
    store = IdentityStore(tmp_path / "identity.db")
    assert store.organization_count() == 0

    principal = store.bootstrap_organization(
        org_name="Acme",
        org_slug="acme",
        email="Owner@Acme.test",
        password=PASSWORD,
    )
    assert principal.role == "owner"
    assert principal.email == "owner@acme.test"
    assert store.organization_count() == 1

    with pytest.raises(BootstrapError):
        store.bootstrap_organization(
            org_name="Second", org_slug="second", email="b@second.test", password=PASSWORD
        )

    with pytest.raises(AuthenticationError):
        store.authenticate(org_slug="acme", email="owner@acme.test", password="wrong")

    token = store.create_session(principal)
    resolved = store.resolve_session(token)
    assert resolved.org_id == principal.org_id
    assert resolved.role == "owner"

    store.revoke_session(token)
    with pytest.raises(AuthenticationError):
        store.resolve_session(token)


def test_password_never_stored_in_plaintext(tmp_path) -> None:
    store = IdentityStore(tmp_path / "identity.db")
    store.bootstrap_organization(
        org_name="Acme", org_slug="acme", email="owner@acme.test", password=PASSWORD
    )
    import sqlite3

    with sqlite3.connect(tmp_path / "identity.db") as db:
        stored = db.execute("SELECT password_hash FROM auth_users").fetchone()[0]
    assert stored.startswith("scrypt$")
    assert PASSWORD not in stored


def test_bootstrap_login_logout_cookie_flow(api_env) -> None:
    client = TestClient(__import__("api").app)
    status = client.get("/api/auth/status").json()
    assert status["bootstrap_required"] is True
    assert status["authenticated"] is False

    weak = client.post(
        "/api/auth/bootstrap",
        json={
            "org_name": "Acme",
            "org_slug": "acme",
            "email": "owner@acme.test",
            "password": "short",
        },
    )
    assert weak.status_code == 422

    boot = client.post(
        "/api/auth/bootstrap",
        json={
            "org_name": "Acme",
            "org_slug": "acme",
            "email": "owner@acme.test",
            "password": PASSWORD,
        },
    )
    assert boot.status_code == 201
    assert SESSION_COOKIE in boot.headers.get("set-cookie", "")
    assert "httponly" in boot.headers.get("set-cookie", "").lower()
    assert client.get("/api/auth/status").json()["authenticated"] is True

    second = client.post(
        "/api/auth/bootstrap",
        json={
            "org_name": "Other",
            "org_slug": "other",
            "email": "owner@other.test",
            "password": PASSWORD,
        },
    )
    assert second.status_code == 409

    assert client.post("/api/auth/logout").status_code == 200
    assert client.get("/api/auth/status").json()["authenticated"] is False

    bad = client.post(
        "/api/auth/login",
        json={"org_slug": "acme", "email": "owner@acme.test", "password": "wrong-password"},
    )
    assert bad.status_code == 401
    _login(client, "acme", "owner@acme.test")
    assert client.get("/api/auth/me").json()["principal"]["org_slug"] == "acme"


def test_header_spoofing_is_ignored_and_rbac_is_server_enforced(api_env) -> None:
    store = IdentityStore(api_env / "opsforge.db")
    owner = store.create_organization(
        org_name="Acme", org_slug="acme", email="owner@acme.test", password=PASSWORD
    )
    store.add_member(org_id=owner.org_id, email="viewer@acme.test", role="viewer", password=PASSWORD)
    store.add_member(org_id=owner.org_id, email="approver@acme.test", role="approver", password=PASSWORD)
    app = __import__("api").app

    viewer = TestClient(app)
    _login(viewer, "acme", "viewer@acme.test")
    denied = viewer.post(
        "/api/missions",
        headers={"X-OpsForge-Role": "admin"},
        json={"mission_id": "viewer-launch", "user_goal": "Audit", "max_inr": 1.0},
    )
    assert denied.status_code == 403

    approver = TestClient(app)
    _login(approver, "acme", "approver@acme.test")
    assert approver.post(
        "/api/missions",
        headers={"X-OpsForge-Approver": "admin"},
        json={"mission_id": "approver-launch", "user_goal": "Audit", "max_inr": 1.0},
    ).status_code == 403

    owner_client = TestClient(app)
    _login(owner_client, "acme", "owner@acme.test")
    assert owner_client.post(
        "/api/missions",
        json={"mission_id": "owner-launch", "user_goal": "Audit", "max_inr": 1.0},
    ).status_code == 202


def test_unauthenticated_requests_are_rejected(api_env) -> None:
    client = TestClient(__import__("api").app)
    assert client.get("/api/missions").status_code == 401
    assert client.get("/api/audit").status_code == 401
    assert client.post(
        "/api/missions", json={"mission_id": "anon", "user_goal": "Audit", "max_inr": 1.0}
    ).status_code == 401


def test_cross_tenant_mission_approval_project_and_audit_isolation(api_env) -> None:
    store = IdentityStore(api_env / "opsforge.db")
    org_a = store.create_organization(
        org_name="Alpha", org_slug="alpha", email="owner@alpha.test", password=PASSWORD
    )
    org_b = store.create_organization(
        org_name="Beta", org_slug="beta", email="owner@beta.test", password=PASSWORD
    )
    app = __import__("api").app
    alpha = TestClient(app)
    beta = TestClient(app)
    _login(alpha, "alpha", "owner@alpha.test")
    _login(beta, "beta", "owner@beta.test")

    assert alpha.post(
        "/api/missions",
        json={"mission_id": "shared-id", "user_goal": "Audit alpha", "max_inr": 1.0},
    ).status_code == 202

    # Same mission id in another tenant is rejected, not disclosed.
    conflict = beta.post(
        "/api/missions",
        json={"mission_id": "shared-id", "user_goal": "Audit beta", "max_inr": 1.0},
    )
    assert conflict.status_code == 409
    assert beta.get("/api/missions").json()["missions"] == []
    assert beta.get("/api/missions/shared-id").status_code == 404
    assert beta.post("/api/missions/shared-id/cancel", json={"reason": "x"}).status_code == 404
    assert beta.get("/api/missions/shared-id/events").status_code == 404

    approvals = ApprovalQueue(api_env / "opsforge.db")
    approvals.create(ApprovalRequest(
        request_id="alpha-approval",
        mission_id="alpha-mission",
        task_id="task-1",
        operation="patch",
        scope=["Dockerfile"],
        autonomy_level="L3",
        risk_class="high",
        impact="patch",
        validation_evidence=["scan"],
        org_id=org_a.org_id,
    ))
    assert beta.get("/api/approvals").json()["pending"] == []
    assert beta.post(
        "/api/approvals/alpha-approval/decide",
        json={"decision": "approved", "reason": "cross-tenant attempt"},
    ).status_code == 404
    assert alpha.get("/api/approvals").json()["pending"][0]["request_id"] == "alpha-approval"
    assert alpha.post(
        "/api/approvals/alpha-approval/decide",
        json={"decision": "approved", "reason": "verified"},
    ).status_code == 200

    assert alpha.post(
        "/api/projects",
        json={"project_id": "shared-project", "name": "Alpha project", "repository_scope": "."},
    ).status_code == 200
    assert beta.get("/api/projects").json()["projects"] == []
    assert beta.post(
        "/api/projects",
        json={"project_id": "shared-project", "name": "Beta project", "repository_scope": "."},
    ).status_code == 409
    assert beta.delete("/api/projects/shared-project").status_code == 409

    alpha_audit = alpha.get("/api/audit")
    assert alpha_audit.status_code == 200
    alpha_records = alpha_audit.json()["records"]
    assert any(
        record["event"] == "mission_launched"
        and record["details"].get("mission_id") == "shared-id"
        and record["details"].get("org_id") == org_a.org_id
        and record["actor"] == "owner@alpha.test"
        for record in alpha_records
    )
    assert all(record["details"].get("org_id") == org_a.org_id for record in alpha_records)

    beta_records = beta.get("/api/audit").json()["records"]
    assert all(record["details"].get("org_id") == org_b.org_id for record in beta_records)
    assert not any(record["details"].get("mission_id") == "shared-id" for record in beta_records)


def test_launch_idempotency_replay_and_conflict(api_env) -> None:
    store = IdentityStore(api_env / "opsforge.db")
    store.create_organization(
        org_name="Acme", org_slug="acme", email="owner@acme.test", password=PASSWORD
    )
    client = TestClient(__import__("api").app)
    _login(client, "acme", "owner@acme.test")
    payload = {"mission_id": "mission-idem", "user_goal": "Audit", "max_inr": 1.0}
    headers = {"Idempotency-Key": "launch-123"}

    first = client.post("/api/missions", json=payload, headers=headers)
    assert first.status_code == 202
    assert "Idempotent-Replayed" not in first.headers

    second = client.post("/api/missions", json=payload, headers=headers)
    assert second.status_code == 202
    assert second.headers.get("Idempotent-Replayed") == "true"
    assert second.json()["mission_id"] == "mission-idem"

    different = client.post(
        "/api/missions",
        json={**payload, "user_goal": "Different objective"},
        headers=headers,
    )
    assert different.status_code == 409

    # A fresh key for the same mission_id is still idempotent at the queue.
    third = client.post(
        "/api/missions",
        json=payload,
        headers={"Idempotency-Key": "launch-456"},
    )
    assert third.status_code == 202
    assert third.json()["mission_id"] == "mission-idem"


def test_approval_decision_idempotency(api_env) -> None:
    store = IdentityStore(api_env / "opsforge.db")
    org = store.create_organization(
        org_name="Acme", org_slug="acme", email="owner@acme.test", password=PASSWORD
    )
    ApprovalQueue(api_env / "opsforge.db").create(ApprovalRequest(
        request_id="approval-idem",
        mission_id="mission-idem",
        task_id="task-1",
        operation="patch",
        scope=["Dockerfile"],
        autonomy_level="L3",
        risk_class="high",
        impact="patch",
        validation_evidence=["scan"],
        org_id=org.org_id,
    ))
    client = TestClient(__import__("api").app)
    _login(client, "acme", "owner@acme.test")
    body = {"decision": "approved", "reason": "verified"}
    headers = {"Idempotency-Key": "approval-key-1"}

    first = client.post("/api/approvals/approval-idem/decide", json=body, headers=headers)
    assert first.status_code == 200
    assert first.json()["status"] == "approved"

    replay = client.post("/api/approvals/approval-idem/decide", json=body, headers=headers)
    assert replay.status_code == 200
    assert replay.headers.get("Idempotent-Replayed") == "true"
    assert replay.json()["status"] == "approved"

    without_key = client.post("/api/approvals/approval-idem/decide", json=body)
    assert without_key.status_code == 409


def test_session_cookie_rejects_cross_origin_mutation(api_env) -> None:
    store = IdentityStore(api_env / "opsforge.db")
    store.create_organization(
        org_name="Acme", org_slug="acme", email="owner@acme.test", password=PASSWORD
    )
    client = TestClient(__import__("api").app)
    _login(client, "acme", "owner@acme.test")
    blocked = client.post(
        "/api/missions",
        headers={"Origin": "https://evil.example"},
        json={"mission_id": "csrf", "user_goal": "Audit", "max_inr": 1.0},
    )
    assert blocked.status_code == 403
    allowed = client.post(
        "/api/missions",
        headers={"Origin": "http://localhost:3000"},
        json={"mission_id": "csrf", "user_goal": "Audit", "max_inr": 1.0},
    )
    assert allowed.status_code == 202


def test_audit_log_remains_valid_after_attributed_events(api_env) -> None:
    store = IdentityStore(api_env / "opsforge.db")
    store.create_organization(
        org_name="Acme", org_slug="acme", email="owner@acme.test", password=PASSWORD
    )
    client = TestClient(__import__("api").app)
    _login(client, "acme", "owner@acme.test")
    assert client.post(
        "/api/missions",
        json={"mission_id": "audit-valid", "user_goal": "Audit", "max_inr": 1.0},
    ).status_code == 202
    payload = client.get("/api/audit").json()
    assert payload["verification"]["valid"] is True
    assert any(record["event"] == "session_created" for record in payload["records"])
    # No credential material leaks into audit records.
    serialized = json.dumps(payload)
    assert PASSWORD not in serialized
