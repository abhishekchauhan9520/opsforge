"""FastAPI control-plane API for OpsForge missions and events.

Authentication and authorization are enforced at this boundary:

* the caller's role comes from an organization membership resolved from a
  server-issued session or a verified OIDC token, never from a request header;
* every mission, approval, project, audit, and event query is scoped to the
  caller's organization;
* launch and approval mutations support ``Idempotency-Key`` replay protection
  and append attributed records to the tamper-evident audit log.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import uuid
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sse_starlette.sse import EventSourceResponse

from core.budget import shared_budget_tracker
from core.events import replay_saved_mission
from core.idempotency import IdempotencyConflict, IdempotencyInProgress, IdempotencyStore
from core.identity import (
    SESSION_COOKIE,
    AuthenticationError,
    BootstrapError,
    IdentityStore,
    Principal,
    auth_mode,
    resolve_request_principal,
)
from core.mission_events import create_mission_record, list_events, mission_exists
from core.mission_queue import LEGACY_ORG_ID, MissionQueue, MissionScopeConflict
from core.rbac import require_permission

app = FastAPI(title="OpsForge API", version="0.6.0")
_allowed_origins = [
    origin.strip()
    for origin in os.getenv(
        "OPSFORGE_ALLOWED_ORIGINS",
        "http://127.0.0.1:3000,http://localhost:3000",
    ).split(",")
    if origin.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=[
        "Content-Type",
        "Authorization",
        "Idempotency-Key",
        "X-Request-ID",
        "X-OpsForge-Access-Code",
    ],
)
_queue = MissionQueue()
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
SESSION_TTL_SECONDS = 43200


class MissionRequest(BaseModel):
    mission_id: str = Field(min_length=1, max_length=128)
    user_goal: str = Field(min_length=1)
    language: str = "English"
    cloud_target: str = "AWS"
    raw_input: str = ""
    max_inr: float = Field(default=5.0, ge=0.0)
    autonomy_level: str = "L2"
    repository_roots: list[str] = Field(default_factory=list)


class CancelRequest(BaseModel):
    reason: str = "cancelled via API"


class ApprovalDecision(BaseModel):
    decision: str = Field(pattern="^(approved|rejected|cancelled)$")
    reason: str = ""


class ProjectRequest(BaseModel):
    project_id: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=200)
    repository_scope: str = "."
    github_repository: str = Field(default="", max_length=200)


class BudgetPolicyRequest(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    daily_cap_inr: float = Field(default=50.0, ge=0.0)
    per_mission_cap_inr: float = Field(default=5.0, ge=0.0)
    worker_step_cap: int = Field(default=10, ge=0)
    is_active: bool = True


class BootstrapRequest(BaseModel):
    org_name: str = Field(min_length=1, max_length=120)
    org_slug: str = Field(min_length=2, max_length=48)
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=12, max_length=256)
    display_name: str = Field(default="", max_length=120)


class LoginRequest(BaseModel):
    org_slug: str = Field(min_length=1, max_length=48)
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=256)


# ---------------------------------------------------------------------------
# Request helpers
# ---------------------------------------------------------------------------
@app.middleware("http")
async def request_context_middleware(request: Request, call_next):  # type: ignore[no-untyped-def]
    request_id = request.headers.get("x-request-id", "").strip()[:120] or f"req_{uuid.uuid4().hex[:16]}"
    request.state.request_id = request_id
    if request.method not in SAFE_METHODS and SESSION_COOKIE in request.cookies:
        origin = request.headers.get("origin", "").strip()
        if origin and origin not in _allowed_origins:
            return JSONResponse({"detail": "origin is not allowed for cookie-authenticated requests"}, status_code=403)
    response = await call_next(request)
    response.headers["X-Request-ID"] = request_id
    return response


def _identity_store() -> Any:
    """Select identity storage from the configured persistence backend."""
    from core.persistence import persistence_profile

    profile = persistence_profile()
    if profile.backend == "postgresql":
        from core.identity_postgres import PostgresIdentityStore

        return PostgresIdentityStore()
    return IdentityStore()


def _current_principal(request: Request) -> Principal:
    try:
        return resolve_request_principal(
            _identity_store(),
            cookie_token=request.cookies.get(SESSION_COOKIE),
            authorization=request.headers.get("authorization"),
        )
    except AuthenticationError as exc:
        raise HTTPException(
            status_code=401,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc


def require(permission: str):  # type: ignore[no-untyped-def]
    def dependency(principal: Principal = Depends(_current_principal)) -> Principal:
        if not require_permission(principal.role, permission):
            raise HTTPException(
                status_code=403,
                detail=f"role {principal.role!r} lacks {permission!r}",
            )
        return principal

    return dependency


def _request_id(request: Request) -> str:
    return str(getattr(request.state, "request_id", ""))


def _audit(request: Request, principal: Principal, event: str, **details: Any) -> None:
    from core.audit import shared_audit_log

    try:
        shared_audit_log().append(
            event,
            actor=principal.email,
            org_id=principal.org_id,
            request_id=_request_id(request),
            **details,
        )
    except Exception as exc:  # noqa: BLE001 - fail closed if the audit trail is unavailable
        raise HTTPException(status_code=503, detail="audit log unavailable") from exc


def _cookie_secure(request: Request) -> bool:
    configured = os.getenv("OPSFORGE_COOKIE_SECURE", "").strip().lower()
    if configured in {"1", "true", "yes"}:
        return True
    if configured in {"0", "false", "no"}:
        return False
    return request.url.scheme == "https" or request.headers.get("x-forwarded-proto", "").lower() == "https"


def _set_session_cookie(response: Response, request: Request, token: str) -> None:
    response.set_cookie(
        key=SESSION_COOKIE,
        value=token,
        httponly=True,
        secure=_cookie_secure(request),
        samesite="lax",
        max_age=SESSION_TTL_SECONDS,
        path="/",
    )


def _clear_session_cookie(response: Response, request: Request) -> None:
    response.delete_cookie(
        key=SESSION_COOKIE,
        path="/",
        httponly=True,
        secure=_cookie_secure(request),
        samesite="lax",
    )


def _idempotent(
    *,
    org_id: str,
    scope: str,
    key: str | None,
    payload: Any,
    action,  # type: ignore[no-untyped-def]
):
    try:
        result = IdempotencyStore().run(
            org_id=org_id,
            scope=scope,
            key=key,
            payload=payload,
            action=action,
        )
    except IdempotencyConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except IdempotencyInProgress as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    headers = {"Idempotent-Replayed": "true"} if result.replayed else None
    return JSONResponse(content=result.body, status_code=result.status_code, headers=headers)


# ---------------------------------------------------------------------------
# Authentication endpoints
# ---------------------------------------------------------------------------
@app.get("/api/auth/status")
def auth_status(request: Request) -> dict[str, Any]:
    store = _identity_store()
    try:
        mode = auth_mode()
    except AuthenticationError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    principal: Principal | None = None
    try:
        principal = resolve_request_principal(
            store,
            cookie_token=request.cookies.get(SESSION_COOKIE),
            authorization=request.headers.get("authorization"),
        )
    except AuthenticationError:
        principal = None
    return {
        "auth_mode": mode,
        "authenticated": principal is not None,
        "bootstrap_required": mode == "session" and store.organization_count() == 0,
        "principal": principal.public_dict() if principal else None,
    }


@app.post("/api/auth/bootstrap", status_code=201)
def auth_bootstrap(request: Request, payload: BootstrapRequest, response: Response) -> dict[str, Any]:
    if auth_mode() != "session":
        raise HTTPException(status_code=400, detail="bootstrap is only available in session auth mode")
    if os.getenv("OPSFORGE_ALLOW_BOOTSTRAP", "1").strip().lower() in {"0", "false", "no"}:
        raise HTTPException(status_code=403, detail="bootstrap is disabled")
    store = _identity_store()
    try:
        principal = store.bootstrap_organization(
            org_name=payload.org_name,
            org_slug=payload.org_slug,
            email=payload.email,
            password=payload.password,
            display_name=payload.display_name,
        )
    except BootstrapError as exc:
        status = 409 if "first organization" in str(exc) else 400
        raise HTTPException(status_code=status, detail=str(exc)) from exc
    token = store.create_session(principal, SESSION_TTL_SECONDS)
    _set_session_cookie(response, request, token)
    _audit(request, principal, "organization_bootstrapped", org_slug=principal.org_slug)
    return {"principal": principal.public_dict()}


@app.post("/api/auth/login")
def auth_login(request: Request, payload: LoginRequest, response: Response) -> dict[str, Any]:
    if auth_mode() != "session":
        raise HTTPException(status_code=400, detail="password login is only available in session auth mode")
    from core.identity import LOGIN_THROTTLE

    store = _identity_store()
    client = request.client.host if request.client else "unknown"
    throttle_key = f"{client}|{payload.org_slug.strip().lower()}|{payload.email.strip().lower()}"
    try:
        LOGIN_THROTTLE.check(throttle_key)
    except AuthenticationError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc
    try:
        principal = store.authenticate(
            org_slug=payload.org_slug,
            email=payload.email,
            password=payload.password,
        )
    except AuthenticationError as exc:
        LOGIN_THROTTLE.fail(throttle_key)
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    LOGIN_THROTTLE.succeed(throttle_key)
    token = store.create_session(principal, SESSION_TTL_SECONDS)
    _set_session_cookie(response, request, token)
    _audit(request, principal, "session_created")
    return {"principal": principal.public_dict()}


@app.post("/api/auth/logout")
def auth_logout(request: Request, response: Response) -> dict[str, Any]:
    token = request.cookies.get(SESSION_COOKIE)
    if token:
        _identity_store().revoke_session(token)
    _clear_session_cookie(response, request)
    return {"status": "logged_out"}


@app.get("/api/auth/me")
def auth_me(principal: Principal = Depends(_current_principal)) -> dict[str, Any]:
    return {"principal": principal.public_dict()}


# ---------------------------------------------------------------------------
# Public health and metrics
# ---------------------------------------------------------------------------
@app.get("/api/health")
def health() -> dict[str, Any]:
    from core.persistence import persistence_status

    tracker = shared_budget_tracker()
    mission_count = len(list(Path("runs").glob("mission_*.json")))
    try:
        mode: str = auth_mode()
    except AuthenticationError:
        mode = "invalid"
    return {
        "status": "ok",
        "daily_spend_inr": tracker.spent_today(),
        "daily_cap_inr": tracker.cap_inr,
        "auth_mode": mode,
        "persistence": persistence_status(),
        "mission_count": mission_count,
    }


@app.get("/api/metrics")
def metrics() -> dict[str, Any]:
    tracker = shared_budget_tracker()
    mission_count = len(list(Path("runs").glob("mission_*.json")))
    return {
        "metrics": (
            f"opsforge_missions_saved {mission_count}\n"
            f"opsforge_daily_spend_inr {tracker.spent_today():.6f}\n"
            f"opsforge_daily_cap_inr {tracker.cap_inr:.6f}\n"
        ),
        "format": "prometheus-text",
    }


# ---------------------------------------------------------------------------
# Mission scope helpers
# ---------------------------------------------------------------------------
def _job_for(principal: Principal, mission_id: str) -> dict[str, Any] | None:
    job = _queue.get(mission_id)
    if job is None:
        return None
    if str(job.get("org_id", LEGACY_ORG_ID)) != principal.org_id:
        return None
    return job


def _legacy_visible(principal: Principal) -> bool:
    return principal.org_id == LEGACY_ORG_ID


def _snapshot_for(principal: Principal, mission_id: str) -> dict[str, Any] | None:
    job = _queue.get(mission_id)
    if job is not None and str(job.get("org_id", LEGACY_ORG_ID)) != principal.org_id:
        return None
    if job is None and not _legacy_visible(principal):
        return None
    snapshot = Path("runs") / f"{mission_id}.json"
    if not snapshot.exists():
        return None
    try:
        data = json.loads(snapshot.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


# ---------------------------------------------------------------------------
# Missions
# ---------------------------------------------------------------------------
@app.post("/api/missions", status_code=202)
def submit_mission(
    request: Request,
    payload: MissionRequest,
    principal: Principal = Depends(require("submit")),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
):
    def action() -> tuple[int, dict[str, Any]]:
        body = payload.model_dump()
        if payload.repository_roots:
            from core.multi_repo import RepositoryScopeViolation, validate_repository_roots

            allowed = [
                root
                for root in os.getenv("OPSFORGE_REPOSITORY_ALLOWLIST", "").split(os.pathsep)
                if root.strip()
            ] or None
            try:
                body["repository_roots"] = validate_repository_roots(payload.repository_roots, allowed)
            except RepositoryScopeViolation as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
        try:
            job = _queue.submit(payload.mission_id, body, org_id=principal.org_id)
        except MissionScopeConflict as exc:
            raise HTTPException(status_code=409, detail="mission_id is already in use") from exc
        # Mirror the mission into the durable tenant-scoped table so the
        # event store and streaming can address it by org_id.
        create_mission_record(
            mission_id=payload.mission_id,
            org_id=principal.org_id,
            user_goal=payload.user_goal,
            lifecycle_state="CREATED",
            status="queued",
            language=payload.language,
            cloud_target=payload.cloud_target,
            max_inr=payload.max_inr,
            autonomy_level=payload.autonomy_level,
        )
        _audit(
            request,
            principal,
            "mission_launched",
            mission_id=payload.mission_id,
            max_inr=payload.max_inr,
            autonomy_level=payload.autonomy_level,
            repository_root_count=len(body["repository_roots"]),
        )
        return 202, job

    return _idempotent(
        org_id=principal.org_id,
        scope="mission.launch",
        key=idempotency_key,
        payload=payload.model_dump(),
        action=action,
    )


@app.get("/api/missions")
def list_missions(
    limit: int = 100,
    principal: Principal = Depends(require("read")),
) -> dict[str, Any]:
    limit = max(1, min(limit, 500))
    queue_jobs = _queue.list(limit=limit, org_id=principal.org_id)
    by_id = {job["mission_id"]: job for job in queue_jobs}
    if _legacy_visible(principal):
        for snapshot in sorted(Path("runs").glob("mission_*.json"), reverse=True)[:limit]:
            try:
                state = json.loads(snapshot.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            mission_id = str(state.get("mission_id", snapshot.stem))
            existing = _queue.get(mission_id)
            if existing is not None and str(existing.get("org_id", LEGACY_ORG_ID)) != principal.org_id:
                continue
            ledger = state.get("ledger", []) or []
            by_id.setdefault(mission_id, {
                "mission_id": mission_id,
                "status": "completed" if state.get("done") else str(state.get("lifecycle_state", "UNKNOWN")).lower(),
                "lifecycle_state": state.get("lifecycle_state", "UNKNOWN"),
                "updated_utc": state.get("updated_utc", ""),
                "spend_inr": sum(
                    float(entry.get("estimated_inr", 0.0)) for entry in ledger if isinstance(entry, dict)
                ),
                "trace_events": len(state.get("trace", []) or []),
                "findings": len(state.get("static_findings", []) or []),
            })
    return {"missions": list(by_id.values())}


@app.get("/api/missions/{mission_id}")
def get_mission(
    mission_id: str,
    principal: Principal = Depends(require("read")),
) -> dict[str, Any]:
    job = _job_for(principal, mission_id)
    if job is not None:
        return job
    snapshot = _snapshot_for(principal, mission_id)
    if snapshot is not None:
        return snapshot
    raise HTTPException(status_code=404, detail="mission not found")


@app.post("/api/webhooks/github", status_code=202)
async def github_actions_webhook(request: Request) -> dict[str, Any]:
    """Accept signed GitHub Actions workflow failures and enqueue tenant-scoped triage."""
    from core.github_actions import (
        MAX_WEBHOOK_BODY_BYTES,
        build_workflow_failure_summary,
        parse_workflow_run_failure,
        validate_github_delivery_id,
        verify_github_webhook_signature,
    )
    from core.sqlite_memory import SQLiteMemory

    backend = os.getenv("OPSFORGE_DB_BACKEND", "sqlite").strip().lower()
    if backend != "sqlite":
        raise HTTPException(
            status_code=503,
            detail=(
                "GitHub Actions intake currently requires the SQLite project registry, "
                "mission queue, and delivery ledger. PostgreSQL identity is supported, but "
                "the project-registry and queue adapters are not yet PostgreSQL-native."
            ),
        )

    secret = os.getenv("OPSFORGE_GITHUB_WEBHOOK_SECRET", "").strip()
    if not secret:
        raise HTTPException(
            status_code=503,
            detail="GitHub webhook integration is not configured",
        )

    content_length = request.headers.get("content-length")
    if content_length and content_length.isdigit() and int(content_length) > MAX_WEBHOOK_BODY_BYTES:
        raise HTTPException(status_code=413, detail="GitHub webhook payload exceeds size limit")

    body_buffer = bytearray()
    async for chunk in request.stream():
        if len(body_buffer) + len(chunk) > MAX_WEBHOOK_BODY_BYTES:
            raise HTTPException(status_code=413, detail="GitHub webhook payload exceeds size limit")
        body_buffer.extend(chunk)
    body = bytes(body_buffer)

    signature = request.headers.get("X-Hub-Signature-256", "")
    if not verify_github_webhook_signature(body, signature, secret):
        raise HTTPException(status_code=401, detail="invalid GitHub webhook signature")

    event_name = request.headers.get("X-GitHub-Event", "")
    if event_name != "workflow_run":
        return {"accepted": True, "ignored": True, "reason": "unsupported_event"}

    try:
        parsed = json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise HTTPException(status_code=400, detail="invalid GitHub webhook JSON") from None

    event = parse_workflow_run_failure(parsed)
    if event is None:
        return {"accepted": True, "ignored": True, "reason": "not_a_completed_workflow_failure"}

    try:
        delivery_id = validate_github_delivery_id(
            request.headers.get("X-GitHub-Delivery", "")
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    store = SQLiteMemory(os.getenv("OPSFORGE_DB", "opsforge.db"))
    project = store.find_project_by_github_repository(str(event["repository"]))
    if project is None:
        # Return 2xx to prevent GitHub retry storms; operators must register the
        # repository on exactly one tenant project before event intake is active.
        return {
            "accepted": True,
            "ignored": True,
            "reason": "repository_not_registered",
            "repository": event["repository"],
        }

    mission_digest = hashlib.sha256(delivery_id.encode("utf-8")).hexdigest()[:24]
    mission_id = f"mission_github_{mission_digest}"
    user_goal = (
        f"Investigate a failed GitHub Actions workflow for {event['repository']} "
        f"at commit {event['head_sha']}."
    )
    try:
        max_inr = max(0.0, float(os.getenv("OPSFORGE_CI_MAX_INR", "5.0")))
    except ValueError:
        max_inr = 5.0

    mission_payload = {
        "mission_id": mission_id,
        "project_id": str(project["project_id"]),
        "user_goal": user_goal,
        "language": "English",
        "cloud_target": "AWS",
        "raw_input": build_workflow_failure_summary(event),
        "max_inr": max_inr,
        "autonomy_level": "L2",
        "github_actions": event,
    }

    try:
        job = _queue.submit(
            mission_id,
            mission_payload,
            org_id=str(project["org_id"]),
        )
        event_fingerprint = hashlib.sha256(
            json.dumps(event, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        created_delivery, delivery = store.register_github_delivery(
            delivery_id=delivery_id,
            repository=str(event["repository"]),
            org_id=str(project["org_id"]),
            project_id=str(project["project_id"]),
            mission_id=mission_id,
            event_fingerprint=event_fingerprint,
        )
    except (MissionScopeConflict, ValueError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc

    create_mission_record(
        mission_id=mission_id,
        org_id=str(project["org_id"]),
        project_id=str(project["project_id"]),
        user_goal=user_goal,
        lifecycle_state="CREATED",
        status="queued",
        language="English",
        cloud_target="AWS",
        max_inr=max_inr,
        autonomy_level="L2",
    )

    try:
        from core.audit import shared_audit_log

        shared_audit_log().append(
            "github_workflow_failure_received",
            actor="github_webhook",
            org_id=str(project["org_id"]),
            project_id=str(project["project_id"]),
            mission_id=mission_id,
            delivery_id=delivery_id,
            repository=str(event["repository"]),
            workflow_run_id=int(event["run_id"]),
            conclusion=str(event["conclusion"]),
        )
    except Exception:
        # The delivery ledger and mission queue remain the execution source of truth.
        pass

    return {
        "accepted": True,
        "ignored": False,
        "duplicate": not created_delivery,
        "mission_id": mission_id,
        "status": str(job.get("status", delivery.get("status", "queued"))),
        "repository": event["repository"],
        "project_id": str(project["project_id"]),
    }


@app.get("/api/budget/policies")
def list_budget_policies_route(
    principal: Principal = Depends(require("read")),
) -> dict[str, Any]:
    from core.budget_policy import (
        budget_policy_table_exists,
        get_active_budget_policy,
        list_budget_policies,
    )

    if not budget_policy_table_exists():
        return {
            "policies": [],
            "effective": None,
            "migration_required": True,
        }
    policies = list_budget_policies(principal.org_id) or []
    effective = get_active_budget_policy(principal.org_id)
    effective_payload = (
        {
            "daily_cap_inr": effective.daily_cap_inr,
            "per_mission_cap_inr": effective.per_mission_cap_inr,
            "worker_step_cap": effective.worker_step_cap,
            "policy_count": effective.policy_count,
        }
        if effective is not None
        else None
    )
    return {
        "policies": policies,
        "effective": effective_payload,
        "migration_required": False,
    }


@app.post("/api/budget/policies", status_code=201)
def create_budget_policy(
    payload: BudgetPolicyRequest,
    request: Request,
    principal: Principal = Depends(require("settings_write")),
) -> dict[str, Any]:
    from core.budget_policy import budget_policy_table_exists
    from core.database import session_factory
    from core.models import BudgetPolicy

    if not budget_policy_table_exists():
        raise HTTPException(
            status_code=503,
            detail="budget policy schema is not installed; apply Alembic migrations first",
        )

    session = session_factory()()
    try:
        policy = BudgetPolicy(
            org_id=principal.org_id,
            name=payload.name.strip(),
            daily_cap_inr=payload.daily_cap_inr,
            per_mission_cap_inr=payload.per_mission_cap_inr,
            worker_step_cap=payload.worker_step_cap,
            is_active=payload.is_active,
        )
        session.add(policy)
        session.commit()
        session.refresh(policy)
        result = {
            "id": policy.id,
            "name": policy.name,
            "daily_cap_inr": float(policy.daily_cap_inr),
            "per_mission_cap_inr": float(policy.per_mission_cap_inr),
            "worker_step_cap": int(policy.worker_step_cap),
            "is_active": bool(policy.is_active),
            "created_at": policy.created_at.isoformat(),
        }
    except Exception as exc:
        session.rollback()
        from sqlalchemy.exc import IntegrityError, SQLAlchemyError

        if isinstance(exc, IntegrityError):
            raise HTTPException(
                status_code=409,
                detail="budget policy conflicts with the durable organization schema",
            ) from exc
        if isinstance(exc, SQLAlchemyError):
            raise HTTPException(status_code=503, detail="budget policy storage unavailable") from exc
        raise
    finally:
        session.close()

    _audit(
        request,
        principal,
        "budget_policy_created",
        policy_id=result["id"],
        name=result["name"],
        is_active=result["is_active"],
    )
    return {"policy": result}


@app.put("/api/budget/policies/{policy_id}")
def update_budget_policy(
    policy_id: str,
    payload: BudgetPolicyRequest,
    request: Request,
    principal: Principal = Depends(require("settings_write")),
) -> dict[str, Any]:
    from sqlalchemy.exc import IntegrityError, SQLAlchemyError

    from core.budget_policy import budget_policy_table_exists
    from core.database import session_factory
    from core.models import BudgetPolicy

    if not budget_policy_table_exists():
        raise HTTPException(
            status_code=503,
            detail="budget policy schema is not installed; apply Alembic migrations first",
        )

    session = session_factory()()
    try:
        policy = session.get(BudgetPolicy, policy_id)
        if policy is None or policy.org_id != principal.org_id:
            raise HTTPException(status_code=404, detail="budget policy not found")
        policy.name = payload.name.strip()
        policy.daily_cap_inr = payload.daily_cap_inr
        policy.per_mission_cap_inr = payload.per_mission_cap_inr
        policy.worker_step_cap = payload.worker_step_cap
        policy.is_active = payload.is_active
        session.commit()
        result = {
            "id": policy.id,
            "name": policy.name,
            "daily_cap_inr": float(policy.daily_cap_inr),
            "per_mission_cap_inr": float(policy.per_mission_cap_inr),
            "worker_step_cap": int(policy.worker_step_cap),
            "is_active": bool(policy.is_active),
            "created_at": policy.created_at.isoformat(),
        }
    except HTTPException:
        session.rollback()
        raise
    except IntegrityError as exc:
        session.rollback()
        raise HTTPException(
            status_code=409,
            detail="budget policy conflicts with the durable organization schema",
        ) from exc
    except SQLAlchemyError as exc:
        session.rollback()
        raise HTTPException(status_code=503, detail="budget policy storage unavailable") from exc
    finally:
        session.close()

    _audit(
        request,
        principal,
        "budget_policy_updated",
        policy_id=result["id"],
        name=result["name"],
        is_active=result["is_active"],
    )
    return {"policy": result}


@app.delete("/api/budget/policies/{policy_id}")
def deactivate_budget_policy(
    policy_id: str,
    request: Request,
    principal: Principal = Depends(require("settings_write")),
) -> dict[str, Any]:
    from sqlalchemy.exc import SQLAlchemyError

    from core.budget_policy import budget_policy_table_exists
    from core.database import session_factory
    from core.models import BudgetPolicy

    if not budget_policy_table_exists():
        raise HTTPException(
            status_code=503,
            detail="budget policy schema is not installed; apply Alembic migrations first",
        )

    session = session_factory()()
    try:
        policy = session.get(BudgetPolicy, policy_id)
        if policy is None or policy.org_id != principal.org_id:
            raise HTTPException(status_code=404, detail="budget policy not found")
        policy.is_active = False
        session.commit()
        result = {"id": policy.id, "is_active": False}
    except HTTPException:
        session.rollback()
        raise
    except SQLAlchemyError as exc:
        session.rollback()
        raise HTTPException(status_code=503, detail="budget policy storage unavailable") from exc
    finally:
        session.close()

    _audit(
        request,
        principal,
        "budget_policy_deactivated",
        policy_id=result["id"],
    )
    return {"policy": result}


@app.get("/api/budget")
def budget_summary(principal: Principal = Depends(require("read"))) -> dict[str, Any]:
    from core.budget_policy import get_active_budget_policy

    tracker = shared_budget_tracker()
    policy = get_active_budget_policy(principal.org_id)
    org_spend = tracker.organization_spent_today(principal.org_id)
    org_reserved = tracker.organization_reserved_today(principal.org_id)
    org_cap = policy.daily_cap_inr if policy is not None else None
    org_remaining = (
        tracker.organization_remaining_today(principal.org_id, org_cap)
        if org_cap is not None
        else None
    )
    mission_spend = 0.0
    mission_count = 0
    jobs = _queue.list(limit=10000, org_id=principal.org_id)
    seen: set[str] = set()
    for job in jobs:
        mission_id = str(job["mission_id"])
        seen.add(mission_id)
        snapshot = Path("runs") / f"{mission_id}.json"
        if not snapshot.exists():
            continue
        try:
            state = json.loads(snapshot.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        mission_count += 1
        mission_spend += sum(
            float(entry.get("estimated_inr", 0.0))
            for entry in (state.get("ledger", []) or [])
            if isinstance(entry, dict)
        )
    if _legacy_visible(principal):
        for snapshot in Path("runs").glob("mission_*.json"):
            mission_id = snapshot.stem
            if mission_id in seen:
                continue
            existing = _queue.get(mission_id)
            if existing is not None and str(existing.get("org_id", LEGACY_ORG_ID)) != principal.org_id:
                continue
            try:
                state = json.loads(snapshot.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            mission_count += 1
            mission_spend += sum(
                float(entry.get("estimated_inr", 0.0))
                for entry in (state.get("ledger", []) or [])
                if isinstance(entry, dict)
            )
    return {
        # Tenant-visible spend is scoped to the authenticated organization.
        "daily_spend_inr": org_spend,
        "daily_reserved_inr": org_reserved,
        "daily_remaining_inr": org_remaining,
        "daily_cap_inr": org_cap,
        "per_mission_cap_inr": (
            policy.per_mission_cap_inr if policy is not None else None
        ),
        "worker_step_cap": policy.worker_step_cap if policy is not None else None,
        "active_policy_count": policy.policy_count if policy is not None else 0,
        "historical_mission_spend_inr": round(mission_spend, 6),
        "historical_mission_count": mission_count,
        "scope": principal.org_id,
        "budget_scope": "organization",
    }


@app.get("/api/audit")
def audit_summary(principal: Principal = Depends(require("audit_read"))) -> dict[str, Any]:
    from core.audit import shared_audit_log

    audit = shared_audit_log()
    verification = audit.verify()
    records = []
    for record in audit.records(limit=500):
        details = record.get("details", {})
        org_id = details.get("org_id") if isinstance(details, dict) else None
        if org_id == principal.org_id or (org_id is None and _legacy_visible(principal)):
            records.append(record)
    return {"verification": verification, "records": records[:100], "scope": principal.org_id}


@app.get("/api/memory/search")
def memory_search(
    query: str = "",
    limit: int = 10,
    principal: Principal = Depends(require("read")),
) -> dict[str, Any]:
    # Incident memory is not tenant-partitioned yet. Only the default
    # organization (local/legacy data) may read the legacy file store;
    # other tenants get an empty, non-leaking result until memory is scoped.
    if not _legacy_visible(principal):
        return {"query": query, "results": [], "scoped": True}
    from core.memory import IncidentMemory

    memory = IncidentMemory(runs_dir="runs")
    records = memory.load_records()
    if not query.strip():
        return {"query": "", "results": records[:limit], "scoped": True}
    recalled = memory.find_similar(query, gateway=None, top_k=max(1, min(limit, 50)), min_score=0.15)
    return {"query": query, "results": recalled, "scoped": True}


@app.post("/api/missions/{mission_id}/cancel")
def cancel_mission(
    mission_id: str,
    request: Request,
    payload: CancelRequest,
    principal: Principal = Depends(require("cancel")),
) -> dict[str, Any]:
    job = _job_for(principal, mission_id)
    if job is None:
        raise HTTPException(status_code=404, detail="mission not found")
    result = _queue.cancel(mission_id, org_id=principal.org_id)
    if result is None:
        raise HTTPException(status_code=404, detail="mission not found")
    _audit(
        request,
        principal,
        "mission_cancelled",
        mission_id=mission_id,
        reason=payload.reason[:500],
    )
    return result


@app.get("/api/missions/{mission_id}/events")
async def mission_events(
    mission_id: str,
    request: Request,
    replay: bool = False,
    after_sequence: int = 0,
    principal: Principal = Depends(require("read")),
) -> EventSourceResponse:
    job = _job_for(principal, mission_id)
    snapshot = _snapshot_for(principal, mission_id)
    durable_exists = mission_exists(mission_id, principal.org_id)
    if job is None and snapshot is None and not durable_exists:
        raise HTTPException(status_code=404, detail="mission not found")

    async def stream():
        # Durable event-stream replay: resume from the last seen sequence so
        # reconnections never duplicate events (Phase D requirement).
        if after_sequence > 0 and durable_exists:
            last_sequence = after_sequence
            while True:
                events = list_events(
                    mission_id,
                    principal.org_id,
                    after_sequence=last_sequence,
                    limit=500,
                )
                for event in events:
                    last_sequence = event.sequence
                    yield {
                        "event": event.event_type,
                        "id": str(event.sequence),
                        "data": json.dumps(
                            {
                                "event_id": f"{mission_id}:{event.id}:{event.sequence}",
                                "mission_id": mission_id,
                                "event_type": event.event_type,
                                "sequence": event.sequence,
                                "payload": event.payload,
                                "actor": event.actor,
                                "correlation_id": event.correlation_id,
                                "timestamp": event.timestamp.isoformat()
                                if hasattr(event.timestamp, "isoformat")
                                else str(event.timestamp),
                            }
                        ),
                    }
                if await request.is_disconnected():
                    return
                await asyncio.sleep(0.75)
            return

        if replay:
            for event in replay_saved_mission("runs", mission_id):
                yield {"event": event.event_type, "data": event.model_dump_json()}
                await asyncio.sleep(0)
            return
        last_state = ""
        sequence = 0
        while True:
            job = _queue.get(mission_id, org_id=principal.org_id)
            if job is None:
                await asyncio.sleep(1.0)
                continue
            lifecycle = str(job["lifecycle_state"])
            if lifecycle != last_state:
                sequence += 1
                payload = {
                    "event_id": f"{mission_id}:live:{sequence}",
                    "mission_id": mission_id,
                    "event_type": "mission_state",
                    "sequence": sequence,
                    "payload": {
                        "lifecycle_state": lifecycle,
                        "status": job["status"],
                        "updated_utc": job["updated_utc"],
                    },
                }
                yield {
                    "event": "mission_state",
                    "id": str(sequence),
                    "data": json.dumps(payload),
                }
                last_state = lifecycle
            if lifecycle in {"COMPLETED", "FAILED", "CANCELLED", "BUDGET_EXHAUSTED"}:
                return
            if await request.is_disconnected():
                return
            await asyncio.sleep(1.0)

    return EventSourceResponse(stream())


@app.get("/api/approvals")
def list_approvals(principal: Principal = Depends(require("read"))) -> dict[str, Any]:
    from core.approvals import shared_approval_queue

    queue = shared_approval_queue()
    return {
        "pending": queue.pending(org_id=principal.org_id),
        "recent": queue.recent_decisions(limit=20, org_id=principal.org_id),
    }


@app.post("/api/approvals/{request_id}/decide")
def decide_approval(
    request_id: str,
    request: Request,
    decision: ApprovalDecision,
    principal: Principal = Depends(_current_principal),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
):
    permission = "approve" if decision.decision == "approved" else "reject"
    if not require_permission(principal.role, permission):
        raise HTTPException(status_code=403, detail=f"role {principal.role!r} lacks {permission!r}")

    def action() -> tuple[int, dict[str, Any]]:
        from core.approvals import shared_approval_queue

        queue = shared_approval_queue()
        record = queue.get(request_id, org_id=principal.org_id)
        if record is None:
            raise HTTPException(status_code=404, detail="approval request not found")
        try:
            result = queue.decide(
                request_id,
                decision.decision,
                decision.reason[:2000],
                actor=principal.email,
                org_id=principal.org_id,
            )
        except (RuntimeError, ValueError) as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        if decision.decision == "approved":
            mission_id = str(result.get("mission_id", ""))
            snapshot = _snapshot_for(principal, mission_id) if mission_id else None
            if snapshot is not None:
                from core.orchestrator import load_mission, resume_mission

                state = load_mission(Path("runs") / f"{mission_id}.json")
                state.org_id = principal.org_id
                state.pending_approvals = [
                    item
                    for item in state.pending_approvals
                    if str(item.get("request_id", "")) != request_id
                ]
                remaining = queue.pending(mission_id, org_id=principal.org_id)
                if remaining:
                    state.lifecycle_state = "WAITING_FOR_APPROVAL"
                    state.done = False
                else:
                    resume_mission(state)
                (Path("runs") / f"{mission_id}.json").write_text(state.to_json(), encoding="utf-8")
                _queue.update(
                    mission_id,
                    status="queued" if not remaining else "running",
                    lifecycle_state=state.lifecycle_state,
                    org_id=principal.org_id,
                )
        return 200, result

    return _idempotent(
        org_id=principal.org_id,
        scope=f"approval.decide:{request_id}",
        key=idempotency_key,
        payload=decision.model_dump(),
        action=action,
    )


@app.get("/api/missions/{mission_id}/snapshot")
def mission_snapshot(
    mission_id: str,
    principal: Principal = Depends(require("read")),
) -> dict[str, Any]:
    state = _snapshot_for(principal, mission_id)
    if state is None:
        raise HTTPException(status_code=404, detail="mission snapshot not found")
    job = _job_for(principal, mission_id)
    ledger = state.get("ledger", []) or []
    spend = sum(float(entry.get("estimated_inr", 0.0)) for entry in ledger if isinstance(entry, dict))
    projected = {
        "mission_id": mission_id,
        "lifecycle_state": str(job["lifecycle_state"] if job else state.get("lifecycle_state", "UNKNOWN")),
        "status": str(job["status"] if job else ("completed" if state.get("done") else "unknown")),
        "done": bool(state.get("done", False)),
        "cancelled": bool(state.get("cancelled", False)),
        "halt_reason": str(state.get("halt_reason", "")),
        "worker_steps": int(state.get("worker_steps", 0)),
        "spend_inr": spend,
        "trace_events": len(state.get("trace", []) or []),
        "findings": len(state.get("static_findings", []) or []),
        "diff_files": len({
            str(diff.get("file", "")) for diff in (state.get("diffs", []) or []) if isinstance(diff, dict)
        }),
    }
    projected.update(state)
    projected.update({
        "mission_id": mission_id,
        "lifecycle_state": str(job["lifecycle_state"] if job else state.get("lifecycle_state", "UNKNOWN")),
        "status": str(job["status"] if job else ("completed" if state.get("done") else "unknown")),
        "done": bool(state.get("done", False)),
        "cancelled": bool(state.get("cancelled", False)),
        "halt_reason": str(state.get("halt_reason", "")),
        "worker_steps": int(state.get("worker_steps", 0)),
        "spend_inr": spend,
        "trace_events": len(state.get("trace", []) or []),
        "findings": len(state.get("static_findings", []) or []),
        "diff_files": len({
            str(diff.get("file", "")) for diff in (state.get("diffs", []) or []) if isinstance(diff, dict)
        }),
    })
    return projected


@app.get("/api/missions/{mission_id}/artifacts")
def mission_artifacts(
    mission_id: str,
    principal: Principal = Depends(require("read")),
) -> dict[str, Any]:
    state = _snapshot_for(principal, mission_id)
    if state is None:
        raise HTTPException(status_code=404, detail="mission snapshot not found")
    return {"mission_id": mission_id, "artifacts": state.get("artifacts", {}), "diffs": state.get("diffs", [])}


@app.get("/api/providers")
def provider_status(principal: Principal = Depends(require("read"))) -> dict[str, Any]:
    from core.providers import ProviderRegistry
    from core.ui_state import provider_status_summary

    # Provider registry and credentials are deployment-wide until per-tenant
    # provider configuration lands. Only administrators may inspect them.
    if not require_permission(principal.role, "settings_write"):
        raise HTTPException(status_code=403, detail="provider configuration requires settings_write")
    registry = ProviderRegistry.create_default(include_sarvam=bool(os.getenv("SARVAM_API_KEY", "")))
    return {"providers": provider_status_summary(registry)}


@app.post("/api/providers/{provider_name}/ping")
def provider_ping(
    provider_name: str,
    principal: Principal = Depends(require("settings_write")),
) -> dict[str, Any]:
    from core.providers import ProviderRegistry

    registry = ProviderRegistry.create_default(include_sarvam=bool(os.getenv("SARVAM_API_KEY", "")))
    provider = registry.get(provider_name)
    if provider is None:
        raise HTTPException(status_code=404, detail="provider not found")
    refresh = getattr(provider, "refresh_health", None)
    if callable(refresh):
        return {"provider": provider_name, **refresh()}
    info = getattr(provider, "info", None)
    return {
        "provider": provider_name,
        "status": getattr(info, "health_status", "unknown") if info is not None else "unknown",
    }


@app.get("/api/evaluation")
def evaluation_scorecard(principal: Principal = Depends(require("read"))) -> dict[str, Any]:
    from bench.run_eval import evaluate

    return {"mode": "offline", "provider_spend_inr": 0.0, "scorecard": evaluate()}


@app.get("/api/missions/compare")
def compare_missions(
    left: str,
    right: str,
    principal: Principal = Depends(require("read")),
) -> dict[str, Any]:
    left_state = _snapshot_for(principal, left)
    if left_state is None:
        raise HTTPException(status_code=404, detail=f"mission snapshot not found: {left}")
    right_state = _snapshot_for(principal, right)
    if right_state is None:
        raise HTTPException(status_code=404, detail=f"mission snapshot not found: {right}")
    left_findings = left_state.get("static_findings", []) or []
    right_findings = right_state.get("static_findings", []) or []
    return {
        "left": left,
        "right": right,
        "comparison": {
            "lifecycle": {"left": left_state.get("lifecycle_state"), "right": right_state.get("lifecycle_state")},
            "spend_inr": {
                "left": sum(
                    float(entry.get("estimated_inr", 0.0))
                    for entry in (left_state.get("ledger", []) or [])
                    if isinstance(entry, dict)
                ),
                "right": sum(
                    float(entry.get("estimated_inr", 0.0))
                    for entry in (right_state.get("ledger", []) or [])
                    if isinstance(entry, dict)
                ),
            },
            "findings": {"left": len(left_findings), "right": len(right_findings)},
            "trace_events": {
                "left": len(left_state.get("trace", []) or []),
                "right": len(right_state.get("trace", []) or []),
            },
            "diff_files": {
                "left": sorted({
                    str(diff.get("file", ""))
                    for diff in (left_state.get("diffs", []) or [])
                    if isinstance(diff, dict)
                }),
                "right": sorted({
                    str(diff.get("file", ""))
                    for diff in (right_state.get("diffs", []) or [])
                    if isinstance(diff, dict)
                }),
            },
        },
    }


# ---------------------------------------------------------------------------
# Projects (tenant-scoped)
# ---------------------------------------------------------------------------
@app.get("/api/projects")
def list_projects_api(principal: Principal = Depends(require("read"))) -> dict[str, Any]:
    from core.sqlite_memory import SQLiteMemory

    return {
        "projects": SQLiteMemory(os.getenv("OPSFORGE_DB", "opsforge.db")).list_projects(org_id=principal.org_id)
    }


@app.post("/api/projects")
def upsert_project_api(
    payload: ProjectRequest,
    request: Request,
    principal: Principal = Depends(require("project_write")),
) -> dict[str, Any]:
    from core.sqlite_memory import SQLiteMemory

    store = SQLiteMemory(os.getenv("OPSFORGE_DB", "opsforge.db"))
    try:
        store.upsert_project(
            payload.project_id,
            payload.name,
            {
                "repository_scope": payload.repository_scope,
                "github_repository": payload.github_repository,
            },
            org_id=principal.org_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    _audit(request, principal, "project_saved", project_id=payload.project_id)
    return {"project_id": payload.project_id, "name": payload.name, "status": "saved"}


@app.delete("/api/projects/{project_id}")
def delete_project_api(
    project_id: str,
    request: Request,
    principal: Principal = Depends(require("project_write")),
) -> dict[str, Any]:
    from core.sqlite_memory import SQLiteMemory

    store = SQLiteMemory(os.getenv("OPSFORGE_DB", "opsforge.db"))
    if not store.delete_project(project_id, org_id=principal.org_id):
        raise HTTPException(status_code=409, detail="project not found, belongs to another organization, or is referenced by missions")
    _audit(request, principal, "project_deleted", project_id=project_id)
    return {"project_id": project_id, "status": "deleted"}
