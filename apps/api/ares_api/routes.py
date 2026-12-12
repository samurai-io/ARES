import asyncio
import base64
import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import RedirectResponse, StreamingResponse
from sqlalchemy import delete, func, select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ares_api.agents import AGENT_BY_ID, AGENTS
from ares_api.cache import redis_client
from ares_api.database import SessionLocal, get_db
from ares_api.defender_xdr import (
    DefenderRetryableError,
    DefenderSyncError,
    DefenderThrottled,
)
from ares_api.defender_xdr import (
    sync_defender_xdr as run_defender_xdr_sync,
)
from ares_api.deps import (
    check_rate_limit,
    get_current_user,
    require_approved_user,
    require_csrf,
    require_roles,
)
from ares_api.email_otp import send_otp_email
from ares_api.models import (
    AgentTask,
    AlertSuppression,
    Approval,
    Asset,
    AuditLog,
    AuthChallenge,
    CaptureArtifact,
    CaseComment,
    DefenderSyncState,
    DetectionTestRun,
    Engagement,
    Evidence,
    Finding,
    HostHeartbeat,
    KevEntry,
    KevSyncState,
    NetworkEvent,
    PacketCaptureRequest,
    ScopeEntry,
    SecurityCase,
    SecurityEvent,
    SessionToken,
    TelemetryEvent,
    Tenant,
    User,
    ZeekObservation,
)
from ares_api.schemas import (
    AgentAnalyzeRequest,
    AgentTaskRead,
    ApprovalDecision,
    ApprovalRead,
    AssetCreate,
    AssetRead,
    AuthorizationRequest,
    BootstrapRequest,
    CaptureAnalysisPayload,
    CaptureCreate,
    CaptureDecision,
    CaptureRead,
    CaseCommentCreate,
    CaseCommentRead,
    CaseCreate,
    CaseRead,
    CaseUpdate,
    DefenderXdrStatus,
    DefenderXdrSyncResult,
    DetectionTestRunCreate,
    DetectionTestRunRead,
    EmailCodeRequest,
    EngagementCreate,
    EngagementRead,
    EvidenceCreate,
    EvidenceRead,
    FindingCreate,
    FindingRead,
    FindingVerification,
    HostHealth,
    KevStatus,
    LoginRequest,
    MeResponse,
    NetworkEventRead,
    NetworkSummaryResponse,
    ScopeCreate,
    ScopeRead,
    SignupRequest,
    SummaryResponse,
    SuppressionCreate,
    SuppressionRead,
    SysmonBatch,
    UserCreate,
    UserRead,
    UserRoleUpdate,
    WazuhAlert,
    WazuhIntegrationStatus,
)
from ares_api.security import (
    hash_password,
    new_token,
    token_digest,
    validate_password,
    verify_password,
)
from ares_api.settings import get_settings
from ares_api.worker import HEARTBEAT_PREFIX, celery_app

router = APIRouter(prefix="/api/v1")
settings = get_settings()
WRITE_ROLES = ("platform_admin", "security_admin", "operator")
REVIEW_ROLES = ("platform_admin", "security_admin", "analyst", "auditor")
CASE_ROLES = ("platform_admin", "security_admin", "operator", "analyst")
CASE_READ_ROLES = (*CASE_ROLES, "auditor")


def _session_cookie(response: Response, raw_token: str, csrf: str) -> None:
    response.set_cookie(
        "ares_session",
        raw_token,
        max_age=settings.session_hours * 3600,
        httponly=True,
        secure=settings.secure_cookie,
        samesite=settings.cookie_samesite,
        path="/",
    )
    response.set_cookie(
        "ares_csrf",
        csrf,
        max_age=settings.session_hours * 3600,
        httponly=False,
        secure=settings.secure_cookie,
        samesite=settings.cookie_samesite,
        path="/",
    )


def _clear_cookie(response: Response) -> None:
    response.delete_cookie(
        "ares_session",
        path="/",
        secure=settings.secure_cookie,
        httponly=True,
        samesite=settings.cookie_samesite,
    )
    response.delete_cookie(
        "ares_csrf",
        path="/",
        secure=settings.secure_cookie,
        httponly=False,
        samesite=settings.cookie_samesite,
    )


def _audit(
    db: Session,
    user: User | None,
    action: str,
    resource_type: str,
    resource_id: Any = None,
    detail: dict[str, Any] | None = None,
) -> None:
    if user is None:
        return
    db.add(
        AuditLog(
            tenant_id=user.tenant_id,
            user_id=user.id,
            action=action,
            resource_type=resource_type,
            resource_id=str(resource_id) if resource_id else None,
            detail=detail or {},
        )
    )


def _event(
    db: Session,
    tenant_id: uuid.UUID,
    event_type: str,
    engagement_id: uuid.UUID | None,
    payload: dict[str, Any],
) -> None:
    db.add(
        SecurityEvent(
            tenant_id=tenant_id, event_type=event_type, engagement_id=engagement_id, payload=payload
        )
    )


def _engagement(db: Session, user: User, engagement_id: uuid.UUID) -> Engagement:
    item = db.scalar(
        select(Engagement).where(
            Engagement.id == engagement_id, Engagement.tenant_id == user.tenant_id
        )
    )
    if item is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    return item


def _in_scope(entries: list[ScopeEntry], value: str) -> bool:
    normalized = value.strip().lower().rstrip(".")
    target_host = urlsplit(normalized).hostname or normalized
    included = False
    for entry in entries:
        candidate = entry.value.strip().lower().rstrip(".")
        matched = normalized == candidate
        if entry.entry_type == "domain":
            matched = target_host == candidate or target_host.endswith("." + candidate)
        elif entry.entry_type == "hostname":
            matched = target_host == candidate
        elif entry.entry_type in ("ipv4", "ipv6"):
            matched = target_host == candidate
        elif entry.entry_type == "cidr":
            try:
                matched = ipaddress.ip_address(target_host) in ipaddress.ip_network(
                    candidate, strict=False
                )
            except ValueError:
                matched = False
        elif entry.entry_type == "url":
            target = candidate.rstrip("/")
            matched = normalized == target or normalized.startswith(target + "/")
        if matched and entry.effect == "exclude":
            return False
        if matched and entry.effect == "include":
            included = True
    return included


def _new_login_session(db: Session, user: User, response: Response) -> None:
    raw = new_token()
    csrf = new_token()
    now = datetime.now(UTC)
    db.add(
        SessionToken(
            token_hash=token_digest(raw),
            user_id=user.id,
            created_at=now,
            expires_at=now + timedelta(hours=settings.session_hours),
        )
    )
    _session_cookie(response, raw, csrf)


OTP_TTL = timedelta(minutes=10)
OTP_MAX_ATTEMPTS = 5


def _otp_digest(challenge_id: uuid.UUID, code: str) -> str:
    key = settings.secret_key.get_secret_value().encode("utf-8")
    return hmac.new(key, f"{challenge_id}:{code}".encode(), hashlib.sha256).hexdigest()


def _start_email_challenge(
    db: Session,
    email: str,
    purpose: str,
    *,
    user_id: uuid.UUID | None = None,
    workspace_id: uuid.UUID | None = None,
    password_hash: str | None = None,
) -> uuid.UUID:
    if not settings.smtp_host or not settings.smtp_from:
        raise HTTPException(status_code=503, detail="Email verification is not configured")
    challenge_id = uuid.uuid4()
    code = f"{secrets.randbelow(1_000_000):06d}"
    db.execute(delete(AuthChallenge).where(AuthChallenge.expires_at <= datetime.now(UTC)))
    db.execute(
        delete(AuthChallenge).where(
            AuthChallenge.email == email,
            AuthChallenge.purpose == purpose,
        )
    )
    challenge = AuthChallenge(
        id=challenge_id,
        purpose=purpose,
        email=email,
        user_id=user_id,
        workspace_id=workspace_id,
        password_hash=password_hash,
        code_hash=_otp_digest(challenge_id, code),
        expires_at=datetime.now(UTC) + OTP_TTL,
    )
    db.add(challenge)
    db.commit()
    try:
        send_otp_email(email, code, purpose)
    except Exception as exc:
        db.execute(delete(AuthChallenge).where(AuthChallenge.id == challenge_id))
        db.commit()
        raise HTTPException(
            status_code=503,
            detail="Email delivery failed. Check the ARES SMTP settings and try again.",
        ) from exc
    return challenge_id


def _checked_email_challenge(db: Session, payload: EmailCodeRequest, purpose: str) -> AuthChallenge:
    challenge = db.scalar(
        select(AuthChallenge)
        .where(AuthChallenge.id == payload.challenge_id, AuthChallenge.purpose == purpose)
        .with_for_update()
    )
    if challenge is None:
        raise HTTPException(status_code=400, detail="Code is invalid or expired. Start again.")
    now = datetime.now(UTC)
    expires_at = (
        challenge.expires_at.replace(tzinfo=UTC)
        if challenge.expires_at.tzinfo is None
        else challenge.expires_at
    )
    if expires_at <= now or challenge.attempts >= OTP_MAX_ATTEMPTS:
        db.delete(challenge)
        db.commit()
        raise HTTPException(status_code=400, detail="Code is invalid or expired. Start again.")
    if not hmac.compare_digest(challenge.code_hash, _otp_digest(challenge.id, payload.code)):
        challenge.attempts += 1
        if challenge.attempts >= OTP_MAX_ATTEMPTS:
            db.delete(challenge)
        db.commit()
        raise HTTPException(status_code=401, detail="Email code is incorrect")
    return challenge


def _agent_heartbeats() -> list[dict[str, Any]]:
    heartbeats = []
    try:
        for key in redis_client.scan_iter(match=f"{HEARTBEAT_PREFIX}*", count=100):
            raw = redis_client.get(key)
            if not raw:
                continue
            try:
                value = json.loads(raw)
            except (TypeError, json.JSONDecodeError):
                continue
            if isinstance(value, dict):
                heartbeats.append(value)
    except Exception:
        return []
    return heartbeats


def _agent_status(heartbeats: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    ready_workers = [item for item in heartbeats if item.get("model_ready") is True]
    agents = []
    for spec in AGENTS:
        ready = [item for item in ready_workers if spec.id in item.get("role_ids", [])]
        latest = max(ready, key=lambda item: item.get("last_heartbeat", ""), default=None)
        if latest:
            status_value = "available"
            reason = "Shared Celery worker and configured Ollama model are responding"
            model_name = latest.get("model")
        else:
            status_value = "unavailable"
            worker = max(
                heartbeats,
                key=lambda item: item.get("last_heartbeat", ""),
                default=None,
            )
            reason = (
                worker.get("reason", "Model runtime is unavailable")
                if worker
                else "No live agent worker heartbeat is registered"
            )
            model_name = settings.model
        agents.append(
            {
                "id": spec.id,
                "name": spec.name,
                "focus": spec.focus,
                "status": status_value,
                "model": model_name,
                "last_heartbeat": latest.get("last_heartbeat") if latest else None,
                "reason": reason,
            }
        )
    runtime = {
        "provider": "ollama",
        "model": settings.model,
        "worker_count": len(heartbeats),
        "ready_workers": len(ready_workers),
        "status": "available" if ready_workers else "unavailable",
    }
    return agents, runtime


def _me_response(db: Session, user: User) -> MeResponse:
    tenant = db.get(Tenant, user.tenant_id)
    return MeResponse(
        id=user.id,
        tenant_id=user.tenant_id,
        email=user.email,
        role=user.role,
        is_active=user.is_active,
        created_at=user.created_at,
        email_verified_at=user.email_verified_at,
        approved_at=user.approved_at,
        tenant_name=tenant.name if tenant else "",
    )


@router.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "ares-api"}


@router.get("/ready")
def ready(db: Session = Depends(get_db)) -> dict[str, Any]:
    checks: dict[str, str] = {}
    try:
        db.execute(select(1))
        checks["postgres"] = "ready"
    except Exception:
        checks["postgres"] = "unavailable"
    try:
        redis_client.ping()
        checks["redis"] = "ready"
    except Exception:
        checks["redis"] = "unavailable"
    return ResponseReady(checks)


def ResponseReady(checks: dict[str, str]) -> dict[str, Any]:
    # Kept as a named helper to ensure readiness never reports green for an unavailable dependency.

    body = {
        "status": "ready" if all(value == "ready" for value in checks.values()) else "not_ready",
        "checks": checks,
    }
    if body["status"] != "ready":
        raise HTTPException(status_code=503, detail=body)
    return body


@router.get("/auth/bootstrap-status")
def bootstrap_status(db: Session = Depends(get_db)) -> dict[str, bool]:
    return {"required": db.scalar(select(func.count(User.id))) == 0}


@router.get("/auth/options")
def auth_options(db: Session = Depends(get_db)) -> dict[str, bool]:
    smtp_configured = bool(settings.smtp_host and settings.smtp_from)
    workspace_count = db.scalar(select(func.count(Tenant.id))) or 0
    return {
        "entra_enabled": settings.entra_enabled,
        "local_login_enabled": not settings.entra_required,
        "email_otp_enabled": smtp_configured,
        "signup_enabled": smtp_configured and not settings.entra_required and workspace_count == 1,
    }


def _entra_client():
    try:
        import msal
    except ImportError as exc:
        raise HTTPException(
            status_code=503, detail="Microsoft sign-in support is not installed"
        ) from exc
    return msal.ConfidentialClientApplication(
        settings.entra_client_id,
        authority=f"https://login.microsoftonline.com/{settings.entra_tenant_id}",
        client_credential=settings.entra_client_secret.get_secret_value(),
    )


@router.get("/auth/entra/start")
def entra_start() -> RedirectResponse:
    if not settings.entra_enabled:
        raise HTTPException(status_code=404, detail="Microsoft sign-in is not configured")
    flow = _entra_client().initiate_auth_code_flow(
        scopes=["openid", "profile", "email"],
        redirect_uri=settings.entra_redirect_uri,
    )
    if flow.get("error") or not flow.get("state") or not flow.get("auth_uri"):
        raise HTTPException(status_code=503, detail="Microsoft sign-in could not be started")
    try:
        redis_client.set(
            f"ares:entra:state:{flow['state']}",
            json.dumps(flow, separators=(",", ":")),
            ex=300,
            nx=True,
        )
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Sign-in state storage is unavailable") from exc
    return RedirectResponse(flow["auth_uri"], status_code=303)


@router.get("/auth/entra/callback")
def entra_callback(request: Request, db: Session = Depends(get_db)) -> RedirectResponse:
    if not settings.entra_enabled:
        raise HTTPException(status_code=404, detail="Microsoft sign-in is not configured")
    state = request.query_params.get("state", "")
    if not state or len(state) > 256:
        raise HTTPException(status_code=400, detail="Sign-in state is invalid")
    try:
        saved = redis_client.getdel(f"ares:entra:state:{state}")
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Sign-in state storage is unavailable") from exc
    if not saved:
        raise HTTPException(status_code=400, detail="Sign-in expired; start again")
    try:
        result = _entra_client().acquire_token_by_auth_code_flow(
            json.loads(saved), dict(request.query_params)
        )
    except (ValueError, TypeError, json.JSONDecodeError) as exc:
        raise HTTPException(
            status_code=401, detail="Microsoft sign-in could not be verified"
        ) from exc
    claims = result.get("id_token_claims") if isinstance(result, dict) else None
    if not isinstance(claims, dict) or result.get("error"):
        raise HTTPException(status_code=401, detail="Microsoft sign-in was not accepted")
    if str(claims.get("tid", "")).lower() != settings.entra_tenant_id.lower():
        raise HTTPException(
            status_code=403, detail="The Microsoft account is outside the configured tenant"
        )
    object_id = str(claims.get("oid") or "").lower()
    try:
        object_id = str(uuid.UUID(object_id))
    except ValueError as exc:
        raise HTTPException(status_code=403, detail="Microsoft account ID is invalid") from exc
    email = str(claims.get("preferred_username") or claims.get("email") or "").strip().lower()
    if not email:
        raise HTTPException(status_code=403, detail="Microsoft did not provide an account email")
    user = db.scalar(select(User).where(User.entra_object_id == object_id))
    if user is None:
        user = db.scalar(select(User).where(User.email == email))
        if user is not None and user.entra_object_id is None:
            user.entra_object_id = object_id
            try:
                db.flush()
            except IntegrityError:
                db.rollback()
                user = db.scalar(select(User).where(User.entra_object_id == object_id))
        elif user is not None and user.entra_object_id != object_id:
            user = None
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=403, detail="This Microsoft account is not assigned in ARES"
        )
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        db.execute(
            text("SELECT set_config('ares.tenant_id', :tenant_id, true)"),
            {"tenant_id": str(user.tenant_id)},
        )
    redirect = RedirectResponse("/", status_code=303)
    _new_login_session(db, user, redirect)
    _audit(db, user, "auth.entra_login", "user", user.id)
    _event(db, user.tenant_id, "identity.entra_login", None, {"user_id": str(user.id)})
    db.commit()
    return redirect


@router.post("/auth/bootstrap", response_model=None, status_code=status.HTTP_201_CREATED)
def bootstrap(
    payload: BootstrapRequest, request: Request, response: Response, db: Session = Depends(get_db)
) -> MeResponse | dict[str, Any]:
    if settings.entra_required and not (settings.smtp_host and settings.smtp_from):
        raise HTTPException(
            status_code=403,
            detail="Configure email MFA before creating the initial administrator",
        )
    identity = request.client.host if request.client else "unknown"
    check_rate_limit(identity, "bootstrap", 5, 900)
    try:
        validate_password(payload.password)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    email = payload.email.strip().lower()
    if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
        raise HTTPException(status_code=422, detail="Enter a valid email address")
    # Postgres advisory lock serializes competing first-run administrator requests.
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(876543210)"))
    if db.scalar(select(func.count(User.id))) != 0:
        raise HTTPException(
            status_code=409, detail="Initial administrator has already been created"
        )
    tenant = Tenant(name=payload.tenant_name.strip())
    db.add(tenant)
    db.flush()
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        db.execute(
            text("SELECT set_config('ares.tenant_id', :tenant_id, true)"),
            {"tenant_id": str(tenant.id)},
        )
    user = User(
        tenant_id=tenant.id,
        email=email,
        password_hash=hash_password(payload.password),
        role="platform_admin",
        approved_at=datetime.now(UTC),
    )
    db.add(user)
    db.flush()
    _audit(db, user, "auth.bootstrap", "user", user.id)
    _event(db, tenant.id, "identity.admin_created", None, {"user_id": str(user.id)})
    if settings.smtp_host and settings.smtp_from:
        db.commit()
        challenge_id = _start_email_challenge(db, email, "login", user_id=user.id)
        return {
            "mfa_required": True,
            "challenge_id": str(challenge_id),
            "expires_in": int(OTP_TTL.total_seconds()),
        }
    _new_login_session(db, user, response)
    db.commit()
    return _me_response(db, user)


@router.post("/auth/register")
def register(
    payload: SignupRequest, request: Request, db: Session = Depends(get_db)
) -> dict[str, Any]:
    if settings.entra_required:
        raise HTTPException(
            status_code=403, detail="Microsoft sign-in is required for this workspace"
        )
    if not settings.smtp_host or not settings.smtp_from:
        raise HTTPException(status_code=503, detail="Email verification is not configured")
    identity = request.client.host if request.client else "unknown"
    email = payload.email.strip().lower()
    check_rate_limit(identity, "signup_ip", 5, 900)
    check_rate_limit(email, "signup_email", 3, 900)
    if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
        raise HTTPException(status_code=422, detail="Enter a valid email address")
    try:
        password_hash = hash_password(payload.password)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if db.scalar(select(User.id).where(User.email == email)):
        raise HTTPException(status_code=409, detail="An account with that email already exists")
    workspaces = list(db.scalars(select(Tenant).order_by(Tenant.created_at.asc()).limit(2)))
    if not workspaces:
        raise HTTPException(
            status_code=409, detail="The administrator must create the workspace first"
        )
    if len(workspaces) != 1:
        raise HTTPException(
            status_code=409,
            detail=(
                "Self-service signup is disabled until a workspace invitation flow is configured"
            ),
        )
    workspace = workspaces[0]
    challenge_id = _start_email_challenge(
        db,
        email,
        "signup",
        workspace_id=workspace.id,
        password_hash=password_hash,
    )
    return {"challenge_id": str(challenge_id), "expires_in": int(OTP_TTL.total_seconds())}


@router.post(
    "/auth/register/verify", response_model=MeResponse, status_code=status.HTTP_201_CREATED
)
def verify_registration(
    payload: EmailCodeRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> MeResponse:
    identity = request.client.host if request.client else "unknown"
    check_rate_limit(identity, "otp_verify", 10, 300)
    challenge = _checked_email_challenge(db, payload, "signup")
    if challenge.workspace_id is None or not challenge.password_hash:
        db.delete(challenge)
        db.commit()
        raise HTTPException(status_code=400, detail="Registration request is invalid. Start again.")
    if db.scalar(select(User.id).where(User.email == challenge.email)):
        db.delete(challenge)
        db.commit()
        raise HTTPException(status_code=409, detail="An account with that email already exists")
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        db.execute(
            text("SELECT set_config('ares.tenant_id', :tenant_id, true)"),
            {"tenant_id": str(challenge.workspace_id)},
        )
    user = User(
        tenant_id=challenge.workspace_id,
        email=challenge.email,
        password_hash=challenge.password_hash,
        role="viewer",
        is_active=True,
        email_verified_at=datetime.now(UTC),
        approved_at=None,
    )
    db.add(user)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=409, detail="An account with that email already exists"
        ) from exc
    _audit(db, user, "auth.signup", "user", user.id, {"role": "viewer"})
    _event(db, user.tenant_id, "identity.signup_pending_approval", None, {"user_id": str(user.id)})
    db.delete(challenge)
    _new_login_session(db, user, response)
    db.commit()
    return _me_response(db, user)


@router.post("/auth/login", response_model=None)
def login(
    payload: LoginRequest, request: Request, response: Response, db: Session = Depends(get_db)
) -> MeResponse | dict[str, Any]:
    if settings.entra_required:
        raise HTTPException(status_code=403, detail="Use Microsoft sign-in for this workspace")
    identity = request.client.host if request.client else "unknown"
    check_rate_limit(f"{identity}:{payload.email.strip().lower()}", "login", 8, 300)
    email = payload.email.strip().lower()
    user = db.scalar(select(User).where(User.email == email))
    if (
        not verify_password(payload.password, user.password_hash if user else None)
        or user is None
        or not user.is_active
    ):
        raise HTTPException(status_code=401, detail="Email or password is incorrect")
    if settings.smtp_host and settings.smtp_from:
        challenge_id = _start_email_challenge(db, email, "login", user_id=user.id)
        return {
            "mfa_required": True,
            "challenge_id": str(challenge_id),
            "expires_in": int(OTP_TTL.total_seconds()),
        }
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        db.execute(
            text("SELECT set_config('ares.tenant_id', :tenant_id, true)"),
            {"tenant_id": str(user.tenant_id)},
        )
    _new_login_session(db, user, response)
    _audit(db, user, "auth.login", "user", user.id)
    db.commit()
    return _me_response(db, user)


@router.post("/auth/login/verify", response_model=MeResponse)
def verify_login(
    payload: EmailCodeRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> MeResponse:
    identity = request.client.host if request.client else "unknown"
    check_rate_limit(identity, "otp_verify", 10, 300)
    challenge = _checked_email_challenge(db, payload, "login")
    user = db.get(User, challenge.user_id) if challenge.user_id else None
    if user is None or not user.is_active:
        db.delete(challenge)
        db.commit()
        raise HTTPException(status_code=401, detail="Sign-in could not be completed")
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        db.execute(
            text("SELECT set_config('ares.tenant_id', :tenant_id, true)"),
            {"tenant_id": str(user.tenant_id)},
        )
    if user.email_verified_at is None:
        user.email_verified_at = datetime.now(UTC)
    db.delete(challenge)
    _new_login_session(db, user, response)
    _audit(db, user, "auth.login", "user", user.id, {"mfa": "email_otp"})
    db.commit()
    return _me_response(db, user)


@router.post("/auth/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    _: None = Depends(require_csrf),
) -> Response:
    raw = request.cookies.get("ares_session", "")
    token = db.scalar(
        select(SessionToken).where(
            SessionToken.user_id == user.id, SessionToken.token_hash == token_digest(raw)
        )
    )
    if token is not None:
        db.delete(token)
    _audit(db, user, "auth.logout", "user", user.id)
    db.commit()
    _clear_cookie(response)
    response.status_code = status.HTTP_204_NO_CONTENT
    return response


@router.get("/auth/me", response_model=MeResponse)
def me(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> MeResponse:
    return _me_response(db, user)


@router.get("/users", response_model=list[UserRead])
def users(
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("platform_admin", "security_admin")),
) -> list[User]:
    return list(
        db.scalars(
            select(User).where(User.tenant_id == user.tenant_id).order_by(User.created_at.desc())
        )
    )


@router.post("/users", response_model=UserRead, status_code=201)
def create_user(
    payload: UserCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("platform_admin", "security_admin")),
    _: None = Depends(require_csrf),
) -> User:
    if payload.role == "platform_admin" and user.role != "platform_admin":
        raise HTTPException(
            status_code=403,
            detail="Only a platform administrator can create another platform administrator",
        )
    try:
        password_hash = hash_password(payload.password)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    email = payload.email.strip().lower()
    if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
        raise HTTPException(status_code=422, detail="Enter a valid email address")
    if db.scalar(select(User.id).where(User.email == email)):
        raise HTTPException(status_code=409, detail="An account with that email already exists")
    record = User(
        tenant_id=user.tenant_id,
        email=email,
        password_hash=password_hash,
        role=payload.role,
        approved_at=datetime.now(UTC),
    )
    db.add(record)
    db.flush()
    _audit(db, user, "user.create", "user", record.id, {"role": record.role})
    _event(
        db,
        user.tenant_id,
        "identity.user_created",
        None,
        {"user_id": str(record.id), "role": record.role},
    )
    db.commit()
    return record


@router.patch("/users/{user_id}/role", response_model=UserRead)
def update_user_role(
    user_id: uuid.UUID,
    payload: UserRoleUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("platform_admin", "security_admin")),
    _: None = Depends(require_csrf),
) -> User:
    target = db.scalar(select(User).where(User.id == user_id, User.tenant_id == user.tenant_id))
    if target is None:
        raise HTTPException(status_code=404, detail="User not found")
    if target.id == user.id:
        raise HTTPException(status_code=409, detail="Administrators cannot change their own role")
    if target.approved_at is None and target.email_verified_at is None:
        raise HTTPException(
            status_code=409, detail="The user must verify their email before approval"
        )
    if payload.role == "platform_admin" and user.role != "platform_admin":
        raise HTTPException(
            status_code=403,
            detail="Only a platform administrator can grant platform administrator access",
        )
    previous_role = target.role
    target.role = payload.role
    if target.approved_at is None:
        target.approved_at = datetime.now(UTC)
    _audit(
        db,
        user,
        "user.role_update",
        "user",
        target.id,
        {"previous_role": previous_role, "role": target.role},
    )
    _event(
        db,
        user.tenant_id,
        "identity.user_role_updated",
        None,
        {"user_id": str(target.id), "role": target.role},
    )
    db.commit()
    return target


@router.get("/summary", response_model=SummaryResponse)
def summary(
    db: Session = Depends(get_db), user: User = Depends(require_approved_user)
) -> SummaryResponse:
    now = datetime.now(UTC)
    engagements = (
        db.scalar(
            select(func.count(Engagement.id)).where(
                Engagement.tenant_id == user.tenant_id,
                Engagement.authorization_status == "approved",
                Engagement.authorization_expires_at > now,
            )
        )
        or 0
    )
    assets = db.scalar(select(func.count(Asset.id)).where(Asset.tenant_id == user.tenant_id)) or 0
    counts = {
        severity: int(
            db.scalar(
                select(func.count(Finding.id)).where(
                    Finding.tenant_id == user.tenant_id,
                    Finding.severity == severity,
                    Finding.status.not_in(("rejected", "remediated")),
                )
            )
            or 0
        )
        for severity in ("critical", "high", "medium", "low", "info")
    }
    verified = (
        db.scalar(
            select(func.count(Finding.id)).where(
                Finding.tenant_id == user.tenant_id, Finding.status == "confirmed"
            )
        )
        or 0
    )
    approvals = (
        db.scalar(
            select(func.count(Approval.id)).where(
                Approval.tenant_id == user.tenant_id, Approval.status == "pending"
            )
        )
        or 0
    )
    recent = db.scalars(
        select(SecurityEvent)
        .where(SecurityEvent.tenant_id == user.tenant_id)
        .order_by(SecurityEvent.seq.desc())
        .limit(8)
    ).all()
    events = [
        {
            "id": str(event.id),
            "type": event.event_type,
            "at": event.created_at.isoformat(),
            "engagement_id": str(event.engagement_id) if event.engagement_id else None,
            "payload": event.payload,
        }
        for event in recent
    ]
    return SummaryResponse(
        active_engagements=engagements,
        assets=assets,
        findings=counts,
        verified_findings=verified,
        pending_approvals=approvals,
        recent_events=events,
    )


@router.get("/network/summary", response_model=NetworkSummaryResponse)
def network_summary(
    limit: int = 20,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*REVIEW_ROLES)),
) -> NetworkSummaryResponse:
    now = datetime.now(UTC)
    status_value = "disabled"
    last_heartbeat = None
    tenant_assigned = settings.sensor_tenant_id == user.tenant_id
    if settings.sensor_enabled:
        if settings.sensor_tenant_id is None:
            status_value = "unassigned"
        elif not tenant_assigned:
            status_value = "not_assigned"
        elif not settings.sensor_interface:
            status_value = "unconfigured"
        else:
            heartbeat = Path(settings.sensor_heartbeat_path)
            try:
                modified = datetime.fromtimestamp(heartbeat.stat().st_mtime, UTC)
                last_heartbeat = modified
                age = (now - modified).total_seconds()
                status_value = "active" if 0 <= age <= 30 else "offline"
            except FileNotFoundError:
                status_value = "waiting"

    if not tenant_assigned:
        return NetworkSummaryResponse(
            capture_status=status_value,
            interface=None,
            last_heartbeat=last_heartbeat,
            alerts_last_24h=0,
            elevated_alerts_last_24h=0,
            capture_enabled=False,
            zeek_enabled=settings.zeek_enabled and settings.zeek_tenant_id == user.tenant_id,
            recent_events=[],
        )

    recent_since = now - timedelta(days=30)
    day_since = now - timedelta(hours=24)
    alerts_last_24h = (
        db.scalar(
            select(func.count(NetworkEvent.id)).where(
                NetworkEvent.tenant_id == user.tenant_id,
                NetworkEvent.captured_at >= day_since,
            )
        )
        or 0
    )
    elevated_alerts_last_24h = (
        db.scalar(
            select(func.count(NetworkEvent.id)).where(
                NetworkEvent.tenant_id == user.tenant_id,
                NetworkEvent.captured_at >= day_since,
                NetworkEvent.severity.in_(("critical", "high", "medium")),
            )
        )
        or 0
    )
    recent = db.scalars(
        select(NetworkEvent)
        .where(
            NetworkEvent.tenant_id == user.tenant_id,
            NetworkEvent.captured_at >= recent_since,
        )
        .order_by(NetworkEvent.captured_at.desc())
        .limit(max(1, min(limit, 200)))
    ).all()
    active_suppressions = db.scalars(
        select(AlertSuppression).where(
            AlertSuppression.tenant_id == user.tenant_id,
            AlertSuppression.expires_at > now,
        )
    ).all()
    reviewed_events = []
    for event in recent:
        matching = next(
            (
                suppression
                for suppression in active_suppressions
                if (
                    suppression.signature_id is None
                    or suppression.signature_id == event.signature_id
                )
                and (suppression.source_ip is None or suppression.source_ip == event.source_ip)
            ),
            None,
        )
        read_event = NetworkEventRead.model_validate(event)
        reviewed_events.append(
            read_event.model_copy(
                update={
                    "suppressed": matching is not None,
                    "suppression_expires_at": matching.expires_at if matching else None,
                    "suppression_id": matching.id if matching else None,
                }
            )
        )
    return NetworkSummaryResponse(
        capture_status=status_value,
        interface=(
            settings.sensor_interface if tenant_assigned and settings.sensor_interface else None
        ),
        last_heartbeat=last_heartbeat,
        alerts_last_24h=int(alerts_last_24h),
        elevated_alerts_last_24h=int(elevated_alerts_last_24h),
        capture_enabled=settings.capture_enabled and settings.sensor_tenant_id == user.tenant_id,
        zeek_enabled=settings.zeek_enabled and settings.zeek_tenant_id == user.tenant_id,
        recent_events=reviewed_events,
    )


@router.get("/cases", response_model=list[CaseRead])
def list_cases(
    db: Session = Depends(get_db), user: User = Depends(require_roles(*CASE_READ_ROLES))
) -> list[SecurityCase]:
    return list(
        db.scalars(
            select(SecurityCase)
            .where(SecurityCase.tenant_id == user.tenant_id)
            .order_by(SecurityCase.updated_at.desc())
            .limit(500)
        )
    )


@router.post("/cases", response_model=CaseRead, status_code=201)
def create_case(
    payload: CaseCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*CASE_READ_ROLES)),
    _: None = Depends(require_csrf),
) -> SecurityCase:
    linked_finding = None
    if (
        payload.network_event_id
        and db.scalar(
            select(NetworkEvent.id).where(
                NetworkEvent.id == payload.network_event_id,
                NetworkEvent.tenant_id == user.tenant_id,
            )
        )
        is None
    ):
        raise HTTPException(status_code=404, detail="Network event not found")
    if payload.finding_id:
        linked_finding = db.scalar(
            select(Finding).where(
                Finding.id == payload.finding_id, Finding.tenant_id == user.tenant_id
            )
        )
        if linked_finding is None:
            raise HTTPException(status_code=404, detail="Finding not found")
    evidence_id = payload.evidence_id or (linked_finding.evidence_id if linked_finding else None)
    if (
        evidence_id
        and db.scalar(
            select(Evidence.id).where(
                Evidence.id == evidence_id, Evidence.tenant_id == user.tenant_id
            )
        )
        is None
    ):
        raise HTTPException(status_code=404, detail="Evidence not found")
    case = SecurityCase(
        tenant_id=user.tenant_id,
        network_event_id=payload.network_event_id,
        finding_id=payload.finding_id,
        evidence_id=evidence_id,
        title=payload.title.strip(),
        description=payload.description.strip(),
        severity=payload.severity,
        created_by=user.id,
    )
    db.add(case)
    db.flush()
    _audit(db, user, "case.create", "security_case", case.id, {"status": case.status})
    _event(db, user.tenant_id, "case.created", None, {"case_id": str(case.id)})
    db.commit()
    return case


@router.patch("/cases/{case_id}", response_model=CaseRead)
def update_case(
    case_id: uuid.UUID,
    payload: CaseUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*CASE_ROLES)),
    _: None = Depends(require_csrf),
) -> SecurityCase:
    case = db.scalar(
        select(SecurityCase).where(
            SecurityCase.id == case_id, SecurityCase.tenant_id == user.tenant_id
        )
    )
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")
    changes: dict[str, Any] = {}
    if "assigned_to_id" in payload.model_fields_set:
        if (
            payload.assigned_to_id is not None
            and db.scalar(
                select(User.id).where(
                    User.id == payload.assigned_to_id,
                    User.tenant_id == user.tenant_id,
                    User.is_active.is_(True),
                )
            )
            is None
        ):
            raise HTTPException(status_code=422, detail="Assignee must be an active workspace user")
        case.assigned_to_id = payload.assigned_to_id
        changes["assigned_to_id"] = str(payload.assigned_to_id) if payload.assigned_to_id else None
    if payload.status is not None:
        if payload.status in {"confirmed", "false_positive"}:
            if user.role not in REVIEW_ROLES or user.id == case.created_by:
                raise HTTPException(
                    status_code=403,
                    detail="An independent analyst or reviewer must confirm the case outcome",
                )
        if case.status in {"confirmed", "false_positive"} and payload.status not in {
            "closed",
            case.status,
        }:
            raise HTTPException(status_code=409, detail="A reviewed case can only be closed")
        case.status = payload.status
        case.confirmed_by = user.id if payload.status == "confirmed" else None
        changes["status"] = payload.status
    case.updated_at = datetime.now(UTC)
    _audit(db, user, "case.update", "security_case", case.id, changes)
    _event(db, user.tenant_id, "case.updated", None, {"case_id": str(case.id), **changes})
    db.commit()
    return case


@router.get("/cases/{case_id}/comments", response_model=list[CaseCommentRead])
def list_case_comments(
    case_id: uuid.UUID,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*CASE_ROLES)),
) -> list[CaseComment]:
    if (
        db.scalar(
            select(SecurityCase.id).where(
                SecurityCase.id == case_id, SecurityCase.tenant_id == user.tenant_id
            )
        )
        is None
    ):
        raise HTTPException(status_code=404, detail="Case not found")
    return list(
        db.scalars(
            select(CaseComment)
            .where(CaseComment.case_id == case_id, CaseComment.tenant_id == user.tenant_id)
            .order_by(CaseComment.created_at.asc())
        )
    )


@router.post("/cases/{case_id}/comments", response_model=CaseCommentRead, status_code=201)
def add_case_comment(
    case_id: uuid.UUID,
    payload: CaseCommentCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*CASE_ROLES)),
    _: None = Depends(require_csrf),
) -> CaseComment:
    case = db.scalar(
        select(SecurityCase).where(
            SecurityCase.id == case_id, SecurityCase.tenant_id == user.tenant_id
        )
    )
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")
    comment = CaseComment(
        tenant_id=user.tenant_id, case_id=case.id, user_id=user.id, content=payload.content.strip()
    )
    case.updated_at = datetime.now(UTC)
    db.add(comment)
    _audit(db, user, "case.comment", "security_case", case.id)
    db.commit()
    return comment


@router.get("/network/suppressions", response_model=list[SuppressionRead])
def list_suppressions(
    db: Session = Depends(get_db), user: User = Depends(require_roles(*CASE_READ_ROLES))
) -> list[AlertSuppression]:
    return list(
        db.scalars(
            select(AlertSuppression)
            .where(
                AlertSuppression.tenant_id == user.tenant_id,
                AlertSuppression.expires_at > datetime.now(UTC),
            )
            .order_by(AlertSuppression.expires_at.asc())
        )
    )


@router.post("/network/suppressions", response_model=SuppressionRead, status_code=201)
def create_suppression(
    payload: SuppressionCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*CASE_ROLES)),
    _: None = Depends(require_csrf),
) -> AlertSuppression:
    if payload.signature_id is None and payload.source_ip is None:
        raise HTTPException(status_code=422, detail="Choose a signature, source IP, or both")
    if payload.source_ip:
        try:
            normalized_ip = str(ipaddress.ip_address(payload.source_ip))
        except ValueError as exc:
            raise HTTPException(status_code=422, detail="Source IP address is invalid") from exc
    else:
        normalized_ip = None
    item = AlertSuppression(
        tenant_id=user.tenant_id,
        signature_id=payload.signature_id,
        source_ip=normalized_ip,
        reason=payload.reason.strip(),
        expires_at=datetime.now(UTC) + timedelta(hours=payload.expires_in_hours),
        created_by=user.id,
    )
    db.add(item)
    db.flush()
    _audit(db, user, "alert.suppress", "alert_suppression", item.id)
    db.commit()
    return item


@router.post("/captures", response_model=CaptureRead, status_code=201)
def request_packet_capture(
    payload: CaptureCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*CASE_ROLES)),
    _: None = Depends(require_csrf),
) -> PacketCaptureRequest:
    if not settings.capture_enabled:
        raise HTTPException(status_code=409, detail="Packet capture is disabled on this deployment")
    if settings.sensor_tenant_id != user.tenant_id:
        raise HTTPException(
            status_code=403, detail="Packet capture is not assigned to this workspace"
        )
    event = db.scalar(
        select(NetworkEvent).where(
            NetworkEvent.id == payload.network_event_id,
            NetworkEvent.tenant_id == user.tenant_id,
        )
    )
    if event is None:
        raise HTTPException(status_code=404, detail="Network event not found")
    if not event.source_ip or not event.destination_ip:
        raise HTTPException(
            status_code=422, detail="This detection has no safe endpoint tuple to capture"
        )
    item = PacketCaptureRequest(
        tenant_id=user.tenant_id,
        network_event_id=event.id,
        requested_by=user.id,
        duration_seconds=payload.duration_seconds,
        byte_limit=payload.byte_limit,
        reason=payload.reason.strip(),
        expires_at=datetime.now(UTC) + timedelta(minutes=10),
    )
    db.add(item)
    db.flush()
    _audit(
        db,
        user,
        "packet_capture.request",
        "packet_capture",
        item.id,
        {
            "duration_seconds": item.duration_seconds,
            "byte_limit": item.byte_limit,
            "event_id": str(event.id),
        },
    )
    db.commit()
    return item


def _require_capture_agent(request: Request) -> None:
    expected = settings.capture_agent_key.get_secret_value()
    authorization = request.headers.get("authorization", "")
    if not settings.capture_enabled or not expected:
        raise HTTPException(status_code=404, detail="Packet capture is not enabled")
    if not authorization.startswith("Bearer ") or not secrets.compare_digest(
        authorization[7:], expected
    ):
        raise HTTPException(status_code=401, detail="Capture agent credential is invalid")


def _capture_filter(event: NetworkEvent) -> str:
    source = str(ipaddress.ip_address(event.source_ip or ""))
    destination = str(ipaddress.ip_address(event.destination_ip or ""))
    expression = f"host {source} and host {destination}"
    protocol = event.protocol.lower()
    if protocol in {"tcp", "udp", "icmp", "icmp6"}:
        expression += f" and {protocol}"
    if protocol in {"tcp", "udp"}:
        ports = sorted(
            {port for port in (event.source_port, event.destination_port) if port is not None}
        )
        if ports:
            expression += " and (" + " or ".join(f"port {port}" for port in ports) + ")"
    return expression


@router.get("/captures/agent/next")
def next_packet_capture(
    request: Request,
    db: Session = Depends(get_db),
) -> Any:
    _require_capture_agent(request)
    tenant_id = settings.sensor_tenant_id
    if tenant_id is None:
        raise HTTPException(status_code=503, detail="Sensor tenant is not configured")
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        db.execute(
            text("SELECT set_config('ares.tenant_id', :tenant_id, true)"),
            {"tenant_id": str(tenant_id)},
        )
    now = datetime.now(UTC)
    item = db.scalar(
        select(PacketCaptureRequest)
        .where(
            PacketCaptureRequest.tenant_id == tenant_id,
            PacketCaptureRequest.status == "approved",
            PacketCaptureRequest.expires_at > now,
        )
        .order_by(PacketCaptureRequest.created_at.asc())
        .with_for_update(skip_locked=True)
    )
    if item is None:
        return Response(status_code=204)
    event = db.scalar(
        select(NetworkEvent).where(
            NetworkEvent.id == item.network_event_id,
            NetworkEvent.tenant_id == tenant_id,
        )
    )
    if event is None or not event.source_ip or not event.destination_ip:
        item.status = "failed"
        db.commit()
        return Response(status_code=204)
    item.status = "running"
    db.commit()
    return {
        "id": str(item.id),
        "duration_seconds": item.duration_seconds,
        "byte_limit": item.byte_limit,
        "bpf_filter": _capture_filter(event),
    }


@router.post("/captures/agent/{capture_id}/artifact", status_code=201)
async def upload_capture_artifact(
    capture_id: uuid.UUID,
    request: Request,
    db: Session = Depends(get_db),
) -> dict[str, str]:
    _require_capture_agent(request)
    nonce_text = request.headers.get("x-capture-nonce", "")
    try:
        nonce = base64.b64decode(nonce_text, validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise HTTPException(status_code=400, detail="Capture encryption nonce is invalid") from exc
    if len(nonce) != 12:
        raise HTTPException(status_code=400, detail="Capture encryption nonce is invalid")
    tenant_id = settings.sensor_tenant_id
    if tenant_id is None:
        raise HTTPException(status_code=503, detail="Sensor tenant is not configured")
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        db.execute(
            text("SELECT set_config('ares.tenant_id', :tenant_id, true)"),
            {"tenant_id": str(tenant_id)},
        )
    item = db.scalar(
        select(PacketCaptureRequest).where(
            PacketCaptureRequest.id == capture_id,
            PacketCaptureRequest.tenant_id == tenant_id,
        )
    )
    if item is None or item.status != "running":
        raise HTTPException(status_code=404, detail="Active capture request not found")
    if item.expires_at <= datetime.now(UTC):
        item.status = "expired"
        db.commit()
        raise HTTPException(status_code=410, detail="Capture request expired")
    maximum = item.byte_limit + 16
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > maximum:
                raise HTTPException(
                    status_code=413, detail="Encrypted packet capture exceeds the approved limit"
                )
        except ValueError as exc:
            raise HTTPException(
                status_code=400, detail="Capture content length is invalid"
            ) from exc
    pieces: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > maximum:
            raise HTTPException(
                status_code=413, detail="Encrypted packet capture exceeds the approved limit"
            )
        pieces.append(chunk)
    ciphertext = b"".join(pieces)
    try:
        key = base64.b64decode(settings.capture_encryption_key.get_secret_value(), validate=True)
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, str(item.id).encode("ascii"))
    except (ValueError, base64.binascii.Error, InvalidTag) as exc:
        raise HTTPException(
            status_code=400, detail="Packet capture encryption check failed"
        ) from exc
    if (
        not plaintext
        or len(plaintext) > item.byte_limit
        or not plaintext.startswith(b"\x0a\x0d\x0d\x0a")
    ):
        raise HTTPException(
            status_code=422, detail="Capture artifact is empty or not a bounded PCAPNG file"
        )
    storage_key = f"capture-{uuid.uuid4().hex}.bin"
    root = Path(settings.evidence_path).resolve()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    destination = (root / storage_key).resolve()
    if destination.parent != root:
        raise HTTPException(status_code=400, detail="Capture storage path is invalid")
    with destination.open("xb") as stream:
        stream.write(ciphertext)
    destination.chmod(0o600)
    artifact = CaptureArtifact(
        tenant_id=tenant_id,
        request_id=item.id,
        storage_key=storage_key,
        content_hash=hashlib.sha256(plaintext).hexdigest(),
        encrypted_size=len(ciphertext),
        nonce=nonce_text,
        expires_at=datetime.now(UTC) + timedelta(hours=settings.capture_retention_hours),
    )
    db.add(artifact)
    item.status = "completed"
    item.completed_at = datetime.now(UTC)
    item.analysis_status = "queued"
    item.expires_at = artifact.expires_at
    reviewer = db.get(User, item.approved_by) if item.approved_by else None
    _audit(
        db,
        reviewer,
        "packet_capture.completed",
        "packet_capture",
        item.id,
        {"size": len(plaintext)},
    )
    db.commit()
    return {"status": "completed", "content_hash": artifact.content_hash}


@router.post("/captures/agent/{capture_id}/failure", status_code=204)
def fail_packet_capture(
    capture_id: uuid.UUID,
    request: Request,
    db: Session = Depends(get_db),
) -> Response:
    _require_capture_agent(request)
    tenant_id = settings.sensor_tenant_id
    if tenant_id is None:
        raise HTTPException(status_code=503, detail="Sensor tenant is not configured")
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        db.execute(
            text("SELECT set_config('ares.tenant_id', :tenant_id, true)"),
            {"tenant_id": str(tenant_id)},
        )
    item = db.scalar(
        select(PacketCaptureRequest).where(
            PacketCaptureRequest.id == capture_id,
            PacketCaptureRequest.tenant_id == tenant_id,
            PacketCaptureRequest.status == "running",
        )
    )
    if item:
        item.status = "failed"
        db.commit()
    return Response(status_code=204)


def _require_capture_analyzer(request: Request) -> None:
    expected = settings.capture_analyzer_key.get_secret_value()
    authorization = request.headers.get("authorization", "")
    if not settings.capture_enabled or not expected:
        raise HTTPException(status_code=404, detail="Packet analysis is not enabled")
    if not authorization.startswith("Bearer ") or not secrets.compare_digest(
        authorization[7:], expected
    ):
        raise HTTPException(status_code=401, detail="Packet analyzer credential is invalid")


@router.get("/captures/analyzer/next")
def next_capture_for_analysis(request: Request, db: Session = Depends(get_db)) -> Response:
    _require_capture_analyzer(request)
    tenant_id = settings.sensor_tenant_id
    if tenant_id is None:
        raise HTTPException(status_code=503, detail="Sensor tenant is not configured")
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        db.execute(
            text("SELECT set_config('ares.tenant_id', :tenant_id, true)"),
            {"tenant_id": str(tenant_id)},
        )
    lease_cutoff = datetime.now(UTC) - timedelta(minutes=2)
    db.execute(
        update(PacketCaptureRequest)
        .where(
            PacketCaptureRequest.tenant_id == tenant_id,
            PacketCaptureRequest.status == "completed",
            PacketCaptureRequest.analysis_status == "analyzing",
            PacketCaptureRequest.analysis_started_at < lease_cutoff,
        )
        .values(analysis_status="queued", analysis_started_at=None)
    )
    db.commit()
    item = db.scalar(
        select(PacketCaptureRequest)
        .where(
            PacketCaptureRequest.tenant_id == tenant_id,
            PacketCaptureRequest.status == "completed",
            PacketCaptureRequest.analysis_status == "queued",
            PacketCaptureRequest.expires_at > datetime.now(UTC),
        )
        .order_by(PacketCaptureRequest.completed_at.asc())
        .with_for_update(skip_locked=True)
    )
    if item is None:
        return Response(status_code=204)
    artifact = db.scalar(
        select(CaptureArtifact).where(
            CaptureArtifact.request_id == item.id,
            CaptureArtifact.tenant_id == tenant_id,
            CaptureArtifact.expires_at > datetime.now(UTC),
        )
    )
    if artifact is None:
        item.analysis_status = "failed"
        db.commit()
        return Response(status_code=204)
    root = Path(settings.evidence_path).resolve()
    path = (root / artifact.storage_key).resolve()
    if path.parent != root or not path.is_file():
        item.analysis_status = "failed"
        db.commit()
        return Response(status_code=204)
    encrypted = path.read_bytes()
    item.analysis_status = "analyzing"
    item.analysis_started_at = datetime.now(UTC)
    db.commit()
    return Response(
        content=encrypted,
        media_type="application/octet-stream",
        headers={
            "X-Capture-Id": str(item.id),
            "X-Capture-Nonce": artifact.nonce,
            "X-Capture-Hash": artifact.content_hash,
            "Cache-Control": "no-store",
        },
    )


@router.post("/captures/analyzer/{capture_id}/result", status_code=204)
def save_capture_analysis(
    capture_id: uuid.UUID,
    payload: CaptureAnalysisPayload,
    request: Request,
    db: Session = Depends(get_db),
) -> Response:
    _require_capture_analyzer(request)
    tenant_id = settings.sensor_tenant_id
    if tenant_id is None:
        raise HTTPException(status_code=503, detail="Sensor tenant is not configured")
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        db.execute(
            text("SELECT set_config('ares.tenant_id', :tenant_id, true)"),
            {"tenant_id": str(tenant_id)},
        )
    item = db.scalar(
        select(PacketCaptureRequest).where(
            PacketCaptureRequest.id == capture_id,
            PacketCaptureRequest.tenant_id == tenant_id,
            PacketCaptureRequest.status == "completed",
            PacketCaptureRequest.analysis_status == "analyzing",
            PacketCaptureRequest.expires_at > datetime.now(UTC),
        )
    )
    if item is None:
        raise HTTPException(status_code=404, detail="Active packet analysis request not found")
    item.packet_count = payload.packet_count
    item.analysis_protocols = payload.protocols
    item.analysis_summary = payload.summary
    item.analysis_status = "completed"
    item.analysis_started_at = None
    reviewer = db.get(User, item.approved_by) if item.approved_by else None
    _audit(db, reviewer, "packet_capture.analysis_completed", "packet_capture", item.id)
    db.commit()
    return Response(status_code=204)


@router.post("/captures/analyzer/{capture_id}/failure", status_code=204)
def fail_capture_analysis(
    capture_id: uuid.UUID,
    request: Request,
    db: Session = Depends(get_db),
) -> Response:
    _require_capture_analyzer(request)
    tenant_id = settings.sensor_tenant_id
    if tenant_id is None:
        raise HTTPException(status_code=503, detail="Sensor tenant is not configured")
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        db.execute(
            text("SELECT set_config('ares.tenant_id', :tenant_id, true)"),
            {"tenant_id": str(tenant_id)},
        )
    item = db.scalar(
        select(PacketCaptureRequest).where(
            PacketCaptureRequest.id == capture_id,
            PacketCaptureRequest.tenant_id == tenant_id,
            PacketCaptureRequest.analysis_status == "analyzing",
        )
    )
    if item:
        item.analysis_status = "failed"
        item.analysis_started_at = None
        db.commit()
    return Response(status_code=204)


@router.get("/captures/{capture_id}/artifact")
def download_capture_artifact(
    capture_id: uuid.UUID,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*REVIEW_ROLES)),
) -> Response:
    artifact = db.scalar(
        select(CaptureArtifact).where(
            CaptureArtifact.request_id == capture_id,
            CaptureArtifact.tenant_id == user.tenant_id,
            CaptureArtifact.expires_at > datetime.now(UTC),
        )
    )
    if artifact is None:
        raise HTTPException(status_code=404, detail="Packet capture is unavailable or expired")
    root = Path(settings.evidence_path).resolve()
    path = (root / artifact.storage_key).resolve()
    if path.parent != root or not path.is_file():
        raise HTTPException(status_code=404, detail="Packet capture file is unavailable")
    encrypted = path.read_bytes()
    try:
        key = base64.b64decode(settings.capture_encryption_key.get_secret_value(), validate=True)
        plaintext = AESGCM(key).decrypt(
            base64.b64decode(artifact.nonce, validate=True),
            encrypted,
            str(capture_id).encode("ascii"),
        )
    except (ValueError, base64.binascii.Error, InvalidTag) as exc:
        raise HTTPException(
            status_code=409, detail="Packet capture integrity check failed"
        ) from exc
    if hashlib.sha256(plaintext).hexdigest() != artifact.content_hash:
        raise HTTPException(status_code=409, detail="Packet capture integrity check failed")
    _audit(db, user, "packet_capture.download", "packet_capture", capture_id)
    db.commit()
    return Response(
        content=plaintext,
        media_type="application/vnd.tcpdump.pcap",
        headers={
            "Content-Disposition": f'attachment; filename="ares-capture-{capture_id}.pcapng"',
            "Cache-Control": "no-store",
        },
    )


@router.get("/captures", response_model=list[CaptureRead])
def list_packet_captures(
    db: Session = Depends(get_db), user: User = Depends(require_roles(*CASE_READ_ROLES))
) -> list[PacketCaptureRequest]:
    now = datetime.now(UTC)
    expired = db.scalars(
        select(PacketCaptureRequest).where(
            PacketCaptureRequest.tenant_id == user.tenant_id,
            PacketCaptureRequest.status.in_(("pending", "approved", "running")),
            PacketCaptureRequest.expires_at <= now,
        )
    ).all()
    for item in expired:
        item.status = "expired"
    if expired:
        for item in expired:
            item.analysis_status = "expired"
        db.commit()
    return list(
        db.scalars(
            select(PacketCaptureRequest)
            .where(PacketCaptureRequest.tenant_id == user.tenant_id)
            .order_by(PacketCaptureRequest.created_at.desc())
            .limit(200)
        )
    )


@router.post("/captures/{capture_id}/decision", response_model=CaptureRead)
def decide_packet_capture(
    capture_id: uuid.UUID,
    payload: CaptureDecision,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("platform_admin", "security_admin", "analyst")),
    _: None = Depends(require_csrf),
) -> PacketCaptureRequest:
    item = db.scalar(
        select(PacketCaptureRequest).where(
            PacketCaptureRequest.id == capture_id,
            PacketCaptureRequest.tenant_id == user.tenant_id,
        )
    )
    if item is None:
        raise HTTPException(status_code=404, detail="Capture request not found")
    if item.requested_by == user.id:
        raise HTTPException(status_code=403, detail="A different analyst must approve this capture")
    if item.status != "pending":
        raise HTTPException(status_code=409, detail="Capture request has already been reviewed")
    if item.expires_at <= datetime.now(UTC):
        item.status = "expired"
        db.commit()
        raise HTTPException(status_code=409, detail="Capture approval window expired")
    item.status = payload.decision
    item.approved_by = user.id
    _audit(
        db,
        user,
        f"packet_capture.{payload.decision}",
        "packet_capture",
        item.id,
        {"note": payload.note},
    )
    db.commit()
    return item


@router.post("/ingest/sysmon", status_code=202)
def ingest_sysmon(
    payload: SysmonBatch, request: Request, db: Session = Depends(get_db)
) -> dict[str, int]:
    expected = settings.sysmon_ingest_key.get_secret_value()
    token = request.headers.get("authorization", "")
    if not expected or not settings.sysmon_tenant_id:
        raise HTTPException(status_code=404, detail="Sysmon ingestion is not configured")
    if not token.startswith("Bearer ") or not secrets.compare_digest(token[7:], expected):
        raise HTTPException(status_code=401, detail="Ingestion credential is invalid")
    if len(payload.model_dump_json().encode("utf-8")) > 1_000_000:
        raise HTTPException(status_code=413, detail="Sysmon batch exceeds the allowed size")
    tenant_id = settings.sysmon_tenant_id
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        db.execute(
            text("SELECT set_config('ares.tenant_id', :tenant_id, true)"),
            {"tenant_id": str(tenant_id)},
        )
    stored = 0
    for event in payload.events:
        details = {
            str(key)[:80]: str(value)[:1024]
            for key, value in list(event.details.items())[:40]
            if isinstance(value, (str, int, float, bool))
        }
        observed_at = event.observed_at
        if observed_at.tzinfo is None:
            observed_at = observed_at.replace(tzinfo=UTC)
        body = {
            "event_id": event.event_id,
            "host_name": event.host_name.strip()[:253],
            "observed_at": observed_at.astimezone(UTC).isoformat(),
            "summary": " ".join(event.summary.split())[:500],
            "details": details,
        }
        event_hash = hashlib.sha256(
            json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        exists = db.scalar(
            select(TelemetryEvent.id).where(
                TelemetryEvent.tenant_id == tenant_id, TelemetryEvent.event_hash == event_hash
            )
        )
        if exists:
            continue
        db.add(
            TelemetryEvent(
                tenant_id=tenant_id,
                event_hash=event_hash,
                host_name=body["host_name"],
                event_id=body["event_id"],
                observed_at=observed_at.astimezone(UTC),
                summary=body["summary"],
                details=details,
            )
        )
        stored += 1
    db.commit()
    return {"received": len(payload.events), "stored": stored}


@router.post("/ingest/host-health", status_code=202)
def ingest_host_health(
    payload: HostHealth, request: Request, db: Session = Depends(get_db)
) -> dict[str, str]:
    expected = settings.host_monitor_ingest_key.get_secret_value()
    token = request.headers.get("authorization", "")
    tenant_id = settings.host_monitor_tenant_id
    if not expected or tenant_id is None:
        raise HTTPException(status_code=404, detail="Host monitoring ingestion is not configured")
    if not token.startswith("Bearer ") or not secrets.compare_digest(token[7:], expected):
        raise HTTPException(status_code=401, detail="Ingestion credential is invalid")
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        db.execute(
            text("SELECT set_config('ares.tenant_id', :tenant_id, true)"),
            {"tenant_id": str(tenant_id)},
        )
    host_name = payload.host_name.strip()[:253]
    if not host_name or any(ch in host_name for ch in "\r\n\x00"):
        raise HTTPException(status_code=422, detail="Host name is invalid")
    heartbeat_at = (
        payload.heartbeat_at.astimezone(UTC)
        if payload.heartbeat_at.tzinfo
        else payload.heartbeat_at.replace(tzinfo=UTC)
    )
    row = db.scalar(
        select(HostHeartbeat).where(
            HostHeartbeat.tenant_id == tenant_id, HostHeartbeat.host_name == host_name
        )
    )
    if row is None:
        row = HostHeartbeat(
            tenant_id=tenant_id,
            host_name=host_name,
            platform=payload.platform,
            agent_version=payload.agent_version,
            cpu_percent=payload.cpu_percent,
            memory_percent=payload.memory_percent,
            disk_percent=payload.disk_percent,
            heartbeat_at=heartbeat_at,
        )
        db.add(row)
    else:
        row.platform, row.agent_version = payload.platform, payload.agent_version
        row.cpu_percent, row.memory_percent, row.disk_percent = (
            payload.cpu_percent,
            payload.memory_percent,
            payload.disk_percent,
        )
        row.heartbeat_at = heartbeat_at
    db.commit()
    return {"status": "accepted"}


@router.get("/telemetry/hosts")
def list_host_health(
    db: Session = Depends(get_db), user: User = Depends(require_roles(*CASE_READ_ROLES))
) -> list[dict[str, Any]]:
    rows = db.scalars(
        select(HostHeartbeat)
        .where(HostHeartbeat.tenant_id == user.tenant_id)
        .order_by(HostHeartbeat.host_name)
    ).all()
    now = datetime.now(UTC)
    return [
        {
            "id": str(row.id),
            "host_name": row.host_name,
            "platform": row.platform,
            "agent_version": row.agent_version,
            "cpu_percent": row.cpu_percent,
            "memory_percent": row.memory_percent,
            "disk_percent": row.disk_percent,
            "heartbeat_at": row.heartbeat_at.isoformat(),
            "status": "online"
            if (
                now
                - (
                    row.heartbeat_at.replace(tzinfo=UTC)
                    if row.heartbeat_at.tzinfo is None
                    else row.heartbeat_at
                )
            ).total_seconds()
            <= 180
            else "stale",
        }
        for row in rows
    ]


def _wazuh_severity(level: int) -> str:
    if level >= 14:
        return "critical"
    if level >= 12:
        return "high"
    if level >= 8:
        return "medium"
    if level >= 4:
        return "low"
    return "info"


@router.post("/ingest/wazuh", status_code=202)
def ingest_wazuh_alert(
    payload: WazuhAlert, request: Request, db: Session = Depends(get_db)
) -> dict[str, int]:
    expected = settings.wazuh_ingest_key.get_secret_value()
    token = request.headers.get("authorization", "")
    tenant_id = settings.wazuh_tenant_id
    service_user_id = settings.wazuh_sync_user_id
    if not expected or tenant_id is None or service_user_id is None:
        raise HTTPException(status_code=404, detail="Wazuh ingestion is not configured")
    if not token.startswith("Bearer ") or not secrets.compare_digest(token[7:], expected):
        raise HTTPException(status_code=401, detail="Ingestion credential is invalid")

    if db.bind is not None and db.bind.dialect.name == "postgresql":
        db.execute(
            text("SELECT set_config('ares.tenant_id', :tenant_id, true)"),
            {"tenant_id": str(tenant_id)},
        )
    actor = db.scalar(
        select(User).where(
            User.id == service_user_id,
            User.tenant_id == tenant_id,
            User.role == "security_admin",
            User.is_active.is_(False),
        )
    )
    if actor is None:
        raise HTTPException(status_code=503, detail="Wazuh integration actor is not configured")

    manager_digest = hashlib.sha256(payload.manager_name.casefold().encode()).hexdigest()[:16]
    external_id = f"{manager_digest}:{payload.alert_id}"
    existing = db.scalar(
        select(SecurityCase.id).where(
            SecurityCase.tenant_id == tenant_id,
            SecurityCase.external_provider == "wazuh",
            SecurityCase.external_id == external_id,
        )
    )
    if existing is not None:
        return {"received": 1, "created": 0, "duplicates": 1}

    observed_at = payload.observed_at.astimezone(UTC)
    severity = _wazuh_severity(payload.rule_level)
    group_text = ", ".join(payload.groups) or "not provided"
    description = (
        "Imported read-only from Wazuh. ARES has not independently validated this alert.\n"
        f"Manager: {payload.manager_name}\n"
        f"Host: {payload.host_name} (agent {payload.agent_id or 'unknown'})\n"
        f"Rule: {payload.rule_id} · Wazuh level {payload.rule_level} · "
        f"groups {group_text}\n"
        f"Location: {payload.location or 'not provided'}\n"
        f"Observed: {observed_at.isoformat()}\n"
        "ARES severity is mapped from the Wazuh rule level for triage only.\n"
        f"{payload.description}"
    )[:1800]
    case = SecurityCase(
        tenant_id=tenant_id,
        title=f"Wazuh: {payload.description}"[:180],
        description=description,
        severity=severity,
        external_provider="wazuh",
        external_id=external_id,
        external_updated_at=observed_at,
        created_by=actor.id,
    )
    try:
        with db.begin_nested():
            db.add(case)
            db.flush()
    except IntegrityError:
        return {"received": 1, "created": 0, "duplicates": 1}

    db.add(
        AuditLog(
            tenant_id=tenant_id,
            user_id=actor.id,
            action="wazuh.alert_import",
            resource_type="security_case",
            resource_id=str(case.id),
            detail={
                "external_id": external_id,
                "rule_id": payload.rule_id,
                "rule_level": payload.rule_level,
                "host_name": payload.host_name,
                "actor_type": "wazuh_integration",
            },
        )
    )
    db.add(
        SecurityEvent(
            tenant_id=tenant_id,
            event_type="wazuh.alert_received",
            payload={"case_id": str(case.id), "rule_id": payload.rule_id},
        )
    )
    db.commit()
    return {"received": 1, "created": 1, "duplicates": 0}


@router.get("/telemetry/sysmon")
def list_sysmon_events(
    limit: int = 100,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*CASE_READ_ROLES)),
) -> list[dict[str, Any]]:
    rows = db.scalars(
        select(TelemetryEvent)
        .where(TelemetryEvent.tenant_id == user.tenant_id)
        .order_by(TelemetryEvent.observed_at.desc())
        .limit(min(max(limit, 1), 500))
    ).all()
    return [
        {
            "id": str(row.id),
            "host_name": row.host_name,
            "event_id": row.event_id,
            "observed_at": row.observed_at.isoformat(),
            "summary": row.summary,
            "details": row.details,
        }
        for row in rows
    ]


@router.get("/telemetry/zeek")
def list_zeek_events(
    limit: int = 100,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*CASE_READ_ROLES)),
) -> list[dict[str, Any]]:
    rows = db.scalars(
        select(ZeekObservation)
        .where(ZeekObservation.tenant_id == user.tenant_id)
        .order_by(ZeekObservation.captured_at.desc())
        .limit(max(1, min(limit, 200)))
    ).all()
    return [
        {
            "id": str(row.id),
            "event_type": row.event_type,
            "uid": row.uid,
            "captured_at": row.captured_at.isoformat(),
            "source_ip": row.source_ip,
            "source_port": row.source_port,
            "destination_ip": row.destination_ip,
            "destination_port": row.destination_port,
            "protocol": row.protocol,
            "service": row.service,
            "summary": row.summary,
            "details": row.details,
        }
        for row in rows
    ]


@router.get("/integrations/kev/status", response_model=KevStatus)
def kev_status(
    db: Session = Depends(get_db), user: User = Depends(require_approved_user)
) -> KevStatus:
    state = db.get(KevSyncState, 1)
    return KevStatus(
        catalog_version=state.catalog_version if state else None,
        synced_at=state.synced_at if state else None,
        entries_count=state.entries_count if state else 0,
    )


@router.get("/detection-tests/runs", response_model=list[DetectionTestRunRead])
def list_detection_test_runs(
    db: Session = Depends(get_db), user: User = Depends(require_roles(*CASE_READ_ROLES))
) -> list[DetectionTestRun]:
    return list(
        db.scalars(
            select(DetectionTestRun)
            .where(DetectionTestRun.tenant_id == user.tenant_id)
            .order_by(DetectionTestRun.tested_at.desc())
            .limit(500)
        )
    )


@router.post("/detection-tests/runs", response_model=DetectionTestRunRead, status_code=201)
def create_detection_test_run(
    payload: DetectionTestRunCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*CASE_ROLES)),
    _: None = Depends(require_csrf),
) -> DetectionTestRun:
    run = DetectionTestRun(
        tenant_id=user.tenant_id,
        rule_id=payload.rule_id.strip(),
        rule_version=payload.rule_version.strip(),
        rule_title=payload.rule_title.strip(),
        technique_ids=payload.technique_ids,
        test_case_id=payload.test_case_id.strip(),
        source=payload.source,
        result=payload.result,
        events_evaluated=payload.events_evaluated,
        detections_generated=payload.detections_generated,
        false_positives=payload.false_positives,
        notes=payload.notes.strip(),
        evidence_reference=payload.evidence_reference.strip(),
        tested_at=payload.tested_at.astimezone(UTC),
        created_by=user.id,
    )
    db.add(run)
    db.flush()
    _audit(
        db,
        user,
        "detection_test.record",
        "detection_test_run",
        run.id,
        {"rule_id": run.rule_id, "result": run.result, "source": run.source},
    )
    _event(
        db,
        user.tenant_id,
        "detection_test.recorded",
        None,
        {"run_id": str(run.id), "rule_id": run.rule_id, "result": run.result},
    )
    db.commit()
    return run


@router.get("/integrations/defender-xdr", response_model=DefenderXdrStatus)
def defender_xdr_status(
    db: Session = Depends(get_db), user: User = Depends(require_roles(*CASE_READ_ROLES))
) -> DefenderXdrStatus:
    tenant_id = settings.defender_ares_tenant_id
    if tenant_id is None or user.tenant_id != tenant_id:
        return DefenderXdrStatus(
            enabled=False,
            imported_cases=0,
            last_import_at=None,
            last_sync_at=None,
            last_error_at=None,
            last_error_code=None,
            sync_interval_seconds=settings.defender_sync_interval_seconds,
        )
    statement = select(
        func.count(SecurityCase.id), func.max(SecurityCase.external_updated_at)
    ).where(
        SecurityCase.tenant_id == user.tenant_id,
        SecurityCase.external_provider == "defender_xdr",
    )
    count, last_import = db.execute(statement).one()
    sync_state = db.get(DefenderSyncState, tenant_id)
    return DefenderXdrStatus(
        enabled=settings.defender_xdr_enabled,
        imported_cases=int(count or 0),
        last_import_at=last_import,
        last_sync_at=sync_state.last_success_at if sync_state else None,
        last_error_at=sync_state.last_error_at if sync_state else None,
        last_error_code=sync_state.last_error_code if sync_state else None,
        sync_interval_seconds=settings.defender_sync_interval_seconds,
    )


@router.get("/integrations/wazuh/status", response_model=WazuhIntegrationStatus)
def wazuh_status(
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*CASE_READ_ROLES)),
) -> WazuhIntegrationStatus:
    actor = db.scalar(
        select(User.id).where(
            User.id == settings.wazuh_sync_user_id,
            User.tenant_id == user.tenant_id,
            User.role == "security_admin",
            User.is_active.is_(False),
        )
    )
    configured = bool(
        settings.wazuh_ingest_key.get_secret_value()
        and settings.wazuh_tenant_id == user.tenant_id
        and actor
    )
    if not configured:
        return WazuhIntegrationStatus(configured=False, imported_alerts=0, latest_alert_at=None)
    imported_alerts, latest_alert_at = db.execute(
        select(func.count(SecurityCase.id), func.max(SecurityCase.external_updated_at)).where(
            SecurityCase.tenant_id == user.tenant_id,
            SecurityCase.external_provider == "wazuh",
        )
    ).one()
    return WazuhIntegrationStatus(
        configured=True,
        imported_alerts=int(imported_alerts or 0),
        latest_alert_at=latest_alert_at,
    )


@router.post("/integrations/defender-xdr/sync", response_model=DefenderXdrSyncResult)
def sync_defender_xdr(
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("platform_admin", "security_admin")),
    _: None = Depends(require_csrf),
) -> DefenderXdrSyncResult:
    if (
        not settings.defender_xdr_enabled
        or settings.defender_ares_tenant_id is None
        or user.tenant_id != settings.defender_ares_tenant_id
    ):
        raise HTTPException(status_code=404, detail="Defender XDR integration is not configured")
    check_rate_limit(str(user.id), "defender_xdr_sync", limit=3, window=300)
    try:
        return run_defender_xdr_sync(db, settings, actor=user)
    except DefenderRetryableError as exc:
        raise HTTPException(
            status_code=429 if isinstance(exc, DefenderThrottled) else 503,
            detail=f"Defender sync is temporarily unavailable ({exc.code}).",
            headers={"Retry-After": str(exc.retry_after)},
        ) from exc
    except DefenderSyncError as exc:
        raise HTTPException(status_code=502, detail=exc.code) from exc


@router.get("/engagements", response_model=list[EngagementRead])
def engagements(
    db: Session = Depends(get_db), user: User = Depends(require_approved_user)
) -> list[Engagement]:
    return list(
        db.scalars(
            select(Engagement)
            .where(Engagement.tenant_id == user.tenant_id)
            .order_by(Engagement.created_at.desc())
        )
    )


@router.post("/engagements", response_model=EngagementRead, status_code=201)
def create_engagement(
    payload: EngagementCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*WRITE_ROLES)),
    _: None = Depends(require_csrf),
) -> Engagement:
    item = Engagement(
        tenant_id=user.tenant_id,
        created_by=user.id,
        name=payload.name.strip(),
        client_name=payload.client_name.strip(),
        description=payload.description.strip(),
    )
    db.add(item)
    db.flush()
    _audit(db, user, "engagement.create", "engagement", item.id)
    _event(db, user.tenant_id, "engagement.created", item.id, {"name": item.name})
    db.commit()
    return item


@router.get("/engagements/{engagement_id}", response_model=EngagementRead)
def engagement_detail(
    engagement_id: uuid.UUID,
    db: Session = Depends(get_db),
    user: User = Depends(require_approved_user),
) -> Engagement:
    return _engagement(db, user, engagement_id)


@router.get("/engagements/{engagement_id}/scope", response_model=list[ScopeRead])
def scope_list(
    engagement_id: uuid.UUID,
    db: Session = Depends(get_db),
    user: User = Depends(require_approved_user),
) -> list[ScopeEntry]:
    _engagement(db, user, engagement_id)
    return list(
        db.scalars(
            select(ScopeEntry)
            .where(
                ScopeEntry.tenant_id == user.tenant_id, ScopeEntry.engagement_id == engagement_id
            )
            .order_by(ScopeEntry.created_at)
        )
    )


@router.post("/engagements/{engagement_id}/scope", response_model=ScopeRead, status_code=201)
def add_scope(
    engagement_id: uuid.UUID,
    payload: ScopeCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*WRITE_ROLES)),
    _: None = Depends(require_csrf),
) -> ScopeEntry:
    item = _engagement(db, user, engagement_id)
    if item.authorization_status == "pending":
        raise HTTPException(
            status_code=409,
            detail="Resolve the pending authorization request before changing scope",
        )
    value = payload.value
    if payload.entry_type == "cidr":
        try:
            value = str(ipaddress.ip_network(value, strict=False))
        except ValueError as exc:
            raise HTTPException(status_code=422, detail="Enter a valid IP network") from exc
    if payload.entry_type in ("ipv4", "ipv6"):
        try:
            parsed = ipaddress.ip_address(value)
            if (payload.entry_type == "ipv4") != (parsed.version == 4):
                raise ValueError
            value = str(parsed)
        except ValueError as exc:
            raise HTTPException(
                status_code=422, detail="Enter a matching valid IP address"
            ) from exc
    if payload.entry_type in ("domain", "hostname"):
        try:
            value = value.rstrip(".").encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise HTTPException(status_code=422, detail="Enter a valid domain or hostname") from exc
        labels = value.split(".")
        if len(value) > 253 or any(
            not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels
        ):
            raise HTTPException(
                status_code=422, detail="Enter a valid domain or hostname without a wildcard"
            )
    if payload.entry_type == "url":
        parts = urlsplit(value)
        if (
            parts.scheme not in ("http", "https")
            or not parts.hostname
            or parts.username
            or parts.password
        ):
            raise HTTPException(
                status_code=422,
                detail="URL scope must be an http(s) URL without embedded credentials",
            )
        value = f"{parts.scheme.lower()}://{parts.netloc.lower()}{parts.path.rstrip('/')}"
    entry = ScopeEntry(
        tenant_id=user.tenant_id,
        engagement_id=engagement_id,
        entry_type=payload.entry_type,
        value=value,
        effect=payload.effect,
        created_by=user.id,
    )
    db.add(entry)
    if item.authorization_status == "approved":
        item.authorization_status = "not_authorized"
        item.authorization_reference = ""
        item.authorization_expires_at = None
        _audit(db, user, "authorization.invalidated_by_scope_change", "engagement", item.id)
        _event(
            db,
            user.tenant_id,
            "authorization.invalidated_by_scope_change",
            item.id,
            {"reason": "scope_changed"},
        )
    _audit(
        db,
        user,
        "scope.add",
        "engagement",
        engagement_id,
        {"entry_type": entry.entry_type, "effect": entry.effect},
    )
    db.commit()
    return entry


@router.post(
    "/engagements/{engagement_id}/authorization-request",
    response_model=ApprovalRead,
    status_code=201,
)
def authorization_request(
    engagement_id: uuid.UUID,
    payload: AuthorizationRequest,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*WRITE_ROLES)),
    _: None = Depends(require_csrf),
) -> Approval:
    item = _engagement(db, user, engagement_id)
    now = datetime.now(UTC)
    if payload.expires_at <= now or payload.expires_at > now + timedelta(days=366):
        raise HTTPException(
            status_code=422, detail="Authorization expiry must be within the next 366 days"
        )
    includes = (
        db.scalar(
            select(func.count(ScopeEntry.id)).where(
                ScopeEntry.engagement_id == item.id,
                ScopeEntry.tenant_id == user.tenant_id,
                ScopeEntry.effect == "include",
            )
        )
        or 0
    )
    if includes == 0:
        raise HTTPException(
            status_code=409,
            detail="Add at least one included target before requesting authorization",
        )
    current_expiry = (
        item.authorization_expires_at.replace(tzinfo=UTC)
        if item.authorization_expires_at and item.authorization_expires_at.tzinfo is None
        else item.authorization_expires_at
    )
    if item.authorization_status == "approved" and current_expiry and current_expiry > now:
        raise HTTPException(status_code=409, detail="Current authorization is still active")
    pending = db.scalar(
        select(Approval.id).where(
            Approval.engagement_id == item.id,
            Approval.tenant_id == user.tenant_id,
            Approval.action == "authorize_engagement",
            Approval.status == "pending",
        )
    )
    if pending:
        raise HTTPException(status_code=409, detail="An authorization request is already pending")
    item.authorization_reference = payload.reference.strip()
    item.authorization_expires_at = payload.expires_at
    item.authorization_status = "pending"
    approval = Approval(
        tenant_id=user.tenant_id,
        engagement_id=item.id,
        action="authorize_engagement",
        rationale=f"Authorization reference: {payload.reference.strip()}",
        requested_by=user.id,
    )
    db.add(approval)
    db.flush()
    _audit(db, user, "authorization.request", "engagement", item.id)
    _event(
        db,
        user.tenant_id,
        "approval.requested",
        item.id,
        {"approval_id": str(approval.id), "action": approval.action},
    )
    db.commit()
    return approval


@router.get("/approvals", response_model=list[ApprovalRead])
def approval_list(
    db: Session = Depends(get_db), user: User = Depends(require_approved_user)
) -> list[Approval]:
    return list(
        db.scalars(
            select(Approval)
            .where(Approval.tenant_id == user.tenant_id)
            .order_by(Approval.created_at.desc())
        )
    )


@router.post("/approvals/{approval_id}/decision", response_model=ApprovalRead)
def approval_decide(
    approval_id: uuid.UUID,
    payload: ApprovalDecision,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("platform_admin", "security_admin")),
    _: None = Depends(require_csrf),
) -> Approval:
    approval = db.scalar(
        select(Approval).where(Approval.id == approval_id, Approval.tenant_id == user.tenant_id)
    )
    if approval is None:
        raise HTTPException(status_code=404, detail="Approval not found")
    if approval.status != "pending":
        raise HTTPException(status_code=409, detail="This request has already been decided")
    if approval.requested_by == user.id:
        raise HTTPException(
            status_code=403, detail="A different administrator must review this request"
        )
    item = None
    if approval.action == "authorize_engagement":
        item = _engagement(db, user, approval.engagement_id)
        expires_at = (
            item.authorization_expires_at.replace(tzinfo=UTC)
            if item.authorization_expires_at and item.authorization_expires_at.tzinfo is None
            else item.authorization_expires_at
        )
        if payload.decision == "approved" and (
            expires_at is None or expires_at <= datetime.now(UTC)
        ):
            raise HTTPException(
                status_code=409,
                detail=(
                    "Written authorization expired before review; reject this request "
                    "and submit a new one"
                ),
            )
    approval.status = payload.decision
    approval.decided_by = user.id
    approval.decision_note = payload.note.strip()
    approval.decided_at = datetime.now(UTC)
    if approval.action == "authorize_engagement":
        assert item is not None
        item.authorization_status = "approved" if payload.decision == "approved" else "rejected"
    _audit(db, user, f"approval.{payload.decision}", "approval", approval.id)
    _event(
        db,
        user.tenant_id,
        f"approval.{payload.decision}",
        approval.engagement_id,
        {"approval_id": str(approval.id), "action": approval.action},
    )
    db.commit()
    return approval


@router.get("/engagements/{engagement_id}/assets", response_model=list[AssetRead])
def asset_list(
    engagement_id: uuid.UUID,
    db: Session = Depends(get_db),
    user: User = Depends(require_approved_user),
) -> list[Asset]:
    _engagement(db, user, engagement_id)
    return list(
        db.scalars(
            select(Asset)
            .where(Asset.tenant_id == user.tenant_id, Asset.engagement_id == engagement_id)
            .order_by(Asset.created_at.desc())
        )
    )


@router.post("/engagements/{engagement_id}/assets", response_model=AssetRead, status_code=201)
def add_asset(
    engagement_id: uuid.UUID,
    payload: AssetCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*WRITE_ROLES)),
    _: None = Depends(require_csrf),
) -> Asset:
    item = _engagement(db, user, engagement_id)
    now = datetime.now(UTC)
    expires_at = (
        item.authorization_expires_at.replace(tzinfo=UTC)
        if item.authorization_expires_at and item.authorization_expires_at.tzinfo is None
        else item.authorization_expires_at
    )
    if item.authorization_status != "approved" or expires_at is None or expires_at <= now:
        raise HTTPException(
            status_code=403,
            detail="Current authorization is required before adding an assessed asset",
        )
    entries = list(
        db.scalars(
            select(ScopeEntry).where(
                ScopeEntry.engagement_id == item.id, ScopeEntry.tenant_id == user.tenant_id
            )
        )
    )
    if not _in_scope(entries, payload.name):
        raise HTTPException(
            status_code=403, detail="Asset is outside the included scope or matches an exclusion"
        )
    asset = Asset(
        tenant_id=user.tenant_id,
        engagement_id=item.id,
        name=payload.name.strip(),
        asset_type=payload.asset_type,
        criticality=payload.criticality,
        source="operator_entered",
        created_by=user.id,
    )
    db.add(asset)
    db.flush()
    _audit(db, user, "asset.register", "asset", asset.id, {"source": "operator_entered"})
    _event(
        db,
        user.tenant_id,
        "asset.registered",
        item.id,
        {"name": asset.name, "source": "operator_entered"},
    )
    db.commit()
    return asset


@router.get("/engagements/{engagement_id}/evidence", response_model=list[EvidenceRead])
def evidence_list(
    engagement_id: uuid.UUID,
    db: Session = Depends(get_db),
    user: User = Depends(require_approved_user),
) -> list[Evidence]:
    _engagement(db, user, engagement_id)
    return list(
        db.scalars(
            select(Evidence)
            .where(Evidence.tenant_id == user.tenant_id, Evidence.engagement_id == engagement_id)
            .order_by(Evidence.collected_at.desc())
        )
    )


@router.post("/engagements/{engagement_id}/evidence", response_model=EvidenceRead, status_code=201)
def add_evidence(
    engagement_id: uuid.UUID,
    payload: EvidenceCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*WRITE_ROLES)),
    _: None = Depends(require_csrf),
) -> Evidence:
    _engagement(db, user, engagement_id)
    content = payload.content.encode("utf-8")
    if len(content) > settings.max_evidence_bytes:
        raise HTTPException(
            status_code=413, detail=f"Evidence exceeds {settings.max_evidence_bytes} bytes"
        )
    if payload.asset_id:
        asset = db.scalar(
            select(Asset).where(
                Asset.id == payload.asset_id,
                Asset.engagement_id == engagement_id,
                Asset.tenant_id == user.tenant_id,
            )
        )
        if asset is None:
            raise HTTPException(
                status_code=422, detail="Evidence asset must belong to this engagement"
            )
    key = f"{uuid.uuid4()}.txt"
    path = Path(settings.evidence_path).resolve() / key
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    record = Evidence(
        tenant_id=user.tenant_id,
        engagement_id=engagement_id,
        asset_id=payload.asset_id,
        title=payload.title.strip(),
        source=payload.source.strip(),
        collection_method=payload.collection_method.strip(),
        content_hash=hashlib.sha256(content).hexdigest(),
        storage_key=key,
        created_by=user.id,
    )
    db.add(record)
    db.flush()
    _audit(
        db,
        user,
        "evidence.add",
        "evidence",
        record.id,
        {"source": record.source, "sha256": record.content_hash},
    )
    _event(
        db,
        user.tenant_id,
        "evidence.created",
        engagement_id,
        {"evidence_id": str(record.id), "title": record.title},
    )
    db.commit()
    return record


@router.get("/evidence/{evidence_id}/content")
def evidence_content(
    evidence_id: uuid.UUID,
    db: Session = Depends(get_db),
    user: User = Depends(require_approved_user),
) -> dict[str, Any]:
    record = db.scalar(
        select(Evidence).where(Evidence.id == evidence_id, Evidence.tenant_id == user.tenant_id)
    )
    if record is None:
        raise HTTPException(status_code=404, detail="Evidence not found")
    if record.original_filename is not None:
        raise HTTPException(
            status_code=415, detail="This is a file artifact; download it as an attachment"
        )
    path = Path(settings.evidence_path).resolve() / record.storage_key
    if path.parent != Path(settings.evidence_path).resolve() or not path.is_file():
        raise HTTPException(status_code=410, detail="Stored evidence is unavailable")
    content = path.read_bytes()
    digest = hashlib.sha256(content).hexdigest()
    if digest != record.content_hash:
        record.integrity_status = "tampered"
        _audit(db, user, "evidence.integrity_failure", "evidence", record.id)
        db.commit()
        raise HTTPException(status_code=409, detail="Evidence integrity check failed")
    _audit(db, user, "evidence.read", "evidence", record.id)
    db.commit()
    return {
        "id": str(record.id),
        "content_hash": digest,
        "integrity_status": "valid",
        "content": content.decode("utf-8"),
    }


@router.post(
    "/engagements/{engagement_id}/evidence/artifact", response_model=EvidenceRead, status_code=201
)
async def upload_evidence_artifact(
    engagement_id: uuid.UUID,
    request: Request,
    title: str,
    source: str = "operator_supplied",
    asset_id: uuid.UUID | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*WRITE_ROLES)),
    _: None = Depends(require_csrf),
) -> Evidence:
    _engagement(db, user, engagement_id)
    if not title.strip() or len(title) > 180 or len(source) > 120:
        raise HTTPException(status_code=422, detail="Title or source is invalid")
    if (
        asset_id
        and db.scalar(
            select(Asset.id).where(
                Asset.id == asset_id,
                Asset.engagement_id == engagement_id,
                Asset.tenant_id == user.tenant_id,
            )
        )
        is None
    ):
        raise HTTPException(status_code=422, detail="Evidence asset must belong to this engagement")
    if int(request.headers.get("content-length", "0") or 0) > settings.max_artifact_bytes:
        raise HTTPException(status_code=413, detail="Artifact exceeds the configured size limit")
    chunks = bytearray()
    async for chunk in request.stream():
        if len(chunks) + len(chunk) > settings.max_artifact_bytes:
            raise HTTPException(
                status_code=413,
                detail="Artifact exceeds the configured size limit",
            )
        chunks.extend(chunk)
    content = bytes(chunks)
    if not content or len(content) > settings.max_artifact_bytes:
        raise HTTPException(
            status_code=413 if content else 422,
            detail="Artifact is empty or exceeds the configured size limit",
        )
    raw_name = (
        request.headers.get("x-artifact-filename", "evidence.bin").replace("\\", "/").split("/")[-1]
    )
    filename = (
        "".join(ch for ch in raw_name if ch >= " " and ch not in '<>:"|?*')[:255] or "evidence.bin"
    )
    media_type = request.headers.get("content-type", "application/octet-stream").split(";", 1)[0][
        :120
    ]
    key = f"{uuid.uuid4()}.bin"
    root = Path(settings.evidence_path).resolve()
    root.mkdir(parents=True, exist_ok=True)
    (root / key).write_bytes(content)
    record = Evidence(
        tenant_id=user.tenant_id,
        engagement_id=engagement_id,
        asset_id=asset_id,
        title=title.strip(),
        source=source.strip(),
        collection_method="file_artifact",
        content_hash=hashlib.sha256(content).hexdigest(),
        storage_key=key,
        original_filename=filename,
        media_type=media_type,
        byte_size=len(content),
        created_by=user.id,
    )
    db.add(record)
    db.flush()
    _audit(
        db,
        user,
        "evidence.artifact_added",
        "evidence",
        record.id,
        {
            "filename": filename,
            "media_type": media_type,
            "size": len(content),
            "sha256": record.content_hash,
        },
    )
    db.commit()
    return record


@router.get("/evidence/{evidence_id}/artifact")
def download_evidence_artifact(
    evidence_id: uuid.UUID,
    db: Session = Depends(get_db),
    user: User = Depends(require_approved_user),
) -> Response:
    record = db.scalar(
        select(Evidence).where(Evidence.id == evidence_id, Evidence.tenant_id == user.tenant_id)
    )
    if record is None or record.original_filename is None:
        raise HTTPException(status_code=404, detail="File evidence not found")
    path = Path(settings.evidence_path).resolve() / record.storage_key
    if path.parent != Path(settings.evidence_path).resolve() or not path.is_file():
        raise HTTPException(status_code=410, detail="Stored evidence is unavailable")
    content = path.read_bytes()
    digest = hashlib.sha256(content).hexdigest()
    if digest != record.content_hash:
        record.integrity_status = "tampered"
        _audit(db, user, "evidence.integrity_failure", "evidence", record.id)
        db.commit()
        raise HTTPException(status_code=409, detail="Evidence integrity check failed")
    _audit(db, user, "evidence.artifact_read", "evidence", record.id, {"sha256": digest})
    db.commit()
    safe_name = record.original_filename.replace("\r", "").replace("\n", "").replace('"', "")
    return Response(
        content=content,
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{safe_name}"',
            "X-Content-SHA256": digest,
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/engagements/{engagement_id}/findings", response_model=list[FindingRead])
def finding_list(
    engagement_id: uuid.UUID,
    db: Session = Depends(get_db),
    user: User = Depends(require_approved_user),
) -> list[Finding]:
    _engagement(db, user, engagement_id)
    return list(
        db.scalars(
            select(Finding)
            .where(Finding.tenant_id == user.tenant_id, Finding.engagement_id == engagement_id)
            .order_by(Finding.created_at.desc())
        )
    )


@router.post("/engagements/{engagement_id}/findings", response_model=FindingRead, status_code=201)
def add_finding(
    engagement_id: uuid.UUID,
    payload: FindingCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*WRITE_ROLES)),
    _: None = Depends(require_csrf),
) -> Finding:
    _engagement(db, user, engagement_id)
    evidence = db.scalar(
        select(Evidence).where(
            Evidence.id == payload.evidence_id,
            Evidence.engagement_id == engagement_id,
            Evidence.tenant_id == user.tenant_id,
        )
    )
    if evidence is None:
        raise HTTPException(
            status_code=422, detail="Finding requires evidence from the same engagement"
        )
    if evidence.original_filename is not None:
        raise HTTPException(
            status_code=422,
            detail=(
                "Link findings to text notes; file artifacts remain available "
                "in the evidence record."
            ),
        )
    if payload.asset_id and evidence.asset_id and payload.asset_id != evidence.asset_id:
        raise HTTPException(status_code=422, detail="Finding asset must match the evidence asset")
    if (
        payload.asset_id
        and db.scalar(
            select(Asset.id).where(
                Asset.id == payload.asset_id,
                Asset.engagement_id == engagement_id,
                Asset.tenant_id == user.tenant_id,
            )
        )
        is None
    ):
        raise HTTPException(status_code=422, detail="Finding asset must belong to this engagement")
    finding = Finding(
        tenant_id=user.tenant_id,
        engagement_id=engagement_id,
        asset_id=payload.asset_id or evidence.asset_id,
        evidence_id=evidence.id,
        title=payload.title.strip(),
        description=payload.description.strip(),
        severity=payload.severity,
        remediation=payload.remediation.strip(),
        cve_id=payload.cve_id.upper() if payload.cve_id else None,
        known_exploited=False,
        created_by=user.id,
        status="unverified",
        confidence="unknown",
    )
    if finding.cve_id:
        kev = db.get(KevEntry, finding.cve_id)
        if kev:
            finding.known_exploited = True
            finding.kev_date_added = kev.date_added
            finding.kev_due_date = kev.due_date
    db.add(finding)
    db.flush()
    _audit(db, user, "finding.create", "finding", finding.id, {"status": "unverified"})
    _event(
        db,
        user.tenant_id,
        "finding.created",
        engagement_id,
        {"finding_id": str(finding.id), "status": "unverified"},
    )
    db.commit()
    return finding


@router.post("/findings/{finding_id}/verify", response_model=FindingRead)
def verify_finding(
    finding_id: uuid.UUID,
    payload: FindingVerification,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*REVIEW_ROLES)),
    _: None = Depends(require_csrf),
) -> Finding:
    finding = db.scalar(
        select(Finding).where(Finding.id == finding_id, Finding.tenant_id == user.tenant_id)
    )
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    if finding.created_by == user.id:
        raise HTTPException(status_code=403, detail="A different reviewer must verify this finding")
    if finding.status != "unverified":
        raise HTTPException(status_code=409, detail="Only an unverified finding can be reviewed")
    evidence = db.scalar(
        select(Evidence).where(
            Evidence.id == finding.evidence_id, Evidence.tenant_id == user.tenant_id
        )
    )
    if evidence is None:
        raise HTTPException(status_code=409, detail="Finding evidence is missing")
    path = Path(settings.evidence_path).resolve() / evidence.storage_key
    if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != evidence.content_hash:
        evidence.integrity_status = "tampered"
        _audit(db, user, "finding.evidence_integrity_failure", "finding", finding.id)
        db.commit()
        raise HTTPException(status_code=409, detail="Evidence integrity check failed")
    finding.status = "confirmed" if payload.decision == "approved" else "rejected"
    _audit(
        db,
        user,
        "finding.verify",
        "finding",
        finding.id,
        {
            "decision": payload.decision,
            "note": payload.note.strip(),
            "evidence_hash": evidence.content_hash,
        },
    )
    _event(
        db,
        user.tenant_id,
        f"finding.{finding.status}",
        finding.engagement_id,
        {"finding_id": str(finding.id)},
    )
    db.commit()
    return finding


@router.get("/agents")
def agents(user: User = Depends(require_approved_user)) -> dict[str, Any]:
    del user
    items, runtime = _agent_status(_agent_heartbeats())
    return {"items": items, "runtime": runtime}


@router.get("/agents/tasks", response_model=list[AgentTaskRead])
def agent_tasks(
    db: Session = Depends(get_db), user: User = Depends(require_approved_user)
) -> list[AgentTask]:
    return list(
        db.scalars(
            select(AgentTask)
            .where(AgentTask.tenant_id == user.tenant_id)
            .order_by(AgentTask.created_at.desc())
            .limit(50)
        )
    )


@router.post("/agents/analyze", response_model=AgentTaskRead, status_code=202)
def queue_agent_analysis(
    payload: AgentAnalyzeRequest,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*WRITE_ROLES)),
    _: None = Depends(require_csrf),
) -> AgentTask:
    agent = AGENT_BY_ID.get(payload.agent_id)
    if agent is None:
        raise HTTPException(status_code=422, detail="Unknown specialist role")
    check_rate_limit(f"{user.tenant_id}:{user.id}", "agent_analysis", 12, 3600)
    agent_items, runtime = _agent_status(_agent_heartbeats())
    available_agents = {item["id"] for item in agent_items if item["status"] == "available"}
    if agent.id not in available_agents:
        reason = next(item["reason"] for item in agent_items if item["id"] == agent.id)
        raise HTTPException(
            status_code=503,
            detail=f"Agent runtime unavailable: {reason}",
        )
    active_count = db.scalar(
        select(func.count(AgentTask.id)).where(
            AgentTask.tenant_id == user.tenant_id,
            AgentTask.status.in_(("queued", "running")),
        )
    )
    if active_count and active_count >= 5:
        raise HTTPException(
            status_code=429, detail="The workspace already has five active agent tasks"
        )

    finding = db.scalar(
        select(Finding).where(
            Finding.id == payload.finding_id,
            Finding.tenant_id == user.tenant_id,
        )
    )
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    evidence = db.scalar(
        select(Evidence).where(
            Evidence.id == finding.evidence_id,
            Evidence.tenant_id == user.tenant_id,
            Evidence.engagement_id == finding.engagement_id,
        )
    )
    if evidence is None:
        raise HTTPException(status_code=409, detail="Linked evidence is unavailable")
    evidence_root = Path(settings.evidence_path).resolve()
    evidence_path = (evidence_root / evidence.storage_key).resolve()
    if evidence_path.parent != evidence_root or not evidence_path.is_file():
        raise HTTPException(status_code=410, detail="Linked evidence artifact is unavailable")
    evidence_hash = hashlib.sha256(evidence_path.read_bytes()).hexdigest()
    if evidence_hash != evidence.content_hash or evidence.integrity_status != "valid":
        evidence.integrity_status = "tampered"
        _audit(db, user, "agent_task.evidence_integrity_failure", "evidence", evidence.id)
        db.commit()
        raise HTTPException(status_code=409, detail="Evidence integrity check failed")

    task = AgentTask(
        tenant_id=user.tenant_id,
        engagement_id=finding.engagement_id,
        finding_id=finding.id,
        evidence_id=evidence.id,
        agent_id=agent.id,
        model=str(runtime["model"]),
        prompt_version="advisory-finding-review-v1",
        status="queued",
        input_snapshot={
            "finding_id": str(finding.id),
            "evidence_id": str(evidence.id),
            "evidence_sha256": evidence_hash,
        },
        requested_by=user.id,
    )
    db.add(task)
    db.flush()
    _audit(
        db,
        user,
        "agent_task.queued",
        "agent_task",
        task.id,
        {"agent_id": agent.id, "finding_id": str(finding.id), "model": task.model},
    )
    _event(
        db,
        user.tenant_id,
        "agent_task.queued",
        finding.engagement_id,
        {"task_id": str(task.id), "agent_id": agent.id},
    )
    db.commit()
    try:
        celery_app.send_task(
            "ares.agent.analyze_finding",
            args=[str(task.id), str(user.tenant_id)],
            task_id=str(task.id),
        )
    except Exception as exc:
        task.status = "failed"
        task.error = "The agent queue is unavailable."
        task.finished_at = datetime.now(UTC)
        _audit(
            db, user, "agent_task.failed", "agent_task", task.id, {"reason": "queue_unavailable"}
        )
        _event(
            db,
            user.tenant_id,
            "agent_task.failed",
            finding.engagement_id,
            {"task_id": str(task.id), "agent_id": agent.id},
        )
        db.commit()
        raise HTTPException(status_code=503, detail=task.error) from exc
    db.refresh(task)
    return task


@router.get("/events/stream")
async def event_stream(
    request: Request, user: User = Depends(require_approved_user)
) -> StreamingResponse:
    try:
        last_seq = max(0, int(request.headers.get("last-event-id", "0")))
    except ValueError:
        last_seq = 0

    async def stream():
        cursor = last_seq
        while not await request.is_disconnected():

            def fetch_events(cursor_value: int = cursor):
                with SessionLocal() as session:
                    session.execute(
                        text("SELECT set_config('ares.tenant_id', :tenant_id, true)"),
                        {"tenant_id": str(user.tenant_id)},
                    )
                    rows = session.scalars(
                        select(SecurityEvent)
                        .where(
                            SecurityEvent.tenant_id == user.tenant_id,
                            SecurityEvent.seq > cursor_value,
                        )
                        .order_by(SecurityEvent.seq)
                        .limit(100)
                    ).all()
                    return [
                        {
                            "seq": row.seq,
                            "id": str(row.id),
                            "type": row.event_type,
                            "at": row.created_at.isoformat(),
                            "engagement_id": str(row.engagement_id) if row.engagement_id else None,
                            "payload": row.payload,
                        }
                        for row in rows
                    ]

            rows = await asyncio.to_thread(fetch_events)
            if rows:
                for row in rows:
                    cursor = row["seq"]
                    payload = json.dumps(row, separators=(",", ":"))
                    yield f"id: {row['seq']}\nevent: {row['type']}\ndata: {payload}\n\n"
            else:
                yield ": keepalive\n\n"
                await asyncio.sleep(settings.event_poll_seconds)

    return StreamingResponse(
        stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@router.get("/audit")
def audit_logs(
    limit: int = 100,
    offset: int = 0,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("platform_admin", "security_admin", "auditor")),
) -> list[dict[str, Any]]:
    limit = min(max(limit, 1), 500)
    offset = max(offset, 0)
    rows = db.scalars(
        select(AuditLog)
        .where(AuditLog.tenant_id == user.tenant_id)
        .order_by(AuditLog.created_at.desc())
        .limit(limit)
        .offset(offset)
    ).all()
    return [
        {
            "id": str(row.id),
            "user_id": str(row.user_id) if row.user_id else None,
            "action": row.action,
            "resource_type": row.resource_type,
            "resource_id": row.resource_id,
            "detail": row.detail,
            "created_at": row.created_at.isoformat(),
        }
        for row in rows
    ]
