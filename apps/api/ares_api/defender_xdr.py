"""Read-only Microsoft Defender XDR sync and case upsert logic."""

from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import quote, urlsplit
from uuid import UUID

import httpx
import msal
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ares_api.models import AuditLog, DefenderSyncState, SecurityCase, SecurityEvent, User
from ares_api.schemas import DefenderXdrSyncResult
from ares_api.settings import Settings

GRAPH_ROOT = "https://graph.microsoft.com/v1.0"
MAX_PAGES = 10
PAGE_SIZE = 100


class DefenderSyncError(RuntimeError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class DefenderRetryableError(DefenderSyncError):
    def __init__(self, code: str, retry_after: int):
        super().__init__(code)
        self.retry_after = max(1, retry_after)


class DefenderThrottled(DefenderRetryableError):
    def __init__(self, retry_after: int):
        super().__init__("graph_throttled", retry_after)


def _access_token(settings: Settings) -> str:
    client = msal.ConfidentialClientApplication(
        settings.defender_client_id,
        authority=f"https://login.microsoftonline.com/{settings.defender_entra_tenant_id}",
        client_credential=settings.defender_client_secret.get_secret_value(),
    )
    token = client.acquire_token_for_client(scopes=["https://graph.microsoft.com/.default"]).get(
        "access_token"
    )
    if not token:
        raise DefenderSyncError("token_unavailable")
    return token


def _is_graph_url(url: str) -> bool:
    parsed = urlsplit(url)
    return (
        parsed.scheme == "https"
        and parsed.hostname == "graph.microsoft.com"
        and parsed.path.startswith("/v1.0/security/")
        and parsed.username is None
        and parsed.password is None
    )


def _provider_datetime(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)


def _retry_after(value: str | None, fallback: int = 30) -> int:
    if not value:
        return fallback
    try:
        return max(1, int(float(value)))
    except ValueError:
        try:
            retry_at = parsedate_to_datetime(value)
        except (TypeError, ValueError, OverflowError):
            return fallback
        if retry_at.tzinfo is None:
            retry_at = retry_at.replace(tzinfo=UTC)
        return max(1, int((retry_at - datetime.now(UTC)).total_seconds()))


def _read_collection(
    client: httpx.Client, token: str, resource: str, since: datetime | None
) -> list[dict[str, Any]]:
    url = f"{GRAPH_ROOT}/security/{resource}"
    params: dict[str, str] | None = {"$top": str(PAGE_SIZE)}
    if since is not None:
        since_utc = since.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")
        params["$filter"] = f"lastUpdateDateTime ge {since_utc}"
    items: list[dict[str, Any]] = []
    for _ in range(MAX_PAGES):
        try:
            response = client.get(
                url,
                params=params,
                headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
            )
        except httpx.HTTPError as exc:
            raise DefenderRetryableError("graph_unavailable", 30) from exc
        if response.status_code == 429:
            raise DefenderThrottled(_retry_after(response.headers.get("Retry-After")))
        if response.status_code in {500, 502, 503, 504}:
            raise DefenderRetryableError(
                "graph_unavailable", _retry_after(response.headers.get("Retry-After"))
            )
        try:
            response.raise_for_status()
            payload = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise DefenderSyncError("graph_request_failed") from exc
        values = payload.get("value") if isinstance(payload, dict) else None
        if not isinstance(values, list):
            raise DefenderSyncError("graph_invalid_response")
        items.extend(value for value in values if isinstance(value, dict))
        next_link = payload.get("@odata.nextLink")
        if not next_link:
            return items
        if not isinstance(next_link, str) or not _is_graph_url(next_link):
            raise DefenderSyncError("graph_unsafe_pagination_url")
        url, params = next_link, None
    raise DefenderSyncError("graph_backlog_exceeds_page_limit")


def fetch_defender_xdr(
    settings: Settings,
    incidents_since: datetime | None = None,
    alerts_since: datetime | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    token = _access_token(settings)
    with httpx.Client(timeout=httpx.Timeout(8.0, connect=3.0), follow_redirects=False) as client:
        incidents = _read_collection(client, token, "incidents", incidents_since)
        alerts = _read_collection(client, token, "alerts_v2", alerts_since)
    return incidents, alerts


def case_fields(record: dict[str, Any], record_type: str) -> dict[str, Any] | None:
    external_id = str(record.get("id", "")).strip()
    if not external_id or len(external_id) > 120:
        return None
    prefix = "incident" if record_type == "incident" else "alert"
    title = str(record.get("displayName") or record.get("title") or "").strip()
    if not title:
        title = f"Microsoft Defender XDR {record_type}"
    title = title[:180]
    severity_source = str(record.get("severity", "informational")).lower()
    severity = (
        severity_source if severity_source in {"critical", "high", "medium", "low"} else "info"
    )
    provider_status = str(record.get("status", "unknown"))[:64]
    last_update = str(record.get("lastUpdateDateTime", "unknown"))[:80]
    classification = str(record.get("classification", ""))[:80]
    determination = str(record.get("determination", ""))[:80]
    description_parts = [
        "Imported read-only from Microsoft Defender XDR.",
        f"Record: {prefix} {external_id}",
        f"Provider status: {provider_status}",
        f"Last provider update: {last_update}",
    ]
    if classification:
        description_parts.append(f"Classification: {classification}")
    if determination:
        description_parts.append(f"Determination: {determination}")

    provider_url = (
        record.get("alertWebUrl") if record_type == "alert" else record.get("incidentWebUrl")
    )
    if isinstance(provider_url, str):
        parsed = urlsplit(provider_url)
        if parsed.scheme != "https" or parsed.hostname not in {
            "security.microsoft.com",
            "security.microsoft.us",
        }:
            provider_url = None
    else:
        provider_url = None
    if record_type == "incident" and not provider_url:
        provider_url = (
            f"https://security.microsoft.com/incident2/{quote(external_id, safe='')}/overview"
        )

    return {
        "external_provider": "defender_xdr",
        "external_id": f"{prefix}:{external_id}",
        "external_url": provider_url or "",
        "external_updated_at": _provider_datetime(record.get("lastUpdateDateTime")),
        "title": title,
        "description": "\n".join(description_parts)[:1800],
        "severity": severity,
    }


def _set_tenant_context(db: Session, tenant_id: UUID) -> None:
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        db.execute(
            text("SELECT set_config('ares.tenant_id', :tenant_id, true)"),
            {"tenant_id": str(tenant_id)},
        )


def _sync_state(db: Session, tenant_id: UUID) -> DefenderSyncState:
    state = db.scalar(
        select(DefenderSyncState).where(DefenderSyncState.tenant_id == tenant_id).with_for_update()
    )
    if state is None:
        state = DefenderSyncState(tenant_id=tenant_id)
        db.add(state)
        db.flush()
    return state


def _query_start(watermark: datetime | None, now: datetime, settings: Settings) -> datetime:
    start = watermark or now - timedelta(hours=settings.defender_sync_initial_lookback_hours)
    if start.tzinfo is None:
        start = start.replace(tzinfo=UTC)
    return start - timedelta(minutes=settings.defender_sync_overlap_minutes)


def _new_watermark(
    previous: datetime | None, records: list[dict[str, Any]], now: datetime, settings: Settings
) -> datetime:
    overlap_floor = now - timedelta(minutes=settings.defender_sync_overlap_minutes)
    newest = max(
        (
            parsed
            for record in records
            if (parsed := _provider_datetime(record.get("lastUpdateDateTime"))) is not None
        ),
        default=None,
    )
    candidates = [overlap_floor]
    if newest is not None:
        candidates.append(newest)
    if previous is not None:
        if previous.tzinfo is None:
            previous = previous.replace(tzinfo=UTC)
        candidates.append(previous)
    return max(candidates)


def _audit_service(
    db: Session,
    tenant_id: UUID,
    actor: User,
    actor_type: str,
    action: str,
    case: SecurityCase,
) -> None:
    db.add(
        AuditLog(
            tenant_id=tenant_id,
            user_id=actor.id,
            action=action,
            resource_type="security_case",
            resource_id=str(case.id),
            detail={
                "external_id": case.external_id,
                "severity": case.severity,
                "actor_type": actor_type,
            },
        )
    )


def _record_sync_error(db: Session, tenant_id: UUID, code: str) -> None:
    db.rollback()
    _set_tenant_context(db, tenant_id)
    state = _sync_state(db, tenant_id)
    state.last_error_at = datetime.now(UTC)
    state.last_error_code = code[:64]
    db.commit()


def sync_defender_xdr(
    db: Session, settings: Settings, actor: User | None = None
) -> DefenderXdrSyncResult:
    tenant_id = settings.defender_ares_tenant_id
    if not settings.defender_xdr_enabled or tenant_id is None:
        raise DefenderSyncError("integration_not_configured")
    _set_tenant_context(db, tenant_id)
    automated = actor is None
    now = datetime.now(UTC)
    state = _sync_state(db, tenant_id)
    previous_incidents = state.incidents_watermark
    previous_alerts = state.alerts_watermark
    try:
        sync_actor = actor or _integration_actor(db, tenant_id, settings.defender_sync_user_id)
        incidents, alerts = fetch_defender_xdr(
            settings,
            incidents_since=_query_start(previous_incidents, now, settings),
            alerts_since=_query_start(previous_alerts, now, settings),
        )
        candidate_records: list[tuple[dict[str, Any], str]] = [
            (record, "incident") for record in incidents
        ]
        candidate_records.extend(
            (record, "alert") for record in alerts if not str(record.get("incidentId", "")).strip()
        )
        created = 0
        updated = 0
        existing = 0
        for record, record_type in candidate_records:
            fields = case_fields(record, record_type)
            if fields is None:
                continue
            match = db.scalar(
                select(SecurityCase).where(
                    SecurityCase.tenant_id == tenant_id,
                    SecurityCase.external_provider == fields["external_provider"],
                    SecurityCase.external_id == fields["external_id"],
                )
            )
            if match is not None:
                incoming_update = fields["external_updated_at"]
                current_update = match.external_updated_at
                if current_update is not None and current_update.tzinfo is None:
                    current_update = current_update.replace(tzinfo=UTC)
                if incoming_update and (current_update is None or incoming_update > current_update):
                    match.title = fields["title"]
                    match.description = fields["description"]
                    match.severity = fields["severity"]
                    match.external_url = fields["external_url"] or None
                    match.external_updated_at = incoming_update
                    match.updated_at = now
                    _audit_service(
                        db,
                        tenant_id,
                        sync_actor,
                        "scheduled_integration" if automated else "administrator",
                        "defender_xdr.case_refresh",
                        match,
                    )
                    updated += 1
                else:
                    existing += 1
                continue
            case = SecurityCase(
                tenant_id=tenant_id,
                title=fields["title"],
                description=fields["description"],
                severity=fields["severity"],
                external_provider=fields["external_provider"],
                external_id=fields["external_id"],
                external_url=fields["external_url"] or None,
                external_updated_at=fields["external_updated_at"],
                created_by=sync_actor.id,
            )
            try:
                with db.begin_nested():
                    db.add(case)
                    db.flush()
            except IntegrityError:
                existing += 1
                continue
            _audit_service(
                db,
                tenant_id,
                sync_actor,
                "scheduled_integration" if automated else "administrator",
                "defender_xdr.case_import",
                case,
            )
            created += 1

        state.incidents_watermark = _new_watermark(previous_incidents, incidents, now, settings)
        state.alerts_watermark = _new_watermark(previous_alerts, alerts, now, settings)
        state.last_success_at = now
        state.last_error_at = None
        state.last_error_code = None
        result = DefenderXdrSyncResult(
            incidents_received=len(incidents),
            alerts_received=len(alerts),
            cases_created=created,
            cases_updated=updated,
            cases_already_present=existing,
        )
        db.add(
            SecurityEvent(
                tenant_id=tenant_id,
                event_type="defender_xdr.sync_completed",
                payload={
                    **result.model_dump(),
                    "actor_type": "scheduled_integration" if automated else "administrator",
                },
            )
        )
        db.commit()
        return result
    except DefenderSyncError as exc:
        _record_sync_error(db, tenant_id, exc.code)
        raise
    except Exception as exc:
        _record_sync_error(db, tenant_id, "sync_failed")
        raise DefenderSyncError("sync_failed") from exc


def _integration_actor(db: Session, tenant_id: UUID, service_user_id: UUID | None) -> User:
    if service_user_id is None:
        raise DefenderSyncError("integration_actor_not_configured")
    actor = db.scalar(
        select(User).where(
            User.id == service_user_id,
            User.tenant_id == tenant_id,
            User.role == "security_admin",
            User.is_active.is_(False),
        )
    )
    if actor is None:
        raise DefenderSyncError("integration_actor_invalid")
    return actor
