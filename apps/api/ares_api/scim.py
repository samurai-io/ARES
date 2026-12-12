"""Tenant-scoped Microsoft Entra SCIM 2.0 provisioning endpoints."""

from __future__ import annotations

import json
import re
import secrets
import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from sqlalchemy import delete, func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ares_api.database import get_db
from ares_api.models import (
    AuditLog,
    EntraGroup,
    EntraGroupMembership,
    SecurityEvent,
    SessionToken,
    Tenant,
    User,
)
from ares_api.security import hash_password
from ares_api.settings import get_settings

SCIM_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0"
SCIM_MESSAGES = "urn:ietf:params:scim:api:messages:2.0"
SCIM_PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
SCIM_LIST = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
settings = get_settings()
router = APIRouter(prefix="/scim/v2", tags=["Entra SCIM provisioning"])

ROLE_PRIORITY = {
    "security_admin": 90,
    "analyst": 70,
    "operator": 60,
    "researcher": 50,
    "auditor": 40,
    "viewer": 10,
}


class ScimError(Exception):
    def __init__(self, status_code: int, detail: str, scim_type: str | None = None):
        self.status_code = status_code
        self.detail = detail
        self.scim_type = scim_type


def scim_error_response(_: Request, exc: ScimError) -> JSONResponse:
    body: dict[str, Any] = {
        "schemas": [f"{SCIM_MESSAGES}:Error"],
        "status": str(exc.status_code),
        "detail": exc.detail,
    }
    if exc.scim_type:
        body["scimType"] = exc.scim_type
    headers = {"WWW-Authenticate": 'Bearer realm="ARES SCIM"'} if exc.status_code == 401 else None
    return JSONResponse(
        status_code=exc.status_code,
        content=body,
        headers=headers,
        media_type="application/scim+json",
    )


def require_scim(request: Request) -> None:
    expected = settings.scim_token.get_secret_value()
    authorization = request.headers.get("authorization", "")
    if not settings.scim_enabled or not expected:
        raise ScimError(404, "SCIM provisioning is not enabled")
    if not authorization.startswith("Bearer ") or not secrets.compare_digest(
        authorization[7:].encode("utf-8"), expected.encode("utf-8")
    ):
        raise ScimError(401, "Invalid SCIM bearer token")


def _tenant_context(db: Session) -> uuid.UUID:
    tenant_id = settings.scim_tenant_id
    if tenant_id is None or db.get(Tenant, tenant_id) is None:
        raise ScimError(503, "Configured SCIM workspace is unavailable")
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        db.execute(
            text("SELECT set_config('ares.tenant_id', :tenant_id, true)"),
            {"tenant_id": str(tenant_id)},
        )
    return tenant_id


async def _read_body(request: Request) -> dict[str, Any]:
    try:
        body = await request.json()
    except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
        raise ScimError(400, "SCIM request body is not valid JSON", "invalidSyntax") from exc
    if not isinstance(body, dict):
        raise ScimError(400, "SCIM request body must be an object", "invalidSyntax")
    request.state.scim_body = body
    return body


def _external_uuid(value: Any, label: str) -> str:
    try:
        return str(uuid.UUID(str(value)))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ScimError(400, f"{label} must be a UUID", "invalidValue") from exc


def _active(value: Any = True) -> bool:
    if not isinstance(value, bool):
        raise ScimError(400, "active must be a boolean", "invalidValue")
    return value


def _email(value: Any) -> str:
    if not isinstance(value, str):
        raise ScimError(400, "userName must be an email address", "invalidValue")
    value = value.strip().lower()
    if len(value) > 254 or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", value):
        raise ScimError(400, "userName must be an email address", "invalidValue")
    return value


def _audit(db: Session, tenant_id: uuid.UUID, action: str, resource_id: uuid.UUID) -> None:
    db.add(
        AuditLog(
            tenant_id=tenant_id,
            user_id=None,
            action=action,
            resource_type="entra_scim",
            resource_id=str(resource_id),
            detail={"provider": "entra_scim"},
        )
    )
    db.add(
        SecurityEvent(
            tenant_id=tenant_id,
            event_type=action,
            engagement_id=None,
            payload={"provider": "entra_scim", "resource_id": str(resource_id)},
        )
    )


def _groups_for_user(db: Session, tenant_id: uuid.UUID, user_id: uuid.UUID) -> list[EntraGroup]:
    return list(
        db.scalars(
            select(EntraGroup)
            .join(EntraGroupMembership, EntraGroupMembership.group_id == EntraGroup.id)
            .where(
                EntraGroup.tenant_id == tenant_id,
                EntraGroupMembership.tenant_id == tenant_id,
                EntraGroupMembership.user_id == user_id,
            )
            .order_by(EntraGroup.display_name.asc())
        )
    )


def _refresh_role(db: Session, tenant_id: uuid.UUID, user: User) -> None:
    if not user.provisioned_by_scim:
        return
    mapped_roles = [
        settings.scim_group_role_map[group.external_id]
        for group in _groups_for_user(db, tenant_id, user.id)
        if group.external_id in settings.scim_group_role_map
    ]
    user.role = (
        max(mapped_roles, key=lambda role: ROLE_PRIORITY[role]) if mapped_roles else "viewer"
    )


def _user_resource(
    db: Session, request: Request, tenant_id: uuid.UUID, user: User
) -> dict[str, Any]:
    base = str(request.base_url).rstrip("/")
    groups = _groups_for_user(db, tenant_id, user.id)
    resource = {
        "schemas": [f"{SCIM_SCHEMA}:User"],
        "id": str(user.id),
        "userName": user.email,
        "active": user.is_active,
        "name": {"formatted": user.email},
        "emails": [{"value": user.email, "type": "work", "primary": True}],
        "groups": [
            {
                "value": str(group.id),
                "display": group.display_name,
                "type": "direct",
                "$ref": f"{base}/scim/v2/Groups/{group.id}",
            }
            for group in groups
        ],
        "meta": {
            "resourceType": "User",
            "created": user.created_at.isoformat(),
            "lastModified": user.updated_at.isoformat(),
            "location": f"{base}/scim/v2/Users/{user.id}",
        },
    }
    if user.entra_object_id:
        resource["externalId"] = user.entra_object_id
    return resource


def _group_resource(
    db: Session, request: Request, tenant_id: uuid.UUID, group: EntraGroup
) -> dict[str, Any]:
    base = str(request.base_url).rstrip("/")
    memberships = db.scalars(
        select(EntraGroupMembership).where(
            EntraGroupMembership.tenant_id == tenant_id,
            EntraGroupMembership.group_id == group.id,
        )
    ).all()
    user_ids = [membership.user_id for membership in memberships]
    users = (
        list(db.scalars(select(User).where(User.tenant_id == tenant_id, User.id.in_(user_ids))))
        if user_ids
        else []
    )
    return {
        "schemas": [f"{SCIM_SCHEMA}:Group"],
        "id": str(group.id),
        "externalId": group.external_id,
        "displayName": group.display_name,
        "members": [
            {
                "value": str(user.id),
                "display": user.email,
                "type": "User",
                "$ref": f"{base}/scim/v2/Users/{user.id}",
            }
            for user in users
        ],
        "meta": {
            "resourceType": "Group",
            "created": group.created_at.isoformat(),
            "lastModified": group.updated_at.isoformat(),
            "location": f"{base}/scim/v2/Groups/{group.id}",
        },
    }


def _list_payload(resources: list[dict[str, Any]], total: int, start: int) -> JSONResponse:
    return JSONResponse(
        content={
            "schemas": [SCIM_LIST],
            "totalResults": total,
            "startIndex": start,
            "itemsPerPage": len(resources),
            "Resources": resources,
        },
        media_type="application/scim+json",
    )


def _filter_value(expression: str | None, supported: tuple[str, ...]) -> tuple[str, str] | None:
    if not expression:
        return None
    match = re.fullmatch(r'\s*([A-Za-z][A-Za-z0-9.]*)\s+eq\s+"((?:[^"\\]|\\.)*)"\s*', expression)
    if not match or match.group(1).lower() not in {field.lower() for field in supported}:
        raise ScimError(400, "Only exact-match SCIM filters are supported", "invalidFilter")
    try:
        value = json.loads(f'"{match.group(2)}"')
    except json.JSONDecodeError as exc:
        raise ScimError(400, "The SCIM filter value is invalid", "invalidFilter") from exc
    return match.group(1).lower(), value


def _page(start_index: int, count: int) -> tuple[int, int]:
    if start_index < 1 or count < 0:
        raise ScimError(400, "startIndex and count are out of range", "invalidValue")
    return min(start_index, 1_000_000), min(count, 200)


@router.get("/ServiceProviderConfig", dependencies=[Depends(require_scim)])
def service_provider_config() -> dict[str, Any]:
    return {
        "schemas": [f"{SCIM_SCHEMA}:ServiceProviderConfig"],
        "documentationUri": "https://learn.microsoft.com/entra/identity/app-provisioning/",
        "patch": {"supported": True},
        "bulk": {"supported": False, "maxOperations": 0, "maxPayloadSize": 0},
        "filter": {"supported": True, "maxResults": 200},
        "changePassword": {"supported": False},
        "sort": {"supported": False},
        "etag": {"supported": False},
        "authenticationSchemes": [
            {
                "type": "oauthbearertoken",
                "name": "OAuth Bearer Token",
                "description": "ARES SCIM provisioning token",
                "primary": True,
            }
        ],
    }


@router.get("/ResourceTypes", dependencies=[Depends(require_scim)])
def resource_types() -> dict[str, Any]:
    return {
        "schemas": [SCIM_LIST],
        "totalResults": 2,
        "startIndex": 1,
        "itemsPerPage": 2,
        "Resources": [
            {
                "schemas": [f"{SCIM_SCHEMA}:ResourceType"],
                "id": "User",
                "name": "User",
                "endpoint": "/Users",
                "schema": f"{SCIM_SCHEMA}:User",
            },
            {
                "schemas": [f"{SCIM_SCHEMA}:ResourceType"],
                "id": "Group",
                "name": "Group",
                "endpoint": "/Groups",
                "schema": f"{SCIM_SCHEMA}:Group",
            },
        ],
    }


@router.get("/Schemas", dependencies=[Depends(require_scim)])
def schemas() -> dict[str, Any]:
    attributes = {
        "id": {"type": "string", "mutability": "readOnly", "returned": "always"},
        "externalId": {"type": "string", "mutability": "readWrite", "returned": "always"},
    }
    user_attributes = [
        {"name": "userName", "type": "string", "required": True, "caseExact": False},
        {"name": "active", "type": "boolean", "required": False},
        {"name": "displayName", "type": "string", "required": False},
        {"name": "emails", "type": "complex", "multiValued": True, "required": False},
        {"name": "groups", "type": "complex", "multiValued": True, "mutability": "readOnly"},
    ]
    group_attributes = [
        {"name": "displayName", "type": "string", "required": True},
        {"name": "members", "type": "complex", "multiValued": True},
    ]
    return {
        "schemas": [SCIM_LIST],
        "totalResults": 2,
        "startIndex": 1,
        "itemsPerPage": 2,
        "Resources": [
            {
                "id": f"{SCIM_SCHEMA}:User",
                "name": "User",
                "description": "ARES provisioned workspace user",
                "attributes": [
                    {"name": name, **definition} for name, definition in attributes.items()
                ]
                + user_attributes,
            },
            {
                "id": f"{SCIM_SCHEMA}:Group",
                "name": "Group",
                "description": "ARES provisioned Entra group",
                "attributes": [
                    {"name": name, **definition} for name, definition in attributes.items()
                ]
                + group_attributes,
            },
        ],
    }


@router.get("/Users", dependencies=[Depends(require_scim)])
def list_users(
    request: Request,
    filter: str | None = None,
    startIndex: int = 1,
    count: int = 100,
    db: Session = Depends(get_db),
) -> JSONResponse:
    tenant_id = _tenant_context(db)
    start, size = _page(startIndex, count)
    query = select(User).where(User.tenant_id == tenant_id)
    value = _filter_value(filter, ("userName", "externalId", "id"))
    if value:
        field, expected = value
        column = {"username": User.email, "externalid": User.entra_object_id, "id": User.id}[field]
        if field == "id":
            expected = _external_uuid(expected, "id")
        query = (
            query.where(func.lower(column) == expected.lower())
            if field != "id"
            else query.where(column == uuid.UUID(expected))
        )
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    users = list(db.scalars(query.order_by(User.created_at.asc()).offset(start - 1).limit(size)))
    return _list_payload(
        [_user_resource(db, request, tenant_id, user) for user in users],
        total,
        start,
    )


def _get_user(db: Session, tenant_id: uuid.UUID, resource_id: str) -> User:
    try:
        parsed_id = uuid.UUID(resource_id)
    except ValueError as exc:
        raise ScimError(404, "User not found") from exc
    user = db.scalar(select(User).where(User.id == parsed_id, User.tenant_id == tenant_id))
    if user is None:
        raise ScimError(404, "User not found")
    return user


def _ensure_email_available(
    db: Session, tenant_id: uuid.UUID, email: str, user_id: uuid.UUID
) -> None:
    existing = db.scalar(select(User).where(User.email == email, User.id != user_id))
    if existing:
        detail = (
            "The email address belongs to another ARES workspace"
            if existing.tenant_id != tenant_id
            else "The userName is already assigned"
        )
        raise ScimError(409, detail, "uniqueness")


def _upsert_user(db: Session, tenant_id: uuid.UUID, body: dict[str, Any]) -> User:
    email = _email(body.get("userName"))
    external_id = _external_uuid(body.get("externalId"), "externalId")
    user = db.scalar(select(User).where(User.entra_object_id == external_id))
    if user is not None and user.tenant_id != tenant_id:
        raise ScimError(
            409, "This Entra identity is already assigned to another workspace", "uniqueness"
        )
    if user is None:
        user = db.scalar(select(User).where(User.email == email))
        if user is not None and user.tenant_id != tenant_id:
            raise ScimError(409, "This email address belongs to another workspace", "uniqueness")
        if user is not None and user.entra_object_id not in (None, external_id):
            raise ScimError(
                409, "This ARES account is linked to a different Entra identity", "uniqueness"
            )
    if user is None:
        if db.scalar(select(Tenant.id).where(Tenant.id == tenant_id)) is None:
            raise ScimError(503, "Configured SCIM workspace is unavailable")
        user = User(
            tenant_id=tenant_id,
            email=email,
            entra_object_id=external_id,
            # SCIM users authenticate through Entra; keep an unknown secret that also
            # satisfies the local password hash policy for accounts without passwords.
            password_hash=hash_password(f"{secrets.token_urlsafe(48)}Aa1!"),
            role="viewer",
            is_active=_active(body.get("active", True)),
            provisioned_by_scim=True,
            approved_at=datetime.now(UTC),
        )
        db.add(user)
        db.flush()
    else:
        user.entra_object_id = external_id
        user.provisioned_by_scim = True
        _ensure_email_available(db, tenant_id, email, user.id)
        user.email = email
        user.is_active = _active(body.get("active", True))
    if not user.is_active:
        db.execute(delete(SessionToken).where(SessionToken.user_id == user.id))
    _refresh_role(db, tenant_id, user)
    return user


@router.post("/Users", status_code=201, dependencies=[Depends(require_scim)])
async def create_user(request: Request, db: Session = Depends(get_db)) -> JSONResponse:
    tenant_id = _tenant_context(db)
    body = await _read_body(request)
    try:
        user = _upsert_user(db, tenant_id, body)
        _audit(db, tenant_id, "scim.user_provisioned", user.id)
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise ScimError(409, "SCIM user conflicts with an existing account", "uniqueness") from exc
    return JSONResponse(
        status_code=201,
        content=_user_resource(db, request, tenant_id, user),
        headers={"Location": f"{request.base_url}scim/v2/Users/{user.id}"},
        media_type="application/scim+json",
    )


@router.get("/Users/{resource_id}", dependencies=[Depends(require_scim)])
def get_user(resource_id: str, request: Request, db: Session = Depends(get_db)) -> JSONResponse:
    tenant_id = _tenant_context(db)
    user = _get_user(db, tenant_id, resource_id)
    return JSONResponse(
        _user_resource(db, request, tenant_id, user), media_type="application/scim+json"
    )


def _patch_user(user: User, body: dict[str, Any], db: Session, tenant_id: uuid.UUID) -> None:
    operations = body.get("Operations")
    if not isinstance(operations, list) or len(operations) > 20:
        raise ScimError(400, "PatchOp requires a bounded Operations list", "invalidSyntax")
    for operation in operations:
        if not isinstance(operation, dict):
            raise ScimError(400, "Patch operation must be an object", "invalidSyntax")
        op_name = str(operation.get("op", "")).lower()
        path = str(operation.get("path", "")).lower()
        value = operation.get("value")
        values = value if isinstance(value, dict) else {}
        if path == "" and isinstance(value, dict):
            if "active" in values:
                user.is_active = _active(values["active"])
                if not user.is_active:
                    db.execute(delete(SessionToken).where(SessionToken.user_id == user.id))
            if "userName" in values:
                new_email = _email(values["userName"])
                _ensure_email_available(db, tenant_id, new_email, user.id)
                user.email = new_email
            if set(values) - {"active", "userName"} or not values:
                raise ScimError(400, "Unsupported SCIM User patch attribute", "noTarget")
            continue
        if path in {"", "active"} and (path == "active" or "active" in values):
            active = values.get("active", value) if path == "" else value
            if not isinstance(active, bool) or op_name not in {"replace", "add"}:
                raise ScimError(400, "active must be set to a boolean", "invalidValue")
            user.is_active = active
            if not active:
                db.execute(delete(SessionToken).where(SessionToken.user_id == user.id))
        elif path in {"username", ""} and (path == "username" or "userName" in values):
            if op_name not in {"replace", "add"}:
                raise ScimError(400, "userName can only be added or replaced", "invalidValue")
            new_email = _email(values.get("userName", value) if path == "" else value)
            _ensure_email_available(db, tenant_id, new_email, user.id)
            user.email = new_email
        elif path in {"externalid", "groups"} or "groups" in values:
            raise ScimError(
                400, "externalId and groups are immutable on a SCIM User resource", "mutability"
            )
        else:
            raise ScimError(400, "Unsupported SCIM User patch path", "noTarget")
    _refresh_role(db, tenant_id, user)


@router.patch("/Users/{resource_id}", dependencies=[Depends(require_scim)])
async def patch_user(
    resource_id: str, request: Request, db: Session = Depends(get_db)
) -> JSONResponse:
    tenant_id = _tenant_context(db)
    user = _get_user(db, tenant_id, resource_id)
    _patch_user(user, await _read_body(request), db, tenant_id)
    _audit(db, tenant_id, "scim.user_updated", user.id)
    db.commit()
    return JSONResponse(
        _user_resource(db, request, tenant_id, user), media_type="application/scim+json"
    )


@router.put("/Users/{resource_id}", dependencies=[Depends(require_scim)])
async def replace_user(
    resource_id: str, request: Request, db: Session = Depends(get_db)
) -> JSONResponse:
    tenant_id = _tenant_context(db)
    user = _get_user(db, tenant_id, resource_id)
    body = await _read_body(request)
    email = _email(body.get("userName"))
    external_id = _external_uuid(body.get("externalId"), "externalId")
    if user.entra_object_id != external_id:
        raise ScimError(400, "externalId cannot be changed after account linking", "mutability")
    _ensure_email_available(db, tenant_id, email, user.id)
    user.email = email
    user.is_active = _active(body.get("active", True))
    user.provisioned_by_scim = True
    if not user.is_active:
        db.execute(delete(SessionToken).where(SessionToken.user_id == user.id))
    _refresh_role(db, tenant_id, user)
    _audit(db, tenant_id, "scim.user_replaced", user.id)
    db.commit()
    return JSONResponse(
        _user_resource(db, request, tenant_id, user), media_type="application/scim+json"
    )


@router.delete("/Users/{resource_id}", status_code=204, dependencies=[Depends(require_scim)])
def delete_user(resource_id: str, db: Session = Depends(get_db)) -> None:
    tenant_id = _tenant_context(db)
    user = _get_user(db, tenant_id, resource_id)
    user.is_active = False
    user.updated_at = datetime.now(UTC)
    db.execute(delete(SessionToken).where(SessionToken.user_id == user.id))
    _audit(db, tenant_id, "scim.user_deactivated", user.id)
    db.commit()


def _get_group(db: Session, tenant_id: uuid.UUID, resource_id: str) -> EntraGroup:
    try:
        parsed_id = uuid.UUID(resource_id)
    except ValueError as exc:
        raise ScimError(404, "Group not found") from exc
    group = db.scalar(
        select(EntraGroup).where(EntraGroup.id == parsed_id, EntraGroup.tenant_id == tenant_id)
    )
    if group is None:
        raise ScimError(404, "Group not found")
    return group


def _set_members(
    db: Session,
    tenant_id: uuid.UUID,
    group: EntraGroup,
    members: Any,
    operation: str,
    selected_user_id: uuid.UUID | None = None,
) -> None:
    if not isinstance(members, list) or len(members) > 1000:
        raise ScimError(400, "Group members must be a list of at most 1,000 users", "invalidValue")
    requested: set[uuid.UUID] = set()
    for member in members:
        if not isinstance(member, dict) or not member.get("value"):
            raise ScimError(400, "Each group member requires a SCIM User id", "invalidValue")
        try:
            requested.add(uuid.UUID(str(member["value"])))
        except ValueError as exc:
            raise ScimError(
                400, "Group member value must be a SCIM User id", "invalidValue"
            ) from exc
    requested_users = (
        set(db.scalars(select(User.id).where(User.tenant_id == tenant_id, User.id.in_(requested))))
        if requested
        else set()
    )
    if requested_users != requested:
        raise ScimError(400, "Group member must exist in the configured workspace", "invalidValue")
    current = set(
        db.scalars(
            select(EntraGroupMembership.user_id).where(
                EntraGroupMembership.tenant_id == tenant_id,
                EntraGroupMembership.group_id == group.id,
            )
        )
    )
    if selected_user_id is not None:
        if operation == "remove":
            requested = current - {selected_user_id}
        else:
            requested = current | {selected_user_id}
    elif operation == "replace":
        requested = requested
    elif operation == "add":
        requested = current | requested
    elif operation == "remove":
        requested = current - requested
    db.execute(
        delete(EntraGroupMembership).where(
            EntraGroupMembership.tenant_id == tenant_id,
            EntraGroupMembership.group_id == group.id,
        )
    )
    for user_id in requested:
        db.add(EntraGroupMembership(tenant_id=tenant_id, group_id=group.id, user_id=user_id))
    db.flush()
    for user_id in requested:
        user = db.get(User, user_id)
        if user is not None:
            _refresh_role(db, tenant_id, user)
    for user_id in current - requested:
        user = db.get(User, user_id)
        if user is not None:
            _refresh_role(db, tenant_id, user)


def _upsert_group(db: Session, tenant_id: uuid.UUID, body: dict[str, Any]) -> EntraGroup:
    external_id = _external_uuid(body.get("externalId"), "externalId")
    display_name = body.get("displayName")
    if not isinstance(display_name, str) or not display_name.strip() or len(display_name) > 160:
        raise ScimError(
            400, "displayName is required and must be at most 160 characters", "invalidValue"
        )
    group = db.scalar(
        select(EntraGroup).where(
            EntraGroup.tenant_id == tenant_id, EntraGroup.external_id == external_id
        )
    )
    if group is None:
        group = EntraGroup(
            tenant_id=tenant_id, external_id=external_id, display_name=display_name.strip()
        )
        db.add(group)
        db.flush()
    else:
        group.display_name = display_name.strip()
    if "members" in body:
        _set_members(db, tenant_id, group, body.get("members"), "replace")
    return group


@router.get("/Groups", dependencies=[Depends(require_scim)])
def list_groups(
    request: Request,
    filter: str | None = None,
    startIndex: int = 1,
    count: int = 100,
    db: Session = Depends(get_db),
) -> JSONResponse:
    tenant_id = _tenant_context(db)
    start, size = _page(startIndex, count)
    query = select(EntraGroup).where(EntraGroup.tenant_id == tenant_id)
    value = _filter_value(filter, ("displayName", "externalId", "id"))
    if value:
        field, expected = value
        column = {
            "displayname": EntraGroup.display_name,
            "externalid": EntraGroup.external_id,
            "id": EntraGroup.id,
        }[field]
        if field == "id":
            expected = _external_uuid(expected, "id")
        query = (
            query.where(func.lower(column) == expected.lower())
            if field != "id"
            else query.where(column == uuid.UUID(expected))
        )
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    groups = list(
        db.scalars(query.order_by(EntraGroup.display_name.asc()).offset(start - 1).limit(size))
    )
    return _list_payload(
        [_group_resource(db, request, tenant_id, group) for group in groups],
        total,
        start,
    )


@router.post("/Groups", status_code=201, dependencies=[Depends(require_scim)])
async def create_group(request: Request, db: Session = Depends(get_db)) -> JSONResponse:
    tenant_id = _tenant_context(db)
    group = _upsert_group(db, tenant_id, await _read_body(request))
    _audit(db, tenant_id, "scim.group_provisioned", group.id)
    db.commit()
    return JSONResponse(
        status_code=201,
        content=_group_resource(db, request, tenant_id, group),
        headers={"Location": f"{request.base_url}scim/v2/Groups/{group.id}"},
        media_type="application/scim+json",
    )


@router.get("/Groups/{resource_id}", dependencies=[Depends(require_scim)])
def get_group(resource_id: str, request: Request, db: Session = Depends(get_db)) -> JSONResponse:
    tenant_id = _tenant_context(db)
    group = _get_group(db, tenant_id, resource_id)
    return JSONResponse(
        _group_resource(db, request, tenant_id, group), media_type="application/scim+json"
    )


def _patch_group(
    db: Session, tenant_id: uuid.UUID, group: EntraGroup, body: dict[str, Any]
) -> None:
    operations = body.get("Operations")
    if not isinstance(operations, list) or len(operations) > 100:
        raise ScimError(400, "PatchOp requires a bounded Operations list", "invalidSyntax")
    for operation in operations:
        if not isinstance(operation, dict):
            raise ScimError(400, "Patch operation must be an object", "invalidSyntax")
        op_name = str(operation.get("op", "")).lower()
        path = str(operation.get("path", "")).lower()
        value = operation.get("value")
        values = value if isinstance(value, dict) else {}
        if path == "" and isinstance(value, dict):
            if "displayName" in values:
                name = values["displayName"]
                if (
                    op_name not in {"add", "replace"}
                    or not isinstance(name, str)
                    or not name.strip()
                    or len(name) > 160
                ):
                    raise ScimError(400, "displayName must be a non-empty string", "invalidValue")
                group.display_name = name.strip()
            if "members" in values:
                members = values["members"]
                if isinstance(members, dict):
                    members = [members]
                _set_members(db, tenant_id, group, members, op_name)
            if set(values) - {"displayName", "members"} or not values:
                raise ScimError(400, "Unsupported SCIM Group patch attribute", "noTarget")
            continue
        if path in {"displayname", ""} and (path == "displayname" or "displayName" in values):
            name = values.get("displayName", value) if path == "" else value
            if (
                op_name not in {"add", "replace"}
                or not isinstance(name, str)
                or not name.strip()
                or len(name) > 160
            ):
                raise ScimError(400, "displayName must be a non-empty string", "invalidValue")
            group.display_name = name.strip()
        elif path == "members" or path == "":
            members = values.get("members", value) if path == "" else value
            if members is None:
                members = []
            if isinstance(members, dict):
                members = [members]
            if op_name not in {"add", "remove", "replace"}:
                raise ScimError(400, "Unsupported group membership operation", "invalidValue")
            _set_members(db, tenant_id, group, members, op_name)
        else:
            member_filter = re.fullmatch(r'members\[value\s+eq\s+"([0-9a-f-]{36})"\]', path)
            if not member_filter:
                raise ScimError(400, "Unsupported SCIM Group patch path", "noTarget")
            member_id = uuid.UUID(member_filter.group(1))
            _set_members(db, tenant_id, group, [], op_name, selected_user_id=member_id)


@router.patch("/Groups/{resource_id}", dependencies=[Depends(require_scim)])
async def patch_group(
    resource_id: str, request: Request, db: Session = Depends(get_db)
) -> JSONResponse:
    tenant_id = _tenant_context(db)
    group = _get_group(db, tenant_id, resource_id)
    _patch_group(db, tenant_id, group, await _read_body(request))
    _audit(db, tenant_id, "scim.group_updated", group.id)
    db.commit()
    return JSONResponse(
        _group_resource(db, request, tenant_id, group), media_type="application/scim+json"
    )


@router.put("/Groups/{resource_id}", dependencies=[Depends(require_scim)])
async def replace_group(
    resource_id: str, request: Request, db: Session = Depends(get_db)
) -> JSONResponse:
    tenant_id = _tenant_context(db)
    group = _get_group(db, tenant_id, resource_id)
    body = await _read_body(request)
    external_id = _external_uuid(body.get("externalId"), "externalId")
    if group.external_id != external_id:
        raise ScimError(400, "externalId cannot be changed", "mutability")
    name = body.get("displayName")
    if not isinstance(name, str) or not name.strip() or len(name) > 160:
        raise ScimError(400, "displayName is required", "invalidValue")
    group.display_name = name.strip()
    _set_members(db, tenant_id, group, body.get("members", []), "replace")
    _audit(db, tenant_id, "scim.group_replaced", group.id)
    db.commit()
    return JSONResponse(
        _group_resource(db, request, tenant_id, group), media_type="application/scim+json"
    )


@router.delete("/Groups/{resource_id}", status_code=204, dependencies=[Depends(require_scim)])
def delete_group(resource_id: str, db: Session = Depends(get_db)) -> None:
    tenant_id = _tenant_context(db)
    group = _get_group(db, tenant_id, resource_id)
    user_ids = list(
        db.scalars(
            select(EntraGroupMembership.user_id).where(
                EntraGroupMembership.tenant_id == tenant_id,
                EntraGroupMembership.group_id == group.id,
            )
        )
    )
    db.delete(group)
    db.flush()
    for user_id in user_ids:
        user = db.get(User, user_id)
        if user is not None:
            _refresh_role(db, tenant_id, user)
    _audit(db, tenant_id, "scim.group_deleted", group.id)
    db.commit()
