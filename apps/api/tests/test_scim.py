from uuid import UUID, uuid4

from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from ares_api import scim
from ares_api.models import EntraGroup, User


def test_scim_lifecycle_and_group_role_mapping(
    api_client: tuple[TestClient, sessionmaker], monkeypatch
) -> None:
    client, sessions = api_client
    bootstrap = client.post(
        "/api/v1/auth/bootstrap",
        json={
            "tenant_name": "SCIM Workspace",
            "email": "owner@scim.test",
            "password": "Strong-Password-987!",
        },
    )
    assert bootstrap.status_code == 201
    workspace_id = UUID(bootstrap.json()["tenant_id"])
    group_external_id = str(uuid4())
    user_external_id = str(uuid4())
    token = "a" * 64
    monkeypatch.setattr(scim.settings, "scim_enabled", True)
    monkeypatch.setattr(scim.settings, "scim_tenant_id", workspace_id)
    monkeypatch.setattr(scim.settings, "scim_token", SecretStr(token))
    monkeypatch.setattr(scim.settings, "scim_group_role_map", {group_external_id: "analyst"})
    headers = {"Authorization": f"Bearer {token}"}

    unauthenticated = client.get("/scim/v2/Users")
    assert unauthenticated.status_code == 401
    assert unauthenticated.json()["schemas"][-1].endswith(":Error")

    created = client.post(
        "/scim/v2/Users",
        headers=headers,
        json={
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "externalId": user_external_id,
            "userName": "analyst@scim.test",
            "active": True,
        },
    )
    assert created.status_code == 201, created.text
    scim_user = created.json()
    assert scim_user["externalId"] == user_external_id
    assert scim_user["active"] is True

    group = client.post(
        "/scim/v2/Groups",
        headers=headers,
        json={
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
            "externalId": group_external_id,
            "displayName": "ARES Analysts",
            "members": [{"value": scim_user["id"], "type": "User"}],
        },
    )
    assert group.status_code == 201, group.text
    assert group.json()["members"][0]["value"] == scim_user["id"]

    with sessions() as db:
        user = db.scalar(select(User).where(User.id == UUID(scim_user["id"])))
        assert user is not None
        assert user.role == "analyst"
        assert user.provisioned_by_scim is True

    filtered = client.get(
        "/scim/v2/Users",
        params={"filter": f'externalId eq "{user_external_id}"'},
        headers=headers,
    )
    assert filtered.status_code == 200
    assert filtered.json()["totalResults"] == 1
    assert filtered.json()["Resources"][0]["id"] == scim_user["id"]

    remove_member = client.patch(
        f"/scim/v2/Groups/{group.json()['id']}",
        headers=headers,
        json={
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "replace", "path": "members", "value": []}],
        },
    )
    assert remove_member.status_code == 200, remove_member.text
    with sessions() as db:
        user = db.scalar(select(User).where(User.id == UUID(scim_user["id"])))
        assert user is not None
        assert user.role == "viewer"
        assert db.scalar(select(EntraGroup).where(EntraGroup.id == UUID(group.json()["id"])))

    deactivated = client.delete(f"/scim/v2/Users/{scim_user['id']}", headers=headers)
    assert deactivated.status_code == 204
    with sessions() as db:
        user = db.scalar(select(User).where(User.id == UUID(scim_user["id"])))
        assert user is not None
        assert user.is_active is False
