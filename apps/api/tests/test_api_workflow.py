from datetime import UTC, datetime, timedelta
from uuid import UUID

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from ares_api import routes
from ares_api.models import Engagement, Evidence, Tenant, User
from ares_api.security import hash_password

PASSWORD = "Admin-Secret-987!"


def csrf(client: TestClient) -> dict[str, str]:
    token = client.cookies.get("ares_csrf")
    assert token
    return {"X-Ares-CSRF": token}


def bootstrap(client: TestClient) -> dict:
    response = client.post(
        "/api/v1/auth/bootstrap",
        json={"tenant_name": "Acme Security", "email": "admin@acme.test", "password": PASSWORD},
    )
    assert response.status_code == 201, response.text
    return response.json()


def make_second_admin(client: TestClient) -> None:
    response = client.post(
        "/api/v1/users",
        headers=csrf(client),
        json={
            "email": "reviewer@acme.test",
            "password": "Reviewer-Secret-987!",
            "role": "security_admin",
        },
    )
    assert response.status_code == 201, response.text


def test_email_otp_signup_read_only_access_and_admin_approval(
    api_client: tuple[TestClient, sessionmaker], monkeypatch
) -> None:
    client, _ = api_client
    bootstrap(client)
    sent_codes: list[tuple[str, str]] = []
    monkeypatch.setattr(routes.settings, "smtp_host", "smtp.example.test")
    monkeypatch.setattr(routes.settings, "smtp_from", "ares@example.test")
    monkeypatch.setattr(
        routes,
        "send_otp_email",
        lambda _email, code, purpose: sent_codes.append((purpose, code)),
    )
    start = client.post(
        "/api/v1/auth/register",
        json={"email": "new-user@example.test", "password": "New-User-Password-987!"},
    )
    assert start.status_code == 200, start.text
    assert sent_codes[-1][0] == "signup"
    verified = client.post(
        "/api/v1/auth/register/verify",
        json={"challenge_id": start.json()["challenge_id"], "code": sent_codes[-1][1]},
    )
    assert verified.status_code == 201, verified.text
    user = verified.json()
    assert user["role"] == "viewer"
    assert user["email_verified_at"] is not None
    assert user["approved_at"] is None
    assert client.get("/api/v1/summary").status_code == 403
    assert client.get("/api/v1/engagements").status_code == 403

    denied_write = client.post(
        "/api/v1/engagements",
        headers=csrf(client),
        json={"name": "Viewer write attempt", "client_name": "", "description": ""},
    )
    assert denied_write.status_code == 403

    challenge = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@acme.test", "password": PASSWORD},
    )
    assert challenge.status_code == 200, challenge.text
    assert challenge.json()["mfa_required"] is True
    assert sent_codes[-1][0] == "login"
    signed_in = client.post(
        "/api/v1/auth/login/verify",
        json={"challenge_id": challenge.json()["challenge_id"], "code": sent_codes[-1][1]},
    )
    assert signed_in.status_code == 200, signed_in.text
    assert signed_in.json()["role"] == "platform_admin"

    approved = client.patch(
        f"/api/v1/users/{user['id']}/role",
        headers=csrf(client),
        json={"role": "operator"},
    )
    assert approved.status_code == 200, approved.text
    assert approved.json()["role"] == "operator"
    assert approved.json()["approved_at"] is not None


def test_initial_admin_bootstrap_requires_email_mfa_when_smtp_is_enabled(
    api_client: tuple[TestClient, sessionmaker], monkeypatch
) -> None:
    client, _ = api_client
    sent_codes: list[str] = []
    monkeypatch.setattr(routes.settings, "smtp_host", "smtp.example.test")
    monkeypatch.setattr(routes.settings, "smtp_from", "ares@example.test")
    monkeypatch.setattr(
        routes, "send_otp_email", lambda _email, code, _purpose: sent_codes.append(code)
    )

    response = client.post(
        "/api/v1/auth/bootstrap",
        json={
            "tenant_name": "MFA Workspace",
            "email": "mfa-admin@example.test",
            "password": PASSWORD,
        },
    )
    assert response.status_code == 201, response.text
    assert response.json()["mfa_required"] is True
    assert client.cookies.get("ares_session") is None

    verified = client.post(
        "/api/v1/auth/login/verify",
        json={"challenge_id": response.json()["challenge_id"], "code": sent_codes[0]},
    )
    assert verified.status_code == 200, verified.text
    assert verified.json()["role"] == "platform_admin"


def test_public_signup_is_disabled_when_workspace_destination_is_ambiguous(
    api_client: tuple[TestClient, sessionmaker], monkeypatch
) -> None:
    client, sessions = api_client
    bootstrap(client)
    with sessions() as db:
        db.add(Tenant(name="Second workspace"))
        db.commit()
    monkeypatch.setattr(routes.settings, "smtp_host", "smtp.example.test")
    monkeypatch.setattr(routes.settings, "smtp_from", "ares@example.test")

    assert client.get("/api/v1/auth/options").json()["signup_enabled"] is False
    response = client.post(
        "/api/v1/auth/register",
        json={"email": "new-user@example.test", "password": "New-User-Password-987!"},
    )
    assert response.status_code == 409
    assert "workspace invitation flow" in response.json()["detail"]


def login(client: TestClient, email: str, password: str = PASSWORD) -> dict:
    response = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert response.status_code == 200, response.text
    return response.json()


def test_auth_scope_approval_evidence_and_human_review(
    api_client: tuple[TestClient, sessionmaker],
) -> None:
    client, _ = api_client
    assert client.get("/api/v1/auth/bootstrap-status").json() == {"required": True}
    operator = bootstrap(client)

    no_csrf = client.post("/api/v1/engagements", json={"name": "Annual review"})
    assert no_csrf.status_code == 403

    engagement_response = client.post(
        "/api/v1/engagements",
        headers=csrf(client),
        json={
            "name": "Annual review",
            "client_name": "Acme",
            "description": "Authorized application review",
        },
    )
    assert engagement_response.status_code == 201, engagement_response.text
    engagement_id = engagement_response.json()["id"]

    for effect, value in [("include", "example.com"), ("exclude", "admin.example.com")]:
        response = client.post(
            f"/api/v1/engagements/{engagement_id}/scope",
            headers=csrf(client),
            json={"entry_type": "domain", "value": value, "effect": effect},
        )
        assert response.status_code == 201, response.text

    expiry = (datetime.now(UTC) + timedelta(days=30)).isoformat()
    request_response = client.post(
        f"/api/v1/engagements/{engagement_id}/authorization-request",
        headers=csrf(client),
        json={"reference": "CONTRACT-1234", "expires_at": expiry},
    )
    assert request_response.status_code == 201, request_response.text
    approval_id = request_response.json()["id"]
    scope_during_review = client.post(
        f"/api/v1/engagements/{engagement_id}/scope",
        headers=csrf(client),
        json={"entry_type": "hostname", "value": "new.example.com", "effect": "include"},
    )
    assert scope_during_review.status_code == 409
    make_second_admin(client)

    reviewer = login(client, "reviewer@acme.test", "Reviewer-Secret-987!")
    assert reviewer["role"] == "security_admin"
    approved = client.post(
        f"/api/v1/approvals/{approval_id}/decision",
        headers=csrf(client),
        json={"decision": "approved", "note": "Authorization record reviewed"},
    )
    assert approved.status_code == 200, approved.text

    login(client, "admin@acme.test")
    in_scope = client.post(
        f"/api/v1/engagements/{engagement_id}/assets",
        headers=csrf(client),
        json={"name": "app.example.com", "asset_type": "hostname"},
    )
    assert in_scope.status_code == 201, in_scope.text
    out_of_scope = client.post(
        f"/api/v1/engagements/{engagement_id}/assets",
        headers=csrf(client),
        json={"name": "admin.example.com", "asset_type": "hostname"},
    )
    assert out_of_scope.status_code == 403

    evidence_response = client.post(
        f"/api/v1/engagements/{engagement_id}/evidence",
        headers=csrf(client),
        json={
            "title": "Operator observation",
            "source": "operator",
            "content": "Example evidence text; entered by an operator.",
            "asset_id": in_scope.json()["id"],
        },
    )
    assert evidence_response.status_code == 201, evidence_response.text
    evidence = evidence_response.json()
    assert evidence["integrity_status"] == "valid"

    finding_response = client.post(
        f"/api/v1/engagements/{engagement_id}/findings",
        headers=csrf(client),
        json={
            "title": "Example finding",
            "description": "A reviewer should inspect the linked evidence.",
            "severity": "medium",
            "evidence_id": evidence["id"],
        },
    )
    assert finding_response.status_code == 201, finding_response.text
    finding = finding_response.json()
    assert finding["status"] == "unverified"
    assert finding["created_by"] == operator["id"]

    reviewer = login(client, "reviewer@acme.test", "Reviewer-Secret-987!")
    content_response = client.get(f"/api/v1/evidence/{evidence['id']}/content")
    assert content_response.status_code == 200
    assert content_response.json()["integrity_status"] == "valid"
    assert "Example evidence text" in content_response.json()["content"]
    verified = client.post(
        f"/api/v1/findings/{finding['id']}/verify",
        headers=csrf(client),
        json={"decision": "approved", "note": "Evidence hash and asset association reviewed."},
    )
    assert verified.status_code == 200, verified.text
    assert verified.json()["status"] == "confirmed"
    assert verified.json()["created_by"] != reviewer["id"]

    scope_after_approval = client.post(
        f"/api/v1/engagements/{engagement_id}/scope",
        headers=csrf(client),
        json={"entry_type": "hostname", "value": "retired.example.com", "effect": "exclude"},
    )
    assert scope_after_approval.status_code == 201, scope_after_approval.text
    state = client.get(f"/api/v1/engagements/{engagement_id}").json()
    assert state["authorization_status"] == "not_authorized"
    locked = client.post(
        f"/api/v1/engagements/{engagement_id}/assets",
        headers=csrf(client),
        json={"name": "another.example.com", "asset_type": "hostname"},
    )
    assert locked.status_code == 403


def test_expired_written_authorization_cannot_be_approved(
    api_client: tuple[TestClient, sessionmaker],
) -> None:
    client, sessions = api_client
    bootstrap(client)
    engagement = client.post(
        "/api/v1/engagements",
        headers=csrf(client),
        json={"name": "Expiry review"},
    ).json()
    client.post(
        f"/api/v1/engagements/{engagement['id']}/scope",
        headers=csrf(client),
        json={"entry_type": "domain", "value": "example.org", "effect": "include"},
    ).raise_for_status()
    request = client.post(
        f"/api/v1/engagements/{engagement['id']}/authorization-request",
        headers=csrf(client),
        json={
            "reference": "SHORT-TERM-123",
            "expires_at": (datetime.now(UTC) + timedelta(days=1)).isoformat(),
        },
    )
    assert request.status_code == 201, request.text
    approval_id = UUID(request.json()["id"])
    make_second_admin(client)
    with sessions() as db:
        item = db.get(Engagement, UUID(engagement["id"]))
        assert item is not None
        item.authorization_expires_at = datetime.now(UTC) - timedelta(seconds=1)
        db.commit()

    login(client, "reviewer@acme.test", "Reviewer-Secret-987!")
    late_approval = client.post(
        f"/api/v1/approvals/{approval_id}/decision",
        headers=csrf(client),
        json={"decision": "approved"},
    )
    assert late_approval.status_code == 409
    close_request = client.post(
        f"/api/v1/approvals/{approval_id}/decision",
        headers=csrf(client),
        json={"decision": "rejected", "note": "Written authorization has expired."},
    )
    assert close_request.status_code == 200, close_request.text


def test_bootstrap_is_one_time_and_workspaces_are_isolated(
    api_client: tuple[TestClient, sessionmaker],
) -> None:
    client, sessions = api_client
    bootstrap(client)
    second_bootstrap = client.post(
        "/api/v1/auth/bootstrap",
        json={"tenant_name": "Intruder", "email": "other@example.test", "password": PASSWORD},
    )
    assert second_bootstrap.status_code == 409

    engagement = client.post(
        "/api/v1/engagements",
        headers=csrf(client),
        json={"name": "Private record", "client_name": "Acme"},
    )
    assert engagement.status_code == 201
    engagement_id = UUID(engagement.json()["id"])

    with sessions() as db:
        tenant = Tenant(name="Other workspace")
        db.add(tenant)
        db.flush()
        db.add(
            User(
                tenant_id=tenant.id,
                email="other@workspace.test",
                password_hash=hash_password("Other-Workspace-987!"),
                role="security_admin",
                approved_at=datetime.now(UTC),
            )
        )
        db.commit()

    login(client, "other@workspace.test", "Other-Workspace-987!")
    forbidden_record = client.get(f"/api/v1/engagements/{engagement_id}")
    assert forbidden_record.status_code == 404
    assert client.get("/api/v1/engagements").json() == []


def test_evidence_tampering_is_detected(
    api_client: tuple[TestClient, sessionmaker],
    tmp_path,
) -> None:
    client, sessions = api_client
    bootstrap(client)
    engagement = client.post(
        "/api/v1/engagements",
        headers=csrf(client),
        json={"name": "Evidence workflow"},
    ).json()
    record = client.post(
        f"/api/v1/engagements/{engagement['id']}/evidence",
        headers=csrf(client),
        json={"title": "Collected note", "source": "operator", "content": "Original value"},
    )
    assert record.status_code == 201, record.text
    evidence_id = UUID(record.json()["id"])
    artifact = next((tmp_path / "evidence").glob("*.txt"))
    artifact.write_text("Modified value", encoding="utf-8")

    tampered = client.get(f"/api/v1/evidence/{evidence_id}/content")
    assert tampered.status_code == 409
    assert tampered.json()["detail"] == "Evidence integrity check failed"
    with sessions() as db:
        stored = db.scalar(select(Evidence).where(Evidence.id == evidence_id))
        assert stored is not None
        assert stored.integrity_status == "tampered"
