import json
import threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from runpy import run_path
from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from ares_api import routes
from ares_api.models import SecurityCase, User
from ares_api.security import hash_password

INGEST_KEY = "wazuh-ingest-key-for-tests-0123456789"
PASSWORD = "Wazuh-Test-Admin-987!"


def csrf(client: TestClient) -> dict[str, str]:
    token = client.cookies.get("ares_csrf")
    assert token
    return {"X-Ares-CSRF": token}


def configure_wazuh(
    monkeypatch: pytest.MonkeyPatch,
    sessions: sessionmaker,
    tenant_id: UUID,
) -> UUID:
    actor = User(
        tenant_id=tenant_id,
        email="wazuh-integration@example.test",
        password_hash=hash_password("Inactive-Wazuh-Service-987!"),
        role="security_admin",
        is_active=False,
    )
    with sessions() as db:
        db.add(actor)
        db.commit()
        actor_id = actor.id
    monkeypatch.setattr(routes.settings, "wazuh_ingest_key", SecretStr(INGEST_KEY))
    monkeypatch.setattr(routes.settings, "wazuh_tenant_id", tenant_id)
    monkeypatch.setattr(routes.settings, "wazuh_sync_user_id", actor_id)
    return actor_id


def sample_alert() -> dict:
    return {
        "alert_id": "1734000000.123456",
        "observed_at": "2026-12-12T10:00:00+00:00",
        "rule_id": "5710",
        "rule_level": 12,
        "description": "SSH authentication failure",
        "host_name": "linux-web-01",
        "agent_id": "004",
        "manager_name": "wazuh-manager-01",
        "location": "journald",
        "groups": ["authentication_failed", "syslog"],
    }


def test_wazuh_alert_ingestion_creates_deduplicated_review_case(
    api_client: tuple[TestClient, sessionmaker],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, sessions = api_client
    admin = client.post(
        "/api/v1/auth/bootstrap",
        json={
            "tenant_name": "Wazuh workspace",
            "email": "admin@example.test",
            "password": PASSWORD,
        },
    )
    assert admin.status_code == 201, admin.text
    actor_id = configure_wazuh(monkeypatch, sessions, UUID(admin.json()["tenant_id"]))

    payload = sample_alert()
    payload["full_log"] = "This raw field must never be copied into an ARES case."
    response = client.post(
        "/api/v1/ingest/wazuh",
        headers={"Authorization": f"Bearer {INGEST_KEY}"},
        json=payload,
    )
    assert response.status_code == 202, response.text
    assert response.json() == {"received": 1, "created": 1, "duplicates": 0}

    with sessions() as db:
        case = db.scalar(select(SecurityCase).where(SecurityCase.external_provider == "wazuh"))
        assert case is not None
        assert case.created_by == actor_id
        assert case.external_id
        assert case.severity == "high"
        assert "ARES has not independently validated" in case.description
        assert "raw field must never" not in case.description
        case.status = "investigating"
        db.commit()

    duplicate = client.post(
        "/api/v1/ingest/wazuh",
        headers={"Authorization": f"Bearer {INGEST_KEY}"},
        json=payload,
    )
    assert duplicate.status_code == 202, duplicate.text
    assert duplicate.json() == {"received": 1, "created": 0, "duplicates": 1}
    status = client.get("/api/v1/integrations/wazuh/status")
    assert status.status_code == 200
    assert status.json()["configured"] is True
    assert status.json()["imported_alerts"] == 1
    with sessions() as db:
        case = db.scalar(select(SecurityCase).where(SecurityCase.external_provider == "wazuh"))
        assert case is not None
        assert case.status == "investigating"


def test_wazuh_ingestion_rejects_bad_credentials_and_unconfigured_service(
    api_client: tuple[TestClient, sessionmaker],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, sessions = api_client
    admin = client.post(
        "/api/v1/auth/bootstrap",
        json={
            "tenant_name": "Wazuh workspace",
            "email": "admin@example.test",
            "password": PASSWORD,
        },
    )
    assert admin.status_code == 201, admin.text
    configure_wazuh(monkeypatch, sessions, UUID(admin.json()["tenant_id"]))

    invalid = client.post(
        "/api/v1/ingest/wazuh",
        headers={"Authorization": "Bearer wrong"},
        json=sample_alert(),
    )
    assert invalid.status_code == 401

    monkeypatch.setattr(routes.settings, "wazuh_sync_user_id", UUID(int=0))
    missing_actor = client.post(
        "/api/v1/ingest/wazuh",
        headers={"Authorization": f"Bearer {INGEST_KEY}"},
        json=sample_alert(),
    )
    assert missing_actor.status_code == 503


def test_wazuh_ingestion_requires_timezone_and_exposes_status_only_to_its_tenant(
    api_client: tuple[TestClient, sessionmaker],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, sessions = api_client
    admin = client.post(
        "/api/v1/auth/bootstrap",
        json={
            "tenant_name": "Wazuh workspace",
            "email": "admin@example.test",
            "password": PASSWORD,
        },
    )
    assert admin.status_code == 201, admin.text
    configure_wazuh(monkeypatch, sessions, UUID(admin.json()["tenant_id"]))

    payload = sample_alert()
    payload["observed_at"] = "2026-12-12T10:00:00"
    response = client.post(
        "/api/v1/ingest/wazuh",
        headers={"Authorization": f"Bearer {INGEST_KEY}"},
        json=payload,
    )
    assert response.status_code == 422


def test_wazuh_forwarder_normalizes_alerts_without_forwarding_raw_logs() -> None:
    script = Path(__file__).parents[3] / "scripts" / "custom-ares-wazuh"
    namespace = run_path(str(script))
    normalize_alert = namespace["normalize_alert"]
    alert = {
        "id": "1734000000.123456",
        "timestamp": "2026-12-12T10:00:00.000+0000",
        "manager": {"name": "manager-01"},
        "agent": {"id": "004", "name": "linux-web-01"},
        "rule": {
            "id": "5710",
            "level": 12,
            "description": "SSH authentication failure",
            "groups": ["authentication_failed"],
        },
        "location": "journald",
        "full_log": "private raw log content",
    }

    normalized = normalize_alert(alert)
    assert normalized["alert_id"] == alert["id"]
    assert normalized["rule_level"] == 12
    assert normalized["host_name"] == "linux-web-01"
    assert "full_log" not in normalized
    assert datetime.fromisoformat(normalized["observed_at"]).tzinfo is not None


def test_wazuh_forwarder_rejects_naive_time_and_remote_http() -> None:
    script = Path(__file__).parents[3] / "scripts" / "custom-ares-wazuh"
    namespace = run_path(str(script))
    normalize_alert = namespace["normalize_alert"]
    validate_hook_url = namespace["validate_hook_url"]
    alert = {
        "id": "alert-1",
        "timestamp": "2026-12-12T10:00:00",
        "manager": {"name": "manager-01"},
        "agent": {"id": "004", "name": "linux-web-01"},
        "rule": {"id": "5710", "level": 12, "description": "SSH authentication failure"},
    }

    with pytest.raises(ValueError, match="timezone"):
        normalize_alert(alert)
    with pytest.raises(ValueError, match="HTTPS"):
        validate_hook_url("http://ares.example.test/api/v1/ingest/wazuh")


def test_wazuh_forwarder_posts_only_normalized_alert_metadata(tmp_path: Path) -> None:
    script = Path(__file__).parents[3] / "scripts" / "custom-ares-wazuh"
    namespace = run_path(str(script))
    received: dict[str, object] = {}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            received["path"] = self.path
            received["authorization"] = self.headers.get("Authorization")
            length = int(self.headers["Content-Length"])
            received["payload"] = json.loads(self.rfile.read(length))
            response = json.dumps({"received": 1, "created": 1, "duplicates": 0}).encode()
            self.send_response(202)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)

    alert_file = tmp_path / "alert.json"
    alert_file.write_text(
        json.dumps(
            {
                "id": "1734000000.123456",
                "timestamp": "2026-12-12T10:00:00+0000",
                "manager": {"name": "manager-01"},
                "agent": {"id": "004", "name": "linux-web-01"},
                "rule": {
                    "id": "5710",
                    "level": 12,
                    "description": "SSH authentication failure",
                    "groups": ["authentication_failed"],
                },
                "full_log": "private raw log content",
            }
        ),
        encoding="utf-8",
    )
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    hook_url = f"http://127.0.0.1:{server.server_port}/api/v1/ingest/wazuh"
    try:
        result = namespace["main"](
            ["custom-ares-wazuh", str(alert_file), "test-ingest-key", hook_url]
        )
    finally:
        server.shutdown()
        thread.join(timeout=2)
        server.server_close()

    assert result == 0
    assert received["path"] == "/api/v1/ingest/wazuh"
    assert received["authorization"] == "Bearer test-ingest-key"
    payload = received["payload"]
    assert isinstance(payload, dict)
    assert payload["host_name"] == "linux-web-01"
    assert "full_log" not in payload
