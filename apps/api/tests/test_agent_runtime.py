import json
from pathlib import Path
from uuid import UUID

from test_api_workflow import bootstrap, csrf

from ares_api import routes, worker
from ares_api.agents import AGENTS
from ares_api.models import AgentTask, Evidence, Finding


def test_agents_require_a_real_worker_and_model_heartbeat(api_client, monkeypatch) -> None:
    client, _ = api_client
    bootstrap(client)
    monkeypatch.setattr(routes, "_agent_heartbeats", lambda: [])

    response = client.get("/api/v1/agents")

    assert response.status_code == 200
    payload = response.json()
    assert payload["runtime"]["status"] == "unavailable"
    assert len(payload["items"]) == 10
    assert all(item["status"] == "unavailable" for item in payload["items"])
    assert "heartbeat" in payload["items"][0]["reason"]


def test_queue_advisory_analysis_and_keep_finding_unverified(api_client, monkeypatch) -> None:
    client, sessions = api_client
    admin = bootstrap(client)
    engagement_response = client.post(
        "/api/v1/engagements",
        headers=csrf(client),
        json={"name": "Agent review"},
    )
    assert engagement_response.status_code == 201
    engagement_id = engagement_response.json()["id"]
    evidence_response = client.post(
        f"/api/v1/engagements/{engagement_id}/evidence",
        headers=csrf(client),
        json={
            "title": "Operator observation",
            "source": "operator",
            "content": "Observed response.",
        },
    )
    assert evidence_response.status_code == 201
    finding_response = client.post(
        f"/api/v1/engagements/{engagement_id}/findings",
        headers=csrf(client),
        json={
            "title": "Unexpected response",
            "description": "Review the response recorded in the evidence.",
            "severity": "medium",
            "evidence_id": evidence_response.json()["id"],
        },
    )
    assert finding_response.status_code == 201

    available = [{"id": AGENTS[0].id, "status": "available", "reason": "ready"}]
    monkeypatch.setattr(routes, "_agent_heartbeats", lambda: [])
    monkeypatch.setattr(
        routes, "_agent_status", lambda _heartbeats: (available, {"model": "test-model"})
    )
    dispatched: list[tuple[str, list[str], str]] = []
    monkeypatch.setattr(
        routes.celery_app,
        "send_task",
        lambda name, args, task_id: dispatched.append((name, args, task_id)),
    )

    queued = client.post(
        "/api/v1/agents/analyze",
        headers=csrf(client),
        json={"finding_id": finding_response.json()["id"], "agent_id": AGENTS[0].id},
    )

    assert queued.status_code == 202, queued.text
    task = queued.json()
    assert task["status"] == "queued"
    assert task["agent_id"] == AGENTS[0].id
    assert dispatched[0][0] == "ares.agent.analyze_finding"
    assert dispatched[0][2] == task["id"]
    assert client.get("/api/v1/agents/tasks").json()[0]["id"] == task["id"]
    with sessions() as db:
        stored_finding = db.get(Finding, UUID(finding_response.json()["id"]))
        stored_task = db.get(AgentTask, UUID(task["id"]))
        assert stored_finding is not None and stored_finding.status == "unverified"
        assert stored_task is not None and stored_task.status == "queued"
        assert stored_task.tenant_id == UUID(admin["tenant_id"])

    advisory_output = {
        "summary": "The stored observation is consistent with the reported finding.",
        "evidence_consistency": "supported",
        "confidence": "medium",
        "claims_to_verify": ["Have an independent reviewer confirm the behavior."],
        "limitations": ["The analysis used one text artifact."],
        "remediation_considerations": ["Review the related defensive configuration."],
    }
    monkeypatch.setattr(worker, "SessionLocal", sessions)
    monkeypatch.setattr(worker, "_call_ollama", lambda *_args: advisory_output)
    completed = worker.analyze_finding.apply(args=(task["id"], admin["tenant_id"])).get()
    assert completed["status"] == "completed"
    with sessions() as db:
        completed_task = db.get(AgentTask, UUID(task["id"]))
        stored_finding = db.get(Finding, UUID(finding_response.json()["id"]))
        assert completed_task is not None and completed_task.output == advisory_output
        assert completed_task.status == "completed"
        assert stored_finding is not None and stored_finding.status == "unverified"

    second_task = client.post(
        "/api/v1/agents/analyze",
        headers=csrf(client),
        json={"finding_id": finding_response.json()["id"], "agent_id": AGENTS[0].id},
    )
    assert second_task.status_code == 202, second_task.text
    with sessions() as db:
        stored_evidence = db.get(Evidence, UUID(evidence_response.json()["id"]))
        assert stored_evidence is not None
        artifact = Path(routes.settings.evidence_path) / stored_evidence.storage_key
    artifact.write_text("Modified after task enqueue", encoding="utf-8")
    tampered_result = worker.analyze_finding.apply(
        args=(second_task.json()["id"], admin["tenant_id"])
    ).get()
    assert tampered_result["status"] == "failed"
    with sessions() as db:
        stored_evidence = db.get(Evidence, UUID(evidence_response.json()["id"]))
        failed_task = db.get(AgentTask, UUID(second_task.json()["id"]))
        assert stored_evidence is not None and stored_evidence.integrity_status == "tampered"
        assert failed_task is not None and failed_task.status == "failed"


def test_queue_is_rejected_when_runtime_heartbeat_is_missing(api_client, monkeypatch) -> None:
    client, _ = api_client
    bootstrap(client)
    monkeypatch.setattr(routes, "_agent_heartbeats", lambda: [])
    response = client.post(
        "/api/v1/agents/analyze",
        headers=csrf(client),
        json={"finding_id": "00000000-0000-0000-0000-000000000001", "agent_id": AGENTS[0].id},
    )
    assert response.status_code == 503
    assert "heartbeat" in response.json()["detail"]


def test_ollama_gateway_validates_bounded_advisory_output(monkeypatch) -> None:
    output = {
        "summary": "The supplied evidence is consistent with the described observation.",
        "evidence_consistency": "supported",
        "confidence": "medium",
        "claims_to_verify": ["Confirm the expected behavior with an owner."],
        "limitations": ["Only one text artifact was provided."],
        "remediation_considerations": ["Review the related defensive configuration."],
    }
    captured: dict[str, object] = {}

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def raise_for_status(self) -> None:
            return None

        def iter_bytes(self):
            return iter([json.dumps({"message": {"content": json.dumps(output)}}).encode()])

    def fake_stream(_method: str, _url: str, **kwargs):
        captured.update(kwargs)
        return Response()

    monkeypatch.setattr(worker.httpx, "stream", fake_stream)

    result = worker._call_ollama(AGENTS[2].id, {"evidence": "untrusted text"})

    assert result == output
    system_prompt = captured["json"]["messages"][0]["content"]
    assert "no tools" in system_prompt
    assert "untrusted data" in system_prompt
    assert "Vulnerability Intelligence" in system_prompt


def test_worker_heartbeat_only_registers_roles_when_model_is_present(monkeypatch) -> None:
    stored: dict[str, object] = {}

    def fake_set(key, value, ex):
        stored[key] = {
            "payload": json.loads(value) if key.startswith(worker.HEARTBEAT_PREFIX) else value,
            "expiry": ex,
        }

    monkeypatch.setattr(worker, "_model_status", lambda: (False, "Model is not installed"))
    monkeypatch.setattr(worker.redis_client, "set", fake_set)

    worker._write_heartbeat()

    heartbeat = stored[f"{worker.HEARTBEAT_PREFIX}{worker._worker_id()}"]["payload"]
    assert heartbeat["role_ids"] == []
    assert heartbeat["model_ready"] is False
    monkeypatch.setattr(worker, "_model_status", lambda: (True, "ready"))
    worker._write_heartbeat()
    heartbeat = stored[f"{worker.HEARTBEAT_PREFIX}{worker._worker_id()}"]["payload"]
    assert len(heartbeat["role_ids"]) == 10
