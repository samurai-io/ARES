"""End-to-end acceptance check in a disposable database and credential directory."""
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen
import psycopg
from psycopg import sql

from agents import ROLES
from store import STATE, connect

HOST = "http://127.0.0.1:18979"


def request(path, token=None, body=None, expected=200, mime="application/json"):
    headers = {"Content-Type":mime}
    if token:
        headers["Authorization"] = "Bearer "+token
    data = body if isinstance(body,bytes) else json.dumps(body).encode() if body is not None else None
    try:
        with urlopen(Request(HOST+path,data=data,headers=headers),timeout=20) as res:
            status, result = res.status,res.read()
    except HTTPError as exc:
        status,result=exc.code,exc.read()
    assert status==expected, (path,status,expected,result[:150])
    return json.loads(result) if result else None


def verify(env, path):
    from cryptography.fernet import Fernet
    (path/"evidence.key").write_bytes(Fernet.generate_key())
    shutil.copyfile(STATE/"db.password",path/"db.password")
    service = subprocess.Popen([sys.executable,"-m","uvicorn","api:app","--host","127.0.0.1",
                                "--port","18979","--no-access-log"],env=env)
    try:
        for _ in range(120):
            if service.poll() is not None:
                raise RuntimeError("Acceptance server failed to start")
            try:
                request("/health")
                break
            except OSError:
                time.sleep(.5)
        admin=(path/"admin.token").read_text().strip()
        request("/api/state",expected=401)
        state=request("/api/state",admin)
        assert len(state["agents"])==12 and len(state["schedules"])==6
        for name,role in (("view","viewer"),("agent","agent.defender")):
            subprocess.run([sys.executable,"store.py","issue",name,role],env=env,check=True)
        viewer=(path/"view.token").read_text().strip()
        agent=(path/"agent.token").read_text().strip()
        request("/api/run",viewer,{"question":"full review"},403)
        request("/api/state",agent,expected=403)
        data=Path("static/example.json").read_bytes()
        assert request("/api/import",admin,data)["added"]==4
        assert request("/api/import",admin,data)["duplicates"]==4
        request("/api/import",admin,[{"kind":"unknown"}],422)
        request("/api/evidence", expected=401)
        request("/api/evidence", agent, expected=403)
        first = request("/api/evidence?kind=telemetry&limit=1", viewer)
        assert [r["kind"] for r in first["items"]] == ["telemetry"]
        second = request(f"/api/evidence?kind=telemetry&limit=1&before={first['next_before']}", viewer)
        assert second["items"][0]["id"] < first["items"][0]["id"] and second["next_before"] is None
        full=request("/api/run",admin,{"question":"Full review"})
        assert len(full["reviews"])==12
        patch=next(x for x in full["reviews"] if x["agent"]=="Patch Analyst")
        assert "listed affected version" in patch["observations"][0]
        assert request("/api/run",admin,{"question":"Last 24 hours of logs","asset":"absent"})["reviews"][0]["records"]==0
        tools=request("/mcp",agent,{"jsonrpc":"2.0","method":"tools/list","id":1})["result"]["tools"]
        assert {x["name"] for x in tools}==set(ROLES["defender"].tools)
        def call(tool):
            return request("/mcp",agent,{"jsonrpc":"2.0","method":"tools/call","id":2,"params":{"name":tool}})
        assert "error" in call("lookup_advisory")
        result=json.loads(call("correlate_alerts")["result"]["content"][0]["text"])
        assert result["records"]==2 and len(result["observations"])==1
        assert request("/api/graph/"+str(result["evidence"][0]),viewer)["total"]>=1
        tid=request(f"/api/reports/{full['id']}/tickets",admin,{})["id"]
        request(f"/api/tickets/{tid}/close?evidence_id=1",admin,{},409)
        request(f"/api/tickets/{tid}/approve",viewer,{},403)
        request(f"/api/tickets/{tid}/approve",admin,{})
        request(f"/api/tickets/{tid}/close?evidence_id=1",admin,{})
        assert request("/api/state",viewer)["tickets"][0]["state"]=="closed"
        assert any(x["event"]=="tool completed" for x in request("/api/beacon",viewer))
        for fmt, raw in [
            ("nmap",b'<nmaprun><host><address addr="demo"/></host></nmaprun>'),
            ("burp",b'<issues><issue><name>Saved finding</name><host>demo</host></issue></issues>'),
            ("eve",b'{"event_type":"alert","timestamp":"2025-01-01T01:00:00Z","alert":{"signature":"Fixture"}}'),
            ("sarif",b'{"version":"2.1.0","runs":[{"results":[{"ruleId":"demo"}]}]}'),
            ("cyclonedx",b'{"bomFormat":"CycloneDX","components":[{"name":"demo-lib","version":"2"}]}'),
        ]:
            assert request("/api/import?fmt="+fmt,admin,raw)["added"]==1
        (path/"advisories.json").write_text('[{"kind":"advisory","title":"New bulletin"}]')
        with psycopg.connect(host=env.get("PGHOST","db"),dbname=env["PGDATABASE"],user="defense",
                             password=(path/"db.password").read_text().strip()) as db:
            db.execute("UPDATE schedules SET due=now() WHERE name='Advisory synchronization'")
        for _ in range(30):
            if any(x["actor"]=="scheduler" for x in request("/api/state",admin)["reports"]):
                break
            time.sleep(1)
        state=request("/api/state",admin)
        assert any(x["actor"]=="scheduler" for x in state["reports"])
        assert next(x["n"] for x in state["counts"] if x["kind"]=="advisory")==2
        print("PASS • authentication, twelve roles, six imports, deduplication, MCP scope, graph, reports, approval, audit and scheduled synchronization",flush=True)
    finally:
        service.terminate()
        service.wait(timeout=30)


if __name__=="__main__":
    name="acceptance_"+secrets.token_hex(6)
    with connect() as db:
        db.autocommit=True
        db.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
        try:
            with tempfile.TemporaryDirectory() as temp:
                verify(dict(os.environ,PGDATABASE=name,DEFENSE_STATE=temp,DEFENSE_INBOX=temp),Path(temp))
        finally:
            db.execute(sql.SQL("DROP DATABASE {}").format(sql.Identifier(name)))
