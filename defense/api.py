import json
import threading
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from starlette.concurrency import run_in_threadpool
from agents import ALL, ROLES, SCHEDULES
from model import MODEL
from records import Kind, parse_artifact
from store import add, audit, connect, digest, evidence, initialize, seal, unseal
from workflow import invoke, run, worker

HERE = Path(__file__).resolve().parent
HUMAN = ("viewer","analyst","admin")
WRITE = ("analyst","admin")


@asynccontextmanager
async def life(app):
    initialize()
    stopped = threading.Event()
    thread = threading.Thread(target=worker, args=(stopped,), daemon=True)
    thread.start()
    try:
        yield
    finally:
        stopped.set()
        thread.join(timeout=10)


app = FastAPI(title="ARES Defense", lifespan=life, docs_url=None, redoc_url=None, openapi_url=None)


@app.middleware("http")
async def private_transport(request: Request, call_next):
    host = request.headers.get("host","")
    if host.split(":")[0] not in ("localhost","127.0.0.1","testserver"):
        return PlainTextResponse("Invalid host",400)
    if request.headers.get("origin") not in (None, "http://"+host, "https://"+host):
        return PlainTextResponse("Invalid origin",403)
    if request.method == "POST":
        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > 2_000_000:
                return PlainTextResponse("Import limit is 2 MB",413)
            body.extend(chunk)
        request._body = bytes(body)
    reply = await call_next(request)
    reply.headers["Cache-Control"] = "no-store"
    reply.headers["X-Content-Type-Options"] = "nosniff"
    reply.headers["Referrer-Policy"] = "no-referrer"
    reply.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'"
    return reply


def identity(authorization: str = Header(default="")):
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() == "bearer" and 20 <= len(token) <= 128:
        with connect() as db:
            account = db.execute("SELECT name,role FROM accounts WHERE token_hash=%s", (digest(token),)).fetchone()
            if account:
                return account
    raise HTTPException(401, "A valid access token is required",headers={"WWW-Authenticate":"Bearer"})


def permit(*roles):
    def check(user=Depends(identity)):
        if user["role"] not in roles:
            raise HTTPException(403, "Permission denied")
        return user
    return check


@app.get("/")
def index():
    return FileResponse(HERE/"static/index.html")


app.mount("/static", StaticFiles(directory=HERE/"static"), name="static")


@app.get("/health")
def health():
    with connect() as db:
        db.execute("SELECT 1")
    return {"status":"ready"}


@app.get("/api/session")
def session(user=Depends(permit(*HUMAN))):
    return {"user": user, "model": MODEL}


@app.get("/api/state")
def state(user=Depends(permit(*HUMAN))):
    with connect() as db:
        counts = db.execute("SELECT kind,count(*) AS n FROM evidence GROUP BY kind ORDER BY kind").fetchall()
        reports = db.execute("SELECT id,created,actor FROM reports ORDER BY id DESC LIMIT 100").fetchall()
        schedule = db.execute("SELECT * FROM schedules ORDER BY due").fetchall()
        tickets = db.execute("SELECT * FROM tickets ORDER BY id DESC LIMIT 100").fetchall()
        for ticket in tickets:
            ticket["draft"] = unseal(ticket.pop("payload"))
        return dict(user=user, counts=counts,reports=reports,tickets=tickets,
                    agents=[dict(id=k,name=v.name,group=v.group,tools=v.tools) for k,v in ROLES.items()],
                    schedules=[dict(r,interval=SCHEDULES[r["name"]][1]) for r in schedule],model=MODEL)


@app.get("/api/beacon")
def beacon(after:int=Query(0,ge=0), user=Depends(permit(*HUMAN))):
    with connect() as db:
        rows = db.execute("SELECT * FROM audit WHERE id>%s ORDER BY id DESC LIMIT 100",(after,)).fetchall()
        return [dict(r,info=unseal(r["info"])) for r in rows]


@app.get("/api/evidence")
def list_evidence(kind: Kind | None = None, before: int | None = Query(None, ge=1),
                  limit: int = Query(25, ge=1, le=100), user=Depends(permit(*HUMAN))):
    with connect() as db:
        rows = db.execute("""
            SELECT id, kind, observed, payload FROM evidence
            WHERE (%s::text IS NULL OR kind = %s)
              AND (%s::bigint IS NULL OR id < %s)
            ORDER BY id DESC LIMIT %s
        """, (kind, kind, before, before, limit + 1)).fetchall()
    items = []
    for row in rows[:limit]:
        record = unseal(row["payload"])
        items.append(dict(id=row["id"], kind=row["kind"], observed=row["observed"],
                          title=record["title"], asset=record.get("asset", ""),
                          severity=record.get("severity", "unknown"), source=record["source"]))
    return {"items": items, "next_before": items[-1]["id"] if len(rows) > limit else None}


@app.get("/api/evidence/{eid}")
def get_record(eid:int,user=Depends(permit(*HUMAN))):
    with connect() as db:
        row = db.execute("SELECT payload FROM evidence WHERE id=%s",(eid,)).fetchone()
        if row:
            return dict(unseal(row["payload"]), id=eid)
        raise HTTPException(404,"Unknown evidence")


@app.get("/api/graph/{eid}")
def related(eid:int,user=Depends(permit(*HUMAN))):
    with connect() as db:
        root = db.execute("SELECT payload FROM evidence WHERE id=%s",(eid,)).fetchone()
        if not root:
            raise HTTPException(404,"Unknown evidence")
        record = unseal(root["payload"])
        links = []
        for item in evidence(db,ALL):
            if item["id"] != eid:
                for key in ("case","asset","product"):
                    if record[key] and record[key].casefold() == item[key].casefold():
                        links.append({"id":item["id"],"relation":key,"value":record[key]})
        return {"evidence":eid,"links":links[:100],"total":len(links)}


@app.post("/api/import")
async def ingest(request: Request, fmt:Literal["records","burp","nmap","cyclonedx","sarif","eve"]="records",
                 source:str=Query("Operator import",min_length=1,max_length=160),user=Depends(permit("admin","ingest","analyst"))):
    body = await request.body()
    def save():
        try:
            rows = list(parse_artifact(body,fmt,source))
            if not 1 <= len(rows) <= 2000:
                raise ValueError("Invalid row count")
            with connect() as db:
                return add(db,rows,user["name"])
        except (ValueError, KeyError, AttributeError, TypeError, RecursionError):
            raise HTTPException(422,"Invalid export, record fields, or record count") from None
    return await run_in_threadpool(save)


class Task(BaseModel):
    model_config = ConfigDict(extra="forbid",str_strip_whitespace=True)
    question:str = Field(min_length=1,max_length=500)
    agent:str | None = None
    use_model:bool=False
    asset:str=Field(default="",max_length=200)
    case:str=Field(default="",max_length=120)


@app.post("/api/run")
def command(task:Task,user=Depends(permit(*WRITE))):
    if task.agent is not None and task.agent not in ROLES:
        raise HTTPException(422,"Unknown role")
    with connect() as db:
        return run(db,user["name"],task.question,task.agent,task.use_model,task.asset,task.case)


@app.get("/api/reports/{rid}")
def report(rid:int,user=Depends(permit(*HUMAN))):
    with connect() as db:
        row = db.execute("SELECT payload FROM reports WHERE id=%s",(rid,)).fetchone()
        if row:
            return dict(unseal(row["payload"]),id=rid)
        raise HTTPException(404,"Unknown report")


@app.post("/api/schedules/{name}")
def schedule(name:str,enabled:bool,user=Depends(permit("admin"))):
    if name not in SCHEDULES:
        raise HTTPException(404,"Unknown schedule")
    with connect() as db:
        db.execute("UPDATE schedules SET enabled=%s,due=now()+%s::interval WHERE name=%s",(enabled,SCHEDULES[name][1],name))
        audit(db,user["name"],"schedule changed",dict(name=name,enabled=enabled))
    return {"enabled":enabled}


@app.post("/api/reports/{rid}/tickets")
def draft_ticket(rid:int,user=Depends(permit(*WRITE))):
    with connect() as db:
        row = db.execute("SELECT payload FROM reports WHERE id=%s",(rid,)).fetchone()
        if not row:
            raise HTTPException(404,"Unknown report")
        reviews = unseal(row["payload"])["reviews"]
        steps = [dict(action=r["next_step"],evidence=r["evidence"]) for r in reviews if r["evidence"]]
        if not steps:
            raise HTTPException(409,"The report needs evidence to draft a ticket")
        tid = db.execute("INSERT INTO tickets(report_id,author,payload) VALUES (%s,%s,%s) RETURNING id",
                         (rid,user["name"],seal(steps))).fetchone()["id"]
        audit(db,user["name"],"ticket drafted",dict(ticket=tid,report=rid))
        return {"id":tid,"state":"draft"}


@app.post("/api/tickets/{tid}/{action}")
def ticket_action(tid:int,action:Literal["approve","close"],evidence_id:int|None=None,user=Depends(permit("admin"))):
    with connect() as db:
        row = db.execute("SELECT * FROM tickets WHERE id=%s FOR UPDATE",(tid,)).fetchone()
        if not row:
            raise HTTPException(404,"Unknown ticket")
        if action=="approve":
            if row["state"]!="draft":
                raise HTTPException(409,"Expected a draft ticket")
            db.execute("UPDATE tickets SET state='approved',reviewer=%s WHERE id=%s",(user["name"],tid))
        else:
            if row["state"]!="approved" or not db.execute("SELECT 1 FROM evidence WHERE id=%s",(evidence_id,)).fetchone():
                raise HTTPException(409,"Closure requires approval and a valid evidence ID")
            db.execute("UPDATE tickets SET state='closed',closure=%s WHERE id=%s",(evidence_id,tid))
        audit(db,user["name"],"ticket "+action,dict(ticket=tid,evidence=evidence_id))
        return {"id":tid,"state":"approved" if action=="approve" else "closed"}


class ToolArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    asset:str=Field(default="",max_length=200)
    case:str=Field(default="",max_length=120)


@app.post("/mcp")
def gateway(message:dict,user=Depends(identity)):
    if not user["role"].startswith("agent."):
        raise HTTPException(403,"An agent-scoped credential is required")
    agent_id = user["role"][6:]
    role = ROLES[agent_id]
    rid,method,params = message.get("id"),message.get("method"),message.get("params",{})
    def error(code, text):
        return {"jsonrpc":"2.0","id":rid,"error":{"code":code,"message":text}}
    if message.get("jsonrpc")!="2.0" or not isinstance(method,str) or not isinstance(params,dict):
        return error(-32600,"Invalid request")
    if "id" not in message:
        return Response(status_code=202)
    if method=="initialize":
        version = params.get("protocolVersion")
        versions = ("2025-11-25","2025-06-18","2025-03-26")
        result = {"protocolVersion":version if version in versions else versions[0],"capabilities":{"tools":{}},
                  "serverInfo":{"name":"ARES Defense","version":"1"}}
    elif method=="tools/list":
        result = {"tools":[{"name":name,"description":role.name+" review of supplied records",
                            "inputSchema":ToolArgs.model_json_schema()} for name in role.tools]}
    elif method=="tools/call":
        if params.get("name") not in role.tools:
            return error(-32602,"Tool outside assigned role")
        try:
            args = ToolArgs.model_validate(params.get("arguments",{}))
        except ValidationError:
            return error(-32602,"Invalid tool arguments")
        with connect() as db:
            review,_ = invoke(db,user["name"],agent_id,params["name"],asset=args.asset,case=args.case)
        result = {"content":[{"type":"text","text":json.dumps(review)}],"isError":False}
    elif method=="ping":
        result = {}
    else:
        return error(-32601,"Method unavailable")
    return {"jsonrpc":"2.0","id":rid,"result":result}


@app.get("/metrics",response_class=PlainTextResponse)
def metrics(user=Depends(permit("admin"))):
    with connect() as db:
        counts = {name: db.execute("SELECT count(*) AS n FROM "+name).fetchone()["n"] for name in
                  ("evidence","reports","tickets")}
    return "".join(f"ares_defense_{name} {n}\n" for name,n in counts.items())
