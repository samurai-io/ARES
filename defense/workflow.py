from datetime import datetime, timezone
from pathlib import Path
import os
import logging
import psycopg
from agents import ROLES, SCHEDULES, analyze, route, start_time
from model import draft, retrieve
from store import add, audit, connect, evidence, seal
from records import parse_artifact


def invoke(db, actor, agent_id, tool, since=None, asset="", case=""):
    role = ROLES[agent_id]
    if tool not in role.tools:
        raise PermissionError("Tool outside assigned role")
    rows = evidence(db, role.kinds, since, asset, case)
    result = analyze(agent_id, tool, rows)
    audit(db, actor, "tool completed", {"agent":role.name, "tool":tool, "records":len(rows),
                                        "evidence":result["evidence"]})
    return result, rows


def run(db, actor, question, agent_id=None, use_model=False, asset="", case=""):
    roles = [agent_id] if agent_id else route(question)
    since = start_time(question)
    result = []
    pool = {}
    for key in roles:
        item, records = invoke(db, actor, key, ROLES[key].tools[0], since, asset, case)
        result.append(item)
        pool.update((r["id"],r) for r in records)
    report = dict(question=question, since=since.isoformat() if since else None, asset=asset, case=case,
                  reviews=result, created=datetime.now(timezone.utc).isoformat())
    if use_model:
        reviewer = ROLES[roles[0]].name if len(roles) == 1 else "Personal Assistant"
        report["model"] = draft(reviewer, question, retrieve(question, list(pool.values())))
    rid = db.execute("INSERT INTO reports(actor,payload) VALUES (%s,%s) RETURNING id", (actor,seal(report))).fetchone()["id"]
    audit(db, actor, "report created", {"report":rid, "agents":len(roles)})
    return dict(report,id=rid)


def tick():
    with connect() as db:
        job = db.execute("""SELECT name FROM schedules WHERE enabled AND due <= now() ORDER BY due
                          LIMIT 1 FOR UPDATE SKIP LOCKED""").fetchone()
        if not job:
            return False
        name = job["name"]
        role, interval = SCHEDULES[name]
        feeds = {"Log correlation": ("siem.eve","eve","telemetry"),
                 "Asset reconciliation": ("inventory.json","records","inventory"),
                 "Advisory synchronization": ("advisories.json","records","advisory")}
        if name in feeds:
            filename, fmt, kind = feeds[name]
            path = Path(os.getenv("DEFENSE_INBOX","/inbox")) / filename
            if path.is_file():
                try:
                    with path.open("rb") as stream:
                        data = stream.read(2_000_001)
                    if len(data) > 2_000_000:
                        raise ValueError("Feed too large")
                    rows = list(parse_artifact(data,fmt,filename))
                    if len(rows)>2000 or any(row.kind!=kind for row in rows):
                        raise ValueError("Unexpected records")
                    with db.transaction():
                        add(db,rows,"scheduler")
                except (OSError,ValueError,KeyError,AttributeError,TypeError,RecursionError):
                    audit(db,"scheduler","feed import failed",{"feed":filename})
            else:
                audit(db,"scheduler","feed missing",{"feed":filename})
        run(db, "scheduler", name, role)
        db.execute("UPDATE schedules SET last_run=now(), due=now()+%s::interval WHERE name=%s", (interval,name))
        return True


def worker(stop):
    while not stop.is_set():
        try:
            if tick():
                continue
        except (psycopg.Error, OSError):
            logging.exception("Scheduled review failed")
        stop.wait(10)
