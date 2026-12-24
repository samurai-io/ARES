"""Private PostgreSQL state. Evidence and report bodies are encrypted before insertion."""
import hashlib
import json
import os
import secrets
from pathlib import Path

import psycopg
from psycopg.rows import dict_row
from cryptography.fernet import Fernet
from agents import ROLES, SCHEDULES

STATE = Path(os.environ.get("DEFENSE_STATE", "/private"))


def connect():
    return psycopg.connect(host=os.getenv("PGHOST", "db"), dbname=os.getenv("PGDATABASE", "defense"),
                           user=os.getenv("PGUSER", "defense"), password=(STATE/"db.password").read_text().strip(),
                           connect_timeout=5, row_factory=dict_row)


def seal(obj):
    return Fernet((STATE/"evidence.key").read_bytes()).encrypt(json.dumps(obj).encode())


def unseal(value):
    return json.loads(Fernet((STATE/"evidence.key").read_bytes()).decrypt(bytes(value)))


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def audit(db, actor, event, info):
    db.execute("INSERT INTO audit(actor,event,info) VALUES (%s,%s,%s)", (actor, event, seal(info)))


def initialize():
    with connect() as db:
        db.execute("""
        CREATE TABLE IF NOT EXISTS accounts(name text primary key, role text not null, token_hash text unique not null);
        CREATE TABLE IF NOT EXISTS evidence(id bigserial primary key, fingerprint text unique not null,
          kind text not null, observed timestamptz, payload bytea not null);
        CREATE INDEX IF NOT EXISTS evidence_scope ON evidence(kind,observed);
        CREATE TABLE IF NOT EXISTS reports(id bigserial primary key, created timestamptz default now(), actor text not null, payload bytea not null);
        CREATE TABLE IF NOT EXISTS audit(id bigserial primary key, ts timestamptz default now(), actor text not null, event text not null, info bytea not null);
        CREATE TABLE IF NOT EXISTS schedules(name text primary key, enabled boolean default true, due timestamptz not null, last_run timestamptz);
        CREATE TABLE IF NOT EXISTS tickets(id bigserial primary key, report_id bigint references reports not null,
          state text default 'draft', author text not null, reviewer text, payload bytea not null, closure bigint references evidence);
        """)
        for label, (_, interval) in SCHEDULES.items():
            db.execute("INSERT INTO schedules(name,due) VALUES (%s,now()+%s::interval) ON CONFLICT DO NOTHING", (label, interval))
        if not db.execute("SELECT 1 FROM accounts LIMIT 1").fetchone():
            issue(db, "admin", "admin")
            for agent_id in ROLES:
                issue(db, "agent-"+agent_id, "agent."+agent_id)


def issue(db, name, role):
    import re
    if not re.fullmatch("[A-Za-z0-9_-]{1,40}", name) or role not in {"admin","analyst","viewer","ingest", *("agent."+k for k in ROLES)}:
        raise ValueError("Invalid account name or role")
    token = secrets.token_urlsafe(36)
    db.execute("INSERT INTO accounts VALUES (%s,%s,%s) ON CONFLICT(name) DO UPDATE SET role=excluded.role, token_hash=excluded.token_hash",
               (name, role, digest(token)))
    path = STATE / (name + ".token")
    tmp = STATE / (name + "." + secrets.token_hex(8) + ".tmp")
    with os.fdopen(os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as handle:
        handle.write(token+"\n")
    tmp.replace(path)
    audit(db, "local administrator", "credential issued", {"account": name, "role": role})


def add(db, records, actor):
    db.execute("SELECT pg_advisory_xact_lock(721083)")
    size = db.execute("SELECT count(*) AS n FROM evidence").fetchone()["n"]
    inserted = 0
    for obj in records:
        row = obj.model_dump(mode="json")
        fp = digest(json.dumps(row, sort_keys=True))
        inserted += db.execute("""INSERT INTO evidence(fingerprint,kind,observed,payload) VALUES (%s,%s,%s,%s)
                               ON CONFLICT(fingerprint) DO NOTHING""", (fp, obj.kind, obj.observed, seal(row))).rowcount
    if size + inserted > 10000:
        raise ValueError("This private installation's 10,000-record limit would be exceeded")
    audit(db, actor, "evidence imported", {"added": inserted, "duplicates": len(records)-inserted})
    return {"added": inserted, "duplicates": len(records)-inserted}


def evidence(db, kinds, since=None, asset="", case=""):
    query = "SELECT id,payload FROM evidence WHERE kind=ANY(%s)"
    params = [list(kinds)]
    if since:
        query += " AND observed >= %s AND observed <= now()"
        params.append(since)
    rows = []
    for row in db.execute(query+" ORDER BY observed DESC NULLS LAST,id DESC", params):
        record = unseal(row["payload"])
        if (not asset or record["asset"].casefold() == asset.casefold()) and (not case or record["case"] == case):
            rows.append(dict(record,id=row["id"]))
    return rows


if __name__ == "__main__":
    import sys
    if len(sys.argv) == 4 and sys.argv[1] == "issue":
        with connect() as conn:
            issue(conn, sys.argv[2], sys.argv[3])
    else:
        raise SystemExit("Usage: python store.py issue NAME ROLE")
