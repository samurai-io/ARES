"""Bounded ingestion of curated JSON metadata emitted by passive Zeek."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import logging
import math
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import delete, select, text
from sqlalchemy.orm import Session

from ares_api.cache import redis_client
from ares_api.database import SessionLocal
from ares_api.models import ZeekObservation
from ares_api.settings import get_settings

logger = logging.getLogger(__name__)
MAX_READ_BYTES = 8 * 1024 * 1024
MAX_LINE_BYTES = 128 * 1024
MAX_EVENTS_PER_POLL = 2_000
OFFSET_KEY = "ares:zeek:offsets"
STATE_KEY = "ares:zeek:ingestion"
SUPPORTED_LOGS = {"conn", "dns", "ssl", "notice"}
settings = get_settings()


def _short(value: Any, limit: int, fallback: str = "") -> str:
    if not isinstance(value, str):
        return fallback
    safe = "".join(char if char.isprintable() else " " for char in value)
    result = " ".join(safe.split())[:limit]
    return result or fallback


def _ip(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def _port(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    try:
        number = int(value)
    except (TypeError, ValueError):
        return None
    return number if 0 <= number <= 65535 else None


def _number(value: Any, maximum: int | float) -> int | float | None:
    if isinstance(value, bool):
        return None
    try:
        result = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(result) or result < 0:
        return None
    result = min(result, maximum)
    return int(result) if result.is_integer() else result


def _timestamp(value: Any) -> datetime:
    try:
        parsed = datetime.fromtimestamp(float(value), tz=UTC)
    except (TypeError, ValueError, OverflowError, OSError):
        if isinstance(value, str):
            try:
                parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=UTC)
                return parsed.astimezone(UTC)
            except ValueError:
                pass
        return datetime.now(UTC)
    return parsed


def parse_zeek_event(path: Path, raw_line: bytes) -> dict[str, Any] | None:
    if len(raw_line) > MAX_LINE_BYTES:
        return None
    try:
        raw = json.loads(raw_line)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None
    if not isinstance(raw, dict):
        return None
    event_type = next((name for name in SUPPORTED_LOGS if path.name.startswith(f"{name}.")), None)
    if event_type is None:
        event_type = next(
            (name for name in SUPPORTED_LOGS if path.name.startswith(f"{name}-")), None
        )
    if event_type is None:
        return None

    source_ip = _ip(raw.get("id.orig_h") or raw.get("src") or raw.get("src_ip"))
    destination_ip = _ip(raw.get("id.resp_h") or raw.get("dst") or raw.get("dst_ip"))
    source_port = _port(raw.get("id.orig_p") or raw.get("p") or raw.get("src_p"))
    destination_port = _port(raw.get("id.resp_p") or raw.get("resp_p") or raw.get("dst_p"))
    protocol = _short(raw.get("proto") or raw.get("ip_proto_name"), 20, "unknown").lower()
    service = _short(raw.get("service"), 32, event_type)
    details: dict[str, str | int | float] = {}
    uid = _short(raw.get("uid"), 40) or None

    if event_type == "conn":
        for source, target, maximum in (
            ("duration", "duration_seconds", 604_800),
            ("orig_bytes", "originator_bytes", 2**63 - 1),
            ("resp_bytes", "responder_bytes", 2**63 - 1),
            ("orig_pkts", "originator_packets", 2**31 - 1),
            ("resp_pkts", "responder_packets", 2**31 - 1),
        ):
            number = _number(raw.get(source), maximum)
            if number is not None:
                details[target] = number
        summary = (
            f"Connection {service}/{protocol} {source_ip or '?'}:{source_port or 0} → "
            f"{destination_ip or '?'}:{destination_port or 0}"
        )
    elif event_type == "dns":
        query = _short(raw.get("query"), 253)
        qtype = _short(raw.get("qtype_name"), 32)
        if query:
            details["dns_query"] = query
        if qtype:
            details["dns_type"] = qtype
        summary = f"DNS query {query or '(name not logged)'}{f' · {qtype}' if qtype else ''}"
    elif event_type == "ssl":
        server_name = _short(raw.get("server_name"), 253)
        tls_version = _short(raw.get("version"), 32)
        if server_name:
            details["tls_server_name"] = server_name
        if tls_version:
            details["tls_version"] = tls_version
        summary = f"TLS connection {server_name or '(server name not logged)'}"
        if tls_version:
            summary += f" · {tls_version}"
    else:
        note = _short(raw.get("note"), 120, "notice")
        message = _short(raw.get("msg"), 300)
        details["notice"] = note
        if message:
            details["message"] = message
        summary = f"Zeek notice {note}{f': {message}' if message else ''}"

    observed = _timestamp(raw.get("ts"))
    canonical = {
        "event_type": event_type,
        "uid": uid,
        "captured_at": observed.isoformat(),
        "source_ip": source_ip,
        "source_port": source_port,
        "destination_ip": destination_ip,
        "destination_port": destination_port,
        "protocol": protocol,
        "service": service,
        "summary": summary[:500],
        "details": details,
    }
    event_hash = hashlib.sha256(
        json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
            "utf-8"
        )
    ).hexdigest()
    return {**canonical, "captured_at": observed, "event_hash": event_hash}


def _tenant_context(db: Session, tenant_id: str) -> None:
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        db.execute(
            text("SELECT set_config('ares.tenant_id', :tenant_id, true)"),
            {"tenant_id": tenant_id},
        )


class ZeekJsonTailer:
    def __init__(self) -> None:
        self.offsets: dict[str, tuple[int, int]] = {}
        self.next_prune = 0.0

    def _load_offsets(self) -> dict[str, tuple[int, int]]:
        saved = redis_client.get(OFFSET_KEY)
        if not saved:
            return {}
        try:
            value = json.loads(saved)
            return {
                str(path): (int(state[0]), int(state[1]))
                for path, state in value.items()
                if isinstance(state, list) and len(state) == 2
            }
        except (ValueError, TypeError, AttributeError):
            return {}

    def _store_events(self, events: list[dict[str, Any]]) -> None:
        tenant_id = settings.zeek_tenant_id
        if tenant_id is None or not events:
            return
        with SessionLocal() as db:
            _tenant_context(db, str(tenant_id))
            hashes = [event["event_hash"] for event in events]
            existing = set(
                db.scalars(
                    select(ZeekObservation.event_hash).where(
                        ZeekObservation.tenant_id == tenant_id,
                        ZeekObservation.event_hash.in_(hashes),
                    )
                )
            )
            for event in events:
                if event["event_hash"] in existing:
                    continue
                existing.add(event["event_hash"])
                db.add(ZeekObservation(tenant_id=tenant_id, **event))
            db.commit()

    def _prune_expired(self) -> None:
        tenant_id = settings.zeek_tenant_id
        if tenant_id is None:
            return
        cutoff = datetime.now(UTC).timestamp() - settings.zeek_retention_days * 86400
        with SessionLocal() as db:
            _tenant_context(db, str(tenant_id))
            db.execute(
                delete(ZeekObservation).where(
                    ZeekObservation.tenant_id == tenant_id,
                    ZeekObservation.captured_at < datetime.fromtimestamp(cutoff, tz=UTC),
                )
            )
            db.commit()

    def poll(self) -> int:
        tenant_id = settings.zeek_tenant_id
        if not settings.zeek_enabled or tenant_id is None:
            return 0
        root = Path(settings.zeek_log_path)
        paths = sorted(
            (
                path
                for path in root.glob("*.log")
                if any(
                    path.name.startswith(f"{name}.") or path.name.startswith(f"{name}-")
                    for name in SUPPORTED_LOGS
                )
            ),
            key=lambda path: path.stat().st_mtime,
            reverse=True,
        )
        if not self.offsets:
            self.offsets = self._load_offsets()
        active_paths = {str(path) for path in paths}
        next_offsets = {key: value for key, value in self.offsets.items() if key in active_paths}
        remaining = MAX_READ_BYTES
        events: list[dict[str, Any]] = []
        for path in paths:
            if remaining <= 0 or len(events) >= MAX_EVENTS_PER_POLL:
                break
            stat = path.stat()
            key = str(path)
            previous = next_offsets.get(key)
            if previous is None or previous[0] != stat.st_ino or stat.st_size < previous[1]:
                offset = 0
            else:
                offset = previous[1]
            if stat.st_size <= offset:
                next_offsets[key] = (stat.st_ino, offset)
                continue
            with path.open("rb") as source:
                source.seek(offset)
                chunk = source.read(min(remaining, stat.st_size - offset))
            remaining -= len(chunk)
            last_newline = chunk.rfind(b"\n")
            if last_newline < 0:
                continue
            consumed = 0
            for line in chunk[: last_newline + 1].splitlines(keepends=True):
                if len(events) >= MAX_EVENTS_PER_POLL:
                    break
                consumed += len(line)
                event = parse_zeek_event(path, line.rstrip(b"\r\n"))
                if event is not None:
                    events.append(event)
            next_offsets[key] = (stat.st_ino, offset + consumed)

        self._store_events(events)
        backlog = sum(
            max(0, path.stat().st_size - next_offsets.get(str(path), (0, 0))[1])
            for path in paths
            if path.exists()
        )
        last_success = time.time()
        redis_client.set(
            OFFSET_KEY,
            json.dumps(
                {key: list(value) for key, value in next_offsets.items()}, separators=(",", ":")
            ),
            ex=10 * 86400,
        )
        redis_client.set(
            STATE_KEY,
            json.dumps({"last_success_epoch": last_success, "backlog_bytes": backlog}),
            ex=90,
        )
        self.offsets = next_offsets
        if time.monotonic() >= self.next_prune:
            self._prune_expired()
            self.next_prune = time.monotonic() + 3600
        return len(events)


async def run_zeek_ingestion() -> None:
    tailer = ZeekJsonTailer()
    while True:
        try:
            await asyncio.to_thread(tailer.poll)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Zeek metadata ingestion failed")
        await asyncio.sleep(5)
