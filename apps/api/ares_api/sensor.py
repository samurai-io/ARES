import asyncio
import hashlib
import ipaddress
import json
import logging
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import delete, select, text
from sqlalchemy.orm import Session

from ares_api.database import SessionLocal
from ares_api.models import NetworkEvent
from ares_api.settings import get_settings

settings = get_settings()
logger = logging.getLogger(__name__)
MAX_EVE_LINE_BYTES = 64_000
MAX_READ_BYTES = 512_000


def _short_text(value: object, limit: int, fallback: str = "") -> str:
    if not isinstance(value, str):
        return fallback
    value = " ".join(value.split())
    return value[:limit] if value else fallback


def _ip(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def _port(value: object) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 65535:
        return value
    return None


def _timestamp(value: object) -> datetime:
    if isinstance(value, str):
        try:
            result = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return result.replace(tzinfo=UTC) if result.tzinfo is None else result.astimezone(UTC)
        except ValueError:
            pass
    return datetime.now(UTC)


def parse_suricata_event(raw_line: bytes) -> dict[str, Any] | None:
    """Normalize only Suricata alert/anomaly metadata; never retain packet payloads."""
    if len(raw_line) > MAX_EVE_LINE_BYTES:
        return None
    try:
        event = json.loads(raw_line)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None
    if not isinstance(event, dict):
        return None

    event_kind = event.get("event_type")
    if event_kind not in {"alert", "anomaly"}:
        return None
    alert = event.get("alert") if isinstance(event.get("alert"), dict) else {}
    anomaly = event.get("anomaly") if isinstance(event.get("anomaly"), dict) else {}
    raw_severity = alert.get("severity")
    severity_number = (
        raw_severity
        if isinstance(raw_severity, int) and not isinstance(raw_severity, bool)
        else None
    )
    severity = (
        {1: "high", 2: "medium", 3: "low", 4: "info"}.get(severity_number, "info")
        if event_kind == "alert"
        else "medium"
    )
    signature = _short_text(
        alert.get("signature") or anomaly.get("type"),
        400,
        "Suricata anomaly" if event_kind == "anomaly" else "Suricata signature match",
    )
    category = _short_text(alert.get("category") or anomaly.get("event"), 160)
    signature_id = alert.get("signature_id")
    normalized = {
        "captured_at": _timestamp(event.get("timestamp")),
        "event_kind": event_kind,
        "severity": severity,
        "is_suspicious": True,
        "source_ip": _ip(event.get("src_ip")),
        "source_port": _port(event.get("src_port")),
        "destination_ip": _ip(event.get("dest_ip")),
        "destination_port": _port(event.get("dest_port")),
        "protocol": _short_text(event.get("proto"), 16, "unknown").upper(),
        "app_protocol": _short_text(event.get("app_proto"), 32, "unknown"),
        "flow_id": _short_text(str(event.get("flow_id", "")), 32) or None,
        "signature_id": (
            signature_id
            if isinstance(signature_id, int) and not isinstance(signature_id, bool)
            else None
        ),
        "signature": signature,
        "category": category,
    }
    canonical = json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=lambda value: value.isoformat() if isinstance(value, datetime) else str(value),
    )
    normalized["event_hash"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return normalized


def _tenant_context(db: Session, tenant_id: str) -> None:
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        db.execute(
            text("SELECT set_config('ares.tenant_id', :tenant_id, true)"),
            {"tenant_id": tenant_id},
        )


def _store_events(events: list[dict[str, Any]]) -> None:
    tenant_id = settings.sensor_tenant_id
    if not tenant_id or not events:
        return
    with SessionLocal() as db:
        _tenant_context(db, str(tenant_id))
        hashes = [event["event_hash"] for event in events]
        existing = set(
            db.scalars(
                select(NetworkEvent.event_hash).where(
                    NetworkEvent.tenant_id == tenant_id,
                    NetworkEvent.event_hash.in_(hashes),
                )
            )
        )
        for event in events:
            if event["event_hash"] in existing:
                continue
            existing.add(event["event_hash"])
            db.add(NetworkEvent(tenant_id=tenant_id, **event))
        db.commit()


def _prune_expired() -> None:
    if not settings.sensor_tenant_id:
        return
    cutoff = datetime.now(UTC) - timedelta(days=settings.sensor_retention_days)
    with SessionLocal() as db:
        _tenant_context(db, str(settings.sensor_tenant_id))
        db.execute(
            delete(NetworkEvent).where(
                NetworkEvent.tenant_id == settings.sensor_tenant_id,
                NetworkEvent.captured_at < cutoff,
            )
        )
        db.commit()


class SuricataEveTailer:
    def __init__(self) -> None:
        self.offsets: dict[str, tuple[int, int]] = {}
        self.next_prune = 0.0

    def poll(self) -> int:
        if (
            not settings.sensor_enabled
            or not settings.sensor_tenant_id
            or not settings.sensor_interface
        ):
            return 0
        pattern = Path(settings.sensor_eve_path)
        paths = sorted(pattern.parent.glob(pattern.name), reverse=True)
        if not paths:
            self._publish_ingestion_status(0)
            self._maybe_prune()
            return 0

        active_paths = {str(path) for path in paths}
        self.offsets = {path: state for path, state in self.offsets.items() if path in active_paths}
        remaining = MAX_READ_BYTES
        events = []
        for path in paths:
            if remaining <= 0:
                break
            stat = path.stat()
            key = str(path)
            previous = self.offsets.get(key)
            if previous is None or previous[0] != stat.st_ino or stat.st_size < previous[1]:
                offset = 0
            else:
                offset = previous[1]
            if stat.st_size <= offset:
                self.offsets[key] = (stat.st_ino, offset)
                continue

            with path.open("rb") as eve_file:
                eve_file.seek(offset)
                chunk = eve_file.read(min(remaining, stat.st_size - offset))
            remaining -= len(chunk)
            last_newline = chunk.rfind(b"\n")
            if last_newline < 0:
                continue
            complete_lines = chunk[: last_newline + 1].splitlines()
            events.extend(
                event
                for line in complete_lines
                if (event := parse_suricata_event(line)) is not None
            )
            self.offsets[key] = (stat.st_ino, offset + last_newline + 1)

        _store_events(events)
        backlog = sum(
            max(0, path.stat().st_size - self.offsets.get(str(path), (0, 0))[1])
            for path in paths
            if path.exists()
        )
        self._publish_ingestion_status(backlog)
        self._maybe_prune()
        return len(events)

    @staticmethod
    def _publish_ingestion_status(backlog_bytes: int) -> None:
        from ares_api.cache import redis_client

        redis_client.set(
            "ares:sensor:ingestion",
            json.dumps({"last_success_epoch": time.time(), "backlog_bytes": backlog_bytes}),
            ex=90,
        )

    def _maybe_prune(self) -> None:
        now = time.monotonic()
        if now >= self.next_prune:
            _prune_expired()
            self.next_prune = now + 3600


async def run_sensor_ingestion() -> None:
    tailer = SuricataEveTailer()
    while True:
        try:
            await asyncio.to_thread(tailer.poll)
        except Exception:
            logger.exception("Network sensor EVE ingestion failed")
        await asyncio.sleep(1)
