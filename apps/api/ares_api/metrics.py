from __future__ import annotations

import json
import shutil
import time
from datetime import UTC
from pathlib import Path

from prometheus_client import Counter, Gauge, Histogram, generate_latest
from sqlalchemy import text
from sqlalchemy.engine import Engine

from ares_api.cache import redis_client
from ares_api.settings import get_settings

HTTP_REQUESTS = Counter(
    "ares_http_requests_total", "HTTP requests served by ARES", ("method", "route", "status")
)
HTTP_REQUEST_DURATION = Histogram(
    "ares_http_request_duration_seconds", "HTTP request latency", ("method", "route")
)
SERVICE_DEPENDENCY = Gauge("ares_dependency_ready", "Dependency readiness", ("dependency",))
WORKER_UP = Gauge("ares_worker_up", "At least one Celery worker heartbeat is live")
SENSOR_UP = Gauge("ares_sensor_up", "Configured network sensor heartbeat is fresh")
SENSOR_CONFIGURED = Gauge("ares_sensor_configured", "Network sensor collection is enabled")
SENSOR_HEARTBEAT_AGE = Gauge("ares_sensor_heartbeat_age_seconds", "Sensor heartbeat age")
ZEEK_UP = Gauge("ares_zeek_up", "Configured Zeek sensor heartbeat is fresh")
ZEEK_CONFIGURED = Gauge("ares_zeek_configured", "Zeek metadata collection is enabled")
ZEEK_HEARTBEAT_AGE = Gauge("ares_zeek_heartbeat_age_seconds", "Zeek heartbeat age")
EVE_BACKLOG_BYTES = Gauge("ares_eve_backlog_bytes", "EVE bytes not yet consumed by the sensor")
EVE_INGEST_AGE = Gauge("ares_eve_ingest_age_seconds", "Age of last successful EVE poll")
ZEEK_BACKLOG_BYTES = Gauge("ares_zeek_backlog_bytes", "Zeek JSON bytes not yet consumed")
ZEEK_INGEST_AGE = Gauge("ares_zeek_ingest_age_seconds", "Age of last successful Zeek poll")
EVIDENCE_FREE_BYTES = Gauge("ares_evidence_free_bytes", "Free bytes on evidence storage")
EVIDENCE_FREE_RATIO = Gauge("ares_evidence_free_ratio", "Fraction of evidence filesystem free")
DEFENDER_CONFIGURED = Gauge(
    "ares_defender_xdr_configured", "Microsoft Defender XDR scheduled sync is enabled"
)
DEFENDER_SYNC_AGE = Gauge(
    "ares_defender_xdr_sync_age_seconds", "Age of the last successful Defender XDR sync"
)
DEFENDER_SYNC_FAILED = Gauge("ares_defender_xdr_sync_failed", "The latest Defender XDR sync failed")
DEFENDER_SYNC_INTERVAL = Gauge(
    "ares_defender_xdr_sync_interval_seconds", "Configured Defender XDR sync interval"
)


def render_metrics(engine: Engine) -> bytes:
    settings = get_settings()
    DEFENDER_CONFIGURED.set(1 if settings.defender_xdr_enabled else 0)
    DEFENDER_SYNC_INTERVAL.set(settings.defender_sync_interval_seconds)
    if settings.defender_xdr_enabled and settings.defender_ares_tenant_id:
        try:
            with engine.begin() as connection:
                connection.execute(
                    text("SELECT set_config('ares.tenant_id', :tenant_id, true)"),
                    {"tenant_id": str(settings.defender_ares_tenant_id)},
                )
                sync_state = connection.execute(
                    text(
                        "SELECT last_success_at, last_error_at "
                        "FROM defender_sync_state WHERE tenant_id = :tenant_id"
                    ),
                    {"tenant_id": str(settings.defender_ares_tenant_id)},
                ).first()
            if sync_state and sync_state.last_success_at:
                last_success = sync_state.last_success_at
                if last_success.tzinfo is None:
                    last_success = last_success.replace(tzinfo=UTC)
                DEFENDER_SYNC_AGE.set(max(0, time.time() - last_success.timestamp()))
            else:
                DEFENDER_SYNC_AGE.set(float("inf"))
            DEFENDER_SYNC_FAILED.set(1 if sync_state and sync_state.last_error_at else 0)
        except Exception:
            DEFENDER_SYNC_AGE.set(float("inf"))
            DEFENDER_SYNC_FAILED.set(1)
    else:
        DEFENDER_SYNC_AGE.set(float("inf"))
        DEFENDER_SYNC_FAILED.set(0)

    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        SERVICE_DEPENDENCY.labels("postgres").set(1)
    except Exception:
        SERVICE_DEPENDENCY.labels("postgres").set(0)

    try:
        redis_client.ping()
        SERVICE_DEPENDENCY.labels("redis").set(1)
        workers = list(redis_client.scan_iter(match="ares:worker:heartbeat:*", count=50))
        agent_workers = list(redis_client.scan_iter(match="ares:agent:heartbeat:*", count=50))
        WORKER_UP.set(1 if workers or agent_workers else 0)
        sensor_state = redis_client.get("ares:sensor:ingestion")
        zeek_state = redis_client.get("ares:zeek:ingestion")
    except Exception:
        SERVICE_DEPENDENCY.labels("redis").set(0)
        WORKER_UP.set(0)
        sensor_state = None
        zeek_state = None

    now = time.time()
    SENSOR_CONFIGURED.set(1 if settings.sensor_enabled else 0)
    heartbeat = Path(settings.sensor_heartbeat_path)
    try:
        age = max(0.0, now - heartbeat.stat().st_mtime)
        SENSOR_HEARTBEAT_AGE.set(age)
        SENSOR_UP.set(1 if settings.sensor_enabled and age <= 30 else 0)
    except OSError:
        SENSOR_HEARTBEAT_AGE.set(float("inf"))
        SENSOR_UP.set(0)

    ZEEK_CONFIGURED.set(1 if settings.zeek_enabled else 0)
    zeek_heartbeat = Path(settings.zeek_heartbeat_path)
    try:
        age = max(0.0, now - zeek_heartbeat.stat().st_mtime)
        ZEEK_HEARTBEAT_AGE.set(age)
        ZEEK_UP.set(1 if settings.zeek_enabled and age <= 30 else 0)
    except OSError:
        ZEEK_HEARTBEAT_AGE.set(float("inf"))
        ZEEK_UP.set(0)

    if sensor_state:
        try:
            state = json.loads(sensor_state)
            EVE_BACKLOG_BYTES.set(max(0, int(state.get("backlog_bytes", 0))))
            last_poll = float(state.get("last_success_epoch", 0))
            EVE_INGEST_AGE.set(max(0.0, now - last_poll) if last_poll else float("inf"))
        except (ValueError, TypeError, json.JSONDecodeError):
            EVE_INGEST_AGE.set(float("inf"))
    else:
        EVE_BACKLOG_BYTES.set(0)
        EVE_INGEST_AGE.set(float("inf"))

    if zeek_state:
        try:
            state = json.loads(zeek_state)
            ZEEK_BACKLOG_BYTES.set(max(0, int(state.get("backlog_bytes", 0))))
            last_poll = float(state.get("last_success_epoch", 0))
            ZEEK_INGEST_AGE.set(max(0, now - last_poll) if last_poll else float("inf"))
        except (ValueError, TypeError, json.JSONDecodeError):
            ZEEK_INGEST_AGE.set(float("inf"))
    else:
        ZEEK_BACKLOG_BYTES.set(0)
        ZEEK_INGEST_AGE.set(float("inf"))

    try:
        usage = shutil.disk_usage(settings.evidence_path)
        EVIDENCE_FREE_BYTES.set(usage.free)
        EVIDENCE_FREE_RATIO.set(usage.free / usage.total if usage.total else 0)
    except OSError:
        EVIDENCE_FREE_BYTES.set(0)
        EVIDENCE_FREE_RATIO.set(0)
    return generate_latest()
