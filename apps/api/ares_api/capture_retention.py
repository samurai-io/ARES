import asyncio
import logging
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import select, text

from ares_api.database import SessionLocal
from ares_api.models import CaptureArtifact, PacketCaptureRequest, Tenant
from ares_api.settings import get_settings

logger = logging.getLogger(__name__)
settings = get_settings()


def delete_expired_capture_artifacts() -> int:
    now = datetime.now(UTC)
    removed = 0
    root = Path(settings.evidence_path).resolve()
    with SessionLocal() as db:
        for tenant_id in db.scalars(select(Tenant.id)):
            if db.bind is not None and db.bind.dialect.name == "postgresql":
                db.execute(
                    text("SELECT set_config('ares.tenant_id', :tenant_id, true)"),
                    {"tenant_id": str(tenant_id)},
                )
            rows = db.scalars(
                select(CaptureArtifact).where(
                    CaptureArtifact.tenant_id == tenant_id,
                    CaptureArtifact.expires_at <= now,
                )
            ).all()
            for row in rows:
                path = (root / row.storage_key).resolve()
                if path.parent == root:
                    path.unlink(missing_ok=True)
                capture = db.get(PacketCaptureRequest, row.request_id)
                if capture is not None:
                    capture.analysis_status = "expired"
                    capture.analysis_summary = None
                    capture.analysis_protocols = []
                    capture.packet_count = 0
                db.delete(row)
                removed += 1
            db.commit()
    return removed


async def run_capture_retention() -> None:
    while True:
        try:
            await asyncio.to_thread(delete_expired_capture_artifacts)
        except Exception:
            logger.exception("Packet capture retention cleanup failed")
        await asyncio.sleep(3600)
