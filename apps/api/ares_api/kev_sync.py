"""Import a downloaded CISA KEV JSON feed from standard input; no API egress is needed."""

import json
import sys
from datetime import UTC, date, datetime, time

from sqlalchemy import delete, select, text

from ares_api.database import SessionLocal
from ares_api.models import KevEntry, KevSyncState, Tenant

MAX_FEED_BYTES = 20_000_000


def _date(value: object, *, optional: bool = False) -> datetime | None:
    if optional and (value is None or value == ""):
        return None
    if not isinstance(value, str):
        raise ValueError("Catalog date was not a string")
    return datetime.combine(date.fromisoformat(value), time.min, tzinfo=UTC)


def main() -> int:
    raw = sys.stdin.buffer.read(MAX_FEED_BYTES + 1)
    if len(raw) > MAX_FEED_BYTES:
        raise ValueError("KEV feed exceeds the 20 MB import limit")
    feed = json.loads(raw)
    if not isinstance(feed, dict) or not isinstance(feed.get("vulnerabilities"), list):
        raise ValueError("Input is not a CISA KEV catalog document")
    version = str(feed.get("catalogVersion", ""))[:40]
    items = feed["vulnerabilities"]
    if not version or not items or len(items) > 10000:
        raise ValueError("KEV catalog version or entry count is invalid")

    entries: dict[str, dict[str, object]] = {}
    for row in items:
        if not isinstance(row, dict):
            continue
        cve = row.get("cveID")
        if not isinstance(cve, str) or not cve.startswith("CVE-") or len(cve) > 20:
            continue
        entries[cve] = {
            "vendor_project": str(row.get("vendorProject", ""))[:200],
            "product": str(row.get("product", ""))[:200],
            "vulnerability_name": str(row.get("vulnerabilityName", ""))[:500],
            "date_added": _date(row.get("dateAdded")),
            "due_date": _date(row.get("dueDate"), optional=True),
        }
    if not entries:
        raise ValueError("No valid CVE entries were found; catalog update cancelled")

    now = datetime.now(UTC)
    with SessionLocal() as db:
        for cve, values in entries.items():
            row = db.get(KevEntry, cve)
            if row is None:
                row = KevEntry(cve_id=cve, catalog_version=version, updated_at=now, **values)
                db.add(row)
            else:
                for key, value in values.items():
                    setattr(row, key, value)
                row.catalog_version = version
                row.updated_at = now
        db.flush()
        db.execute(delete(KevEntry).where(KevEntry.cve_id.not_in(entries.keys())))
        for tenant_id in db.scalars(select(Tenant.id)):
            db.execute(
                text("SELECT set_config('ares.tenant_id', :tenant_id, true)"),
                {"tenant_id": str(tenant_id)},
            )
            db.execute(
                text(
                    "UPDATE findings SET known_exploited = false, kev_date_added = NULL, "
                    "kev_due_date = NULL WHERE tenant_id = :tenant_id"
                ),
                {"tenant_id": str(tenant_id)},
            )
            db.execute(
                text(
                    "UPDATE findings AS f SET known_exploited = true, "
                    "kev_date_added = k.date_added, kev_due_date = k.due_date "
                    "FROM kev_catalog AS k WHERE f.tenant_id = :tenant_id AND f.cve_id = k.cve_id"
                ),
                {"tenant_id": str(tenant_id)},
            )
        state = db.get(KevSyncState, 1)
        if state is None:
            state = KevSyncState(
                id=1, catalog_version=version, synced_at=now, entries_count=len(entries)
            )
            db.add(state)
        else:
            state.catalog_version = version
            state.synced_at = now
            state.entries_count = len(entries)
        db.commit()
    print(f"Imported CISA KEV catalog {version}: {len(entries)} vulnerabilities")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, json.JSONDecodeError) as error:
        print(f"KEV import failed: {error}", file=sys.stderr)
        raise SystemExit(2) from error
