#!/usr/bin/env bash
set -euo pipefail

compose=(docker compose --env-file .env.production -f docker-compose.yml -f docker-compose.prod.yml)
"${compose[@]}" exec -T --user postgres postgres pgbackrest --stanza=ares check >/dev/null

stats="$("${compose[@]}" exec -T postgres sh -ec '
  if [ -n "${POSTGRES_PASSWORD_FILE:-}" ]; then
    PGPASSWORD="$(cat "$POSTGRES_PASSWORD_FILE")"
    export PGPASSWORD
  fi
  psql -X -A -t -F "$(printf "\\t")" -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
    -c "SELECT coalesce(extract(epoch FROM last_archived_time)::bigint,0), coalesce(extract(epoch FROM last_failed_time)::bigint,0), archived_count, failed_count FROM pg_stat_archiver"
')"
info="$("${compose[@]}" exec -T --user postgres postgres pgbackrest --stanza=ares info --output=json)"
textfile_dir="${ARES_NODE_EXPORTER_TEXTFILE_DIR:-/var/lib/node_exporter/textfile_collector}"
mkdir -p "$textfile_dir"
marker_tmp="$textfile_dir/ares-pitr.prom.$$"
python3 - "$stats" "$info" "$marker_tmp" <<'PY'
import json
import sys
import time
from pathlib import Path

stats_parts = sys.argv[1].strip().split("\t")
if len(stats_parts) != 4:
    raise SystemExit("PostgreSQL returned an unexpected WAL archive status row.")
last_archived, last_failed, archived_count, failed_count = map(int, stats_parts)
payload = json.loads(sys.argv[2])
stanza = next((item for item in payload if item.get("name") == "ares"), None)
if stanza is None:
    raise SystemExit("pgBackRest did not return the configured ARES stanza.")
backups = stanza.get("backup", [])
latest_backup = max(
    (int(item.get("timestamp", {}).get("stop", 0)) for item in backups),
    default=0,
)
now = int(time.time())
metrics = {
    "ares_pitr_check_success_timestamp_seconds": now,
    "ares_pitr_wal_last_archived_timestamp_seconds": last_archived,
    "ares_pitr_wal_last_failed_timestamp_seconds": last_failed,
    "ares_pitr_wal_archived_total": archived_count,
    "ares_pitr_wal_failed_total": failed_count,
    "ares_pitr_full_backup_last_success_timestamp_seconds": latest_backup,
}
lines = [
    "# HELP ares_pitr_check_success_timestamp_seconds Unix time of the last successful PITR health check.",
    "# TYPE ares_pitr_check_success_timestamp_seconds gauge",
    "# HELP ares_pitr_wal_last_archived_timestamp_seconds Unix time the last WAL segment was archived.",
    "# TYPE ares_pitr_wal_last_archived_timestamp_seconds gauge",
    "# HELP ares_pitr_wal_last_failed_timestamp_seconds Unix time of the most recent WAL archive failure.",
    "# TYPE ares_pitr_wal_last_failed_timestamp_seconds gauge",
    "# HELP ares_pitr_wal_archived_total PostgreSQL WAL segments archived.",
    "# TYPE ares_pitr_wal_archived_total counter",
    "# HELP ares_pitr_wal_failed_total PostgreSQL WAL archive attempts that failed.",
    "# TYPE ares_pitr_wal_failed_total counter",
    "# HELP ares_pitr_full_backup_last_success_timestamp_seconds Unix time the most recent pgBackRest base backup ended.",
    "# TYPE ares_pitr_full_backup_last_success_timestamp_seconds gauge",
]
lines.extend(f"{name} {value}" for name, value in metrics.items())
Path(sys.argv[3]).write_text("\n".join(lines) + "\n", encoding="utf-8")
PY
chmod 0644 "$marker_tmp"
mv -f "$marker_tmp" "$textfile_dir/ares-pitr.prom"
