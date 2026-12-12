#!/usr/bin/env bash
set -euo pipefail

target="${1:-}"
if [[ -z "$target" ]]; then
  echo "Usage: ARES_PITR_RESTORE_CONFIRM=I_ACKNOWLEDGE_REPLACING_DATABASE $0 'YYYY-MM-DD HH:MM:SS+00'" >&2
  exit 2
fi
if [[ "${ARES_PITR_RESTORE_CONFIRM:-}" != "I_ACKNOWLEDGE_REPLACING_DATABASE" ]]; then
  echo "Set ARES_PITR_RESTORE_CONFIRM=I_ACKNOWLEDGE_REPLACING_DATABASE after verifying this is the intended recovery target." >&2
  exit 2
fi
python3 - "$target" <<'PY'
from datetime import datetime, timezone
import sys

try:
    target = datetime.fromisoformat(sys.argv[1].replace("Z", "+00:00"))
except ValueError as exc:
    raise SystemExit("Recovery target must be a valid ISO-8601 timestamp with a timezone.") from exc
if target.tzinfo is None or target > datetime.now(timezone.utc):
    raise SystemExit("Recovery target must include a timezone and cannot be in the future.")
PY

if [[ ! -f .env.production ]]; then
  echo "Run this from the ARES install directory with .env.production configured." >&2
  exit 2
fi
compose=(docker compose --env-file .env.production -f docker-compose.yml -f docker-compose.prod.yml)
if grep -Eq '^ARES_MONITORING_ENABLED=true$' .env.production; then compose+=(-f docker-compose.monitoring.yml); fi
if grep -Eq '^ARES_SENSOR_ENABLED=true$' .env.production; then compose+=(--profile sensor); fi
if grep -Eq '^ARES_CAPTURE_ENABLED=true$' .env.production; then compose+=(--profile capture); fi
if grep -Eq '^ARES_ZEEK_ENABLED=true$' .env.production; then compose+=(--profile zeek); fi
"${compose[@]}" config --quiet

echo "This replaces the PostgreSQL data volume by restoring to $target."
read -r -p "Type RESTORE TO $target to continue: " answer
if [[ "$answer" != "RESTORE TO $target" ]]; then
  echo "PITR restore cancelled."
  exit 1
fi

services=(caddy web api worker scheduler postgres)
if grep -Eq '^ARES_CAPTURE_ENABLED=true$' .env.production; then services+=(capture-analyzer); fi
if grep -Eq '^ARES_SENSOR_ENABLED=true$' .env.production; then services+=(sensor); fi
if grep -Eq '^ARES_ZEEK_ENABLED=true$' .env.production; then services+=(zeek); fi
"${compose[@]}" stop "${services[@]}"
"${compose[@]}" run --rm --no-deps --user postgres postgres \
  pgbackrest --stanza=ares --type=time "--target=$target" \
  --target-action=promote --delta restore
"${compose[@]}" up -d postgres

ready=0
for _ in $(seq 1 90); do
  if "${compose[@]}" exec -T postgres pg_isready -U ares -d ares >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 2
done
if (( ready == 0 )); then
  echo "PostgreSQL did not become ready after PITR. Keep application services stopped and inspect database recovery logs." >&2
  exit 1
fi
"${compose[@]}" up -d
echo "PITR restore reached $target and the ARES stack is starting. Verify analyst sign-in, recent records, evidence decryption, and monitoring before reopening normal operations."
