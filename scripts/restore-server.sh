#!/usr/bin/env bash
set -euo pipefail

source_dir="${1:-}"
if [[
  -z "$source_dir" ||
    ! -f "$source_dir/postgres.dump" ||
    ! -f "$source_dir/evidence.tar.gz" ||
    ! -f "$source_dir/database-manifest.tsv" ||
    ! -f "$source_dir/capture-key-recovery.json" ||
    ! -f "$source_dir/SHA256SUMS"
]]; then
  echo "Usage: $0 <complete checksummed ARES backup directory>" >&2
  exit 2
fi
(cd "$source_dir" && sha256sum -c SHA256SUMS)
secrets_dir="${ARES_SECRETS_DIR:-$(sed -n 's/^ARES_SECRETS_DIR=//p' .env.production | tail -n1)}"
if [[ -z "$secrets_dir" || ! -r "$secrets_dir/ARES_CAPTURE_ENCRYPTION_KEY" ]]; then
  echo "The configured packet-capture encryption key file is missing or unreadable." >&2
  exit 1
fi
python3 scripts/secret-recovery-check.py verify \
  "$secrets_dir/ARES_CAPTURE_ENCRYPTION_KEY" "$source_dir/capture-key-recovery.json"
echo "This will replace the current ARES database and evidence volume with $source_dir."
read -r -p 'Type RESTORE to continue: ' answer
if [[ "$answer" != "RESTORE" ]]; then
  echo "Restore cancelled."
  exit 1
fi
compose=(docker compose --env-file .env.production -f docker-compose.yml -f docker-compose.prod.yml)
active_services=(api worker scheduler web caddy)
if grep -Eq '^ARES_SENSOR_ENABLED=true$' .env.production; then
  compose+=(--profile sensor)
  active_services+=(sensor)
fi
if grep -Eq '^ARES_CAPTURE_ENABLED=true$' .env.production; then
  compose+=(--profile capture)
  active_services+=(capture-analyzer)
fi
if grep -Eq '^ARES_ZEEK_ENABLED=true$' .env.production; then
  compose+=(--profile zeek)
  active_services+=(zeek)
fi
if grep -Eq '^ARES_MONITORING_ENABLED=true$' .env.production; then
  compose+=(-f docker-compose.monitoring.yml)
fi
"${compose[@]}" config --quiet
"${compose[@]}" stop "${active_services[@]}"
"${compose[@]}" exec -T postgres sh -c 'pg_restore --clean --if-exists --exit-on-error -U "$POSTGRES_USER" -d "$POSTGRES_DB"' < "$source_dir/postgres.dump"
docker run --rm -v ares-x_evidence_data:/target alpine:3.22 sh -c 'find /target -mindepth 1 -maxdepth 1 -exec rm -rf {} +'
docker run --rm -i -v ares-x_evidence_data:/target alpine:3.22 tar -C /target -xzf - < "$source_dir/evidence.tar.gz"
"${compose[@]}" run --rm migrate
"${compose[@]}" up -d --remove-orphans
echo "Restore finished; verify service health and confirm the application data before reopening access."
