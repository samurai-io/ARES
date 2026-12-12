#!/usr/bin/env bash
set -euo pipefail

if [[ "${ARES_STAGING_CONFIRM:-}" != "I_ACKNOWLEDGE_STAGING_ONLY" ]]; then
  echo "Set ARES_STAGING_CONFIRM=I_ACKNOWLEDGE_STAGING_ONLY after confirming this is a disposable staging host." >&2
  exit 2
fi
if [[ ! -f .env.production ]]; then
  echo "Run this from the ARES install directory with a configured .env.production." >&2
  exit 2
fi
if [[ -z "${RESTIC_REPOSITORY:-}" || -z "${RESTIC_PASSWORD_FILE:-}" ]]; then
  echo "Configure RESTIC_REPOSITORY and RESTIC_PASSWORD_FILE before staging acceptance; the drill verifies the off-host recovery path." >&2
  exit 2
fi
rto_limit="${ARES_BACKUP_RTO_SECONDS:-14400}"
if [[ ! "$rto_limit" =~ ^[0-9]+$ || "$rto_limit" -lt 1 ]]; then
  echo "ARES_BACKUP_RTO_SECONDS must be a positive number of seconds." >&2
  exit 2
fi
for command in docker curl python3 restic; do
  command -v "$command" >/dev/null 2>&1 || { echo "Required command not found: $command" >&2; exit 2; }
done

compose=(docker compose --profile sensor --env-file .env.production -f docker-compose.yml -f docker-compose.prod.yml)
monitoring_enabled=0
if grep -Eq '^ARES_MONITORING_ENABLED=true$' .env.production; then
  compose+=(-f docker-compose.monitoring.yml)
  monitoring_enabled=1
fi
"${compose[@]}" config --quiet
rto_started="$(date -u +%s)"
"${compose[@]}" up --build -d

base_url="https://$(sed -n 's/^ARES_DOMAIN=//p' .env.production | tail -n1)"
ready=0
for _ in $(seq 1 90); do
  if curl --fail --silent --show-error "$base_url/api/v1/ready" >/dev/null; then
    ready=1
    break
  fi
  sleep 2
done
if (( ready == 0 )); then
  echo "ARES readiness did not become healthy within three minutes." >&2
  exit 1
fi

restore_root="$(mktemp -d)"
trap 'rm -rf "$restore_root"' EXIT
restore_host="${ARES_STAGING_RESTORE_HOST:-${ARES_RESTIC_HOST:-$(hostname -f)}}"
restic restore latest --repo "$RESTIC_REPOSITORY" --retry-lock 5m \
  --host "$restore_host" --tag ares-x --target "$restore_root"
mapfile -t restored_manifests < <(find "$restore_root" -type f -name SHA256SUMS -print)
if (( ${#restored_manifests[@]} != 1 )); then
  echo "Expected exactly one complete off-host backup set; found ${#restored_manifests[@]}." >&2
  exit 1
fi
restore_dir="$(dirname "${restored_manifests[0]}")"
secrets_dir="${ARES_SECRETS_DIR:-$(sed -n 's/^ARES_SECRETS_DIR=//p' .env.production | tail -n1)}"
python3 scripts/secret-recovery-check.py verify \
  "$secrets_dir/ARES_CAPTURE_ENCRYPTION_KEY" "$restore_dir/capture-key-recovery.json"
./scripts/restore-server.sh "$restore_dir"

ready=0
for _ in $(seq 1 90); do
  if curl --fail --silent --show-error "$base_url/api/v1/ready" >/dev/null; then
    ready=1
    break
  fi
  sleep 2
done
if (( ready == 0 )); then
  echo "ARES did not become healthy after restoring the off-host backup." >&2
  exit 1
fi

printf "Open %s in a browser, sign in with a staging analyst account, and confirm the dashboard loads.\n" "$base_url"
if [[ ! -r /dev/tty ]]; then
  echo "Analyst sign-in must be confirmed interactively from a terminal." >&2
  exit 2
fi
read -r -p "Type SIGNED_IN after the analyst dashboard is visible: " analyst_signin </dev/tty
if [[ "$analyst_signin" != "SIGNED_IN" ]]; then
  echo "Analyst sign-in was not confirmed." >&2
  exit 1
fi
rto_elapsed="$(( $(date -u +%s) - rto_started ))"
if (( rto_elapsed > rto_limit )); then
  echo "Full stack restore and analyst sign-in exceeded the configured recovery time target: ${rto_elapsed}s." >&2
  exit 1
fi
echo "PASS: restored service reached analyst sign-in in ${rto_elapsed}s."

confirm_env=(-e ARES_STAGING_CONFIRM=I_ACKNOWLEDGE_STAGING_ONLY)
"${compose[@]}" exec -T "${confirm_env[@]}" api python -m ares_api.acceptance migration
"${compose[@]}" exec -T "${confirm_env[@]}" api python -m ares_api.acceptance rls

signature="ARES staging smoke $(cat /proc/sys/kernel/random/uuid)"
eve_file=""
for _ in $(seq 1 30); do
  eve_file="$("${compose[@]}" exec -T sensor sh -c 'ls -1t /var/log/suricata/eve-*.json 2>/dev/null | head -n 1' | tr -d '\r')"
  [[ -n "$eve_file" ]] && break
  sleep 2
done
if [[ -z "$eve_file" ]]; then
  echo "Suricata did not create an EVE log file." >&2
  exit 1
fi
event="$(python3 -c 'import json,sys; from datetime import datetime,timezone; print(json.dumps({"timestamp":datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+0000"),"event_type":"alert","src_ip":"192.0.2.10","src_port":44444,"dest_ip":"198.51.100.20","dest_port":443,"proto":"TCP","app_proto":"tls","flow_id":90000001,"alert":{"signature":sys.argv[1],"category":"ARES staging acceptance","severity":3,"signature_id":90000001}}))' "$signature")"
printf '%s\n' "$event" | "${compose[@]}" exec -T sensor sh -c 'cat >> "$1"' sh "$eve_file"
"${compose[@]}" exec -T "${confirm_env[@]}" api python -m ares_api.acceptance sensor "$signature"

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
backup_dir="${ARES_STAGING_BACKUP_ROOT:-./backups/staging}/$stamp"
ARES_BACKUP_REQUIRE_OFFSITE=true ./scripts/backup-server.sh "$backup_dir"
ARES_BACKUP_RTO_SECONDS=14400 ./scripts/offsite-restore-drill.sh
ARES_STAGING_CONFIRM=I_ACKNOWLEDGE_STAGING_ONLY bash ./scripts/pitr-restore-drill.sh

if (( monitoring_enabled )); then
  curl --fail --silent --show-error http://127.0.0.1:3000/api/health >/dev/null
  curl --fail --silent --show-error http://127.0.0.1:9090/-/healthy >/dev/null
  curl --fail --silent --show-error http://127.0.0.1:9093/-/healthy >/dev/null
  curl --fail --silent --show-error http://127.0.0.1:3100/ready >/dev/null
  curl --fail --silent --show-error http://127.0.0.1:3200/ready >/dev/null
  python3 scripts/verify-alertmanager-delivery.py
  python3 - <<'PY'
import json
import time
import urllib.request

required = {"ares-api", "otel-collector", "otel-collector-internal", "loki", "tempo", "host"}
deadline = time.monotonic() + 90
last_up = set()
while time.monotonic() < deadline:
    with urllib.request.urlopen(
        "http://127.0.0.1:9090/api/v1/targets?state=active", timeout=5
    ) as response:
        payload = json.load(response)
    last_up = {
        target.get("labels", {}).get("job")
        for target in payload.get("data", {}).get("activeTargets", [])
        if target.get("health") == "up"
    }
    if required.issubset(last_up):
        break
    time.sleep(3)
else:
    raise SystemExit(f"Monitoring target check failed. Missing UP jobs: {sorted(required - last_up)}")
print("PASS: all ARES, Collector, Loki, Tempo, and host scrape targets are UP.")
PY
  echo "PASS: Grafana, Loki, Tempo, Prometheus, and Alertmanager health endpoints respond locally."
fi
echo "Staging acceptance completed. Backup: $backup_dir"
