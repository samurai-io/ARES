#!/usr/bin/env bash
set -euo pipefail

if [[ ! -f .env.production ]]; then
  echo "Create .env.production first with scripts/generate-production-secrets.sh <public-domain>." >&2
  exit 1
fi

domain="$(sed -n 's/^ARES_DOMAIN=//p' .env.production | tail -n1)"
secrets_dir="$(sed -n 's/^ARES_SECRETS_DIR=//p' .env.production | tail -n1)"
secret_gid="$(sed -n 's/^ARES_SECRETS_GID=//p' .env.production | tail -n1)"
smtp_host="$(sed -n 's/^ARES_SMTP_HOST=//p' .env.production | tail -n1)"
smtp_from="$(sed -n 's/^ARES_SMTP_FROM=//p' .env.production | tail -n1)"
smtp_username="$(sed -n 's/^ARES_SMTP_USERNAME=//p' .env.production | tail -n1)"
smtp_starttls="$(sed -n 's/^ARES_SMTP_STARTTLS=//p' .env.production | tail -n1)"
smtp_implicit_tls="$(sed -n 's/^ARES_SMTP_IMPLICIT_TLS=//p' .env.production | tail -n1)"
entra_required="$(sed -n 's/^ARES_ENTRA_REQUIRED=//p' .env.production | tail -n1)"

if [[ ! "$domain" =~ ^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}$ ]]; then
  echo "Set ARES_DOMAIN to a public DNS name in .env.production." >&2
  exit 1
fi
if [[ -z "$secrets_dir" || ! -d "$secrets_dir" ]]; then
  echo "Set ARES_SECRETS_DIR to an existing managed secret directory." >&2
  exit 1
fi
if [[ ! "$secret_gid" =~ ^[0-9]+$ ]]; then
  echo "Set ARES_SECRETS_GID to the numeric group that can read the managed secrets." >&2
  exit 1
fi
if [[ -z "$smtp_host" || -z "$smtp_from" ]]; then
  echo "Production requires SMTP email MFA for initial administrator bootstrap." >&2
  exit 1
fi
if [[ -n "$smtp_host" || -n "$smtp_from" ]]; then
  if [[ -z "$smtp_host" || -z "$smtp_from" ]]; then
    echo "Configure both ARES_SMTP_HOST and ARES_SMTP_FROM." >&2
    exit 1
  fi
  smtp_starttls="${smtp_starttls:-true}"
  smtp_implicit_tls="${smtp_implicit_tls:-false}"
  if [[ ( "$smtp_starttls" != "true" && "$smtp_starttls" != "false" ) || \
        ( "$smtp_implicit_tls" != "true" && "$smtp_implicit_tls" != "false" ) || \
        "$smtp_starttls" == "$smtp_implicit_tls" ]]; then
    echo "Choose exactly one SMTP transport mode: STARTTLS or implicit TLS." >&2
    exit 1
  fi
fi

required_secrets=(
  ARES_SECRET_KEY
  ARES_POSTGRES_PASSWORD
  ARES_APP_DB_PASSWORD
  ARES_REDIS_PASSWORD
  ARES_GRAFANA_ADMIN_PASSWORD
  ARES_SYSMON_INGEST_KEY
  ARES_HOST_MONITOR_INGEST_KEY
  ARES_CAPTURE_AGENT_KEY
  ARES_CAPTURE_ANALYZER_KEY
  ARES_CAPTURE_ENCRYPTION_KEY
  PGBACKREST_REPO1_CIPHER_PASS
  ARES_CAPTURE_KEY_RECOVERY_CHALLENGE
  ARES_ENTRA_CLIENT_SECRET
  ARES_SMTP_PASSWORD
  ARES_SCIM_TOKEN
  ARES_DEFENDER_CLIENT_SECRET
  ARES_ALERT_WEBHOOK_URL
)
for secret in "${required_secrets[@]}"; do
  if [[ ! -f "$secrets_dir/$secret" || ! -r "$secrets_dir/$secret" ]]; then
    echo "Required secret file is missing or unreadable: $secrets_dir/$secret" >&2
    exit 1
  fi
done

if [[ -n "$smtp_username" && ! -s "$secrets_dir/ARES_SMTP_PASSWORD" ]]; then
  echo "ARES_SMTP_USERNAME is set, but ARES_SMTP_PASSWORD is missing or empty." >&2
  exit 1
fi
if [[ -z "$smtp_username" && -s "$secrets_dir/ARES_SMTP_PASSWORD" ]]; then
  echo "ARES_SMTP_PASSWORD is set without ARES_SMTP_USERNAME; configure both or neither." >&2
  exit 1
fi

for secret in ARES_SECRET_KEY ARES_POSTGRES_PASSWORD ARES_APP_DB_PASSWORD ARES_REDIS_PASSWORD \
  ARES_GRAFANA_ADMIN_PASSWORD ARES_SYSMON_INGEST_KEY ARES_HOST_MONITOR_INGEST_KEY ARES_CAPTURE_AGENT_KEY \
  ARES_CAPTURE_ANALYZER_KEY ARES_CAPTURE_ENCRYPTION_KEY PGBACKREST_REPO1_CIPHER_PASS \
  ARES_CAPTURE_KEY_RECOVERY_CHALLENGE; do
  if [[ ! -s "$secrets_dir/$secret" ]]; then
    echo "Required secret file is empty: $secrets_dir/$secret" >&2
    exit 1
  fi
done

python3 scripts/secret-recovery-check.py verify \
  "$secrets_dir/ARES_CAPTURE_ENCRYPTION_KEY" \
  "$secrets_dir/ARES_CAPTURE_KEY_RECOVERY_CHALLENGE"

compose=(docker compose --env-file .env.production -f docker-compose.yml -f docker-compose.prod.yml)
if grep -Eq '^ARES_MONITORING_ENABLED=true$' .env.production; then
  compose+=(-f docker-compose.monitoring.yml)
fi
if grep -Eq '^ARES_SENSOR_ENABLED=true$' .env.production; then compose+=(--profile sensor); fi
if grep -Eq '^ARES_CAPTURE_ENABLED=true$' .env.production; then compose+=(--profile capture); fi
if grep -Eq '^ARES_ZEEK_ENABLED=true$' .env.production; then compose+=(--profile zeek); fi
"${compose[@]}" config --quiet
