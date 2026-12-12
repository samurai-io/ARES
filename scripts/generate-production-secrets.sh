#!/usr/bin/env bash
set -euo pipefail

domain="${1:-}"
if [[ ! "$domain" =~ ^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}$ ]]; then
  echo "Usage: $0 your-public-domain.example" >&2
  exit 2
fi
if [[ -e .env.production ]]; then
  echo ".env.production already exists; it was left unchanged." >&2
  exit 1
fi
if ! command -v openssl >/dev/null 2>&1; then
  echo "OpenSSL is required to generate secret values." >&2
  exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
  echo "Python 3 is required to create the packet-capture key recovery check." >&2
  exit 1
fi

umask 077
secrets_dir="${ARES_SECRETS_DIR:-$(pwd)/.ares-secrets}"
mkdir -p "$secrets_dir"
secrets_dir="$(realpath "$secrets_dir")"
secret_gid="$(id -g)"
chgrp "$secret_gid" "$secrets_dir"
chmod 0710 "$secrets_dir"

write_secret() {
  local name="$1"
  local value="$2"
  printf '%s' "$value" > "$secrets_dir/$name"
  chgrp "$secret_gid" "$secrets_dir/$name"
  chmod 0440 "$secrets_dir/$name"
}

write_secret ARES_SECRET_KEY "$(openssl rand -hex 32)"
write_secret ARES_POSTGRES_PASSWORD "$(openssl rand -hex 32)"
write_secret ARES_APP_DB_PASSWORD "$(openssl rand -hex 32)"
write_secret ARES_REDIS_PASSWORD "$(openssl rand -hex 32)"
write_secret ARES_GRAFANA_ADMIN_PASSWORD "$(openssl rand -hex 32)"
write_secret ARES_SYSMON_INGEST_KEY "$(openssl rand -hex 32)"
write_secret ARES_HOST_MONITOR_INGEST_KEY "$(openssl rand -hex 32)"
write_secret ARES_CAPTURE_AGENT_KEY "$(openssl rand -hex 32)"
write_secret ARES_CAPTURE_ANALYZER_KEY "$(openssl rand -hex 32)"
write_secret ARES_CAPTURE_ENCRYPTION_KEY "$(openssl rand -base64 32 | tr -d '\n')"
write_secret PGBACKREST_REPO1_CIPHER_PASS "$(openssl rand -hex 32)"
write_secret ARES_SCIM_TOKEN "$(openssl rand -hex 32)"
write_secret ARES_SMTP_PASSWORD ""
write_secret ARES_ENTRA_CLIENT_SECRET ""
write_secret ARES_DEFENDER_CLIENT_SECRET ""
write_secret ARES_WAZUH_INGEST_KEY "$(openssl rand -hex 32)"
write_secret ARES_ALERT_WEBHOOK_URL ""
python3 scripts/secret-recovery-check.py create \
  "$secrets_dir/ARES_CAPTURE_ENCRYPTION_KEY" \
  "$secrets_dir/ARES_CAPTURE_KEY_RECOVERY_CHALLENGE"
chgrp "$secret_gid" "$secrets_dir/ARES_CAPTURE_KEY_RECOVERY_CHALLENGE"

cat > .env.production <<EOF
ARES_DOMAIN=$domain
ARES_SECRETS_DIR=$secrets_dir
ARES_SECRETS_GID=$secret_gid
ARES_PGBACKREST_REPO_PATH=/var/lib/ares/pgbackrest
ARES_GRAFANA_ADMIN_USER=ares-admin
ARES_MODEL=qwen3:8b
ARES_OLLAMA_URL=http://ollama:11434
ARES_SENSOR_ENABLED=false
ARES_SENSOR_TENANT_ID=
ARES_SENSOR_INTERFACE=
ARES_SENSOR_UPDATE_RULES=true
ARES_SENSOR_RETENTION_DAYS=30
ARES_ZEEK_ENABLED=false
ARES_ZEEK_TENANT_ID=
ARES_ZEEK_RETENTION_DAYS=7
ARES_SYSMON_TENANT_ID=
ARES_CAPTURE_ENABLED=false
ARES_CAPTURE_API_URL=https://$domain
ARES_CAPTURE_RETENTION_HOURS=24
ARES_MONITORING_ENABLED=false
ARES_ENTRA_ENABLED=false
ARES_ENTRA_REQUIRED=false
ARES_ENTRA_TENANT_ID=
ARES_ENTRA_CLIENT_ID=
ARES_ENTRA_REDIRECT_URI=
ARES_SMTP_HOST=
ARES_SMTP_PORT=587
ARES_SMTP_USERNAME=
ARES_SMTP_FROM=
ARES_SMTP_STARTTLS=true
ARES_SMTP_IMPLICIT_TLS=false
ARES_SCIM_ENABLED=false
ARES_SCIM_TENANT_ID=
ARES_SCIM_GROUP_ROLE_MAP={}
ARES_DEFENDER_XDR_ENABLED=false
ARES_DEFENDER_ENTRA_TENANT_ID=
ARES_DEFENDER_CLIENT_ID=
ARES_DEFENDER_ARES_TENANT_ID=
ARES_DEFENDER_SYNC_USER_ID=
ARES_DEFENDER_SYNC_INTERVAL_SECONDS=300
ARES_DEFENDER_SYNC_OVERLAP_MINUTES=15
ARES_DEFENDER_SYNC_INITIAL_LOOKBACK_HOURS=24
ARES_WAZUH_TENANT_ID=
ARES_WAZUH_SYNC_USER_ID=
EOF
chmod 0600 .env.production
echo "Created .env.production and protected secret files in $secrets_dir. Configure a dedicated SMTP relay and its password before starting the production API; the initial administrator must complete email MFA even when Entra sign-in will be required later. Register secret files with the organization's secret manager before deployment, and keep independent recoverable copies of the capture and pgBackRest encryption keys."
