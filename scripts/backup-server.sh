#!/usr/bin/env bash
set -euo pipefail
umask 077

compose=(docker compose --env-file .env.production -f docker-compose.yml -f docker-compose.prod.yml)
secrets_dir="${ARES_SECRETS_DIR:-$(sed -n 's/^ARES_SECRETS_DIR=//p' .env.production | tail -n1)}"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
target="${1:-${ARES_BACKUP_ROOT:-backups}/$stamp}"
mkdir -p "$target"
chmod 700 "$target"
target="$(realpath "$target")"
"${compose[@]}" exec -T --user postgres postgres pgbackrest --stanza=ares --type=full backup
"${compose[@]}" stop caddy web api worker
restart_app() { "${compose[@]}" up -d >/dev/null; }
trap restart_app EXIT
"${compose[@]}" exec -T postgres sh -c 'pg_dump -Fc -U "$POSTGRES_USER" "$POSTGRES_DB"' > "$target/postgres.dump"
manifest="$target/database-manifest.tsv"
: > "$manifest"
tables="$("${compose[@]}" exec -T postgres psql -U ares -d ares -Atqc "SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY tablename")"
while IFS= read -r table; do
  [[ "$table" =~ ^[A-Za-z0-9_]+$ ]] || { echo "Unexpected database table name in backup manifest." >&2; exit 1; }
  count="$("${compose[@]}" exec -T postgres psql -U ares -d ares -Atqc "SELECT count(*) FROM public.\"$table\"")"
  printf '%s\t%s\n' "$table" "$count" >> "$manifest"
done <<< "$tables"
docker run --rm -v ares-x_evidence_data:/source:ro alpine:3.22 tar -C /source -czf - . > "$target/evidence.tar.gz"
if [[ -z "$secrets_dir" || ! -r "$secrets_dir/ARES_CAPTURE_KEY_RECOVERY_CHALLENGE" ]]; then
  echo "The packet-capture key recovery challenge is missing; cannot complete the recoverable backup." >&2
  exit 1
fi
python3 scripts/secret-recovery-check.py verify \
  "$secrets_dir/ARES_CAPTURE_ENCRYPTION_KEY" \
  "$secrets_dir/ARES_CAPTURE_KEY_RECOVERY_CHALLENGE"
cp "$secrets_dir/ARES_CAPTURE_KEY_RECOVERY_CHALLENGE" "$target/capture-key-recovery.json"
(cd "$target" && sha256sum postgres.dump evidence.tar.gz database-manifest.tsv capture-key-recovery.json > SHA256SUMS)

offsite_completed=0
if [[ -n "${RESTIC_REPOSITORY:-}" ]]; then
  command -v restic >/dev/null 2>&1 || { echo "RESTIC_REPOSITORY is set but restic is not installed." >&2; exit 1; }
  if [[ -z "${RESTIC_PASSWORD_FILE:-}" || ! -r "$RESTIC_PASSWORD_FILE" ]]; then
    echo "Set RESTIC_PASSWORD_FILE to a readable, protected Restic password file." >&2
    exit 1
  fi
  restic snapshots --repo "$RESTIC_REPOSITORY" >/dev/null
  ARES_SECRETS_DIR="$secrets_dir" bash ./scripts/offsite-pitr-sync.sh
  restic backup --repo "$RESTIC_REPOSITORY" \
    --retry-lock 5m --host "${ARES_RESTIC_HOST:-$(hostname -f)}" --tag ares-x "$target"
  offsite_completed=1
  backup_root="${ARES_BACKUP_ROOT:-backups}"
  if [[ -d "$backup_root" ]]; then
    backup_root="$(realpath "$backup_root")"
    if [[ "$backup_root" != "/" && "$backup_root" != "$(pwd -P)" ]]; then
      while IFS= read -r -d '' old_backup; do
        [[ "${old_backup##*/}" =~ ^[0-9]{8}T[0-9]{6}Z$ ]] || continue
        [[ "$old_backup" != "$target" ]] || continue
        [[ -f "$old_backup/SHA256SUMS" && -f "$old_backup/postgres.dump" \
          && -f "$old_backup/evidence.tar.gz" && -f "$old_backup/database-manifest.tsv" \
          && -f "$old_backup/capture-key-recovery.json" ]] || continue
        rm -rf -- "$old_backup"
      done < <(find "$backup_root" -mindepth 1 -maxdepth 1 -type d -mtime +6 -print0)
    fi
  fi
elif [[ "${ARES_BACKUP_REQUIRE_OFFSITE:-false}" == "true" ]]; then
  echo "Off-host backups are required, but RESTIC_REPOSITORY is not configured." >&2
  exit 1
else
  echo "Warning: RESTIC_REPOSITORY is not configured; this backup remains on the server." >&2
fi

textfile_dir="${ARES_NODE_EXPORTER_TEXTFILE_DIR:-/var/lib/node_exporter/textfile_collector}"
if mkdir -p "$textfile_dir" 2>/dev/null; then
  chmod 0755 "$textfile_dir" 2>/dev/null || true
  marker_tmp="$textfile_dir/ares-backup.prom.$$"
  if ! {
    echo '# HELP ares_backup_local_last_success_timestamp_seconds Unix time of the last complete local ARES backup.' > "$marker_tmp" \
      && echo '# TYPE ares_backup_local_last_success_timestamp_seconds gauge' >> "$marker_tmp" \
      && printf 'ares_backup_local_last_success_timestamp_seconds %s\n' "$(date -u +%s)" >> "$marker_tmp" \
      && if (( offsite_completed )); then \
        echo '# HELP ares_backup_offsite_last_success_timestamp_seconds Unix time of the last complete encrypted off-host ARES backup.' >> "$marker_tmp" \
        && echo '# TYPE ares_backup_offsite_last_success_timestamp_seconds gauge' >> "$marker_tmp" \
        && printf 'ares_backup_offsite_last_success_timestamp_seconds %s\n' "$(date -u +%s)" >> "$marker_tmp"; \
      fi \
      && chmod 0644 "$marker_tmp" \
      && mv -f "$marker_tmp" "$textfile_dir/ares-backup.prom"
  }; then
    rm -f "$marker_tmp"
    echo "Warning: backup succeeded but its Prometheus freshness metric could not be written." >&2
  fi
else
  echo "Warning: backup succeeded but the node-exporter textfile directory is unavailable: $textfile_dir" >&2
fi
echo "Local backup completed: $target"
if (( offsite_completed )); then
  echo "Encrypted off-host snapshot completed in the configured Restic repository."
fi
