#!/usr/bin/env bash
set -euo pipefail

source_dir="${1:-}"
rto_target_seconds="${ARES_BACKUP_RTO_SECONDS:-14400}"
drill_started="$(date -u +%s)"
if [[ -z "$source_dir" || ! -d "$source_dir" ]]; then
  echo "Usage: $0 <backup-directory>" >&2
  exit 2
fi
source_dir="$(realpath "$source_dir")"
for item in postgres.dump evidence.tar.gz database-manifest.tsv capture-key-recovery.json SHA256SUMS; do
  if [[ ! -f "$source_dir/$item" ]]; then
    echo "Backup is missing $item" >&2
    exit 2
  fi
done
(cd "$source_dir" && sha256sum -c SHA256SUMS)
secrets_dir="${ARES_SECRETS_DIR:-}"
if [[ -z "$secrets_dir" && -f .env.production ]]; then
  secrets_dir="$(sed -n 's/^ARES_SECRETS_DIR=//p' .env.production | tail -n1)"
fi
if [[ -n "$secrets_dir" ]]; then
  python3 scripts/secret-recovery-check.py verify \
    "$secrets_dir/ARES_CAPTURE_ENCRYPTION_KEY" "$source_dir/capture-key-recovery.json"
fi

docker run --rm --network none --tmpfs /var/lib/postgresql/data:rw,nosuid,size=1g \
  -v "$source_dir:/backup:ro" --entrypoint sh postgres:18.6-alpine -ec '
    install -d -o postgres -g postgres /var/lib/postgresql/data
    su-exec postgres initdb -D /var/lib/postgresql/data
    su-exec postgres pg_ctl -D /var/lib/postgresql/data -o "-c listen_addresses= -p 55432" -w start
    su-exec postgres createdb -p 55432 ares_restore_drill
    pg_restore --no-owner --no-acl --exit-on-error -U postgres -p 55432 \
      -d ares_restore_drill /backup/postgres.dump
    version="$(psql -U postgres -p 55432 -d ares_restore_drill -Atqc "SELECT version_num FROM alembic_version")"
    if [ "$version" = "" ]; then echo "Alembic version is missing" >&2; exit 1; fi
    tables="$(psql -U postgres -p 55432 -d ares_restore_drill -Atqc "SELECT count(*) FROM information_schema.tables WHERE table_schema = current_schema()")"
    if [ "$tables" -lt 10 ]; then echo "Restored schema is incomplete" >&2; exit 1; fi
    while IFS="$(printf "\\t")" read -r table expected; do
      case "$table" in ""|*[!A-Za-z0-9_]*) echo "Invalid table in backup manifest" >&2; exit 1 ;; esac
      actual="$(psql -U postgres -p 55432 -d ares_restore_drill -Atqc "SELECT count(*) FROM public.\"$table\"")"
      if [ "$actual" != "$expected" ]; then
        echo "Restored row count differs for $table: expected $expected, got $actual" >&2
        exit 1
      fi
    done < /backup/database-manifest.tsv
    echo "Database restore succeeded at schema $version; all manifest row counts matched across $tables tables"
    su-exec postgres pg_ctl -D /var/lib/postgresql/data -m fast -w stop
  '

docker run --rm --network none -v "$source_dir:/backup:ro" \
  --entrypoint sh alpine:3.22 -ec '
    mkdir -p /tmp/evidence
    expected_count="$(tar -tzf /backup/evidence.tar.gz | grep -cv "/$" || true)"
    tar -xzf /backup/evidence.tar.gz -C /tmp/evidence
    count="$(find /tmp/evidence -type f | wc -l)"
    expected_count="${expected_count:-0}"
    if [ "$count" -ne "$expected_count" ]; then
      echo "Restored evidence file count differs: expected $expected_count, got $count" >&2
      exit 1
    fi
    echo "Evidence restore succeeded; all $count files extracted in an isolated temporary directory"
  '

drill_elapsed="$(( $(date -u +%s) - drill_started ))"
echo "Restore drill elapsed ${drill_elapsed}s; recovery target is ${rto_target_seconds}s."
if (( drill_elapsed > rto_target_seconds )); then
  echo "Restore drill exceeded the configured recovery time objective." >&2
  exit 1
fi
echo "Restore drill passed. No production database or evidence volume was changed."
