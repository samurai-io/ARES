#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ -z "${RESTIC_REPOSITORY:-}" || -z "${RESTIC_PASSWORD_FILE:-}" ]]; then
  echo "Set RESTIC_REPOSITORY and RESTIC_PASSWORD_FILE before synchronizing the PITR archive." >&2
  exit 2
fi
[[ -r "$RESTIC_PASSWORD_FILE" ]] || { echo "Restic password file is not readable." >&2; exit 2; }
command -v restic >/dev/null 2>&1 || { echo "Restic is required." >&2; exit 2; }

repo_path="${ARES_PGBACKREST_REPO_PATH:-}"
if [[ -z "$repo_path" && -f .env.production ]]; then
  repo_path="$(sed -n 's/^ARES_PGBACKREST_REPO_PATH=//p' .env.production | tail -n1)"
fi
if [[ -z "$repo_path" || ! -d "$repo_path" || ! -r "$repo_path/archive/ares/archive.info" ]]; then
  echo "Set ARES_PGBACKREST_REPO_PATH to a readable pgBackRest repository with the ARES stanza." >&2
  exit 2
fi
restic snapshots --repo "$RESTIC_REPOSITORY" --tag ares-pitr >/dev/null
restic backup --repo "$RESTIC_REPOSITORY" --retry-lock 5m \
  --host "${ARES_RESTIC_HOST:-$(hostname -f)}" --tag ares-pitr "$repo_path"

textfile_dir="${ARES_NODE_EXPORTER_TEXTFILE_DIR:-/var/lib/node_exporter/textfile_collector}"
if mkdir -p "$textfile_dir" 2>/dev/null; then
  marker_tmp="$textfile_dir/ares-pitr-offsite.prom.$$"
  {
    echo '# HELP ares_pitr_offsite_last_success_timestamp_seconds Unix time of the last encrypted off-host PITR repository snapshot.'
    echo '# TYPE ares_pitr_offsite_last_success_timestamp_seconds gauge'
    printf 'ares_pitr_offsite_last_success_timestamp_seconds %s\n' "$(date -u +%s)"
  } > "$marker_tmp"
  chmod 0644 "$marker_tmp"
  mv -f "$marker_tmp" "$textfile_dir/ares-pitr-offsite.prom"
fi
echo "Encrypted off-host pgBackRest archive snapshot completed."
