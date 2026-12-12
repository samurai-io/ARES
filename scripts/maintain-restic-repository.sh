#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ "${ARES_RESTIC_MAINTENANCE_CONFIRM:-}" != "I_ACKNOWLEDGE_PRUNE" ]]; then
  echo "Refusing repository maintenance without explicit backup-host confirmation." >&2
  exit 2
fi
if [[ -z "${RESTIC_REPOSITORY:-}" || -z "${RESTIC_PASSWORD_FILE:-}" ]]; then
  echo "Set a local RESTIC_REPOSITORY path and RESTIC_PASSWORD_FILE." >&2
  exit 2
fi
if [[ -z "${ARES_RESTIC_HOST:-}" || -z "${ARES_RESTIC_ADMIN_HOST:-}" ]]; then
  echo "Set the application snapshot host and this backup host's expected hostname." >&2
  exit 2
fi
if [[ "$(hostname -f)" != "$ARES_RESTIC_ADMIN_HOST" ]]; then
  echo "Repository pruning is restricted to $ARES_RESTIC_ADMIN_HOST." >&2
  exit 2
fi
command -v restic >/dev/null 2>&1 || { echo "restic is required." >&2; exit 2; }
[[ -r "$RESTIC_PASSWORD_FILE" ]] || { echo "Restic password file is not readable." >&2; exit 2; }

repository="$(realpath -e "$RESTIC_REPOSITORY")"
if [[ "$repository" == "/" || ! -d "$repository" || ! -f "$repository/config" ]]; then
  echo "Refusing maintenance: RESTIC_REPOSITORY is not a local Restic repository directory." >&2
  exit 2
fi

restic snapshots --repo "$repository" --host "$ARES_RESTIC_HOST" --tag ares-x >/dev/null
restic check --repo "$repository" --retry-lock 5m
restic forget --repo "$repository" --retry-lock 5m \
  --host "$ARES_RESTIC_HOST" --tag ares-x --group-by host,tags \
  --keep-within 30d --keep-daily 14 --keep-weekly 8 --keep-monthly 12 --prune
restic forget --repo "$repository" --retry-lock 5m \
  --host "$ARES_RESTIC_HOST" --tag ares-pitr --group-by host,tags \
  --keep-last 96 --keep-daily 14 --keep-weekly 8 --keep-monthly 12 --prune
echo "Off-host retention and prune completed on $ARES_RESTIC_ADMIN_HOST."
