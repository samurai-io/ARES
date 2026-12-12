#!/usr/bin/env bash
set -euo pipefail

if [[ -z "${RESTIC_REPOSITORY:-}" || -z "${RESTIC_PASSWORD_FILE:-}" ]]; then
  echo "Set RESTIC_REPOSITORY and RESTIC_PASSWORD_FILE before an off-host restore drill." >&2
  exit 2
fi
command -v restic >/dev/null 2>&1 || { echo "restic is required." >&2; exit 2; }
command -v docker >/dev/null 2>&1 || { echo "docker is required." >&2; exit 2; }
[[ -r "$RESTIC_PASSWORD_FILE" ]] || { echo "Restic password file is not readable." >&2; exit 2; }

restic_host="${ARES_RESTIC_HOST:-$(hostname -f)}"
rto_target_seconds="${ARES_BACKUP_RTO_SECONDS:-14400}"
started_at="$(date +%s)"
restore_root="$(mktemp -d)"
trap 'rm -rf "$restore_root"' EXIT

restic restore latest --repo "$RESTIC_REPOSITORY" \
  --retry-lock 5m --host "$restic_host" --tag ares-x --target "$restore_root"
mapfile -t manifests < <(find "$restore_root" -type f -name SHA256SUMS -print)
if (( ${#manifests[@]} != 1 )); then
  echo "Expected one backup set in the latest Restic snapshot; found ${#manifests[@]}." >&2
  exit 1
fi
backup_dir="$(dirname "${manifests[0]}")"
./scripts/restore-drill.sh "$backup_dir"
elapsed_seconds=$(( $(date +%s) - started_at ))
if (( elapsed_seconds > rto_target_seconds )); then
  echo "Off-host restore drill exceeded the ${rto_target_seconds}s recovery target (${elapsed_seconds}s)." >&2
  exit 1
fi
echo "PASS: encrypted off-host backup downloaded and restored in ${elapsed_seconds}s (target ${rto_target_seconds}s)."
