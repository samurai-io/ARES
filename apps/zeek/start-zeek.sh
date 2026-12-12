#!/usr/bin/env bash
set -euo pipefail

interface="${ARES_ZEEK_INTERFACE:-}"
if [[ ! "$interface" =~ ^[A-Za-z0-9_.:-]{1,64}$ ]]; then
  echo "Set ARES_SENSOR_INTERFACE to an authorized Linux interface." >&2
  exit 2
fi

umask 022
mkdir -p /var/log/zeek
cd /var/log/zeek

zeek -i "$interface" \
  -e 'redef LogAscii::use_json = T; redef Log::default_rotation_interval = 1hr;' &
zeek_pid=$!
heartbeat=/var/log/zeek/zeek-heartbeat
heartbeat_loop() {
  local cleanup_counter=0
  while kill -0 "$zeek_pid" 2>/dev/null; do
    date -u +%Y-%m-%dT%H:%M:%SZ > "$heartbeat"
    cleanup_counter=$((cleanup_counter + 1))
    if (( cleanup_counter >= 720 )); then
      find /var/log/zeek -maxdepth 1 -type f -name '*.log' \
        ! -name 'conn.log' ! -name 'dns.log' ! -name 'ssl.log' ! -name 'notice.log' \
        -mmin +2880 -delete
      cleanup_counter=0
    fi
    sleep 5
  done
}
heartbeat_loop &
heartbeat_pid=$!

stop_zeek() {
  kill -TERM "$zeek_pid" 2>/dev/null || true
  kill "$heartbeat_pid" 2>/dev/null || true
  wait "$zeek_pid" 2>/dev/null || true
  wait "$heartbeat_pid" 2>/dev/null || true
  rm -f "$heartbeat"
}
trap stop_zeek TERM INT

if wait "$zeek_pid"; then
  status=0
else
  status=$?
fi
kill "$heartbeat_pid" 2>/dev/null || true
wait "$heartbeat_pid" 2>/dev/null || true
rm -f "$heartbeat"
exit "$status"
