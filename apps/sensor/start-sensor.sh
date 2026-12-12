#!/usr/bin/env bash
set -euo pipefail

if [[ -n "${ARES_CAPTURE_AGENT_KEY_FILE:-}" ]]; then
  ARES_CAPTURE_AGENT_KEY="$(cat "$ARES_CAPTURE_AGENT_KEY_FILE")"
  export ARES_CAPTURE_AGENT_KEY
fi
if [[ -n "${ARES_CAPTURE_ENCRYPTION_KEY_FILE:-}" ]]; then
  ARES_CAPTURE_ENCRYPTION_KEY="$(cat "$ARES_CAPTURE_ENCRYPTION_KEY_FILE")"
  export ARES_CAPTURE_ENCRYPTION_KEY
fi

interface="${ARES_SENSOR_INTERFACE:-}"
if [[ ! "$interface" =~ ^[A-Za-z0-9_.:-]{1,64}$ ]]; then
  echo "Set ARES_SENSOR_INTERFACE to an authorized host interface name." >&2
  exit 2
fi
if ! ip link show "$interface" >/dev/null 2>&1; then
  echo "Host interface '$interface' is not visible to the sensor container." >&2
  exit 2
fi

mkdir -p /var/log/suricata /var/lib/suricata/rules
if [[ "${ARES_SENSOR_UPDATE_RULES:-true}" == "true" ]]; then
  suricata-update
fi

python3 - <<'PY'
import yaml

source = "/etc/suricata/suricata.yaml"
target = "/tmp/ares-suricata.yaml"
with open(source, encoding="utf-8") as stream:
    config = yaml.safe_load(stream)

eve = None
for output in config.get("outputs", []):
    if "eve-log" in output:
        eve = output["eve-log"]
    else:
        for value in output.values():
            if isinstance(value, dict) and "enabled" in value:
                value["enabled"] = False

if not isinstance(eve, dict):
    raise SystemExit("The installed Suricata configuration has no EVE JSON output")

config["run-as"] = {"user": "suricata", "group": "suricata"}
config["pid-file"] = "/tmp/ares-suricata.pid"
eve["enabled"] = True
eve["filetype"] = "regular"
eve["filename"] = "eve-%Y-%m-%d-%H.json"
eve["rotate-interval"] = "hour"
eve["filemode"] = 644
eve["types"] = [
    {
        "alert": {
            "payload": "no",
            "payload-printable": "no",
            "packet": "no",
            "metadata": "yes",
        }
    },
    {"stats": {"totals": "yes", "threads": "no", "deltas": "no", "interval": 60}},
]

with open(target, "w", encoding="utf-8") as stream:
    yaml.safe_dump(config, stream, sort_keys=False)
PY

chown -R suricata:suricata /var/log/suricata /var/lib/suricata
chmod 0755 /var/log/suricata
find /var/log/suricata -maxdepth 1 -type f -name 'eve-*.json' -exec chmod 0644 {} +
find /var/log/suricata -maxdepth 1 -type f -name 'eve-*.json' -mmin +2880 -delete
suricata -T -c /tmp/ares-suricata.yaml -i "$interface"

capture_worker_pid=""
if [[ "${ARES_CAPTURE_ENABLED:-false}" == "true" ]]; then
  if [[ ! "${ARES_CAPTURE_API_URL:-}" =~ ^https:// ]] || [[ -z "${ARES_CAPTURE_AGENT_KEY:-}" ]] || [[ -z "${ARES_CAPTURE_ENCRYPTION_KEY:-}" ]]; then
    echo "Bounded packet capture requires an HTTPS API URL plus agent and encryption keys." >&2
    exit 2
  fi
  python3 /usr/local/bin/capture-worker.py &
  capture_worker_pid=$!
fi

suricata -c /tmp/ares-suricata.yaml -i "$interface" -l /var/log/suricata &
sensor_pid=$!
heartbeat="/var/log/suricata/sensor-heartbeat"
heartbeat_loop() {
  local cleanup_counter=0
  while kill -0 "$sensor_pid" 2>/dev/null; do
    date -u +%Y-%m-%dT%H:%M:%SZ > "$heartbeat"
    cleanup_counter=$((cleanup_counter + 1))
    if (( cleanup_counter >= 720 )); then
      find /var/log/suricata -maxdepth 1 -type f -name 'eve-*.json' -mmin +2880 -delete
      cleanup_counter=0
    fi
    sleep 5
  done
}
heartbeat_loop &
heartbeat_pid=$!
stop_sensor() {
  if [[ -n "$capture_worker_pid" ]]; then kill "$capture_worker_pid" 2>/dev/null || true; fi
  kill -TERM "$sensor_pid" 2>/dev/null || true
  kill "$heartbeat_pid" 2>/dev/null || true
  wait "$sensor_pid" 2>/dev/null || true
  wait "$heartbeat_pid" 2>/dev/null || true
  rm -f "$heartbeat"
}
trap stop_sensor TERM INT

if wait "$sensor_pid"; then
  sensor_status=0
else
  sensor_status=$?
fi
kill "$heartbeat_pid" 2>/dev/null || true
wait "$heartbeat_pid" 2>/dev/null || true
if [[ -n "$capture_worker_pid" ]]; then kill "$capture_worker_pid" 2>/dev/null || true; wait "$capture_worker_pid" 2>/dev/null || true; fi
rm -f "$heartbeat"
exit "$sensor_status"
