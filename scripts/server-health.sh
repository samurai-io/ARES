#!/usr/bin/env bash
set -euo pipefail

for command in docker curl; do
  command -v "$command" >/dev/null 2>&1 || {
    echo "Required health-check command not found: $command" >&2
    exit 2
  }
done

compose=(docker compose --env-file .env.production -f docker-compose.yml -f docker-compose.prod.yml)
if grep -Eq '^ARES_MONITORING_ENABLED=true$' .env.production; then compose+=(-f docker-compose.monitoring.yml); fi
if grep -Eq '^ARES_SENSOR_ENABLED=true$' .env.production; then compose+=(--profile sensor); fi
if grep -Eq '^ARES_CAPTURE_ENABLED=true$' .env.production; then compose+=(--profile capture); fi
if grep -Eq '^ARES_ZEEK_ENABLED=true$' .env.production; then compose+=(--profile zeek); fi

"${compose[@]}" ps
"${compose[@]}" exec -T api python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8000/api/v1/ready', timeout=5).read().decode())"

domain="$(sed -n 's/^ARES_DOMAIN=//p' .env.production | tail -n1)"
curl --fail --silent --show-error --max-time 10 "https://$domain/api/v1/ready" >/dev/null
curl --fail --silent --show-error --max-time 10 "https://$domain/healthz" >/dev/null

if grep -Eq '^ARES_MONITORING_ENABLED=true$' .env.production; then
  curl --fail --silent --show-error --max-time 10 http://127.0.0.1:3000/api/health >/dev/null
  curl --fail --silent --show-error --max-time 10 http://127.0.0.1:9090/-/healthy >/dev/null
  curl --fail --silent --show-error --max-time 10 http://127.0.0.1:9093/-/healthy >/dev/null
  curl --fail --silent --show-error --max-time 10 http://127.0.0.1:3100/ready >/dev/null
  curl --fail --silent --show-error --max-time 10 http://127.0.0.1:3200/ready >/dev/null
fi
