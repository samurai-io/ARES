#!/usr/bin/env bash
set -euo pipefail

if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
  echo "Install Docker Engine and the Docker Compose plugin for your Linux distribution, then rerun this script." >&2
  exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
  echo "Install Python 3 for secret recovery checks, then rerun this script." >&2
  exit 1
fi
bash scripts/production-preflight.sh
compose=(docker compose --env-file .env.production -f docker-compose.yml -f docker-compose.prod.yml)
if grep -Eq '^ARES_MONITORING_ENABLED=true$' .env.production; then compose+=(-f docker-compose.monitoring.yml); fi
if grep -Eq '^ARES_SENSOR_ENABLED=true$' .env.production; then compose+=(--profile sensor); fi
if grep -Eq '^ARES_CAPTURE_ENABLED=true$' .env.production; then compose+=(--profile capture); fi
if grep -Eq '^ARES_ZEEK_ENABLED=true$' .env.production; then compose+=(--profile zeek); fi
"${compose[@]}" config --quiet
"${compose[@]}" build --pull
"${compose[@]}" up -d --remove-orphans
"${compose[@]}" ps
