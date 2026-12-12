#!/usr/bin/env bash
set -euo pipefail

url="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
compose=(docker compose --env-file .env.production -f docker-compose.yml -f docker-compose.prod.yml)
curl --fail --silent --show-error "$url" | "${compose[@]}" exec -T api python -m ares_api.kev_sync
