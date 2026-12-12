#!/usr/bin/env bash
set -euo pipefail

tag="${1:-}"
if [[ ! "$tag" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$ ]]; then
  echo "Usage: ARES_IMAGE_NAMESPACE=registry.example/ares ARES_COSIGN_IDENTITY=... ARES_COSIGN_OIDC_ISSUER=... $0 <release-tag>" >&2
  exit 2
fi
: "${ARES_IMAGE_NAMESPACE:?Set ARES_IMAGE_NAMESPACE to the trusted release registry namespace}"
: "${ARES_COSIGN_IDENTITY:?Set the exact trusted release signing identity}"
: "${ARES_COSIGN_OIDC_ISSUER:?Set the trusted OIDC issuer URL}"
for command in docker cosign jq; do
  command -v "$command" >/dev/null 2>&1 || { echo "Required deployment verification tool not found: $command" >&2; exit 2; }
done
bash scripts/production-preflight.sh

export ARES_RELEASE_TAG="$tag"
services=(api web sensor zeek capture-analyzer postgres)
images=(
  "$ARES_IMAGE_NAMESPACE/api:$ARES_RELEASE_TAG"
  "$ARES_IMAGE_NAMESPACE/web:$ARES_RELEASE_TAG"
  "$ARES_IMAGE_NAMESPACE/sensor:$ARES_RELEASE_TAG"
  "$ARES_IMAGE_NAMESPACE/zeek:$ARES_RELEASE_TAG"
  "$ARES_IMAGE_NAMESPACE/capture-analyzer:$ARES_RELEASE_TAG"
  "$ARES_IMAGE_NAMESPACE/postgres:$ARES_RELEASE_TAG"
)

for image in "${images[@]}"; do
  verified="$(cosign verify --certificate-identity="$ARES_COSIGN_IDENTITY" --certificate-oidc-issuer="$ARES_COSIGN_OIDC_ISSUER" "$image")"
  digest="$(printf '%s' "$verified" | jq -er '.[0].critical.image["docker-manifest-digest"]')"
  if [[ ! "$digest" =~ ^sha256:[a-f0-9]{64}$ ]]; then
    echo "Cosign returned an invalid manifest digest for $image." >&2
    exit 1
  fi
  cosign verify-attestation --type cyclonedx --certificate-identity="$ARES_COSIGN_IDENTITY" \
    --certificate-oidc-issuer="$ARES_COSIGN_OIDC_ISSUER" "$image" >/dev/null
  repository="${image%:*}"
  docker pull "$repository@$digest" >/dev/null
  image_id="$(docker image inspect "$repository@$digest" --format '{{.Id}}')"
  docker image tag "$image_id" "$image"
done

compose=(docker compose --env-file .env.production -f docker-compose.yml -f docker-compose.prod.yml)
if grep -Eq '^ARES_MONITORING_ENABLED=true$' .env.production; then compose+=(-f docker-compose.monitoring.yml); fi
if grep -Eq '^ARES_SENSOR_ENABLED=true$' .env.production; then compose+=(--profile sensor); fi
if grep -Eq '^ARES_CAPTURE_ENABLED=true$' .env.production; then compose+=(--profile capture); fi
if grep -Eq '^ARES_ZEEK_ENABLED=true$' .env.production; then compose+=(--profile zeek); fi
"${compose[@]}" up -d --no-build --remove-orphans
echo "Verified release $ARES_RELEASE_TAG and started the core ARES services."
