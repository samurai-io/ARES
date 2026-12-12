#!/usr/bin/env bash
set -euo pipefail

tag="${1:-}"
if [[ ! "$tag" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$ ]]; then
  echo "Usage: ARES_IMAGE_NAMESPACE=registry.example/ares $0 <immutable-release-tag>" >&2
  exit 2
fi
: "${ARES_IMAGE_NAMESPACE:?Set ARES_IMAGE_NAMESPACE to the release registry namespace}"
: "${ARES_COSIGN_IDENTITY:?Set the exact trusted release signing identity}"
: "${ARES_COSIGN_OIDC_ISSUER:?Set the trusted OIDC issuer URL}"
for command in docker trivy syft cosign; do
  command -v "$command" >/dev/null 2>&1 || { echo "Required release tool not found: $command" >&2; exit 2; }
done
ARES_RELEASE_TAG="$tag"
export ARES_RELEASE_TAG
services=(api web sensor zeek capture-analyzer postgres)
images=(
  "$ARES_IMAGE_NAMESPACE/api:$ARES_RELEASE_TAG"
  "$ARES_IMAGE_NAMESPACE/web:$ARES_RELEASE_TAG"
  "$ARES_IMAGE_NAMESPACE/sensor:$ARES_RELEASE_TAG"
  "$ARES_IMAGE_NAMESPACE/zeek:$ARES_RELEASE_TAG"
  "$ARES_IMAGE_NAMESPACE/capture-analyzer:$ARES_RELEASE_TAG"
  "$ARES_IMAGE_NAMESPACE/postgres:$ARES_RELEASE_TAG"
)
dockerfiles=(apps/api/Dockerfile apps/web/Dockerfile apps/sensor/Dockerfile apps/zeek/Dockerfile apps/analyzer/Dockerfile apps/postgres/Dockerfile)
contexts=(apps/api . apps/sensor apps/zeek apps/analyzer apps/postgres)
artifact_dir="${ARES_RELEASE_ARTIFACT_DIR:-./release-artifacts/$ARES_RELEASE_TAG}"
mkdir -p "$artifact_dir"

for index in "${!images[@]}"; do
  docker build --pull --tag "${images[$index]}" \
    --file "${dockerfiles[$index]}" "${contexts[$index]}"
done
trivy fs --scanners vuln,misconfig,secret --severity CRITICAL,HIGH --exit-code 1 \
  --skip-files .env --skip-files .env.example --skip-files .env.production \
  --skip-files .env.production.example --skip-dirs apps/api/.venv --skip-dirs node_modules \
  --skip-dirs apps/web/dist --skip-dirs release-artifacts --skip-dirs backups --skip-dirs data \
  --format json --output "$artifact_dir/repository-trivy.json" .

for index in "${!images[@]}"; do
  image="${images[$index]}"
  service="${services[$index]}"
  trivy image --severity CRITICAL,HIGH --exit-code 1 --format json \
    --output "$artifact_dir/$service-trivy.json" "$image"
  syft "$image" -o "cyclonedx-json=$artifact_dir/$service.cdx.json"
done

for index in "${!images[@]}"; do
  image="${images[$index]}"
  service="${services[$index]}"
  docker push "$image"
  cosign sign --yes "$image"
  cosign attest --yes --type cyclonedx --predicate "$artifact_dir/$service.cdx.json" "$image"
  cosign verify --certificate-identity="$ARES_COSIGN_IDENTITY" \
    --certificate-oidc-issuer="$ARES_COSIGN_OIDC_ISSUER" "$image" >/dev/null
  cosign verify-attestation --type cyclonedx \
    --certificate-identity="$ARES_COSIGN_IDENTITY" \
    --certificate-oidc-issuer="$ARES_COSIGN_OIDC_ISSUER" "$image" >/dev/null
done

echo "Release images were scanned, SBOMs were written to $artifact_dir, and signatures/attestations were published."
