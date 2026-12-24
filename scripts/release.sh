#!/usr/bin/env bash
# Build an auditable local/platform release:
#   dist/<version>/bin/{ares,ares-recorder,ares-egress-proxy}
#   dist/<version>/sbom.cdx.json          (CycloneDX generated from module graph)
#   dist/<version>/SHA256SUMS
#   dist/<version>/provenance.intoto.jsonl (in-toto/SLSA-style provenance)
#
# Explicit package paths only; no recursive `go build ./...` and no traversal of
# local data/keys directories.
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION="${1:-${VERSION:-}}"
if [ -z "$VERSION" ]; then
  VERSION="$(git describe --tags --always --dirty 2>/dev/null || date -u +%Y%m%dT%H%M%SZ)"
fi
case "$VERSION" in
  ""|*[!A-Za-z0-9._-]*) echo "release: invalid version label '$VERSION'" >&2; exit 2 ;;
esac

OUT="dist/${VERSION}"
rm -rf "$OUT"
mkdir -p "$OUT/bin"

COMMIT="${GITHUB_SHA:-$(git rev-parse HEAD 2>/dev/null || echo unknown)}"
DIRTY="${RELEASE_DIRTY:-$(git status --porcelain 2>/dev/null | head -1 || true)}"
STARTED="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
BUILDER="${GITHUB_SERVER_URL:-local}/$(hostname)"
if [ -n "${GITHUB_SERVER_URL:-}" ]; then
  BUILDER="${GITHUB_SERVER_URL}/${GITHUB_REPOSITORY:-samurai-io/ares}/.github/workflows/release.yml"
fi

export CGO_ENABLED=0
for name in ares ares-recorder ares-egress-proxy; do
  echo "release: building cmd/${name}"
  go build -mod=readonly -trimpath -buildvcs=false -ldflags "-s -w" -o "${OUT}/bin/${name}" "./cmd/${name}"
done

python3 scripts/sbom.py --output "${OUT}/sbom.cdx.json" --version "$VERSION"

if command -v sha256sum >/dev/null 2>&1; then
  SHA_CMD=(sha256sum)
elif command -v shasum >/dev/null 2>&1; then
  SHA_CMD=(shasum -a 256)
else
  echo "release: sha256sum or shasum is required" >&2; exit 1
fi
(
  cd "$OUT"
  : > SHA256SUMS
  for f in bin/ares bin/ares-recorder bin/ares-egress-proxy sbom.cdx.json; do
    "${SHA_CMD[@]}" "$f" >> SHA256SUMS
  done
)

FINISHED="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
python3 scripts/provenance.py \
  --dist-dir "$OUT" \
  --output "${OUT}/provenance.intoto.jsonl" \
  --version "$VERSION" \
  --commit "$COMMIT" \
  --dirty "$DIRTY" \
  --started "$STARTED" \
  --finished "$FINISHED" \
  --builder "$BUILDER"

python3 scripts/verify_release.py --dist "$OUT"
echo "release: artifacts written to ${OUT}"
