#!/bin/sh
# Load the local checkpoint into this deployment's isolated model store.
set -eu
here=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
run=${1:?Usage: install.sh RUN_DIRECTORY BASE_DIRECTORY}
base=${2:?Specify the original local Qwen3 model directory}
[ -s "$run/training.json" ] && [ -s "$run/provenance.json" ] && [ -s "$run/merged/model.safetensors" ]
if "$here/start.sh" exec -T model ollama show ares-defense-review:v1 >/dev/null 2>&1; then
    echo "The v1 model already exists." >&2
    exit 1
fi
staging=$("$here/start.sh" exec -T model mktemp -d)
cleanup(){ "$here/start.sh" exec -T model rm -rf -- "$staging"; }
trap cleanup EXIT
"$here/start.sh" cp "$run/merged/." "model:$staging/"
"$here/start.sh" cp "$base/config.json" "model:$staging/config.json"
"$here/start.sh" exec -T model sh -c 'cd "$1" && cat > Modelfile && ollama create ares-defense-review:v1 -f Modelfile -q q8_0' sh "$staging" <<'EOF'
FROM .
PARAMETER num_ctx 2048
PARAMETER num_predict 96
PARAMETER temperature 0
EOF
"$here/start.sh" exec -T model ollama show ares-defense-review:v1
