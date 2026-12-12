#!/usr/bin/env bash
set -euo pipefail

model_dir="${ARES_LOCAL_MODEL_DIR:-./data/models}"
model_file="$model_dir/Qwen3-0.6B-Q4_K_M.gguf"
tmp_file="$model_file.part"
expected_sha256='ac2d97712095a558e31573f62f466a3f9d93990898b0ec79d7c974c1780d524a'
url='https://huggingface.co/unsloth/Qwen3-0.6B-GGUF/resolve/main/Qwen3-0.6B-Q4_K_M.gguf'

mkdir -p "$model_dir"
curl --fail --location --retry 3 "$url" --output "$tmp_file"
printf '%s  %s\n' "$expected_sha256" "$tmp_file" | sha256sum --check --status || {
  rm -f "$tmp_file"
  echo 'Downloaded model checksum does not match the published file.' >&2
  exit 1
}
mv "$tmp_file" "$model_file"
printf 'Installed checksum-verified model at %s\n' "$model_file"
