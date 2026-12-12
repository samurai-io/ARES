#!/bin/sh
set -eu

OLLAMA_HOST=0.0.0.0:11434 OLLAMA_NO_CLOUD=1 ollama serve &
server_pid=$!
finish() {
  kill "$server_pid" 2>/dev/null || true
  wait "$server_pid" 2>/dev/null || true
}
trap finish EXIT INT TERM

attempt=0
until OLLAMA_HOST=127.0.0.1:11434 ollama list >/dev/null 2>&1; do
  attempt=$((attempt + 1))
  if [ "$attempt" -ge 90 ]; then
    echo "Ollama failed to become ready." >&2
    exit 1
  fi
  sleep 1
done

model_file=/models/Qwen3-0.6B-Q4_K_M.gguf
model_name=${ARES_MODEL:-qwen3:0.6b}
if [ "$model_name" = "qwen3:0.6b" ] && [ -r "$model_file" ] && ! OLLAMA_HOST=127.0.0.1:11434 ollama show "$model_name" >/dev/null 2>&1; then
  cat > /tmp/ares-local-model.Modelfile <<'EOF'
FROM /models/Qwen3-0.6B-Q4_K_M.gguf
PARAMETER num_ctx 4096
PARAMETER num_predict 1400
PARAMETER temperature 0.2
EOF
  OLLAMA_HOST=127.0.0.1:11434 ollama create "$model_name" -f /tmp/ares-local-model.Modelfile
fi

wait "$server_pid"
