#!/bin/sh
set -eu

if [ -n "${ARES_CAPTURE_ANALYZER_KEY_FILE:-}" ]; then
    ARES_CAPTURE_ANALYZER_KEY="$(cat "$ARES_CAPTURE_ANALYZER_KEY_FILE")"
    export ARES_CAPTURE_ANALYZER_KEY
fi
if [ -n "${ARES_CAPTURE_ENCRYPTION_KEY_FILE:-}" ]; then
    ARES_CAPTURE_ENCRYPTION_KEY="$(cat "$ARES_CAPTURE_ENCRYPTION_KEY_FILE")"
    export ARES_CAPTURE_ENCRYPTION_KEY
fi

exec python /app/capture_analyzer.py "$@"
