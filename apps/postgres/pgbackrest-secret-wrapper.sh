#!/bin/sh
set -eu

if [ -n "${PGBACKREST_REPO1_CIPHER_PASS_FILE:-}" ]; then
    if [ ! -r "$PGBACKREST_REPO1_CIPHER_PASS_FILE" ]; then
        echo "pgBackRest encryption key file is missing or unreadable." >&2
        exit 2
    fi
    PGBACKREST_REPO1_CIPHER_PASS="$(cat "$PGBACKREST_REPO1_CIPHER_PASS_FILE")"
    if [ -z "$PGBACKREST_REPO1_CIPHER_PASS" ]; then
        echo "pgBackRest encryption key file is empty." >&2
        exit 2
    fi
    export PGBACKREST_REPO1_CIPHER_PASS
fi

if [ -n "${POSTGRES_PASSWORD_FILE:-}" ]; then
    if [ ! -r "$POSTGRES_PASSWORD_FILE" ]; then
        echo "PostgreSQL password file is missing or unreadable." >&2
        exit 2
    fi
    PGPASSWORD="$(cat "$POSTGRES_PASSWORD_FILE")"
    export PGPASSWORD
elif [ -n "${POSTGRES_PASSWORD:-}" ]; then
    PGPASSWORD="$POSTGRES_PASSWORD"
    export PGPASSWORD
fi

exec /usr/bin/pgbackrest "$@"
