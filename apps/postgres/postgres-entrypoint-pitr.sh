#!/bin/sh
set -eu

if [ "${1:-}" != "postgres" ]; then
    exec /usr/local/bin/docker-entrypoint.sh "$@"
fi

/usr/local/bin/docker-entrypoint.sh "$@" &
postgres_pid=$!
stop_postgres() {
    kill -TERM "$postgres_pid" 2>/dev/null || true
    wait "$postgres_pid" 2>/dev/null || true
}
trap stop_postgres TERM INT

attempt=0
until pg_isready -U "${POSTGRES_USER:-ares}" -d "${POSTGRES_DB:-ares}" -h 127.0.0.1 >/dev/null 2>&1; do
    if ! kill -0 "$postgres_pid" 2>/dev/null; then
        wait "$postgres_pid"
        exit $?
    fi
    attempt=$((attempt + 1))
    if [ "$attempt" -ge 90 ]; then
        echo "PostgreSQL did not become ready for pgBackRest initialization." >&2
        stop_postgres
        exit 1
    fi
    sleep 2
done

in_recovery="$(su-exec postgres psql -X -A -t -U "${POSTGRES_USER:-ares}" -d "${POSTGRES_DB:-ares}" -c 'SELECT pg_is_in_recovery()' | tr -d '[:space:]')"
if [ "$in_recovery" = "t" ]; then
    echo "PostgreSQL is applying archived WAL; pgBackRest startup check will run after recovery."
elif [ -s /var/lib/pgbackrest/archive/ares/archive.info ]; then
    su-exec postgres pgbackrest --stanza=ares check
else
    su-exec postgres pgbackrest --stanza=ares stanza-create
    su-exec postgres pgbackrest --stanza=ares check
fi

wait "$postgres_pid"
