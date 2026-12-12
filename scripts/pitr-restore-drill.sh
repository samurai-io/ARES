#!/usr/bin/env bash
set -euo pipefail

if [[ "${ARES_STAGING_CONFIRM:-}" != "I_ACKNOWLEDGE_STAGING_ONLY" ]]; then
  echo "Set ARES_STAGING_CONFIRM=I_ACKNOWLEDGE_STAGING_ONLY only on a disposable staging host." >&2
  exit 2
fi
if [[ -z "${RESTIC_REPOSITORY:-}" || -z "${RESTIC_PASSWORD_FILE:-}" || ! -r "${RESTIC_PASSWORD_FILE:-}" ]]; then
  echo "Configure the encrypted off-host Restic repository and password file first." >&2
  exit 2
fi
for command in docker restic python3; do
  command -v "$command" >/dev/null 2>&1 || { echo "Required command not found: $command" >&2; exit 2; }
done

secrets_dir="${ARES_SECRETS_DIR:-$(sed -n 's/^ARES_SECRETS_DIR=//p' .env.production | tail -n1)}"
repo_path="${ARES_PGBACKREST_REPO_PATH:-$(sed -n 's/^ARES_PGBACKREST_REPO_PATH=//p' .env.production | tail -n1)}"
secret_gid="${ARES_SECRETS_GID:-$(sed -n 's/^ARES_SECRETS_GID=//p' .env.production | tail -n1)}"
if [[ ! "$secret_gid" =~ ^[0-9]+$ ]]; then
  echo "Set ARES_SECRETS_GID to the numeric group that can read the mounted recovery secrets." >&2
  exit 2
fi
[[ -r "$secrets_dir/PGBACKREST_REPO1_CIPHER_PASS" ]] || { echo "The pgBackRest encryption key file is missing." >&2; exit 2; }
[[ -r "$secrets_dir/ARES_POSTGRES_PASSWORD" ]] || { echo "The PostgreSQL password file is missing." >&2; exit 2; }
[[ -d "$repo_path/archive/ares" ]] || { echo "The configured pgBackRest repository is unavailable." >&2; exit 2; }

compose=(docker compose --env-file .env.production -f docker-compose.yml -f docker-compose.prod.yml)
if grep -Eq '^ARES_SENSOR_ENABLED=true$' .env.production; then compose+=(--profile sensor); fi
if grep -Eq '^ARES_CAPTURE_ENABLED=true$' .env.production; then compose+=(--profile capture); fi
if grep -Eq '^ARES_ZEEK_ENABLED=true$' .env.production; then compose+=(--profile zeek); fi
"${compose[@]}" config --quiet

stamp="$(date -u +%Y%m%d%H%M%S)_$$"
marker_table="ares_pitr_drill_$stamp"
before_marker="before_$stamp"
after_marker="after_$stamp"
drill_volume="ares-x-pitr-drill-$stamp"
drill_container="ares-x-pitr-drill-db-$stamp"
restore_root="$(mktemp -d)"
drill_volume_created=0
drill_container_created=0
table_created=0
cleanup() {
  if (( drill_container_created )); then docker rm -f "$drill_container" >/dev/null 2>&1 || true; fi
  if (( table_created )); then
    sql="DROP TABLE IF EXISTS public.$marker_table"
    "${compose[@]}" exec -T postgres sh -ec 'export PGPASSWORD="$(cat "$POSTGRES_PASSWORD_FILE")"; psql -X -v ON_ERROR_STOP=1 -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "$1"' sh "$sql" >/dev/null 2>&1 || true
  fi
  if (( drill_volume_created )); then docker volume rm "$drill_volume" >/dev/null 2>&1 || true; fi
  rm -rf -- "$restore_root"
}
trap cleanup EXIT

sql="CREATE TABLE public.$marker_table (marker text PRIMARY KEY, created_at timestamptz NOT NULL DEFAULT clock_timestamp()); INSERT INTO public.$marker_table(marker) VALUES ('$before_marker')"
"${compose[@]}" exec -T postgres sh -ec 'export PGPASSWORD="$(cat "$POSTGRES_PASSWORD_FILE")"; psql -X -v ON_ERROR_STOP=1 -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "$1"' sh "$sql" >/dev/null
table_created=1
"${compose[@]}" exec -T --user postgres postgres pgbackrest --stanza=ares check >/dev/null
target="$("${compose[@]}" exec -T postgres sh -ec 'export PGPASSWORD="$(cat "$POSTGRES_PASSWORD_FILE")"; psql -X -A -t -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "SELECT to_char(clock_timestamp() AT TIME ZONE '\''UTC'\'', '\''YYYY-MM-DD HH24:MI:SS.US'\'') || '\''+00'\''"' | tr -d '\r')"
sql="INSERT INTO public.$marker_table(marker) VALUES ('$after_marker')"
"${compose[@]}" exec -T postgres sh -ec 'export PGPASSWORD="$(cat "$POSTGRES_PASSWORD_FILE")"; psql -X -v ON_ERROR_STOP=1 -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "$1"' sh "$sql" >/dev/null
"${compose[@]}" exec -T --user postgres postgres pgbackrest --stanza=ares check >/dev/null

ARES_PGBACKREST_REPO_PATH="$repo_path" bash ./scripts/offsite-pitr-sync.sh
restic restore latest --repo "$RESTIC_REPOSITORY" --retry-lock 5m \
  --host "${ARES_RESTIC_HOST:-$(hostname -f)}" --tag ares-pitr --target "$restore_root"
mapfile -t repo_manifests < <(find "$restore_root" -type f -path '*/archive/ares/archive.info' -print)
if (( ${#repo_manifests[@]} != 1 )); then
  echo "Expected exactly one recovered pgBackRest repository; found ${#repo_manifests[@]}." >&2
  exit 1
fi
restored_repo="${repo_manifests[0]%/archive/ares/archive.info}"
image_id="$("${compose[@]}" images -q postgres | head -n1)"
if [[ ! "$image_id" =~ ^sha256:[a-f0-9]{64}$ ]]; then
  echo "Could not identify the built ARES PostgreSQL image for the isolated recovery drill." >&2
  exit 1
fi
postgres_uid="$(docker run --rm --network none --entrypoint /bin/sh "$image_id" -ec 'id -u postgres')"
postgres_gid="$(docker run --rm --network none --entrypoint /bin/sh "$image_id" -ec 'id -g postgres')"
if [[ ! "$postgres_uid" =~ ^[0-9]+$ || ! "$postgres_gid" =~ ^[0-9]+$ ]]; then
  echo "Could not determine the PostgreSQL container user for the isolated restore." >&2
  exit 1
fi
docker run --rm --network none --entrypoint /bin/sh -v "$restored_repo:/repo" "$image_id" \
  -ec 'chown -R postgres:postgres /repo'
docker volume create "$drill_volume" >/dev/null
drill_volume_created=1
docker run --rm --network none --entrypoint /bin/sh -v "$drill_volume:/restore" "$image_id" \
  -ec 'chown -R postgres:postgres /restore'

docker run --rm --network none --user "$postgres_uid:$postgres_gid" --group-add "$secret_gid" \
  -v "$restored_repo:/var/lib/pgbackrest:ro" -v "$drill_volume:/restore" \
  -v "$secrets_dir/PGBACKREST_REPO1_CIPHER_PASS:/run/secrets/PGBACKREST_REPO1_CIPHER_PASS:ro" \
  -v "$secrets_dir/ARES_POSTGRES_PASSWORD:/run/secrets/ARES_POSTGRES_PASSWORD:ro" \
  -e PGBACKREST_REPO1_CIPHER_TYPE=aes-256-cbc \
  -e PGBACKREST_REPO1_CIPHER_PASS_FILE=/run/secrets/PGBACKREST_REPO1_CIPHER_PASS \
  -e POSTGRES_PASSWORD_FILE=/run/secrets/ARES_POSTGRES_PASSWORD \
  "$image_id" pgbackrest --stanza=ares --type=time "--target=$target" \
  --target-action=promote --pg1-path=/restore restore >/dev/null

docker run -d --name "$drill_container" --network none --user "$postgres_uid:$postgres_gid" --group-add "$secret_gid" \
  -v "$drill_volume:/restore" -v "$restored_repo:/var/lib/pgbackrest:ro" \
  -v "$secrets_dir/PGBACKREST_REPO1_CIPHER_PASS:/run/secrets/PGBACKREST_REPO1_CIPHER_PASS:ro" \
  -v "$secrets_dir/ARES_POSTGRES_PASSWORD:/run/secrets/ARES_POSTGRES_PASSWORD:ro" \
  -e PGDATA=/restore -e POSTGRES_PASSWORD_FILE=/run/secrets/ARES_POSTGRES_PASSWORD \
  -e PGBACKREST_REPO1_CIPHER_TYPE=aes-256-cbc \
  -e PGBACKREST_REPO1_CIPHER_PASS_FILE=/run/secrets/PGBACKREST_REPO1_CIPHER_PASS \
  --entrypoint /usr/local/bin/docker-entrypoint.sh "$image_id" postgres -D /restore \
  -c listen_addresses= -c unix_socket_directories=/tmp -c port=55432 >/dev/null
drill_container_created=1

ready=0
for _ in $(seq 1 180); do
  if docker exec "$drill_container" pg_isready -h /tmp -p 55432 -U ares -d ares >/dev/null 2>&1; then
    ready=1
    break
  fi
  if [[ "$(docker inspect -f '{{.State.Running}}' "$drill_container" 2>/dev/null || true)" != "true" ]]; then
    docker logs "$drill_container" >&2
    echo "The off-host PITR restore server exited before becoming ready." >&2
    exit 1
  fi
  sleep 2
done
if (( ready == 0 )); then
  docker logs "$drill_container" >&2
  echo "The off-host PITR restore did not become ready within six minutes." >&2
  exit 1
fi

result="$(docker exec "$drill_container" psql -X -A -t -v ON_ERROR_STOP=1 \
  -h /tmp -p 55432 -U ares -d ares \
  -c "SELECT count(*) FILTER (WHERE marker = '$before_marker') || '|' || count(*) FILTER (WHERE marker = '$after_marker') FROM public.$marker_table" | tr -d '\r')"
if [[ "$result" != "1|0" ]]; then
  echo "PITR reached $target but the marker check returned '$result' instead of '1|0'." >&2
  exit 1
fi
echo "PASS: an encrypted off-host pgBackRest repository restored to $target; the earlier marker is present and the later marker is absent."
