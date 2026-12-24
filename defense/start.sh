#!/bin/sh
set -eu
cd "$(dirname "$0")"
umask 077
export DEFENSE_PRIVATE="${DEFENSE_PRIVATE:-${XDG_DATA_HOME:-$HOME/.local/share}/ares-defense}"
export DEFENSE_UID="$(id -u)" DEFENSE_GID="$(id -g)"
mkdir -p "$DEFENSE_PRIVATE"
mkdir -p "$DEFENSE_PRIVATE/inbox"
chmod 700 "$DEFENSE_PRIVATE"
python3 - <<'PY'
import os,secrets,base64
from pathlib import Path
root=Path(os.environ["DEFENSE_PRIVATE"])
for name,value in (("db.password",secrets.token_urlsafe(36)),("evidence.key",base64.urlsafe_b64encode(os.urandom(32)).decode())):
    path=root/name
    if not path.exists():
        if (root/"admin.token").exists():
            raise SystemExit("Restore the missing original credential from backup: "+name)
        with path.open("x") as f:
            f.write(value+"\n")
PY
case "${1:-up}" in
    build|up)
        (
            cd ui
            if [ ! -x node_modules/.bin/esbuild ]; then npm ci --no-audit --no-fund; fi
            npm run build
        )
        ;;
esac
if [ "$#" -gt 0 ]; then exec docker compose "$@"; fi
exec docker compose up --build -d --wait
