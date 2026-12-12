# Troubleshooting

## Compose does not start

- Confirm Docker Engine/Desktop is running and `docker compose version` succeeds.
- Run `docker compose ps` and `docker compose logs --tail=100 postgres redis migrate api web` to locate the unhealthy service.
- The API waits for PostgreSQL migration and Redis health. If migration failed, fix its reported database/schema error before restarting the API.
- If a host port is occupied, change the host-side web mapping in `docker-compose.yml`. Production public ports 80 and 443 must be available to Caddy.

## Production setup reports missing secrets

Run `bash scripts/generate-production-secrets.sh your.public.domain` from the repository root. Confirm `.env.production` points to the protected secret directory and that every expected file is readable by `ARES_SECRETS_GID`. Do not commit `.env.production` or `.ares-secrets`. If using an organization secret manager, confirm its delivery agent has rendered the required files before running setup.

## Sign-in page says the API is unavailable

Check API readiness with `bash scripts/server-health.sh` (production) or open `http://127.0.0.1:8080/api/v1/ready` (local Compose). Readiness checks the database and Redis, so a process-only health response does not conceal a failed dependency.

## Browser sign-in fails behind a proxy

Use the configured Caddy ingress and the public hostname in `ARES_DOMAIN`. Production cookies require HTTPS and the host must appear in `ARES_ALLOWED_HOSTS`. Avoid placing the API behind an untrusted proxy because forwarded client addresses are used for request handling and rate limits.

## First-run bootstrap is already complete

Sign in with an existing administrator. There is no self-service password recovery in this release. If all administrator credentials are lost, use the documented database recovery process on a protected maintenance host; do not edit the database while the service is running.

## Asset entry is denied as out of scope

Add a matching `include` scope entry and confirm no `exclude` entry also matches. Scope is IPv4-only in this release. Any scope change after authorization invalidates the previous authorization and requires fresh second-person approval.

## Agent tasks are unavailable

This release intentionally exposes no scanner or tool runner. Advisory roles require the optional Ollama service, the configured model to be pulled, and a live Celery worker heartbeat; check all three in **Agent control**. Without them the roles stay unavailable. Even when available, the worker only reviews saved finding/evidence text and cannot run scans, contact targets, or verify findings.

## Evidence integrity changed or is missing

The application reports the changed state instead of rewriting the stored hash. Treat a mismatch as an integrity event. Restore the matching database and evidence files together from a verified backup, and investigate the original mismatch before returning to operations.

## Backup restore fails checksum verification

Do not continue with restore. Preserve the backup unchanged, check that `SHA256SUMS` accompanies both backup files, and recopy the complete directory from the protected backup location. The restore script checks hashes before prompting to replace current data.
