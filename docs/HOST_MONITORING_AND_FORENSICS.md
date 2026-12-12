# Host monitoring and digital forensics

## Server health

ARES accepts bounded host health heartbeats at `POST /api/v1/ingest/host-health`. In production, set `ARES_HOST_MONITOR_TENANT_ID` to the target workspace UUID and create a high entropy bearer token in `ARES_SECRETS_DIR/ARES_HOST_MONITOR_INGEST_KEY`. Keep that token on enrolled hosts only. The server status page shows the latest CPU, memory, disk, OS, agent version, and heartbeat; heartbeats older than three minutes show as stale.

The included `ops/host-monitor/ares_host_agent.py` is a minimal Linux Python agent. Run it under a dedicated unprivileged service account with these environment variables:

```sh
ARES_HOST_HEALTH_URL=https://ares.example.com/api/v1/ingest/host-health \
ARES_HOST_HEALTH_TOKEN='use-the-managed-secret-value' \
python3 ops/host-monitor/ares_host_agent.py
```

It needs read access to `/proc/stat` and `/proc/meminfo`, sends no process list, file contents, or commands, and retries at the next interval after errors. It uses HTTPS in the production example; do not send its token over plain HTTP beyond a trusted local test network. This is lightweight telemetry, not a replacement for an OS monitoring suite, alert manager, or EDR. Network alert monitoring remains in Packet Tracker and the Network Watch view (Suricata/Zeek).

## Forensic file evidence

Within an authorized engagement, operators can attach files up to 10 MB. ARES stores file bytes in its evidence volume under a generated name, records the supplied filename, media type, size, SHA-256, engagement, and uploader, and adds an audit entry when an artifact is added or downloaded. Downloads are attachments with `nosniff`; ARES never executes or previews uploaded files. The digest is checked again before download; a mismatch marks the record tampered and blocks delivery.

Keep the evidence volume on encrypted storage with restricted access and include it in tested backups. The application audit log records custody actions, but an administrator with database and volume access can alter both; for formal legal evidence workflows, export audit events to separately controlled immutable storage and document acquisition method, collector, system clock, and original source. Do not upload evidence you are not authorized to collect.

Apply the new database migration before starting the upgraded application:

```sh
docker compose -f docker-compose.prod.yml --env-file .env.production run --rm migrate
```
