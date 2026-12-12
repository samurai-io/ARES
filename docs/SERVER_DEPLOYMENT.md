# Linux server deployment

The production Compose profile targets one supported Linux server. It uses the same app images as local Compose, PostgreSQL and Redis on a private network, a persistent database/evidence volume, one migration job, API and worker health settings, and Caddy for public TLS. Kubernetes is not needed for this stage.

## Prerequisites

- A Linux server with Docker Engine and the Docker Compose plugin installed from the OS-vendor-supported instructions.
- A public DNS A/AAAA record pointing to the server.
- Firewall inbound TCP 80 and 443. UDP 443 is optional for HTTP/3. Restrict SSH to administrator IP ranges; do not expose PostgreSQL 5432, Redis 6379, or Ollama 11434.
- Enough disk for images, database, backups, and model files if local inference is later enabled. A GPU is not currently used by this Compose definition.

The compose file uses PostgreSQL 18.6. Its official image stores data under `/var/lib/postgresql` for PostgreSQL 18 and newer, which is the volume target used here ([official image notes](https://hub.docker.com/_/postgres)). Redis 8.2 is selected as an extended-support series ([Redis version policy](https://redis.io/docs/latest/operate/oss_and_stack/install/version-mgmt/)). These container tags must be reviewed and updated through a tested release process.

## First deployment

1. Copy the repository to the server; keep `.env.production` out of source control.
2. Point DNS to the host and confirm the firewall routes 80/443 to Docker.
3. Generate a private production environment file:

   ```sh
   bash scripts/generate-production-secrets.sh security.example.com
   ```

   The script writes random values into a protected `.ares-secrets` directory and keeps only the file paths and nonsecret settings in `.env.production`. Files are readable by the configured secret group so Compose can grant each service only the keys it needs. For production, import these values into your organization’s secret manager and configure its agent to render the same filenames under `ARES_SECRETS_DIR`; set `ARES_SECRETS_GID` to the group ID that can read those files. Compose file secrets are provider-neutral, but no Azure/AWS/Vault connector is selected or installed yet. Keep the packet-capture key and pgBackRest repository key recoverable outside the ARES host.
4. Before first startup, configure a dedicated SMTP relay in `.env.production` (`ARES_SMTP_HOST`, `ARES_SMTP_PORT`, `ARES_SMTP_FROM`, optional username, and TLS mode) and place its password in `ARES_SECRETS_DIR/ARES_SMTP_PASSWORD`. Production requires the relay to MFA-verify the initial administrator and fails closed without it. You can enable Entra-required sign-in after configuring it; the initial administrator bootstrap still uses email MFA.
5. Build/start and run the schema migration:

   ```sh
   bash scripts/setup-server.sh
   bash scripts/server-health.sh
   ```

   The setup script runs a production preflight before building. It rejects missing or empty managed secrets, validates the recovery challenge and Compose configuration, and includes enabled monitoring or optional sensor profiles. Compose runs PostgreSQL WAL archiving and the migration before the API and worker. Caddy provisions TLS automatically after public DNS/firewall checks succeed. The API, PostgreSQL, and Redis have no public host ports. The web port binds to loopback for local health checks; Caddy is the public ingress.
6. Open the DNS name and create the initial administrator with a unique long password.
7. From **Users & access**, create a second security administrator using a separately delivered initial password. Review authorization and finding actions from that account.
8. For a single-workspace deployment, self-service signups are email verified and stay locked out of workspace records until an administrator approves them in **Users & access**. If the database contains multiple workspaces, public signup is disabled until workspace invitations are configured; this prevents assigning new accounts to the wrong company. Keep the SMTP relay available to deliver local sign-in MFA codes.
9. Configure the Restic off-host repository and systemd recovery timers in [Backup and restore](BACKUP_RESTORE.md). Run both the logical restore drill and the off-host PITR drill on a separate staging server before storing operational evidence.

## Optional Ollama container

An internal-only Ollama service is defined under Compose profile `ai`:

```sh
docker compose --profile ai --env-file .env.production -f docker-compose.yml -f docker-compose.prod.yml up -d ollama
docker compose --profile ai --env-file .env.production -f docker-compose.yml -f docker-compose.prod.yml exec ollama ollama pull qwen3:8b
```

Qwen3 8B is listed as a 5.2 GB download by Ollama ([model tags](https://ollama.com/library/qwen3/tags)). Runtime memory is additional. The worker reports roles available after it sees the configured model and publishes a live heartbeat. Starting Ollama alone is not enough; pull the exact `ARES_MODEL` value from `.env.production` and allow the worker a few seconds to register. No GPU passthrough is preconfigured. Size a separate inference host from measured model load and concurrency before using it.

## Optional passive network monitoring

ARES can run Suricata as a passive IDS on one authorized Linux host interface. The profile is off by default. Follow [Network monitoring](NETWORK_MONITORING.md) after the initial administrator has created the workspace; the guide covers workspace assignment, interface selection, alert-only retention, and starting the sensor. Use a switch mirror/SPAN or another authorized feed when the selected server interface does not already see the traffic you need to monitor.

## Upgrades and rollback

1. Create a database/evidence backup and save the current `.env.production`.
2. Review dependency and image changes. For a bootstrap build, run `bash scripts/setup-server.sh`. For a production release, build/sign/attest immutable images with `scripts/release-security.sh`, then deploy them with `scripts/verify-release.sh <release-tag>`; the verifier checks the trusted signing identity and digest before startup. Migration runs before API restart.
3. Check `bash scripts/server-health.sh`, authentication, user creation, scope, authorization review, evidence read, and audit output.
4. If application code fails and the migration is backward compatible, redeploy the prior source revision. If schema has changed incompatibly, restore a tested backup into a separate host and switch DNS only after verification.
5. Do not run the initial migration downgrade on a production database; it drops the schema.

## Current limitations

This is a server-ready foundation, not a completed production security operations service. The worker currently performs only saved-evidence advisory reviews; it has no active scanner adapter, tool sandbox, target access, independent AI review, report generator, object storage, external secrets manager, or penetration test. Monitoring and restore-drill tooling need staging validation. The optional IDS reports matches in visible traffic; it cannot prove traffic is safe or confirm an incident without review. Packet captures are opt-in and require analyst interpretation in an isolated workstation.
# Production operations add-ons

For Entra ID sign-in, monitoring, backups and restore drills, Sysmon/WEF ingestion, bounded packet capture, and CISA KEV enrichment, follow [PRODUCTION_OPERATIONS.md](PRODUCTION_OPERATIONS.md).

