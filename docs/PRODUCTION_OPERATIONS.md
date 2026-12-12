# ARES X production operations

This release includes migrations through `20261109_0008` and optional production integrations. It prepares the project for Linux server deployment; it does not install software on a remote server by itself.

## Deploy the API and dashboard

Generate a private production environment file and separate secret files, then set your public domain and keep both protected:

```sh
./scripts/generate-production-secrets.sh security.example.com
chmod 600 .env.production
```

The generator creates `.env.production` only when no file with that name exists. It also creates the expected secret filenames in `.ares-secrets`; the production Compose file mounts each file only into the services that need it. For an existing installation, preserve its current database, session, and capture keys while migrating those values into the referenced files. Do not generate replacement database credentials or capture keys without a planned rotation and recovery process. Start the regular production services with:

```sh
docker compose --env-file .env.production -f docker-compose.yml -f docker-compose.prod.yml up --build -d
```

The migration service applies the current Alembic head before the API starts. Check the API, web, database, Redis, and worker health before enabling optional integrations.

The production API and Celery worker use the non-superuser `ares_app` database role. The migration container remains the database owner so it can apply schema changes. Keep the generated `ARES_APP_DB_PASSWORD` distinct from `ARES_POSTGRES_PASSWORD`; migration `20261109_0005` creates the least-privilege runtime role and grants table/sequence access while PostgreSQL RLS continues to filter tenant-owned records.

## Monitoring, telemetry, and alert delivery

Set `ARES_MONITORING_ENABLED=true` in `.env.production` and put the organization's HTTPS incident webhook in `ARES_SECRETS_DIR/ARES_ALERT_WEBHOOK_URL`. Then start the monitoring overlay:

```sh
docker compose --env-file .env.production -f docker-compose.yml -f docker-compose.prod.yml -f docker-compose.monitoring.yml up --build -d
```

The overlay adds Prometheus, Alertmanager, the OpenTelemetry Collector, Loki, Tempo, Grafana, and a read-only host metrics exporter. Prometheus, Alertmanager, and Grafana bind to `127.0.0.1` on ports 9090, 9093, and 3000. Reach them through an SSH tunnel or another authenticated administration path; do not publish these ports to the public internet. Alertmanager sends grouped alerts to the HTTPS webhook in `ARES_SECRETS_DIR/ARES_ALERT_WEBHOOK_URL`. For staging, provision a staging-only test URL in that file before acceptance; the drill sends a clearly labeled test notification and checks delivery. Grafana signs in with `ARES_GRAFANA_ADMIN_USER` and the file-backed admin password.

Alerts cover API scrape failure, PostgreSQL and Redis readiness, a missing Celery worker heartbeat, stale Suricata and Zeek heartbeats, stale EVE/Zeek ingestion, growing ingestion backlogs, low evidence-volume space, low host-root free space, old backups, telemetry exporter queue saturation, and unavailable Collector/Loki/Tempo services. Prometheus retains 15 days of metrics. The Collector exports metrics to Prometheus, logs to Loki, and traces to Tempo. Its Loki/Tempo sending queues use a persistent write-ahead log with a 10,000-batch cap and retry until the backend recovers; queue saturation is alerted. Named Docker volumes retain these stores across container recreation; Loki retains logs for 30 days and Tempo traces for 14 days. Grafana has Prometheus, Loki, and Tempo data sources provisioned for Explore.

This is a single-host local-filesystem setup. It protects against routine container replacement, but it does not protect telemetry if the server or its storage is lost. For production disaster recovery or multiple servers, configure Loki and Tempo with protected object storage or send OTLP to a managed backend, and add that backend to the restore exercise. Monitor disk use because telemetry volumes are separate from the ARES evidence volume. The Grafana stack adds memory and disk demand; size it under representative load before deployment.

The `/metrics` endpoint is available only on the internal API network; the web proxy does not expose it. The host filesystem exporter mounts `/`, `/proc`, and `/sys` read-only and is reachable only by Prometheus on the internal Docker network.

## Backups and restore drills

The agreed recovery targets remain **RPO 24 hours** (at most one day of changes may be lost) and **RTO 4 hours** (restore the service within four hours). pgBackRest now takes a daily physical base backup and archives WAL continuously; a 15-minute Restic timer copies the encrypted repository off-host. Keep the 24-hour target until the PITR restore drill and full staging rebuild pass. Staging acceptance restores both the logical backup and an off-host pgBackRest snapshot to a chosen time between two markers, checks migration and tenant isolation, injects a synthetic sensor alert, checks monitoring/webhook delivery, and pauses for analyst sign-in. It measures the full service RTO from startup through sign-in. Run it on a disposable Linux staging host; OS installation, DNS/TLS, Restic credentials, and secret delivery must be prepared separately.

The daily backup script first takes a pgBackRest full backup, then writes a PostgreSQL dump, evidence-volume archive, row-count manifest, capture-key recovery challenge, and SHA-256 checksums. It stops application-facing services only while collecting the logical dump and evidence archive. The PITR repository uses its own cipher key; Restic encrypts its off-host snapshots with a different password. Separate timers monitor archive freshness every five minutes and upload the PITR repository every 15 minutes. On the separate Restic repository host, retention keeps the latest 96 PITR snapshots plus 14 daily, 8 weekly, and 12 monthly snapshots. The ARES host has append-only access; only the trusted repository host performs `forget` and `prune`. Create the node-exporter textfile directory before enabling monitoring:

```sh
sudo install -d -m 0755 /var/lib/node_exporter/textfile_collector
```

Install Restic and create `/etc/ares/restic.env` (repository, encryption password file, and provider credentials) with mode `0600` before enabling the recovery timers. See [Backup and restore](BACKUP_RESTORE.md) for an example. Then install and enable the units on the ARES Linux host:

```sh
sudo cp ops/systemd/ares-backup.service ops/systemd/ares-backup.timer \
  ops/systemd/ares-pitr-health.service ops/systemd/ares-pitr-health.timer \
  ops/systemd/ares-pitr-offsite-sync.service ops/systemd/ares-pitr-offsite-sync.timer \
  /etc/systemd/system/
sudo install -d -m 0700 /etc/ares
sudo systemctl daemon-reload
sudo systemctl enable --now ares-backup.timer ares-pitr-health.timer ares-pitr-offsite-sync.timer
```

The units assume the project is installed at `/opt/ares`; change `WorkingDirectory` and `ExecStart` if it is elsewhere. Run a restore drill against a backup before depending on it:

```sh
sudo /opt/ares/scripts/restore-drill.sh /var/backups/ares/<backup-folder>
```

The logical drill checks checksums, restores PostgreSQL into a temporary database container with no network, verifies row counts, and extracts evidence into a disposable container. The separate PITR drill downloads the encrypted `ares-pitr` snapshot, restores to a point between temporary markers in an isolated container, and confirms the later marker is absent. Neither drill changes the live PostgreSQL volume. The full staging acceptance still must measure application startup through analyst sign-in. The destructive `scripts/restore-server.sh` and `scripts/restore-pitr.sh` are for intentional restores and require explicit operator confirmation.

The application backup contains PostgreSQL and evidence, not Prometheus/Loki/Tempo/Grafana volumes. If telemetry must survive host loss, configure protected object storage or a managed backend for Loki/Tempo and run a separate restore exercise. The PITR path is implemented but unverified until its off-host restore drill passes on staging. Keep the agreed 24-hour RPO until that drill demonstrates a recoverable target and records actual lag.

For a disposable staging server, configure `.env.production`, the sensor interface, and a staging-only webhook destination. Export `RESTIC_REPOSITORY` and `RESTIC_PASSWORD_FILE` in the shell and provide repository credentials. Set `ARES_STAGING_RESTORE_HOST` to the snapshot host label to seed staging, and `ARES_RESTIC_HOST` to a distinct staging label for new snapshots. The guarded flow builds and starts the stack, downloads the selected snapshot, restores PostgreSQL and evidence into staging, applies migrations, checks readiness and tenant isolation, injects a synthetic alert using reserved TEST-NET addresses, makes a fresh encrypted off-host backup, runs an isolated restore drill, verifies monitoring targets and webhook delivery, and asks an operator to sign in as a staging analyst:

```sh
ARES_STAGING_CONFIRM=I_ACKNOWLEDGE_STAGING_ONLY ./scripts/staging-acceptance.sh
```

The script refuses to run without the explicit staging confirmation and a production-shaped configuration. It replaces the staging database and evidence volume with the selected snapshot, so use an isolated disposable host and protect restored data as production sensitive. It also verifies the recovered packet-capture key against the challenge stored in the backup and restores the encrypted pgBackRest repository to a chosen time in an isolated temporary database. It measures elapsed time from stack startup through post-restore analyst sign-in against the four-hour RTO. This assumes Linux, Docker, DNS/TLS, Restic, and secret-manager delivery are already prepared; operating-system installation and the provider-specific secret-manager agent remain infrastructure steps. Do not run it on a production workspace.

## Signed image releases

Release builds use Docker, Trivy, Syft, Cosign, and an authenticated OCI registry. Trivy blocks releases with high or critical dependency/image findings or repository misconfiguration/secrets. Syft writes a CycloneDX SBOM for each first-party API, web, sensor, Zeek, packet-analyzer, and pgBackRest PostgreSQL image. Cosign signs each image and attaches its SBOM as an attestation. Keep release tags immutable in the registry and retain the generated SBOM files with the release record.

```sh
ARES_IMAGE_NAMESPACE=registry.example.com/ares \\
ARES_COSIGN_IDENTITY='https://github.com/ORG/REPO/.github/workflows/release.yml@refs/tags/v0.2.0' \\
ARES_COSIGN_OIDC_ISSUER=https://token.actions.githubusercontent.com \\
./scripts/release-security.sh v0.2.0
```

Authenticate to the registry with push rights before running this command. It builds the first-party images without production secrets, blocks on high/critical findings, emits CycloneDX SBOMs, pushes the tagged images, signs them with Cosign, and verifies the signatures and SBOM attestations against the configured identity/issuer before it succeeds. Keep release tags immutable in the registry and retain the generated SBOM files with the release record.

On each Linux server, install Docker Compose, Cosign, and `jq`; configure the trusted image namespace and the exact signing identity/issuer for the release workflow, then verify the signature and SBOM attestation before starting the core services:

```sh
ARES_IMAGE_NAMESPACE=registry.example.com/ares \
ARES_COSIGN_IDENTITY='https://github.com/example/ares/.github/workflows/release.yml@refs/tags/v0.2.0' \
ARES_COSIGN_OIDC_ISSUER='https://token.actions.githubusercontent.com' \
./scripts/verify-release.sh v0.2.0
```

The verifier runs the production preflight, validates all enabled Compose profiles and monitoring overlays, verifies each first-party image's Cosign identity and CycloneDX attestation, resolves the signed digest, and deploys only that immutable digest. It does not accept mutable image tags as a deployment source.

The script verifies each artifact, pulls the verified digest, and starts the default production services without rebuilding them. Optional sensor images are verified too but are not started by this command. A release must be signed from an identity the server explicitly trusts; do not replace the identity check with a wildcard.

## Microsoft Entra ID sign-in and MFA

Create a single-tenant Entra application registration. Add this exact Web redirect URI:

```text
https://<ARES_DOMAIN>/api/v1/auth/entra/callback
```

Set `ARES_ENTRA_TENANT_ID`, `ARES_ENTRA_CLIENT_ID`, and `ARES_ENTRA_REDIRECT_URI` in `.env.production`; write the client secret to `ARES_SECRETS_DIR/ARES_ENTRA_CLIENT_SECRET`, then set `ARES_ENTRA_ENABLED=true`. The redirect URI must be HTTPS. ARES links the first sign-in to an existing active user by email, checks the Entra tenant ID, then stores the stable directory object ID for later sign-ins. Create each account in ARES first; ARES role assignments remain the source of authorization roles.

Require MFA with an Entra Conditional Access policy for the ARES enterprise application and the intended users. ARES delegates MFA enforcement to that policy. Verify sign-in for at least two administrator accounts before setting `ARES_ENTRA_REQUIRED=true`; that setting disables password sign-in and first-run bootstrap. Keep it false until the redirect URI, client secret, account assignment, and second administrator have all been confirmed.

### Entra user and group provisioning (SCIM)

SCIM is off until SSO is enabled and a workspace UUID plus a separate 32-character-or-longer bearer token are configured. Set `ARES_SCIM_ENABLED=true` and `ARES_SCIM_TENANT_ID=<workspace-uuid>` in `.env.production`; write the token to `ARES_SECRETS_DIR/ARES_SCIM_TOKEN`. The provisioning base URL is `https://<ARES_DOMAIN>/scim/v2`; enter the bearer token in Entra's provisioning secret field. Map the Entra user Object ID to SCIM `externalId` and the primary email to `userName`.

Optional group-to-role mappings use Entra group Object IDs as JSON keys, for example `ARES_SCIM_GROUP_ROLE_MAP={"<group-guid>":"analyst","<admin-group-guid>":"security_admin"}`. Unmapped users default to `viewer`; among multiple mapped groups the highest ARES role applies. SCIM cannot assign `platform_admin`. Keep the group map small, use a dedicated security-admin group, and test a user deactivation before enabling continuous provisioning. SCIM deactivation disables the ARES account and revokes its current sessions. User/group state remains in one configured workspace per ARES deployment.

### Microsoft Defender XDR cases

The Defender feed is optional and off by default. Use a dedicated single-tenant Entra app registration, grant Microsoft Graph **application** permissions `SecurityIncident.Read.All` and `SecurityAlert.Read.All`, and grant tenant admin consent. Keep the permission set read-only. Configure `ARES_DEFENDER_XDR_ENABLED=true`, `ARES_DEFENDER_ENTRA_TENANT_ID`, `ARES_DEFENDER_CLIENT_ID`, `ARES_DEFENDER_ARES_TENANT_ID`, and `ARES_DEFENDER_SYNC_USER_ID` in `.env.production`; write the client secret to `ARES_SECRETS_DIR/ARES_DEFENDER_CLIENT_SECRET`. The workspace UUID limits which tenant can see or sync the feed. The sync user must be a disabled `security_admin` account in that workspace, used only as the recorded actor for automated case creation. Apply migrations and start the scheduler container. The scheduler runs every five minutes by default, queries from saved per-feed `lastUpdateDateTime` watermarks with a 15-minute overlap, and upserts by provider ID. Initial lookback, interval, and overlap are configurable; each run accepts up to 1,000 records per feed and records an error if Graph pagination exceeds that bound. Graph throttling follows `Retry-After`; the dashboard and Prometheus alerts report sync freshness and failures. Administrators can still use **Cases → Microsoft Defender XDR → Sync now**. Analyst assignments, comments, and review status remain in ARES. ARES does not write to Defender or automatically confirm cases. Review imported titles and details under your organization's privacy and retention policy.

Manual sync is rate limited to three requests per administrator every five minutes. The feed currently targets the Microsoft global cloud and the configured single Entra tenant. Validate permissions and ingestion on staging before enabling it for analysts.

### Wazuh Linux alerts

The Wazuh feed is optional and disabled until the ARES ingest key, one workspace UUID, and a disabled `security_admin` service-user UUID are configured. The service user is only the recorded actor for imported cases; it cannot sign in while disabled. You may reuse a dedicated disabled service user already used by another integration. Set `ARES_WAZUH_TENANT_ID` and `ARES_WAZUH_SYNC_USER_ID` in `.env.production`, then ensure `ARES_SECRETS_DIR/ARES_WAZUH_INGEST_KEY` exists with a random value of at least 32 characters. The production secret generator creates this file.

Install the included Wazuh custom integration on the Wazuh manager as root:

```sh
install -o root -g wazuh -m 0750 scripts/custom-ares-wazuh \
  /var/ossec/integrations/custom-ares-wazuh
```

Add the following block inside the existing `<ossec_config>` element in `/var/ossec/etc/ossec.conf`. Set `api_key` to the same value as the ARES secret file without putting it in shell history or version control. The `level` filter sends Wazuh alerts with level 7 or higher; adjust that threshold to your alert-volume and review policy.

```xml
<integration>
  <name>custom-ares-wazuh</name>
  <hook_url>https://YOUR_ARES_HOST/api/v1/ingest/wazuh</hook_url>
  <api_key>USE_THE_PROTECTED_ARES_WAZUH_INGEST_KEY_VALUE</api_key>
  <level>7</level>
  <alert_format>json</alert_format>
</integration>
```

Restart the ARES API after updating its protected secret/configuration, then restart `wazuh-manager` to apply the integration. ARES records a Wazuh case for each unique alert ID and manager; duplicates do not overwrite analyst case status. The Integrations page reports whether the ARES receiver is configured and how many alerts have arrived. “Receiver configured” does not confirm the Wazuh manager is connected; verify that an allowed alert reaches **Cases**. The integration forwards bounded metadata only, omits `full_log`, and never sends commands back to hosts. It does not scan for backdoors or prove an alert is a compromise.

## Cases and alert suppressions

The Cases page links detections, findings, and evidence to a case. Analysts can assign cases, acknowledge, investigate, leave comments, and record false-positive or confirmed outcomes. Confirmed and false-positive outcomes require a different reviewer from the case creator. A suppression can match a signature, source IP, or both and expires automatically; when both are specified, both must match. Suppressed detections remain visible and are labeled with the expiry time.

## Windows Sysmon and Event Forwarding

Set `ARES_SYSMON_TENANT_ID` to the workspace UUID shown by `/api/v1/auth/me` and set `ARES_SYSMON_INGEST_KEY` to a unique random secret. Recreate the API service after changing the environment. Configure a Windows Event Collector subscription to forward the Sysmon Operational channel, then run `scripts/sysmon-forwarder.ps1` on the collector using a service account that can read `ForwardedEvents`.

Provide `-AresBaseUrl https://<ARES_DOMAIN>` and set `ARES_SYSMON_INGEST_KEY` in the task's service-account environment. Schedule the script at a short interval; it sends at most 100 Sysmon events per request and advances a local record watermark only after a successful upload. The forwarder keeps selected process, network, DNS, file, hash, and user fields, but omits command lines. The ingestion key authorizes writes only to the configured workspace. ARES stores normalized Sysmon events for analyst review; it does not claim that an event alone proves malicious activity.

## Passive Zeek metadata

Set `ARES_ZEEK_ENABLED=true`, `ARES_ZEEK_TENANT_ID=<workspace-uuid>`, and `ARES_SENSOR_INTERFACE=<authorized-linux-interface>`. Then start the optional profile with the API:

```sh
docker compose --profile zeek --env-file .env.production -f docker-compose.yml -f docker-compose.prod.yml up --build -d api zeek
```

The Zeek container runs passively on the configured host interface and emits JSON logs. ARES ingests only `conn`, `dns`, `ssl`, and `notice` summaries; the dashboard retains seven days by default (`ARES_ZEEK_RETENTION_DAYS`). It includes connection endpoints and bounded DNS/TLS/notice fields, which can be sensitive. Set retention and host storage alert thresholds for the monitored environment. Zeek does not save packet payloads, block traffic, or make an automatic attacker verdict. The optional Zeek sensor uses the official Zeek 8.0 LTS image line and JSON log format. [Zeek installation and images](https://docs.zeek.org/en/current/install.html), [Zeek common logs](https://docs.zeek.org/en/current/reference/logs/index.html)

## Approved packet capture

Packet capture is off by default. To enable it, configure all of the following in `.env.production`:

- `ARES_SENSOR_ENABLED=true`, `ARES_SENSOR_TENANT_ID`, and an authorized `ARES_SENSOR_INTERFACE`.
- `ARES_CAPTURE_ENABLED=true`.
- `ARES_CAPTURE_API_URL=https://<ARES_DOMAIN>` reachable from the sensor host.
- Unique `ARES_CAPTURE_AGENT_KEY` and `ARES_CAPTURE_ANALYZER_KEY` values, plus a base64 encoded 32-byte `ARES_CAPTURE_ENCRYPTION_KEY`.
- `ARES_CAPTURE_RETENTION_HOURS` between 1 and 72.

Recreate the API, sensor, and analyzer services with both optional profiles: `--profile sensor --profile capture`. A user must request capture from a suspicious network event; a different analyst must approve it. The sensor then receives a one-use request that expires after ten minutes. It captures only the observed endpoint pair and available protocol/ports, for at most 60 seconds, at most 10 MiB, and 1,024 bytes per packet. The PCAPNG is encrypted with AES-GCM on the sensor before upload, stored encrypted, integrity-checked on download, and removed after its retention period (cleanup runs hourly). Losing the encryption key makes retained captures unrecoverable.

The capture API is reachable through the existing HTTPS web proxy using the sensor bearer key. Restrict that key and sensor egress to the ARES server. The separate analyzer container has no database or Redis network access and summarizes at most the first 100 packets using offline TShark; the dashboard shows the packet count, protocol labels, endpoints, and decoder info. This bounded summary may include sensitive network identifiers, remains tenant-scoped, and does not prove attacker identity or exploitation. For deeper review, download PCAPNG on an isolated analyst workstation with Wireshark or another approved decoder. Packet contents are attacker-controlled input; do not open them in a privileged or production workstation. A capture is supporting evidence and still requires analyst interpretation.

## CISA KEV enrichment

Findings can include a CVE identifier. To refresh the catalog, the Linux host downloads CISA's JSON feed and streams it into the isolated API container; the API itself does not need general internet access:

```sh
./scripts/sync-kev.sh
```

The importer validates and replaces the local catalog, updates matching findings across tenants, and records the catalog version and sync time. A finding that matches the catalog receives a “Known exploited · CISA KEV” badge. This increases remediation priority but does not prove exploitation of an ARES asset. The optional daily systemd timer is in `ops/systemd/ares-kev-sync.timer` and uses the same `/opt/ares` install path assumption.

Official references: [Microsoft Entra OpenID Connect](https://learn.microsoft.com/entra/identity-platform/v2-protocols-oidc), [Microsoft Entra provisioning](https://learn.microsoft.com/en-us/entra/identity/app-provisioning/how-provisioning-works), [Microsoft Graph Defender incidents](https://learn.microsoft.com/en-us/graph/api/security-list-incidents?view=graph-rest-1.0), [Microsoft Graph Defender alerts v2](https://learn.microsoft.com/en-us/graph/api/security-list-alerts_v2?view=graph-rest-1.0), [Microsoft MSAL Python](https://learn.microsoft.com/en-us/entra/msal/python/getting-started/acquiring-tokens), [PostgreSQL continuous archiving and PITR](https://www.postgresql.org/docs/18/continuous-archiving.html), [Restic documentation](https://restic.readthedocs.io/en/stable/), [Sigma specification](https://github.com/SigmaHQ/sigma-specification), [Sigma CLI](https://github.com/SigmaHQ/sigma-cli), [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team), [OpenTelemetry Collector](https://opentelemetry.io/docs/concepts/components/), [Grafana Loki OTLP ingestion](https://grafana.com/docs/loki/latest/send-data/otel/), [Grafana Tempo deployment and storage](https://grafana.com/docs/tempo/latest/set-up-for-tracing/setup-tempo/deploy/locally/linux/), [Prometheus Alertmanager](https://prometheus.io/docs/alerting/latest/overview/), [Zeek common logs](https://docs.zeek.org/en/current/reference/logs/index.html), [Sysmon](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/overview), [Windows Event Forwarding](https://learn.microsoft.com/windows/security/operating-system-security/device-management/use-windows-event-forwarding-to-assist-in-intrusion-detection), [Trivy image scanning](https://trivy.dev/docs/latest/guide/target/container_image/), [Syft SBOM formats](https://oss.anchore.com/docs/guides/sbom/formats/), [Cosign image signing](https://docs.sigstore.dev/cosign/signing/signing_with_containers/), [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), and [CISA KEV JSON feed](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json).

PITR and secret-file behavior follows the [pgBackRest recovery guide](https://pgbackrest.org/user-guide.html), [Docker Compose secret guidance](https://docs.docker.com/compose/how-tos/use-secrets/), and [Grafana Docker secret guidance](https://grafana.com/docs/grafana/latest/setup-grafana/configure-docker/).
