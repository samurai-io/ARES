# Implementation status

Updated: 2026-12-12. Status is based on repository inspection and the checks recorded below; code presence alone is not considered a verified feature.

## Implemented in this server foundation

- React/Vite/TypeScript frontend with a responsive shell, authentication/bootstrap, overview from API data, engagement list/workspace, scope, approvals, assets, evidence, findings, user access, live agent status, task history, and finding review requests.
- FastAPI API with session cookies, Argon2 password hashes, CSRF header validation, Redis-backed login/bootstrap rate limits, role checks, tenant context, health/readiness endpoints, and OpenAPI output.
- Production API requires SMTP for email-MFA verified initial administrator bootstrap. Local password sign-ins use email OTP; when Entra-required mode is enabled, bootstrap still requires email OTP and subsequent sign-ins use Entra. Pending signup accounts cannot read workspace data until admin approval. Self-service signup shuts off if tenant routing is ambiguous. CI audits both Python and Node dependencies.
- Local self-service signup with email OTP verification, email OTP on password sign-in and first administrator bootstrap when SMTP is configured, rate-limited and expiring challenges, and a locked approval screen for pending accounts. Pending users cannot read tenant data. Public signup disables itself when multiple workspaces make routing ambiguous; workspace invitations are not implemented.
- PostgreSQL SQLAlchemy models and Alembic initial migration. Tenant-scoped tables have PostgreSQL row-level security policies; the API sets transaction-local tenant context after authentication.
- Engagement, include/exclude scope, authorization request and second-person review, in-scope operator-entered assets, text evidence storage and hash checking, evidence-backed unverified findings, and a separate human reviewer endpoint.
- Tenant-filtered audit log and persistent event stream. Evidence files use generated names and a persistent volume.
- Ten role-specific, tool-free advisory prompts share a Celery/Ollama runtime. Jobs are tenant-scoped PostgreSQL records, queued after evidence hash validation, and recheck integrity in the worker. Heartbeat status reflects worker and configured model availability.
- Compose services for web, API, PostgreSQL with pgBackRest WAL archiving, Redis, Alembic migration, and Celery worker. Production override adds private backend networking, file-backed per-service secrets, encrypted physical backups, Caddy TLS, and health checks.
- Optional Suricata passive IDS profile for one authorized Linux interface. The API ingests alert/anomaly metadata into a tenant-isolated table; the Overview and Packet Tracker show red detections, sensor heartbeat, searchable flow context, and bounded evidence-capture requests. The IDS path stores metadata only; the separate capture path is off by default and retains only encrypted, approved PCAPNG until expiry.
- Optional Zeek passive sensor profile with tenant-isolated connection/DNS/TLS/notice summaries, seven-day default retention, heartbeat/backlog metrics, and dashboard visibility.
- Optional Prometheus, Alertmanager, Loki, Tempo, and Grafana monitoring overlay with API/database/Redis/worker/sensor/EVE/Zeek/storage/backup/PITR alerts, host metrics, OpenTelemetry API/worker instrumentation, persistent named telemetry volumes, and grouped webhook delivery.
- Optional Entra ID single-tenant OIDC sign-in for pre-provisioned users; MFA depends on Entra Conditional Access.
- Optional Entra SCIM v2 provisioning/deprovisioning with tenant-scoped group membership and explicit Entra group Object ID to ARES role mappings; `platform_admin` remains manual-only.
- Versioned Sigma detection rule starter with ATT&CK technique tags, tenant-isolated test-run history tied to an operator-reported rule commit/tag, a dashboard page, and a pinned Sigma CLI GitHub Actions validation workflow. ARES does not execute Atomic Red Team; isolated lab replay remains operator controlled.
- Optional Microsoft Defender XDR read-only Graph sync, disabled by default, with scheduled Celery beat execution, per-feed update watermarks with overlap, idempotent case upserts, safe pagination bounds, Retry-After retries, sync status/alerts, source links, role checks, and administrator rate limiting. It requires a disabled service actor and separately configured Entra app with read-only Graph permissions; it has not been connected to a real tenant.
- Tenant-scoped case workflow with assignment, comments, independent confirmed/false-positive outcomes, temporary alert suppressions, and evidence/finding/network links.
- Optional separately approved packet capture with a 60-second/10-MiB maximum, alert-derived endpoint filter, 1,024-byte snap length, encryption at rest, and automatic deletion. An isolated TShark sidecar summarizes up to 100 packets for the dashboard; it does not automatically classify attacker identity or exploitation.
- Bounded Sysmon/WEF event intake with a Windows forwarder script, and CVE enrichment using a host-downloaded CISA KEV catalog.
- Production migrations create a non-superuser `ares_app` runtime database role; the migrator remains the database owner. Daily pgBackRest base backups and continuous WAL archiving are encrypted locally; a 15-minute timer copies the repository to an append-only off-host Restic repository. Five-minute monitoring checks WAL freshness, failures, base-backup age, and off-host snapshot freshness. The staging flow includes a non-destructive off-host PITR drill and a recovery challenge for the packet-capture key. These recovery paths still require a real Linux staging run before claiming an improved RPO or production readiness.
- Linux server secret-generation, setup, health, backup, and guarded restore scripts; server, architecture, database, and security documentation.
- Existing Node/SQLite prototype is retained and is still accessible using `npm start`.

## Partially implemented

- Entra OIDC sign-in requires pre-provisioned matching email accounts unless provisioned with SCIM. ARES does not itself enforce MFA; Conditional Access must be configured in Entra. Recovery is handled through Entra; administrator group assignment and break-glass procedures remain operator responsibilities. The user table remains excluded from PostgreSQL RLS and is tenant-filtered in application queries.
- RLS policy covers tenant-owned business tables. CI now provisions PostgreSQL 18, applies the production migration chain, and runs the staging acceptance check against the non-superuser application role; this CI workflow has not yet run from this unpushed local workspace.
- Event replay is persisted in PostgreSQL and delivered by SSE polling. Redis is used for authentication rate limits, Celery transport, and expiring worker heartbeats.
- The Ollama adapter reviews only saved finding/evidence text and produces bounded advisory JSON. Ten role prompts share one worker/model; they are not independent tool-using agents or a LangGraph workflow.
- Wazuh custom integration forwarding is implemented as a read-only push of bounded Linux alert metadata into deduplicated ARES cases. It requires a Wazuh manager configuration and a disabled service actor; it has passed local API/forwarder tests but has not been connected to a live Wazuh manager.
- Agent status and task logic are covered with SQLite and mocked model tests. Real Celery/Redis/Ollama execution, model quality, PostgreSQL RLS during worker jobs, and crash recovery still need staging validation.
- Sysmon intake normalizes events but does not analyze them or produce detections. Packet analysis is bounded to a first-100-packet protocol/endpoint summary; deeper reverse engineering and incident classification remain analyst work using approved offline tools.
- OpenTelemetry logs/traces now persist in local Loki/Tempo Docker volumes with 30-day/14-day defaults and Grafana Explore access. This single-host filesystem setup still needs object storage or a managed backend for host-loss resilience. PITR support and secret-file delivery are implemented in code but have not passed the Linux staging restore drill. Zeek ingestion, SCIM group role mapping, signatures, and backup acceptance need live Linux staging validation; the current account cannot access the installed Docker daemon. A real PostgreSQL migration/RLS check is now in CI but awaits its first remote run.
- Restic logical backup and PITR repository uploads are wired into Linux systemd timers, with local/off-host freshness alerts. A separate append-only repository host and retention service must be configured; no remote repository or restore drill has been run here.
- A release script scans the repository and first-party API, web, sensor, Zeek, packet-analyzer, and pgBackRest PostgreSQL images with Trivy, emits CycloneDX SBOMs with Syft, and signs/attests images with Cosign, then verifies the signing identity/issuer. A server-side verifier checks the exact signing identity and image digest before startup; no release scan/signature has been produced yet.
- Proxy, research lab, and scanner-results workspaces remain unimplemented. Assessment records can be exported as a self-contained printable HTML report; a server-side report service and richer reporting remain unimplemented. Dependency audits cover Python and Node packages; no image scan, penetration test, or provider-specific external secrets manager has been completed. Compose accepts provider-rendered secret files, but no manager agent is selected.

## Unimplemented integrations and claims

- Nmap, Nuclei, OWASP ZAP, Semgrep, Trivy, and Gitleaks execution adapters.
- Active scanner isolation, policy-checked job execution, scan cancellation, packet/PCAP storage or reconstruction, proxy requests, or third-party target activity.
- Independent specialist services, LangGraph orchestration, independent AI verifier, server-side report generation, risk engine, organization-managed object storage, and ARES-specific Grafana dashboards.
- No scan results, captures, or verified findings are included in the repository. A configured sensor can create normalized IDS metadata; packet payloads exist only after a separately requested and approved capture.

## Environment and validation

- The system defaults are Node.js 22 and Python 3.14; supported Node.js 24 and Python 3.12 toolchains were provisioned in temporary environments for checks.
- No remote Linux server details or credentials were supplied. Server deployment files are prepared but have not been deployed.
- Current local verification: full API suite (24 passed) and Ruff; Node suite (2 passed), production web build with route-based code splitting, npm audit (0 known vulnerabilities), and Python pip-audit (0 known vulnerabilities); shell syntax, production Compose parsing with optional profiles, production MFA preflight behavior, CI YAML parsing, and Alembic migration-chain inspection. API tests use SQLite/local receivers and do not prove live PostgreSQL RLS or external service behavior.
- Docker Compose configuration parses, but container build and runtime checks are blocked because the current account cannot access `/var/run/docker.sock`. PostgreSQL migrations/RLS, image builds, Caddy certificate issuance, live SMTP delivery, real Celery/Redis/Ollama execution, sensor visibility, and backup/restore drills remain unverified on a Linux staging host. No penetration test, release signature, or image scan has been completed.

## Next milestone

Install/enable Docker on a supported Linux host, start the Compose stack, run migrations, exercise bootstrap/login and two-person approval, enable the optional Ollama profile with a model sized for that server, and validate PostgreSQL RLS and Celery redelivery on staging. A separate isolated tool adapter is required before enabling any security execution workflow.
