<div align="center">

# ARES X

### Autonomous Red & Blue Security Intelligence Platform

**Evidence-driven security operations.**  
*Most scanners detect. ARES proves.*

[![React](https://img.shields.io/badge/Frontend-React-61DAFB?logo=react&logoColor=111827)](https://react.dev/)
[![FastAPI](https://img.shields.io/badge/API-FastAPI-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![PostgreSQL](https://img.shields.io/badge/Data-PostgreSQL-4169E1?logo=postgresql&logoColor=white)](https://www.postgresql.org/)
[![Docker](https://img.shields.io/badge/Runtime-Docker-2496ED?logo=docker&logoColor=white)](https://www.docker.com/)

[Quick start](#quick-start) · [Architecture](#architecture) · [Security model](#security-model) · [Documentation](#documentation)

</div>

---

## The idea

ARES X is an evidence-focused security operations foundation for organizing authorized assessments, preserving evidence, reviewing findings, and coordinating analyst decisions.

It brings together a React web client, a FastAPI service, PostgreSQL, Redis, Celery workers, and optional integrations for AI-assisted advisory review and passive network monitoring.

ARES is deliberately designed around **human verification and traceability**:

- Assets are entered by an operator; ARES does not automatically discover or scan targets.
- Findings remain unverified until an analyst reviews them.
- Evidence text is integrity-checked with SHA-256.
- Sensitive actions can require a second authorized reviewer.
- AI roles provide bounded advisory analysis; they do not have tools and cannot verify findings.
- Audit records and persisted events help make activity reviewable.

> **Project status:** This repository contains an evolving application foundation. It is not a claim of completed security assessment, independently verified detection efficacy, or production certification. Check [Implementation Status](docs/IMPLEMENTATION_STATUS.md) for the current implementation and verification record.

## ARES workflow

<p align="center">
  <img src="docs/assets/ares-workflow.svg" alt="Animated ARES X workflow: Discover, Reason, Challenge, Validate, Defend, Learn" width="100%">
</p>

| Stage | Purpose |
|---|---|
| **Discover** | Record authorized assets, engagement context, and scope. |
| **Reason** | Organize findings and correlate available evidence. |
| **Challenge** | Request bounded specialist advisory review of saved findings. |
| **Validate** | Have a human analyst review evidence and determine finding status. |
| **Defend** | Coordinate cases, assignments, and review-led decisions. |
| **Learn** | Use audit history and operational telemetry to improve processes. |

The workflow is a product model, not an automatic attack chain. ARES does not execute offensive scans or active response.

## Capabilities

### Assessment management
- Tenant-aware records and engagements.
- Explicit include/exclude scope management.
- Operator-entered assets and assessment notes.
- Two-person authorization for configured sensitive operations.
- Case assignment and analyst review.

### Evidence and finding review
- Text evidence associated with saved findings.
- SHA-256 integrity checks for stored evidence.
- Findings remain unverified until a separate human review step.
- Persisted server-sent events for application updates.
- Queued, model-backed advisory review of saved findings and hash-checked evidence.

### Specialist advisory roles
- Ten specialist roles share a Celery worker and an optional Ollama model.
- Roles receive bounded text inputs and have no tool access.
- Roles cannot verify findings or replace analyst approval.
- Availability is reported only when the required live worker and model heartbeats are present.

### Optional monitoring and integrations
- **Suricata:** optional passive inspection on one explicitly configured Linux interface, with alert metadata displayed in the dashboard.
- **Zeek:** optional short-retention connection, DNS, and TLS context.
- **Packet capture:** separate, bounded, disabled by default, and gated by second-analyst approval.
- **Microsoft Entra ID:** optional OIDC sign-in and SCIM user/group lifecycle integration.
- **Observability:** Prometheus, Alertmanager, OpenTelemetry, Loki, Tempo, and Grafana.
- **Threat enrichment:** production integration guidance includes CISA KEV enrichment.

Optional integrations are not enabled merely by installing ARES. Review their setup guides and authorization requirements before enabling them.

## Architecture

```mermaid
flowchart TB
    U[Analyst / Browser] --> WEB[React Web Client]
    WEB --> API[FastAPI Application]
    API --> PG[(PostgreSQL)]
    API --> REDIS[(Redis)]
    API --> SSE[Persisted SSE Events]
    REDIS --> WORKER[Celery Worker]
    WORKER --> AI[Optional Ollama Model]
    API -. optional .-> SUR[Suricata]
    SUR -. alert metadata .-> API
    SUR -. optional context .-> ZEEK[Zeek]
    API --> OBS[OpenTelemetry / Prometheus]
    OBS --> STACK[Grafana / Loki / Tempo / Alertmanager]
```

### Main components

| Component | Responsibility |
|---|---|
| React | Browser-based application interface |
| FastAPI | Application API and service layer |
| PostgreSQL | Persistent application records |
| Redis | Queue and supporting runtime services |
| Celery | Background advisory-review jobs |
| Ollama | Optional local model runtime |
| Caddy | HTTPS termination in the production Compose override |
| Suricata / Zeek | Optional passive network telemetry |
| Observability stack | Metrics, traces, logs, and alerting |

The ten advisory roles currently share one Celery worker; they are logical review roles, not ten independent deployed agents.

## Quick start

### Requirements

- Docker Desktop on Windows/macOS, or Docker Engine plus the Compose plugin on Linux.
- Git.
- A modern browser.

ARES can run locally without a hosted account. Application records are stored in local Docker-managed storage unless you configure an export or external integration.

### 1. Get the source

```bash
git clone https://github.com/samurai-io/ARES.git
cd ARES
```

### 2. Start the application

```bash
docker compose up --build -d
```

### 3. Open ARES

Visit:

```text
http://127.0.0.1:8080
```

The first person to open the application creates the local administrator account. Use a strong password of at least 14 characters and store it securely.

Start at **Home**, follow the “Your first three steps” guide, and create an assessment to keep its notes and records together.

### 4. Stop or restart

Stop the containers while preserving stored data:

```bash
docker compose down
```

Start them again:

```bash
docker compose up -d
```

> **Data warning:** Removing Docker volumes can permanently delete the local database and other persisted data. Do not use volume-deletion commands unless you intentionally want to erase that data.

### Practice lab

New to security work? Open **Practice lab** for a fictional incident exercise. It runs in the browser and does not scan devices or save practice choices.

## Development

### Frontend

The browser app requires Node.js 24 or newer.

```bash
npm install
npm run web:build
npm test
```

To run the Vite development server with live reload through Compose:

```bash
docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build
```

Open `http://127.0.0.1:5173`.

### Backend

Backend development requires Python 3.12 and a running PostgreSQL/Redis instance, or the Compose stack.

```bash
cd apps/api
python -m venv .venv

# Linux/macOS
source .venv/bin/activate

# Windows PowerShell:
# .venv\Scripts\Activate.ps1

python -m pip install -e ".[dev]"
alembic upgrade head
uvicorn ares_api.main:app --reload
```

The older direct Node application remains available with:

```bash
npm start
```

It uses port `4173`.

## Linux server deployment

ARES includes scripts and a production Compose override for a Linux server deployment.

Before deployment:

1. Provision a supported Linux server.
2. Install Docker Engine and the Compose plugin using the official instructions for that distribution.
3. Configure a DNS name pointing to the server.
4. Allow inbound TCP ports `80` and `443`; UDP `443` is optional for HTTP/3.
5. Review the production operations and backup documentation.
6. Prepare production secrets and SMTP settings if email delivery is required.

From the project directory:

```bash
bash scripts/generate-production-secrets.sh security.example.com
```

Configure `ARES_SMTP_*` in `.env.production` when email delivery is required. Put the SMTP relay password in the configured `ARES_SECRETS_DIR/ARES_SMTP_PASSWORD` file before starting the API.

Then run:

```bash
bash scripts/setup-server.sh
```

The setup script builds the containers, runs Alembic migrations, starts services, and prints status. Caddy can obtain and renew HTTPS certificates when DNS and firewall routing are correctly configured.

The setup script does **not** install Docker onto the operating system. Replace `security.example.com` with your real DNS name. Do not expose a deployment until its secrets, firewall, TLS, backups, and access controls have been reviewed.

See [Server Deployment](docs/SERVER_DEPLOYMENT.md) for network, upgrade, and rollback guidance.

## Security model and important limitations

ARES is intended to support authorized, analyst-led security operations.

- **Authorization:** Only add systems you own or have explicit permission to assess.
- **No active scanning:** ARES does not run offensive scans or automated active response.
- **Human verification:** Model output is advisory. It does not prove exploitability or verify a finding.
- **Evidence integrity:** SHA-256 checks help detect changes to stored evidence; they do not establish that evidence is truthful or complete.
- **Scope discipline:** Include and exclude scope should be reviewed before recording assessment activity.
- **Optional network visibility:** Suricata and Zeek require deliberate configuration on an authorized Linux interface. Monitoring remains off until enabled.
- **Packet capture:** Separate bounded capture is disabled by default and requires a second analyst's approval.
- **Local credentials:** The default local Compose setup uses development-only credentials. Do not reuse them in production.
- **Production readiness:** Deployment scripts and integrations do not constitute a security audit or production certification.

For local-password self-service accounts and email-code MFA, configure the `ARES_SMTP_*` settings in your ignored `.env` file. New accounts verify their email, receive read-only viewer access, and require administrator approval for operator access under **Users & access**.

## Backups and recovery

The PostgreSQL service is configured to archive WAL through pgBackRest. The daily backup task takes an encrypted physical base backup, and a separate 15-minute Restic timer snapshots the WAL repository to the configured off-host repository.

Point-in-time recovery (PITR) procedures and restore-drill commands are documented in [Backup and Restore](docs/BACKUP_RESTORE.md).

The 24-hour recovery point objective is a **declared target**, not a demonstrated guarantee, until the off-host PITR restore drill passes on staging. Validate backup integrity and recovery procedures before relying on them.

Production secrets are passed to containers as file-backed Compose secrets. The bootstrap generator creates protected local files; for production, configure `ARES_SECRETS_DIR` to use your organization-managed secret-delivery location.

## Documentation

| Guide | Description |
|---|---|
| [Implementation Status](docs/IMPLEMENTATION_STATUS.md) | Implemented features and verification status |
| [Local Setup](docs/LOCAL_SETUP.md) | Local development and setup |
| [Windows Setup](docs/WINDOWS_SETUP.md) | Windows-specific instructions |
| [Linux Setup](docs/LINUX_SETUP.md) | Linux-specific instructions |
| [Server Deployment](docs/SERVER_DEPLOYMENT.md) | Production deployment, networking, upgrades, rollback |
| [Network Monitoring](docs/NETWORK_MONITORING.md) | Optional Suricata and Zeek setup |
| [Backup and Restore](docs/BACKUP_RESTORE.md) | Backup, PITR, and restore drills |
| [Production Operations](docs/PRODUCTION_OPERATIONS.md) | Entra ID, monitoring, Sysmon/WEF, packet capture, enrichment |

## Responsible use

Use ARES only with systems and data you are authorized to handle. Follow applicable laws, organizational policies, retention requirements, and rules of engagement. Treat AI-generated analysis as untrusted advice until reviewed by a qualified human analyst.

---

<div align="center">

**ARES X**  
*Most scanners detect. ARES proves.*

Built for evidence. Designed for human oversight.

[Repository](https://github.com/samurai-io/ARES)

</div>
