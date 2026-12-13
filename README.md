<div align="center">

# 🛡️ ARES X

### Autonomous Red & Blue Security Intelligence Platform

**Most scanners detect. ARES proves.**

[![React](https://img.shields.io/badge/Frontend-React-61DAFB?logo=react&logoColor=111827)](https://react.dev/)
[![FastAPI](https://img.shields.io/badge/API-FastAPI-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![PostgreSQL](https://img.shields.io/badge/Data-PostgreSQL-4169E1?logo=postgresql&logoColor=white)](https://www.postgresql.org/)
[![Docker](https://img.shields.io/badge/Runtime-Docker-2496ED?logo=docker&logoColor=white)](https://www.docker.com/)

[**Quick start**](#-quick-start) · [**Features**](#-features) · [**Architecture**](#-architecture) · [**Security**](#-security-model) · [**Deploy**](#-production-deployment) · [**Docs**](#-documentation)

</div>

---

ARES X helps analysts run **authorized** security assessments: organize scope, preserve evidence, review findings and coordinate decisions.

| ✅ ARES does | ❌ ARES does not |
|---|---|
| Record operator-entered assets and scope | Discover or scan targets |
| Check stored evidence with SHA-256 | Prove evidence is true or complete |
| Offer advisory AI review | Let AI verify findings |
| Require a second reviewer for configured sensitive actions | Run offensive scans or active response |

> [!IMPORTANT]
> ARES is an evolving foundation. It is **not** security audited, production certified or independently verified for detection efficacy. See [Implementation Status](docs/IMPLEMENTATION_STATUS.md).

## 🚀 Quick start

**You need:** Git, a modern browser, and Docker Desktop (Windows/macOS) or Docker Engine with Compose (Linux). No hosted account required.

```bash
git clone https://github.com/samurai-io/ARES.git
cd ARES
docker compose up --build -d
```

Open **http://127.0.0.1:8080**

1. **Create the admin account.** The first visitor gets it. Use 14+ characters.
2. **Go to Home** and follow “Your first three steps”.
3. **Create an assessment** to keep notes and records together.

> [!TIP]
> New to security work? **Practice lab** is a fictional incident exercise that runs in the browser. It scans nothing and saves no choices.

| Action | Command |
|---|---|
| Stop (keeps data) | `docker compose down` |
| Start again | `docker compose up -d` |

> [!CAUTION]
> Removing Docker volumes can permanently delete your database and other stored data.

## 🔄 Workflow

<p align="center">
  <img src="docs/assets/ares-workflow.svg" alt="ARES X workflow: Discover, Reason, Challenge, Validate, Defend, Learn" width="100%">
</p>

| Stage | What happens |
|---|---|
| 🔍 **Discover** | Record authorized assets, context and scope |
| 🧠 **Reason** | Organize findings and correlate evidence |
| ⚔️ **Challenge** | Request specialist AI advice on saved findings |
| ✅ **Validate** | A human reviews evidence and sets finding status |
| 🛡️ **Defend** | Coordinate cases, assignments and decisions |
| 📈 **Learn** | Improve using audit history and telemetry |

This is a product model, not an automated attack chain.

## ✨ Features

| Area | Highlights |
|---|---|
| 📋 **Assessments** | Tenant-aware engagements, include/exclude scope, assets, notes, case assignment |
| 🔐 **Evidence** | Text evidence, SHA-256 integrity checks, human review, audit records |
| 🤖 **AI advisory** | 10 specialist roles, queued review, optional Ollama model |
| ⚡ **Live updates** | Persisted server-sent events |

<details>
<summary><b>🤖 How the AI roles are limited</b></summary>

<br>

- They receive bounded text inputs and have **no tool access**.
- They **cannot verify findings** or replace analyst approval.
- They are logical roles sharing **one Celery worker**, not 10 separate agents.
- They show as available only with live worker and model heartbeats.

</details>

<details>
<summary><b>🔌 Optional integrations (not enabled by installing ARES)</b></summary>

<br>

| Integration | What it adds |
|---|---|
| **Suricata** | Passive inspection on one configured Linux interface, with alerts on the dashboard |
| **Zeek** | Short-retention connection, DNS and TLS context |
| **Packet capture** | Separate, bounded, off by default, needs second-analyst approval |
| **Microsoft Entra ID** | OIDC sign-in and SCIM user/group lifecycle |
| **Observability** | Prometheus, Alertmanager, OpenTelemetry, Loki, Tempo, Grafana |
| **CISA KEV** | Threat enrichment, covered in production integration guidance |

Review each setup guide and its authorization requirements before enabling.

</details>

## 🏗 Architecture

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

The production Compose override adds **Caddy** for HTTPS.

## 🔒 Security model

| Principle | What it means for you |
|---|---|
| **Authorization** | Only add systems you own or have explicit permission to assess |
| **Scope** | Review include and exclude scope before recording activity |
| **Human verification** | AI output is advice, not proof of exploitability |
| **Integrity ≠ truth** | SHA-256 helps detect changes to stored evidence |
| **Monitoring** | Suricata and Zeek stay off until deliberately configured |
| **Credentials** | Local Compose credentials are development-only. Never reuse them |

<details>
<summary><b>✉️ Self-service accounts and email MFA</b></summary>

<br>

Set `ARES_SMTP_*` in your ignored `.env` file. New users verify their email and get read-only **viewer** access. Operator access needs administrator approval under **Users & access**.

</details>

## 🧑‍💻 Development

<details>
<summary><b>Frontend</b> (Node.js 24+)</summary>

<br>

```bash
npm install
npm run web:build
npm test
```

Live reload through Compose, at `http://127.0.0.1:5173`:

```bash
docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build
```

</details>

<details>
<summary><b>Backend</b> (Python 3.12, plus PostgreSQL and Redis or the Compose stack)</summary>

<br>

```bash
cd apps/api
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
alembic upgrade head
uvicorn ares_api.main:app --reload
```

</details>

<details>
<summary><b>Older Node application</b> (port 4173)</summary>

<br>

```bash
npm start
```

</details>

## 🌐 Production deployment

**Before you start**

- [ ] Supported Linux server with Docker Engine and Compose, installed from official instructions
- [ ] DNS name pointing to the server
- [ ] Inbound TCP `80` and `443` open (UDP `443` optional, for HTTP/3)
- [ ] Operations and backup docs reviewed
- [ ] Production secrets and, if needed, SMTP settings ready

**1. Generate secrets** (replace the example domain)

```bash
bash scripts/generate-production-secrets.sh security.example.com
```

**2. Configure email** (optional). Set `ARES_SMTP_*` in `.env.production`, and put the relay password in `ARES_SECRETS_DIR/ARES_SMTP_PASSWORD` before the API starts.

**3. Deploy**

```bash
bash scripts/setup-server.sh
```

This builds containers, runs migrations, starts services and prints status. It does **not** install Docker. Caddy can obtain and renew certificates once DNS and firewall routing are correct.

> [!WARNING]
> Before exposing a deployment, review secrets, firewall, TLS, backups and access controls.

Upgrades and rollback: [Server Deployment](docs/SERVER_DEPLOYMENT.md).

## 💾 Backups and recovery

| What | How |
|---|---|
| WAL archiving | PostgreSQL with pgBackRest |
| Base backup | Daily, encrypted, physical |
| Off-host copy | Restic snapshots the WAL repository every 15 minutes |
| Secrets | File-backed Compose secrets. Set `ARES_SECRETS_DIR` to your managed location |

> [!WARNING]
> The 24-hour recovery point objective is a **target, not a guarantee**, until an off-host point-in-time restore drill passes on staging.

Procedures: [Backup and Restore](docs/BACKUP_RESTORE.md).

## 📚 Documentation

| Setup | Operations |
|---|---|
| [Local](docs/LOCAL_SETUP.md) | [Production operations](docs/PRODUCTION_OPERATIONS.md) |
| [Windows](docs/WINDOWS_SETUP.md) | [Server deployment](docs/SERVER_DEPLOYMENT.md) |
| [Linux](docs/LINUX_SETUP.md) | [Backup and restore](docs/BACKUP_RESTORE.md) |
| [Network monitoring](docs/NETWORK_MONITORING.md) | [Implementation status](docs/IMPLEMENTATION_STATUS.md) |

## ⚖️ Responsible use

Use ARES only with systems and data you are authorized to handle. Follow applicable laws, policies, retention requirements and rules of engagement. Treat AI analysis as untrusted until a qualified analyst reviews it.

---

<div align="center">

**Built for evidence. Designed for human oversight.**

[Repository](https://github.com/samurai-io/ARES)

</div>
