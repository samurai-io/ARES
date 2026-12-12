# ARES X

**Autonomous Red & Blue Security Intelligence Platform**

Evidence-driven security operations. *Most scanners detect. ARES proves.*

This repository now contains a server-oriented React and FastAPI application foundation alongside the earlier Node/SQLite local prototype. The Compose stack builds a React web client, FastAPI API, PostgreSQL, Redis, migration job, and Celery worker; the production override adds Caddy-managed HTTPS. The application implements authentication, tenant-aware records, engagements, include/exclude scope, two-person authorization, operator-entered assets, text evidence with SHA-256 integrity checks, unverified findings with a separate human review step, audit records, persisted server-sent events, and queued model-backed advisory finding review.

The ten specialist roles share one Celery worker and an optional Ollama model. Each can review a saved finding and its hash-checked evidence as bounded text; they have no tools and cannot verify findings. Roles report available only when live worker and model heartbeats exist. An optional Suricata IDS profile passively inspects traffic on one explicitly configured Linux interface and shows alert metadata in the dashboard; Zeek can add short-retention connection, DNS, and TLS context. Separate bounded packet capture is off by default and requires a second analyst's approval. Cases support assignment and analyst review. Optional Microsoft Entra OIDC/SCIM handle sign-in and user/group lifecycle; Prometheus, Alertmanager, OpenTelemetry, Loki, Tempo, and Grafana provide operational monitoring. ARES does not run offensive scans or active response. Do not treat this foundation as a completed security assessment or production certification. Current implementation and verification status is in [docs/IMPLEMENTATION_STATUS.md](docs/IMPLEMENTATION_STATUS.md).

## Run ARES on your own computer

ARES runs locally with Docker Desktop (Windows/macOS) or Docker Engine and Compose (Linux). It does not need a hosted account. Your records stay in local Docker storage unless you choose to export them. The optional AI helper and network monitoring are off unless you turn them on.

1. Install and open Docker Desktop, then wait until it says Docker is running. On Linux, install Docker Engine and the Compose plugin.
2. Open a terminal in this project folder and run:

   ```sh
   docker compose up --build -d
   ```

3. Wait for the containers to finish starting, then open <http://127.0.0.1:8080> in your browser.
4. The first person to open ARES creates the local administrator account. Choose a password with at least 14 characters and keep it safe.
5. Start at **Home** and follow the “Your first three steps” guide. Create an assessment to keep its notes and records together.

New to security work? Open **Practice lab** for a fictional incident exercise. You can inspect clues and try a response; the lesson runs in your browser and never scans devices or saves practice choices.

To stop ARES, run `docker compose down` in the project folder. Your saved data remains on this computer. To start it again, use `docker compose up -d`. To remove the saved database as well, Docker volume deletion is required; do not remove volumes unless you intend to erase your ARES data.

The local Compose setup uses development-only database credentials and keeps database and queue services private to the Docker network. Add a second administrator under **Users & access** only if you need two-person reviews. ARES does not automatically scan devices or websites. Only record systems you own or have clear permission to assess.

To enable self-service accounts and email-code MFA for local-password sign-ins, configure the `ARES_SMTP_*` settings in your ignored `.env` file. New accounts verify their email, receive read-only viewer access, and wait for an administrator to approve operator access from **Users & access**.

To use the Vite development server and live reload:

```sh
docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build
```

Open <http://127.0.0.1:5173>.

## Prepare a Linux server

Point a DNS name to the server and allow inbound TCP 80/443 (UDP 443 is optional for HTTP/3). Install Docker Engine and the Compose plugin, then copy the repository to the server. From its project directory:

```sh
bash scripts/generate-production-secrets.sh security.example.com
# Configure ARES_SMTP_* in .env.production and put the relay password in
# the configured ARES_SECRETS_DIR/ARES_SMTP_PASSWORD before starting the API.
bash scripts/setup-server.sh
```

The script builds the containers, runs Alembic migrations, starts the services, and prints status. Caddy obtains and renews HTTPS certificates when public DNS and firewall routing are correct. The application is available on the configured domain; a loopback-only port is retained for local server checks. Detailed network, upgrade, and rollback guidance is in [docs/SERVER_DEPLOYMENT.md](docs/SERVER_DEPLOYMENT.md).

The server setup does not install Docker onto the operating system automatically. Use the official installation method for the server's Linux distribution. No server hostname, distribution, DNS name, or remote access credentials were supplied in this build request, so no remote machine was changed.

Optional passive network monitoring setup is documented in [docs/NETWORK_MONITORING.md](docs/NETWORK_MONITORING.md). It requires an authorized interface on the Linux server and remains off until explicitly enabled.

The PostgreSQL container now archives WAL through pgBackRest and the daily backup task takes an encrypted physical base backup. A separate 15-minute Restic timer snapshots the WAL repository to the configured off-host repository. The PITR restore and restore-drill commands are documented in [docs/BACKUP_RESTORE.md](docs/BACKUP_RESTORE.md); the 24-hour RPO remains the declared target until the new off-host PITR drill passes on staging. Production secrets are passed to each container as file-backed Compose secrets. The generator creates protected local files for bootstrap; point `ARES_SECRETS_DIR` at your organization-managed secret delivery directory before deployment when using a secret manager.

## Development and checks

The browser app can be installed and built with Node.js 24 or newer:

```sh
npm install
npm run web:build
npm test
```

Backend development requires Python 3.12 and a running PostgreSQL/Redis instance (or the Compose stack):

```sh
cd apps/api
python -m venv .venv
python -m pip install -e ".[dev]"
alembic upgrade head
uvicorn ares_api.main:app --reload
```

See [docs/LOCAL_SETUP.md](docs/LOCAL_SETUP.md), [docs/WINDOWS_SETUP.md](docs/WINDOWS_SETUP.md), and [docs/LINUX_SETUP.md](docs/LINUX_SETUP.md). The older direct Node app remains available with `npm start` on port 4173.
# Production integrations

Production setup for Microsoft Entra ID, operational monitoring and alert delivery, backup restore drills, Sysmon/WEF, bounded packet capture, and CISA KEV enrichment is documented in [docs/PRODUCTION_OPERATIONS.md](docs/PRODUCTION_OPERATIONS.md).

# ARES
# ARES
