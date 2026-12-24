# Installing ARES X

## Prerequisites
- Docker Engine 24+ with Compose v2 (or Podman with a compatible socket + CLI), Linux recommended.
- 4 GB RAM minimum (8+ GB if running local Ollama models or browser tools).
- A Linux host path visible at the same absolute path inside the platform container for worker workspace bind mounts (`ARES_WORKSPACE_HOST`, default `/var/lib/ares/workspace`).
- Optional: Ollama (`qwen3.5:4b` or another tool-capable model) or any OpenAI/Anthropic/Gemini/Bedrock-compatible endpoint.

## 1. Configure `.env`
```bash
cp .env.example .env
chmod 600 .env
```
Generate strong secrets and set:
```bash
openssl rand -hex 32   # ARES_SECRET_KEY
openssl rand -hex 32   # ARES_JWT_SECRET
openssl rand -hex 24   # POSTGRES_PASSWORD
```
Key variables:
- `ARES_SANDBOX=required`, `EGRESS_MODE=enforced`, `ARES_UNTRUSTED_BOUNDARY=1` (hardened defaults; do not weaken for production).
- `ARES_TASK_BUDGET_TOKENS`, `ARES_TASK_BUDGET_TURNS`, `ARES_INTENT_BUDGET_TOKENS`, `ARES_INTENT_BUDGET_TURNS` — set any to `0` for unlimited.
- `ARES_NOISE_PROFILE=off|quiet|balanced|aggressive` (`off` only in explicit lab mode).
- `ARES_LLM_PRIVATE_ENDPOINTS=host:port,...` — allow-list for private/local LLM endpoints (e.g. `host.docker.internal:11434`).
- `ARES_UPDATE_CHECK=0|1`.
- `ARES_DOCKER_SOCKET=/var/run/docker.sock` (also accepts `unix://`, `tcp://`, `http://`).
- `ARES_SHARED_BROWSER=0|1` (keep `0`; `1` shares cookies/profile state across tasks).
- `ARES_AUTH_RATE_LIMIT_MAX=15`, `ARES_AUTH_RATE_LIMIT_WINDOW=1m`, and `ARES_TRUSTED_PROXIES=` — auth limiter and trusted reverse-proxy IPs/CIDRs (forwarding headers are ignored unless the peer is trusted; invalid values fail startup).
- `ARES_GATE_MODE=manual|auto_approve` and `ARES_GATE_RULES=[]` — approval control gate (`contains|regex|argv_prefix` rules with `allow|deny|approval`); persisted dashboard `gate.mode`/`gate.rules` override env, deny rules/hard-denied patterns always win, invalid config fails closed. Can be edited in **System → Settings**.
- `ARES_SEARCH_PROVIDER=duckduckgo|searxng|tavily|brave` with provider keys/URLs (`ARES_TAVILY_API_KEY`, `ARES_BRAVE_SEARCH_API_KEY`, `ARES_SEARCH_URL`, `ARES_SEARXNG_URL`, `ARES_SEARCH_MAX_RESULTS<=10`). Private/LAN endpoints are blocked by the egress governor.
- Optional recorder variables `ARES_RECORDER_SCOPE`, `ARES_RECORDER_URL`, `ARES_RECORDER_USERNAME/PASSWORD/TOKEN`, `ARES_RECORDER_INGEST_TOKEN`, `ARES_RECORDER_TASK_ID`, `ARES_RECORDER_CAPTURE_BYTES` — see [docs/RECORDER.md](docs/RECORDER.md).
- `EGRESS_MODE=off` and `ARES_NOISE_PROFILE=off`, `ARES_UNTRUSTED_BOUNDARY=0` are rejected outside explicit lab mode.

### Lab mode (never default)
Unrestricted local lab mode requires **all three**:
```env
ARES_SANDBOX=off
ARES_ALLOW_UNISOLATED_DEV=1
ARES_LAB_MODE_CONFIRM=I_UNDERSTAND_ARES_LAB_MODE_IS_UNRESTRICTED
```
The server refuses to start if the flags are inconsistent. See [docs/SANDBOX.md](docs/SANDBOX.md).

## 2. Build & start with Docker Compose
```bash
# The worker image runs as uid/gid 10002; make the shared host workspace
# writable by that user (the platform container runs as root for the Docker socket).
sudo install -d -o 10002 -g 10002 -m 0770 /var/lib/ares/workspace
docker compose --profile worker build     # builds platform, worker, egress proxy
docker compose up -d
docker compose ps
docker compose logs -f ares-platform
```
The setup token is printed at startup unless `ARES_SETUP_TOKEN` is set. Open `http://127.0.0.1:8790`, enter the setup token, and create the first administrator (password >= 10 chars). Subsequent logins use username/password and JWT/cookie auth.

The platform container needs access to the Docker/Podman socket to create disposable per-task worker containers. Compose mounts `/var/run/docker.sock` and runs the platform entry process as root with `cap_drop: ALL`, `no-new-privileges`, and a read-only root filesystem. For hardened multi-tenant deployments use a restricted Docker socket proxy and point `ARES_DOCKER_SOCKET` at its `tcp://` endpoint, or use rootless Podman with `CONTAINER_HOST`.

### Optional bundled Ollama
```bash
docker compose --profile ollama up -d
docker compose exec ollama ollama pull qwen3.5:4b
```
Then set `ARES_DEFAULT_LLM_BASE_URL=http://ollama:11434/v1`. For host Ollama on `127.0.0.1:11434`, either bind it to a container-reachable address protected by firewall or use the bundled profile; keep `ARES_LLM_PRIVATE_ENDPOINTS` updated with the host/port.

### Optional evidence-capture recorder/CA
Set an explicit `ARES_RECORDER_SCOPE` (never `*`), ingest credentials/token (analyst/admin writer or JWT), and optionally `ARES_RECORDER_INGEST_TOKEN` for the browser extension, then:
```bash
docker compose --profile recorder up -d recorder
curl -fsS http://127.0.0.1:8791/healthz
curl -o ares-capture-ca.crt http://127.0.0.1:8791/ca.crt
```
The recorder is loopback-bound on the host, uses the `ares_recorder_data` volume for `ca.key` (0600)/`ca.crt`, and is **not** started by default. Install the public CA only in a dedicated authorized-testing browser profile, set the browser proxy to `127.0.0.1:8791`, and remove it after testing. It deliberately bypasses the worker egress governor; scope is the destination control. See [docs/RECORDER.md](docs/RECORDER.md) and [integrations/browser-capture-extension](integrations/browser-capture-extension) for redaction/CA/extension limitations.

## 3. Worker image tools
`Dockerfile.worker` installs baseline utilities (curl, git, Python 3, Node, jq, dnsutils, openssl, nmap, Chromium). Additional tools referenced by the built-in catalog (`nuclei`, `httpx`, `subfinder`, `katana`, `ffuf`, `sqlmap`, `dalfox`, `ghidra`) can be layered into a custom worker image and selected with `ARES_WORKER_IMAGE`. Missing binaries fail cleanly at tool execution and are recorded in the audit log. Never install secrets into the worker image.

## 4. Local (non-Docker) development
Requires Go 1.26+ and Node 22+.
```bash
# Terminal 1: start PostgreSQL 16 or leave DATABASE_URL empty for memory store
# Terminal 2: build dashboard once
cd web && npm install && npm run build && cd ..
# Run server (hardened mode requires Docker/Podman socket for worker execution)
go run ./cmd/ares
```
For a non-container development loop without a Docker socket, explicitly opt into local lab mode (see above), understanding commands run directly on the host inside `ARES_WORKSPACE_ROOT`.

## 5. Verifying the install
```bash
curl -fsS http://127.0.0.1:8790/healthz
curl -fsS http://127.0.0.1:8790/readyz
go test ./agent ./cmd/ares-recorder ./db ./egress ./intercept ./llmpool ./report ./sandbox ./server ./traffic ./web
```
1. Sign in and confirm the sidebar shows `sandbox=required`.
2. Add/confirm an LLM profile under **System → LLM** (defaults are seeded from env if none exist) and test provider health.
3. Register scope rules under **System → Security**, then create a task with an explicit scope.
4. Provide evidence/findings only with live evidence/traffic refs; review pending approvals before shell actions.

## 6. Verifying release artifacts
`scripts/release.sh` builds explicit binaries (no root `data/` traversal), a CycloneDX SBOM, `SHA256SUMS`, and provenance:
```bash
./scripts/release.sh v0.1.0-local
python3 scripts/verify_release.py --dist dist/v0.1.0-local
```
CI/release/container workflows live under `.github/workflows/`; Dependabot config is `.github/dependabot.yml`. See README limitations on action pinning and container/image trust.

## Troubleshooting
- **"hardened worker container backend is unavailable"**: Docker CLI missing in platform image, socket not mounted, or wrong `ARES_DOCKER_SOCKET`; verify `docker compose exec ares-platform docker info`.
- **Worker cannot reach internet**: attach `egress-proxy` to the outbound network and verify `ARES_EGRESS_PROXY` matches the proxy service; workers intentionally have no direct default route.
- **Ollama 403/blocked**: add `host:port` to `ARES_LLM_PRIVATE_ENDPOINTS` and use the correct container-reachable base URL.
- **Recorder exits on startup:** set explicit `ARES_RECORDER_SCOPE` (no raw `*`) and either `ARES_RECORDER_TOKEN` or username/password; check `ARES_RECORDER_DATA` volume ownership. `docker compose --profile recorder` services only start when that profile is selected.
- **Recorder HTTPS certificate errors:** install `http://127.0.0.1:8791/ca.crt` only in the dedicated test profile, verify proxy is `127.0.0.1:8791`, and confirm the host matches scope. Do not install the CA system-wide on an untrusted host.
- **Search blocked:** private/LAN SearXNG or provider URLs are rejected by the egress governor; use public HTTPS endpoints. Missing provider keys fail `web_search` with a denied/error audit row.
- **Gate seems stuck/denied:** invalid persisted `gate.mode`/`gate.rules` fail closed; reset via Settings or `POST /api/settings` with validated values. Deny rules and hard-denied patterns still apply in `auto_approve`.
- **Asset import 400/413:** check CSV header has `kind,value`, JSON shape, Nmap XML validity, dedupe/limits (5 MiB, 5000 assets, 64 labels/metadata keys).
