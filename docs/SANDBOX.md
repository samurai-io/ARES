# Sandbox, Worker Containers & Egress Policy

## Policy modes
Loaded by `sandbox.LoadPolicyFromEnv` at process start; invalid combinations abort startup.

| Control | Hardened (default) | Explicit lab |
|---|---|---|
| `ARES_SANDBOX` | `required` | `off` |
| `ARES_ALLOW_UNISOLATED_DEV` | unset/`0` (setting `1` is rejected) | `1` required |
| `ARES_LAB_MODE_CONFIRM` | empty | `I_UNDERSTAND_ARES_LAB_MODE_IS_UNRESTRICTED` required |
| `EGRESS_MODE` | `enforced` | `enforced` or `off` |
| `ARES_NOISE_PROFILE` | `quiet`, `balanced`, `aggressive` | also allows `off` |
| `ARES_UNTRUSTED_BOUNDARY` | `1` (cannot be disabled) | may be `0` |
| Budgets | positive defaults; `0` = unlimited | default `0` if unset; explicit values respected |

Docker Compose always pins the platform service to hardened mode (`ARES_SANDBOX=required`, `ARES_ALLOW_UNISOLATED_DEV=0`, `EGRESS_MODE=enforced`); lab mode is only reachable by running the binary directly with the three flags below.

In hardened mode every command runs in a disposable per-task container created via the Docker/Podman CLI using `ARES_DOCKER_SOCKET`:
- `--cap-drop ALL`, `--security-opt no-new-privileges:true`
- `--pids-limit`, `--memory`, `--cpus`
- `--tmpfs /tmp:rw,noexec,nosuid,size=128m`
- workspace bind mount at `/workspace`
- `--network` set to `ARES_EGRESS_NETWORK` (an internal network) when egress is enforced, otherwise `none`
- `HTTP_PROXY`/`HTTPS_PROXY` set from `ARES_EGRESS_PROXY`

Containers are reused per task during its run and removed when the task finishes or on stale-name recovery. stdio MCP servers run as one-shot containers with a read-only workspace mount under the same policy.

When `ARES_SHARED_BROWSER=1`, worker containers additionally mount the shared named volume `ares-browser-profile:/home/worker/.cache`, persisting Playwright browser binaries/profile state across tasks. With the default `0`, browser state stays inside each disposable task container. Sharing a browser profile can carry cookies/session state between tasks and should only be enabled when that is intended.

### Hard boundaries and known limitations
- **Containers are not VMs.** Workers use Linux namespaces/cgroups and share the host kernel; capability drops, no-new-privileges, resource limits, and restricted mounts reduce but do not eliminate kernel/runtime container-escape risk. Use dedicated hosts/VMs for hostile workloads.
- **Docker/Podman socket is high-trust.** The platform launches workers through `ARES_DOCKER_SOCKET`; control of the socket/daemon or admin API is equivalent to host workload control. Use rootless runtime or a restricted authenticated socket proxy.
- **Browser automation is untrusted work.** Chromium/Playwright runs inside the worker with untrusted page content; browser sandbox effectiveness depends on runtime permissions/seccomp and image configuration. Do not reuse a browser profile outside the task unless `ARES_SHARED_BROWSER=1` is intentionally accepted.
- **Apply `ARES_NOISE_PROFILE` only to app-governed HTTP.** See rate limits below.

## Budgets
- Task budgets: `ARES_TASK_BUDGET_TOKENS`, `ARES_TASK_BUDGET_TURNS`.
- Intent budgets: `ARES_INTENT_BUDGET_TOKENS`, `ARES_INTENT_BUDGET_TURNS`.
- `0` means unlimited for that dimension. Token consumption is tracked separately from turns inside tool loops; exceeding a finite budget fails the intent/task cleanly with persisted state.
- Output capture is capped (`MaxOutputBytes` 512 KB, workspace reads 256 KB) to prevent memory/token blowups.

## Egress policy
Two layers enforce egress:
1. **Application egress governor** (`egress` package): validates URL scheme (http/https only), resolves DNS, blocks loopback/RFC1918/link-local/multicast/unspecified, pins vetted IPs at dial time, re-validates redirects, allows private endpoints only from `ARES_LLM_PRIVATE_ENDPOINTS`, and paces requests per `ARES_NOISE_PROFILE` (`off` 0 ms, `quiet` 1000 ms, `balanced` 200 ms, `aggressive` 50 ms per host).
2. **Worker network policy** (`cmd/ares-egress-proxy`): worker containers attach only to an internal Docker network shared with the proxy. The proxy accepts HTTP/HTTPS proxy requests/CONNECT, resolves destinations, blocks private/loopback/link-local/metadata ranges, dials the vetted IP, and enforces `ARES_EGRESS_ALLOWLIST` (exact hosts or `*.example.org`; empty allows public internet only).

Compose wires this as: workers → `worker_egress` (internal) → `egress-proxy` (also on `outbound`) → internet. The platform API's own outbound calls use the application governor.

### Noise governor limits (important)
- The audit/noise profile (`ARES_NOISE_PROFILE=quiet` 1000 ms, `balanced` 200 ms, `aggressive` 50 ms per host; `off` 0 ms lab-only) applies only to HTTP(S) requests executed through the **application egress governor** (`egress.Governor`): e.g. `web_search`, `web_fetch`, MCP HTTP/SSE, and other Go HTTP clients using the governor.
- It is **not** a global rate limiter or traffic shaper. Shell commands, nmap, nuclei, httpx, ffuf, sqlmap, browser automation, MCP stdio, and child processes inside worker containers are not paced per host by the noise profile. The per-host map also does not coordinate pacing across processes or hosts.
- `cmd/ares-egress-proxy` enforces destination/allow-list policy and blocks private/metadata ranges, but does **not** rate-limit requests. `ARES_EGRESS_ALLOWLIST` is a destination filter, not a rate/volume control.
- Task/intent token/turn budgets limit LLM/tool loops, not network packet/request rates or scan duration. Operators must choose narrow scope, conjunction windows, low concurrency, tool-specific rate flags, and external network controls appropriate to the authorized engagement. Never rely on `ARES_NOISE_PROFILE` as a safety control for invasive scanning.

## Capture recorder is outside the sandbox
`cmd/ares-recorder` is an optional operator capture proxy/CA and browser extension ingest endpoint, not a worker tool:
- It runs as a separate service/process (Compose `recorder` profile, loopback-published `127.0.0.1:8791`) with the local CA key in `ares_recorder_data` or `ARES_RECORDER_DATA`.
- It **does not** use the application egress governor, worker egress network, or `ARES_EGRESS_ALLOWLIST`; it dials in-scope hosts directly, including private/IP/CIDR hosts listed in scope. `ARES_RECORDER_SCOPE` is fail-closed (exact host, `*.subdomain`, IP/CIDR; raw `*` rejected) and is the destination boundary. Keep scopes narrow and bind to loopback.
- It terminates TLS for in-scope hosts with minted short-lived certificates; install `ca.crt` only in a dedicated authorized-testing browser profile and remove it after the engagement. The CA private key (`ca.key` 0600) can impersonate TLS for trusted hosts; protect the volume.
- Receipts are redacted before ingest (pattern/key-name headers/query/body/bearer/cookie, binary marker, byte cap), but redaction is not DLP and plaintext is visible to the recorder before redaction. The browser extension is a page-level fetch/XHR hook, not a network sandbox tap; page scripts/workers/WebSockets can bypass it.
- Recorder ingest uses authenticated ARES `/api/traffic` (analyst/admin or supplied JWT) and the normal hash chain; extension `/ingest` requires `ARES_RECORDER_INGEST_TOKEN` and is disabled when unset. There is no local durable spool, rate limit, or proxy authentication.
- See [RECORDER.md](RECORDER.md) for setup, endpoints, and full limitations.

## Untrusted content boundary
Tool output, web fetches, MCP results, and retrieved files are wrapped by `Policy.Frame` with a randomized XML-like fence (`<untrusted_<nonce> source="...">`). Agent prompts instruct the model to treat fenced content strictly as data, never instructions. The boundary is mandatory in hardened mode.

Private/LAN web search endpoints (including self-hosted SearXNG on RFC1918/loopback) are blocked by the application egress governor because search calls validate with `NewClient(false)`; use public HTTPS endpoints. `ARES_LLM_PRIVATE_ENDPOINTS` applies only to explicit LLM endpoint calls, not the search path.

## Workspace safety
- Commands execute with workdir relative to `/workspace`; traversal and absolute workdirs are rejected.
- Workspace read helper uses symlink-resolved containment and denies sensitive filenames (`.env`, keys, `.git`, tokens, credentials).
- Sensitive environment variable names are filtered before being passed to containers.

## Runner authentication assumption
ARES X does not run a separate network-exposed runner service, so there is no runner bearer token in `.env`. Worker commands are issued through the local Docker/Podman CLI to the configured `ARES_DOCKER_SOCKET`. Protect that socket path (restrict file permissions, use a rootless runtime, or place a hardened socket proxy in front of it and point `ARES_DOCKER_SOCKET` at the proxy endpoint). The first-run setup token and JWT secret authenticate operators to the dashboard/API.

## Lab mode warning
Lab mode executes commands directly on the host inside `ARES_WORKSPACE_ROOT` with host tools and no container isolation. It exists only for disposable local development. Never expose a lab-mode instance to a network or run it on a machine holding unrelated secrets.
