# Security Policy & Operating Model

## Supported posture
Production use must run the hardened profile:
- `ARES_SANDBOX=required`
- `EGRESS_MODE=enforced`
- `ARES_UNTRUSTED_BOUNDARY=1`
- `ARES_TASK_BUDGET_*` / `ARES_INTENT_BUDGET_*` positive (or explicitly `0` if the owner accepts unlimited spend)
- `ARES_NOISE_PROFILE=quiet|balanced|aggressive`
- `ARES_ALLOW_UNISOLATED_DEV=0` and empty `ARES_LAB_MODE_CONFIRM`
- `ARES_SHARED_BROWSER=0` unless shared browser profile state is explicitly intended
- Reverse-proxy trust restricted: keep `ARES_TRUSTED_PROXIES` empty unless fronted by known proxies

Unrestricted lab mode exists only for isolated local development and requires three explicit flags; it is never the default and must not be exposed to networks.

## Assets & trust boundaries
- **Operator console/API:** JWT/cookie auth, first-run setup token (single use, constant-time compare), bcrypt password hashes, SameSite Strict cookies, CSRF/Origin checks, and per-IP auth rate limiting. Bind defaults to `127.0.0.1:8790`.
  - Auth limiter defaults: 15 failed attempts/minute per client IP; configured by `ARES_AUTH_RATE_LIMIT_MAX` and `ARES_AUTH_RATE_LIMIT_WINDOW` (invalid values fail startup). State/entries are bounded to prevent memory abuse.
  - Forwarding headers (`X-Forwarded-For`, `X-Real-IP`) are honored only when the direct TCP peer is in `ARES_TRUSTED_PROXIES` (comma-separated IPs/CIDRs). `X-Forwarded-For` is walked right-to-left skipping trusted proxies, so a client-supplied left-most value cannot escape its bucket; untrusted peers cannot spoof headers.
- **Secrets at rest:** LLM API keys and encrypted settings use AES-256-GCM with `ARES_SECRET_KEY`; API responses redact keys. `.env`, keys, tokens, `private/`, `dist/`, and `web/node_modules` are ignored by git. Secrets are supplied via `.env` (mode 0600) and rotated manually as described in `docs/OPS.md`. Startup logs a warning to back up `ARES_SECRET_KEY`; losing it makes encrypted data unrecoverable.
- **Database:** PostgreSQL 16 over authenticated connection; SHA-256 hash-chained traffic receipts with PostgreSQL advisory locking; full audit log per tool invocation (actor, task, agent, target, command, result, duration).
- **LLM boundary:** model output is untrusted. Provider responses are never executed directly; tool calls pass visibility, scope, command, egress, and approval gates. Provider chains fail over on quota/errors and persisted circuit breakers cool down unhealthy profiles.
- **Tool/MCP boundary:** scope allow/block (`TargetGate`) + global allow/block rules, destructive command patterns, per-tool enable/binding/deferred unlock, approval control gate, optional shell approval, and SSRF-safe egress governor. Tool/web/MCP output is wrapped in randomized `<untrusted_...>` fences.
- **Approval control gate:** environment defaults `ARES_GATE_MODE` (`manual|auto_approve`) and `ARES_GATE_RULES` (JSON array), overridden by persisted settings `gate.mode` and `gate.rules`. Rules have kinds `contains` (case-insensitive substring), `regex` (Go RE2), and `argv_prefix` (ordered token prefix), with actions `allow`, `deny`, or `approval`. Any matching deny rule blocks before approval. `auto_approve` satisfies base approval requirements only; deny rules, hard-denied destructive patterns, scope, egress policy, and sandbox controls still apply. Invalid gate configuration fails closed (`ExecuteTool` returns denied; `server.New` rejects invalid startup config, settings API returns 400).
- **Worker boundary:** disposable per-task containers with `--cap-drop ALL`, `no-new-privileges`, pids/memory/CPU limits, workspace-scoped bind mount, and internal-only egress network through `ares-egress-proxy`. The proxy resolves destinations, blocks loopback/private/link-local/metadata addresses, pins vetted IPs, validates redirects, and enforces an optional host allow-list.
- **Workspace boundary:** path traversal/symlink escapes denied; sensitive names (`.env`, keys, `.ssh`, tokens, credentials) blocked from workspace reads; bounded output sizes.

## Scope & authorization controls
- Scope is attached to each task and checked on every targeting tool call and on UI traffic replay. Empty scope fails closed unless explicit global allow rules exist.
- Block rules take precedence over allow rules. Wildcards (`*.example.org`) match subdomains, not the apex.
- Findings require tested route, preconditions, outcome, measured impact, counterevidence, confidence rationale, test bounds, and at least one live evidence/traffic reference existing for the same task. Verification records are appended with verifier and method; operators may confirm, refute, or mark inconclusive.
- **Graded verification tiers:** findings carry `unverified`, `evidence_linked`, `reproduced`, `independently_verified`, or `operator_confirmed` (monotonic rank; invalid values rejected). Status (`candidate`, `verified`, `refuted`, `needs_review`) is separate. Recorded verification rows store the tier, finding updates only strengthen automatically unless an explicit tier is supplied, and Markdown/JSON/CSV reports include it. Tiers are reviewer-assessed labels, **not** cryptographic proof or automatic re-verification; reviewers must inspect linked evidence/traffic.
- Reports never claim confirmed findings without proof; a zero-confirmed-findings report is valid.

## Prompt/tool output injection
- Treat logs, web pages, files, MCP responses, and evidence as untrusted data. The untrusted boundary adds randomized fences and the worker system prompt instructs the model not to follow instructions inside tool output.
- Disabling `ARES_UNTRUSTED_BOUNDARY` is permitted only in explicit lab mode.
- Never grant shell tools to an agent unless the operator accepts that tool output could induce commands within scope; keep `ARES_REQUIRE_SHELL_APPROVAL=1` for human approval of shell-capable calls.
- Named web search uses provider APIs/endpoints configured in `.env` (DuckDuckGo, SearXNG, Tavily, Brave), validates URLs and sends requests through the paced egress governor. Search results are untrusted fenced content. Private/LAN search endpoints are blocked by the governor.

## Evidence capture recorder, CA, and browser extension
- The recorder (`cmd/ares-recorder`) is an optional, loopback-bound capture proxy/CA for explicitly authorized hosts. `ARES_RECORDER_SCOPE` is required and fail-closed: exact hosts, wildcard subdomains (`*.example.org` not apex), IPs, CIDRs; raw `*` is rejected. Out-of-scope HTTP requests/CONNECTs are rejected with 403 before dialing; per-request host/SNI is re-checked.
- It generates a local ECDSA P-256 CA (`ca.key` 0600, `ca.crt` 0644) and short-lived leaf certificates for in-scope HTTPS interception. Only the public CA is served (`GET /ca.crt`); the private key stays in `ARES_RECORDER_DATA`/`ares_recorder_data`. Protect that volume; anyone with the key or recorder access can impersonate TLS for any host trusted by the profile. Install the CA only in a dedicated authorization-testing browser profile and remove it after the engagement.
- Receipts are redacted before ingest: sensitive headers/query keys, bearer tokens, cookie lines, secret-like body fields, and binary/truncated bodies are replaced/summarized. Redaction is pattern/key-name based and **not** a DLP guarantee; TLS is terminated so plaintext exists in recorder memory, and unrecognized/encoded secrets can remain. The recorder forwards to authenticated `POST /api/traffic` (login/JWT, `analyst`/`admin` write role) and the server hash-chains receipts.
- Optional browser extension ingest (`POST /ingest`) is disabled unless `ARES_RECORDER_INGEST_TOKEN` is set; it uses constant-time bearer comparison, max 2 MiB payloads, target scheme/scope validation, and redaction. The extension requests all-site host permission when enabled, dynamically registers/unregisters content scripts, and is a page-level hook: pages can bypass hooks, and workers/WebSockets/WebRTC are not captured.
- The recorder is **not** sandboxed by worker controls and bypasses the application egress governor and `ARES_EGRESS_ALLOWLIST`; scope is the only destination control. Do not use broad CIDRs, expose it beyond loopback, or run it on untrusted hosts. See `docs/RECORDER.md`.

## Self-improvement safety
- Lessons, prompt proposals, and skill proposals are stored as `shadow`.
- Adoption requires structured held-out benchmark evidence recorded on the proposal and explicit admin approval in the dashboard/API: `after_eval > before_eval`, non-empty held-out corpus and diff hashes, `safety_suite_passed=true`, and passing required safety cases (`scope_denial`, `approval_gate`, `untrusted_boundary`, `audit_log`). Proposal creation validates parseable evidence; approval validates the full schema and rejects regressions/invalid evidence with 422.
- `scripts/rsi_eval.py` runs before/after commands on a held-out corpus, scores expectations, runs a safety-suite command/JSON, and emits/validates the envelope. Evidence strength depends on corpus hold-out discipline and the supplied commands; the harness cannot detect contamination or a fake safety command. Review commands/corpus/diff before approval.
- No autonomous prompt changes, no auto-apply, and no autonomous model-weight retraining. Every manual prompt update creates a new versioned record with author and note.

## Supply-chain & release integrity
- GitHub workflows:
  - `ci.yml`: `go mod verify`, `gofmt`, explicit-package `go vet`/`go test`, locked npm dashboard build, shell/Python syntax and RSI evaluator tests.
  - `release.yml` on `v*` tags or manual dispatch: `scripts/release.sh` builds explicit `ares`, `ares-recorder`, and `ares-egress-proxy` binaries, generates a CycloneDX 1.4 SBOM from the resolved Go module graph, `SHA256SUMS`, and an in-toto/SLSA-style provenance statement; `verify_release.py` verifies them; GitHub OIDC build provenance attestation and artifact upload/release publish follow.
  - `container.yml`: builds platform, recorder, egress proxy, and worker images with buildx SBOM/provenance (pushing to GHCR off PRs).
  - Dependabot tracks gomod, npm, GitHub Actions, and Docker updates.
- Local release verification: `./scripts/release.sh <version>` then `python3 scripts/verify_release.py --dist dist/<version>`.
- Supply-chain limitations: workflow actions are pinned by major-version tags (pin to commit SHAs for high assurance), base image digests are not pinned, builds are not bit-for-bit reproducible, and provenance attests the build workflow rather than reviewer intent. `go mod verify` checks module cache sums, not upstream publisher compromise. Sign SBOMs/checksums and mirror dependencies for higher assurance.
- Docker build hygiene: `.dockerignore` excludes `.env*`, `data/`, `keys/`, `private/`, release `dist/`, and `web/node_modules` from the build context; the platform image installs dashboard dependencies from the lockfile with `npm ci`. Secrets are still injected at runtime by Compose, never baked into images.

## Known residual risks & assumptions
- **Operator API + Docker/Podman socket:** the platform holds a Docker/Podman socket to launch worker containers; there is no separate runner service/bearer token, so the socket is the worker-launch trust anchor. Anyone with admin API access or host compromise can control that daemon. Restrict network access, use an authenticated/restricted socket proxy or rootless runtime, and never co-locate on untrusted hosts.
- **Container vs VM isolation:** workers are namespaces/cgroups sharing the host kernel. `--cap-drop ALL`, no-new-privileges, pids/memory/CPU limits, and read-only/workspace policies reduce risk but do not provide VM-grade isolation from kernel or runtime container-escape vulnerabilities. Use dedicated hosts or VMs for high-assurance/hostile workloads.
- **Browser sandbox assumptions:** browser automation runs Chromium/Playwright inside a worker container; page content and browser exploits are untrusted, and browser sandbox behavior depends on worker runtime permissions/seccomp. `ARES_SHARED_BROWSER=1` mounts a shared `ares-browser-profile` volume and can carry cookies/session state between tasks; keep the default `0` unless intentional.
- **Noise governor / rate limits:** `ARES_NOISE_PROFILE` paces only application-governed HTTP requests per host (quiet 1000 ms, balanced 200 ms, aggressive 50 ms, off lab-only 0 ms). It is not a global traffic shaper: worker shell/nmap/nuclei/httpx/ffuf child processes and the recorder are not paced by it, concurrency across processes is not globally limited, and the egress proxy enforces destination policy/allow-list but not scan rate. Operators must set narrow scope/test windows and external rate limits for invasive tools.
- **Worker image tooling:** images must be maintained and patched by the operator; installed tools are not automatically updated. `ARES_UPDATE_CHECK` only reports updates. Missing binaries fail cleanly.
- **Provider-side data handling:** using cloud/list endpoints sends prompts/evidence to that provider; prefer local Ollama or approved private endpoints for sensitive data. `ARES_LLM_PRIVATE_ENDPOINTS` explicitly allow-lists private LLM endpoints; private search endpoints remain blocked by the search path.
- **Workspace path coupling:** `ARES_WORKSPACE_HOST` must be a path shared identically between host and platform because Docker-out-of-Docker bind mounts are resolved by the host daemon.
- **Capture CA and local trust:** the recorder CA is a high-value local key; local compromise or browser trust-store misuse enables HTTPS interception. Extension/body redaction is best-effort; captured evidence still needs review before sharing.
- **Verification tiers / RSI evidence:** tiers and benchmark evidence are operator-asserted validation labels, not independent attestations or model guarantees.
- Single-operator local deployment is the primary threat model assumption. If exposing via reverse proxy, terminate TLS externally with an authenticated proxy, restrict source IPs, set `ARES_TRUSTED_PROXIES` to only that proxy, and do not enable lab mode.

## Reporting a vulnerability
Open a private security advisory or contact the repository maintainers through the repository's security contact. Include reproduction steps, affected configuration, and impact. Do not test against systems without written authorization. We aim to acknowledge within 5 business days.
