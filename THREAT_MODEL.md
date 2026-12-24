# ARES X Threat Model (STRIDE)

Scope: the ARES X platform in this repository (`cmd/ares`, `cmd/ares-egress-proxy`, `agent`, `db`, `egress`, `intercept`, `llmpool`, `mcphttp`, `report`, `sandbox`, `server`, `traffic`, `web`) deployed in its hardened profile. The legacy `defense/` workspace is preserved separately and out of scope for this model.

## Assumptions (explicit)
- **A1:** Single-operator deployment on Linux with Docker/Podman and Compose v2, bound to loopback `127.0.0.1:8790` unless fronted by an authenticated TLS reverse proxy.
- **A2:** Model providers (local Ollama or external APIs) are trusted only for inference; all model output is treated as untrusted input to governance gates.
- **A3:** Live testing requires explicit written authorization and task scope. Empty scope fails closed unless an operator-defined global allow rule exists.
- **A4:** Supported production posture is `ARES_SANDBOX=required`, `EGRESS_MODE=enforced`, `ARES_UNTRUSTED_BOUNDARY=1`, `ARES_NOISE_PROFILE` in quiet/balanced/aggressive, and budgets either positive or explicitly set to `0` (unlimited) by the owner.
- **A5:** Unrestricted lab mode (`ARES_SANDBOX=off` + `ARES_ALLOW_UNISOLATED_DEV=1` + `ARES_LAB_MODE_CONFIRM=I_UNDERSTAND_ARES_LAB_MODE_IS_UNRESTRICTED`) is a local development escape hatch only; it is never a supported exposed deployment.
- **A6:** The platform operator is responsible for maintaining worker images, tool binaries, host OS, and provider data-handling agreements.
- **A7:** The optional capture recorder/extension runs on an operator-trusted local host, bound to loopback by default, with an explicit narrow `ARES_RECORDER_SCOPE` and CA installed only in a dedicated authorized-testing browser profile.
- **A8:** Release workflows build from reviewed source in GitHub Actions; operators verify `SHA256SUMS`/SBOM/provenance with `scripts/verify_release.py` before distributing artifacts.
- **A9:** Graded verification tiers and RSI benchmark evidence are operator-asserted labels/metadata; reviewers inspect linked evidence and held-out commands/corpus rather than treating labels as cryptographic proof.

## Assets & trust boundaries
- **Assets:** PostgreSQL data (asset/exploration graphs, evidence, traffic receipts, reports, audit log, prompt versions, lessons, users, encrypted provider keys), `.env` secrets (`ARES_SECRET_KEY`, `ARES_JWT_SECRET`, `POSTGRES_PASSWORD`, search provider keys, recorder credentials/ingest token), worker workspace, host container runtime socket, recorder capture CA private key/data volume, release SBOM/checksums/provenance.
- **TB1 Operator ↔ API/dashboard:** JWT/cookie auth, bcrypt password hashes, single-use setup token, bounded per-IP auth rate limiting (`ARES_AUTH_RATE_LIMIT_*`), trusted-proxy-gated right-to-left XFF client IP resolution (`ARES_TRUSTED_PROXIES`), SameSite Strict cookies, Origin/CSRF checks, CSP/security headers.
- **TB2 API ↔ PostgreSQL/secrets:** SCRAM-authenticated Postgres; AES-256-GCM encryption for provider keys/settings; redacted API responses; SHA-256 hash-chained traffic receipts with transactional append locking; append-only audit/activity/prompt-version/verification tables.
- **TB3 Engine ↔ LLM gateway:** provider chains, persisted circuit breakers, private endpoint allow-list (`ARES_LLM_PRIVATE_ENDPOINTS`), extra headers/AWS SigV4 support, usage redaction.
- **TB4 Agent/tools ↔ untrusted content:** tool/web/MCP output wrapped in randomized boundary fences; typed tools with per-agent visibility, enable flags, deferred unlock, approval gates, scope gates, and audit logging.
- **TB5 Platform ↔ worker containers:** hardened worker spawned per task with `--cap-drop ALL`, `no-new-privileges`, pids/memory/CPU limits, workspace bind mount, no network or internal egress network. Requires Docker/Podman socket access from the platform (kept root in compose with dropped capabilities, or use rootless/restricted socket proxy).
- **TB6 Worker/API egress ↔ network:** application egress governor blocks private/loopback/link-local/metadata SSRF, validates redirects, and paces app-governed requests by noise profile; workers have no direct route and must use `cmd/ares-egress-proxy`, which resolves and pins vetted public IPs and enforces optional host allow-list.
- **TB7 Recorder/extension ↔ target network/ARES:** loopback capture listener, fail-closed `ARES_RECORDER_SCOPE` (hosts/wildcards/IPs/CIDRs; `*` rejected), per-CONNECT/SNI/request host re-check, local ECDSA CA with 0600 private key, pattern/key-name redaction, authenticated `/ingest` bearer token, authenticated ARES `/api/traffic` ingest and hash chaining. Recorder bypasses worker egress controls by design: scope is the destination boundary.
- **TB8 Source/release ↔ artifact:** CI checks, locked dependency builds, `go mod verify`, CycloneDX SBOM from module graph, `SHA256SUMS`, in-toto/SLSA-style provenance, GitHub OIDC build provenance attestation, verification script; mutable action tags/base image tags remain residual.

## STRIDE summary

| ID | Boundary | Threat | Controls | Status |
|---|---|---|---|---|
| T1 | TB1 | Unauthorized admin bootstrap / brute force | CSPRNG setup token, constant-time compare, bcrypt, min password length, env-configurable bounded auth rate limit, trusted-proxy-only forwarding/right-to-left XFF, loopback bind default | Mitigated (rate limit is per app IP, not distributed WAF) |
| T2 | TB1 | CSRF / XSS / clickjacking | SameSite Strict cookies, Origin checks, strict CSP, nosniff, React escaping | Mitigated |
| T3 | TB1 | Privilege escalation between roles | viewer/analyst/admin checks; admin-only config, approvals, lessons, settings, tools, agents, LLM profiles | Mitigated |
| T4 | TB2 | Secret leakage | `.gitignore` for `.env`, keys/tokens; AES-256-GCM at rest; redacted responses/logs; rotate via scripts | Mitigated (operator must rotate defaults) |
| T5 | TB2 | Evidence/traffic tampering | Content digest + prev/chain hash chaining, transactional lock, tamper verification endpoint | Mitigated |
| T6 | TB3 | Data exfiltration via cloud LLM | Local Ollama default advice, explicit profile opt-in, private endpoint allow-list, redacted usage excerpts | Partial (operator policy) |
| T7 | TB3 | Provider outage / quota / runaway loops | Failover chains, breaker cooldown, budgets 0=unlimited else enforced, output caps | Mitigated |
| T8 | TB4 | Prompt injection via tool/evidence/MCP output | Randomized untrusted boundary framing (cannot be disabled outside lab), typed tools, visibility/shell/web toggles | Mitigated |
| T9 | TB4 | Path traversal / secret read via workspace tools | Symlink-resolved containment, sensitive filename denylist, size caps | Mitigated |
| T10 | TB5 | Container escape / host takeover via runtime socket | Worker isolation flags; platform socket access is the largest residual risk — use restricted socket proxy/rootless runtime; do not co-locate on untrusted hosts | Residual, documented |
| T11 | TB6 | SSRF to metadata/RFC1918/loopback | App governor block + pinned IP dial + redirect re-validation; worker internal network + egress proxy block/pre-resolution pin | Mitigated |
| T12 | TB4 | Silent self-modification | Shadow-only lessons, held-out benchmark evidence requirement, explicit approval, versioned prompts, no weight retraining | Mitigated |
| T13 | TB1 | Error payload leakage | Bounded/generic errors, redaction helpers, audit fields truncated | Mitigated |
| T14 | TB5 | Command scoping bypass via shell metacharacters | Command gate parses targets/denies destructive patterns, target gate checks each target, approval payload binds exact args | Mitigated (defense in depth: scope alone is not authorization for destructive commands) |
| T15 | TB6 | MCP stdio arbitrary host execution | stdio executes only through sandbox runner under active policy; disabled without runner in required mode | Mitigated |
| T16 | TB4 | Finding inflation / unverifiable claims | API + tool validation require all proof fields and existing task evidence/traffic refs; verification records link outcome; graded verification tiers validated/persisted/exported | Mitigated (tiers are reviewer-assessed, not automatic proof) |
| T17 | TB7 | Recorder scope bypass / CA misuse / receipt secret leakage | Fail-closed scope, 403 out-of-scope before dial, SNI/request host re-check, loopback default, CA key 0600, public CA only, explicit trust guidance, authenticated ingest, pattern redaction | Partial / residual: local host/browser compromise, trust-store scope, DLP gaps, no spool/rate limit |
| T18 | TB8 | Supply-chain tampering / unverifiable binaries | CI vet/tests/format/locked build, module verification, SBOM/checksum/provenance, GitHub OIDC attestation, local verification script, Dependabot | Partial / residual: actions pinned by tag, base images not digest-pinned, not reproducible/HW-signed |
| T19 | TB4 | Verification tier inflation / RSI overfitting | Tier enum validation, monotonic upgrade, versioned records, report tier output; proposal evidence schema requires improvement/hashes/safety suite; `rsi_eval.py` validates | Partial / residual: evidence/corpus quality and tier labels depend on operator review |
| T20 | TB5 | Cross-task browser/session state leakage | `ARES_SHARED_BROWSER=0` default keeps browser state in disposable worker containers | Residual if operator enables shared profile volume |

## Residual risks
- **Docker/Podman socket:** platform access to the container runtime socket remains a high-impact capability; treat the platform host and admin credentials accordingly. Compose drops capabilities and uses read-only rootfs, but a compromised admin can direct worker containers.
- **Container vs VM:** workers share the host kernel; cgroup/namespace limits and capability drops are not VM-grade isolation against kernel or runtime escapes.
- **Noise governor limits:** `ARES_NOISE_PROFILE` paces only app-governed HTTP requests per host. It does not rate-limit shell/nmap/nuclei/httpx/ffuf child processes, concurrency, or the recorder, and `ares-egress-proxy` enforces destination policy, not scan pacing. Treat it as best-effort traffic pacing, not a safety control for invasive scans.
- **Browser assumptions / shared profile:** browser automation runs inside the worker with untrusted web content; browser sandboxing depends on runtime permissions and image configuration. `ARES_SHARED_BROWSER=1` persists cookies/profile state across tasks and increases cross-task leakage risk.
- **Recorder/CA:** the recorder terminates TLS and sees plaintext before redaction; pattern redaction can miss unrecognized/encoded secrets. The local CA private key is high-value; scope bypass via broad CIDR or local compromise is high-impact. There is no durable local spool/rate limit, and `/ingest` relies on a shared bearer token over loopback.
- **Search:** private/LAN search endpoints are blocked by the app egress governor; provider API keys are supplied via `.env` and sent to the chosen provider; search result content remains untrusted.
- **Supply chain:** action tags/base image tags are mutable, builds are not reproducible, and module sums do not protect against upstream publisher compromise; verify artifacts and pin dependencies/digests for high-assurance releases.
- **Verification/RSI:** verification tiers and benchmark evidence are only as trustworthy as the reviewer, corpus hold-out discipline, and safety-suite implementation; the evaluator cannot detect contamination or fabricated outputs.
- Worker tooling/image supply chain is operator-maintained; pin and scan custom worker images.
- `ARES_DOCKER_SOCKET` accepts `tcp://`/`http://` endpoints for socket proxies; unauthenticated proxies are unsafe unless isolated on a private network.
- Lab mode intentionally weakens all of the above and must never be networked or used on production hosts.
