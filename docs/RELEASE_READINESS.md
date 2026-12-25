# Release Readiness Report

**ARES X — Most scanners detect. ARES proves.**

Date: 2026-12-24. Audited tree: commit `b03b536` (`feature/grc-platform`)
plus the uncommitted audit fixes in the working tree. Related reports:
`docs/FULL_PROJECT_AUDIT.md`, `docs/FEATURE_MATRIX.md`,
`docs/SECURITY_AUDIT.md`, `docs/GRC_VALIDATION.md`,
`docs/PERFORMANCE_REPORT.md`.

## 1. Verdict

**Conditionally ready for an operator-supervised, authorized local/lab
deployment (or release candidate), subject to the conditions below. Not yet
fully production-verified across external integrations, browser E2E, full
Docker Compose runtime, sustained load, and supply-chain hardening.**

This is an evidence-based engineering readiness assessment, not a security
certification, compliance attestation, or guarantee against all threats.

## 2. Evidence supporting readiness

| Gate | Evidence | Status |
| --- | --- | --- |
| Core Go tests | `go test -count=1` on 20 explicit packages passed after fixes (`/tmp/opencode/final-test.log`); 99 top-level tests across audited Go packages + `defense/server` | PASS |
| Race detector | `go test -race -count=1` on same packages passed (`/tmp/opencode/final-race.log`; `server` 42.207s) | PASS |
| Static checks | `go vet` on same packages passed (`/tmp/opencode/final-vet.log`); touched/new Go files formatted | PASS |
| PostgreSQL persistence | Disposable `postgres:16-alpine` container: `TestPostgresGRCStoreMethods` (29.23s) + `TestPostgresStoreAllMethods` (4.42s) passed; package `33.654s` (`/tmp/opencode/postgres-integration.log`) | PASS |
| Defense server | `cd defense/server && go test -race -count=1 ./... && go vet ./...` passed | PASS |
| Dashboard build | `cd web && npx tsc --noEmit && npm run build` passed (`dist/app.js 582.3kb`); defense UI passed (`../static/app.js 231.9kb`) | PASS |
| Docker builds | Platform `59.5MB`, egress `14.5MB`, recorder `15.7MB`, worker `1.08GB` built successfully; platform read-only/no-new-privileges container smoke test passed (`/healthz`, `/readyz`, auth status, HTML/app.js, CSP/XFO/nosniff headers) | PASS |
| GRC validation | Six GRC modules covered at domain/API/report/PostgreSQL CRUD levels; audit fixes regression-tested (`docs/GRC_VALIDATION.md`) | PASS |
| Secret scan | gitleaks on tracked files: 0 findings (`/tmp/opencode/gitleaks.json` `[]`) | PASS |
| Node dependencies | `npm audit` in `web/` and `defense/ui/`: 0 vulnerabilities after `esbuild@0.28.2` bump | PASS |
| Go vulnerability scan | `govulncheck` clean under `go1.26.12` and `go1.27.5`; default `go1.27.4` reports 4 reachable stdlib issues fixed in `1.27.5` | PASS with toolchain condition |
| Module integrity | `go mod verify` passed | PASS |
| Compose syntax | `docker compose config --quiet` passed | PASS |
| Local performance baseline | Startup 17.3 ms to `/healthz`; idle RSS ~19 MB; loopback read p50 0.46–1.18 ms; login p50 84.2 ms (bcrypt); graceful SIGTERM exit 0 | PASS (local in-memory only) |

## 3. Conditions to satisfy before release

1. **Commit and review the audit fixes.** All fixes and reports are uncommitted
   over `b03b536`; stage only intended files (excluding `.env`, `data/`, `keys/`,
   secrets, and unrelated ignored artifacts), run CI/review, then tag the release.
   Rebuild/verify `web/dist/app.js` from the locked frontend dependencies
   (`npm ci`) in release CI so the embedded asset matches `package-lock.json`.
2. **Use a patched Go toolchain.** Developer/CI toolchains should use Go
   `1.27.5+` or `1.26.12+` for the stdlib fixes; the Docker build stage currently
   uses mutable `golang:1.26-alpine` (resolved to `go1.26.12` during audit) and
   should be digest-pinned/scanned. No `go.mod` change was needed for the scan.
3. **Configure production security posture.** Terminate TLS at a trusted reverse
   proxy listed in `ARES_TRUSTED_PROXIES` (setting `X-Forwarded-Proto: https` so
   the session cookie is `Secure`), set strong `ARES_JWT_SECRET`,
   `ARES_SECRET_KEY`, `ARES_SETUP_TOKEN`, back up `ARES_SECRET_KEY` separately,
   and never expose plaintext HTTP directly to untrusted networks.
4. **Operator governance decision.** GRC approvals require admin but enforce no
   four-eyes requester/approver split; single-admin deployments remain viable.
   Use distinct admin accounts/external review if separation of duties is
   required. Vendor inventory edits recompute inherent risk; re-assess after
   material changes. CSV exports prefix formula-leading cells with `'`.
5. **Extend worker image if scanners are expected.** Default worker image
   includes `nmap`, Chromium, Python 3, Node/npm, git, curl, jq, dig, OpenSSL;
   it does **not** bundle nuclei, httpx, subfinder, katana, ffuf, sqlmap,
   dalfox, Playwright, or Ghidra. Operators promising those capabilities must
   build/layer a custom worker image and test it.
6. **Run a supervised smoke test of the full deployment** (Compose stack with
   PostgreSQL, egress proxy, recorder if used, trusted TLS proxy, optional
   Ollama/LLM provider, Docker socket/worker launch) in the target environment
   before broad rollout; this audit did not start the full stack or call live
   LLM providers.

## 4. Known blockers/limitations for production claims

These are not bugs discovered after fixes, but they prevent claiming full
production verification:

| Gap | Current state | Required before claiming full coverage |
| --- | --- | --- |
| Live LLM/web search/provider connectivity | Code implemented; stubbed/mock tests only | Operator test with real provider credentials (kept server-side) and failover observation |
| Real Docker worker task execution | Worker image builds; sandbox policy/tests pass; platform did not spawn live worker containers | End-to-end task with Docker socket and hardened container runtime |
| Full Docker Compose runtime | Syntax validates; images build; platform container smoke passed | Supervised `docker compose up` drill incl. Postgres persistence/restart, egress, recorder, TLS proxy |
| Browser E2E/UI | No browser tests in repo; builds/type-checks/serves | Add browser E2E for setup/login, assistant, GRC tabs, SOC/SIEM/packets, approvals, Stop All |
| Live packet capture / MITM recorder / browser extension | Disabled by default / component-tested / untested end-to-end | Host-privilege lab test and browser CA/extension flow |
| SOC incidents/webhooks/audit sync, packet upload/stream/export/analyze, ML HTTP routes | Routes exist; lack dedicated endpoint tests | Add endpoint regression tests |
| GRC scheduler wall clock + crash recovery on live PostgreSQL | Manual runs + CRUD tested; scheduler cadence and process-restart recovery not end-to-end tested | Integration test / supervised restart drill |
| Load/soak/PostgreSQL performance | Local in-memory baseline only | Benchmark with PostgreSQL, concurrency, large data, background/scheduled work |
| Python dependency auditing | `pip-audit`/`safety` unavailable | Add tooling/CI if `scripts/` or `defense/` Python is shipped/used |
| External secret manager / base-image digest pinning | Not implemented / tags mutable | KMS/Vault option and digest-pinned/scanned images for stricter supply chain |
| Release artifact packaging/signing | `scripts/release.sh`/`verify_release.py` not executed in this audit | Run release packaging/signature verification in release pipeline |

## 5. Go/No-Go checklist

- [x] Go unit tests, race tests, vet pass on final tree.
- [x] PostgreSQL 16 store integration tests pass (both general store and GRC
      CRUD; disposable local DB).
- [x] Frontend and defense UI type-check/build pass; embedded asset served.
- [x] Platform/egress/recorder/worker Docker images build; platform container
      smoke test passes hardened flags.
- [x] gitleaks, npm audit, govulncheck (patched toolchains), go mod verify pass.
- [x] GRC defects fixed and regression-tested; residual risks documented.
- [ ] Audit changes committed/reviewed and release tagged (owner action).
- [ ] Target-environment TLS/trusted-proxy/secrets configured and verified.
- [ ] Supervised full-stack/worker/live-provider/E2E/load drills completed or
      explicitly accepted as out-of-scope for the release.

**Recommendation:** proceed to commit/review and an operator-supervised
candidate deployment/lab pilot once conditions 1–3 and 6 are satisfied. Do not
market or certify the build as fully production-hardened or compliant until the
section 4 gaps relevant to the deployment are closed or formally accepted.
