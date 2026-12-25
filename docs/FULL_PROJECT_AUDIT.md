# ARES X — Full Project Audit

**ARES X — Most scanners detect. ARES proves.**

Audit date: 2026-12-24. Baseline: commit `b03b536` on branch
`feature/grc-platform`. All fixes described here are **uncommitted working-tree
changes** on top of that baseline. This audit was limited to isolated local
tests against loopback/temporary data and a disposable local PostgreSQL
container; no external targets, `.env` files, or root-owned `data/`/`keys/`
directories were read or modified.

Companion evidence-based reports:

- `docs/FEATURE_MATRIX.md` — per-capability classification with exact labels.
- `docs/SECURITY_AUDIT.md` — security controls, fixed security defects, scans,
  residual risks.
- `docs/GRC_VALIDATION.md` — six-module GRC validation matrix and fixes.
- `docs/PERFORMANCE_REPORT.md` — local startup/latency/RSS baseline.
- `docs/RELEASE_READINESS.md` — evidence-based readiness verdict and conditions.

## 1. Outcome summary

- Every audited feature area was inspected and classified using the required
  labels (`Implemented and tested`, `Implemented but untested`,
  `Partially implemented`, `Placeholder or mock`, `Missing`, `Broken`). See
  `docs/FEATURE_MATRIX.md` for rows, file paths, endpoints, tables, and test
  evidence.
- Verified defects found during the audit were fixed and regression-tested:
  1. GRC CSV formula injection neutralized (`report/grc.go`).
  2. Pending AI `not_applicable` proposal no longer bypasses human validation
     in deterministic evaluation (`grc/evaluation.go`).
  3. Vendor status can no longer be changed through inventory update
     (`server/grc.go`).
  4. Treatment expected residual score / verification residual ranges validated
     before mutation, with persistence errors propagated (`server/grc.go`).
  5. Approval of onboarding for an already offboarded vendor returns `409`
     without mutation (`server/grc.go`).
  6. Session cookie now sets `Secure` only for direct HTTPS or trusted-proxy
     HTTPS; logout matches (`server/auth.go`, `server/server.go`).
  7. Memory-store GRC list ordering / assessment-run trigger default aligned
     (`db/grc_memory.go`).
  8. `Dockerfile` build stage was missing `COPY` of `grc`, `ml`, `netcap`,
     and `siem`; fixed and image built.
  9. Dev-only `esbuild@0.27.7` low advisory bumped to `0.28.2` in `web/` and
     `defense/ui/`, with clean `npm audit` and successful builds.
  10. Added PostgreSQL GRC store integration coverage
      (`db/grc_postgres_integration_test.go`) and session-cookie regression
      tests (`server/auth_cookie_test.go`).
  11. README corrected (26 dashboard workspaces instead of 21; worker-image
      scanner availability; GRC/approval/CSV limits; verification commands).
- Final automated verification passed: `go test`, `go test -race`, `go vet`,
  both PostgreSQL integration tests against PostgreSQL 16.16, frontend and
  defense UI type-check/build, `go mod verify`, `docker compose config`,
  `govulncheck` on Go 1.26.12/1.27.5, `npm audit` (0 vulnerabilities), gitleaks
  (0 findings), and Docker image builds for platform/egress/recorder/worker.
- Residual **untested** behavior is real and listed in section 8: live LLM
  providers, real Docker-worker task execution, live packet capture, browser
  E2E interaction, full Docker Compose stack runtime, long-running/soak/load
  performance, and Python dependency auditing.

## 2. Audit scope and constraints

Inspected areas: unified personal assistant; all 20 agents;
orchestration/persistent memory; LLM gateway/failover; Red/Blue Team;
SOC/SIEM/packet analysis; six GRC modules; evidence collection/independent
verification; task persistence/recovery; authN/authZ; sandbox/scope; MCP;
emergency stop; frontend usability; Docker deployment; performance/resources;
secret management/dependency security.

Constraints honored:

- No reads/modifications of `.env`, `defense/.env`, `keys/`, or root-owned
  `data/` subtrees; no external network targeting; no real credentials/provider
  calls.
- `go build ./...` avoided (unreadable root-owned directories); binaries and
  images built via explicit package/path targets.
- Pre-existing ignored artifacts (`node_modules`, caches, binaries) left
  untracked/ignored; unrelated pre-existing `gofmt` drift in
  `agent/safety.go`, `db/types.go`, `server/ml.go`, `siem/parser.go`,
  `siem/types.go` was not reformatted to keep the diff scoped.

## 3. Feature classification summary

Full details are in `docs/FEATURE_MATRIX.md`. No feature area remained
**Broken** after fixes, and no backend handler/frontend page was found serving
fabricated/mock data. Current **Missing** items are explicit/documentated
non-features (voice I/O, calendar/reminders, unified vector memory/cross-task
search, four-eyes approval split, external KMS/secret manager, Python
dependency audit tooling, digest-pinned base images, browser E2E/load tests).

| Area | Classification summary |
| --- | --- |
| Unified personal assistant | Stored conversation/proposals/approvals/Stop All/context fences/GRC routing: **Implemented and tested**. Live LLM fast lane: **Implemented but untested**. Voice/calendar/inline streaming: **Missing**. |
| 20 agents | Registry seeding, prompts, tool governance, workflow guards, deterministic engine paths: **Implemented and tested**. Live model-driven execution of specialized roles: **Implemented but untested**. |
| Orchestration / memory / task lifecycle | Tasks, goals/intents/facts/findings, budgets, pause/resume/cancel/steer, recovery, memory/lessons: **Implemented and tested**. Unified vector memory: **Missing**. |
| LLM gateway/failover | Profiles/bindings/encrypted keys/failover/circuit breaker/usage: **Implemented and tested** (mock transports). Live external provider connectivity: **Implemented but untested**. |
| Red Team / Blue Team | Surfaces, workflow presets, approval/payload/scope guards, tool bindings: **Implemented and tested**. Browser interaction: **Implemented but untested**. |
| SOC / SIEM / packets / ML | SIEM ingest/redaction/rules/Sigma/correlation; sample PCAP/PCAPNG/filter/redaction; SOC triage/escalation/containment proposal; ML train/score: **Implemented and tested**. SOC incidents/webhook/sync-audit routes, packet upload/export/stream/analyze, ML HTTP routes: **Implemented but untested**. Live capture: **Implemented but untested** (disabled by default). |
| Six GRC modules | Domain, API, report, and PostgreSQL CRUD: **Implemented and tested** (details in `docs/GRC_VALIDATION.md`). GRC browser workspace: **Implemented but untested** (no E2E). Scheduler wall-clock cadence: implementation inspected/manual runs tested; no wall-clock integration test. Four-eyes: **Missing** by design decision. |
| Evidence / verification / reports | Evidence store, hash-chained traffic receipts, proof-first findings, graded verification, task + 8 GRC report types: **Implemented and tested**. Browser extension capture: **Implemented but untested**. Real recorder CA/MITM flow: **Implemented but untested**. |
| AuthN/AuthZ/scope/sandbox/MCP/stop | Setup/login/JWT/session cookie/RBAC/rate limit/ownership/scope/control gate/beginner mode/sandbox/egress/MCP/emergency stop/pause-resume-cancel: **Implemented and tested**. |
| Frontend / Docker / performance | 26 workspaces and embedded assets compile/build/serve: **Implemented and tested** (build/serve level); browser interactive behavior: **Implemented but untested**. Docker images build and platform container smoke test passed; full Compose runtime: **Implemented but untested**. Local in-memory performance baseline measured; load/soak/PostgreSQL perf: **Implemented but untested**. |
| Secrets/dependencies | Redaction/encryption/gitleaks/npm audit/govulncheck/go mod verify: **Implemented and tested**. Python dependency audit: **Missing** (tooling absent). External secret manager/digest pinning: **Missing**. |

## 4. Verification matrix (final working tree)

Environment: Linux amd64, local Go `go1.27.4` default plus downloaded
`go1.26.12`/`go1.27.5` toolchains for scans; Docker daemon available; disposable
`postgres:16-alpine` container; no `ARES_TEST_DATABASE_URL` needed for unit
tests. Commands were run from repository root unless noted.

| Check | Command | Result |
| --- | --- | --- |
| Formatting of touched Go files | `gofmt -l db/grc_postgres_integration_test.go` (and `gofmt -w` applied) | Clean for touched/new files. Pre-existing unformatted files: `agent/safety.go`, `db/types.go`, `server/ml.go`, `siem/parser.go`, `siem/types.go`. |
| Go vet | `go vet ./agent ./cmd/ares ./cmd/ares-egress-proxy ./cmd/ares-recorder ./db ./egress ./grc ./intercept ./llmpool ./llmrec ./mcphttp ./ml ./netcap ./report ./sandbox ./server ./siem ./traffic ./web` | PASS, exit 0 (`/tmp/opencode/final-vet.log`) |
| Go unit tests | `go test -count=1` same 20-package list | PASS, exit 0 (`/tmp/opencode/final-test.log`): all packages OK except `cmd/ares`, `llmrec`, `web` (`[no test files]`); `server` 3.062s |
| Go race tests | `go test -race -count=1` same 20-package list | PASS, exit 0 (`/tmp/opencode/final-race.log`); `server` 42.207s, `ml` 9.116s |
| Defense server tests | `cd defense/server && go test -race -count=1 ./... && go vet ./...` | PASS, exit 0 (`ok ares.local/console 1.250s` in rerun; `TestDashboardAndEvidenceRoutes`, `TestServiceOverviewUsesVerifiedSession`) |
| PostgreSQL integration | Disposable `postgres:16-alpine` container; `ARES_TEST_DATABASE_URL=... go test -count=1 -v ./db -run 'TestPostgresGRCStoreMethods\|TestPostgresStoreAllMethods'` | PASS, exit 0 (`/tmp/opencode/postgres-integration.log`): `TestPostgresGRCStoreMethods 29.23s`, `TestPostgresStoreAllMethods 4.42s`, package `33.654s` |
| Frontend web | `cd web && npx tsc --noEmit && npm run build` | PASS, exit 0 (`/tmp/opencode/web-build.log`): `dist/app.js 582.3kb` |
| Defense UI | `cd defense/ui && npx tsc --noEmit && npm run build` | PASS, exit 0 (`/tmp/opencode/def-ui-build.log`): `../static/app.js 231.9kb` |
| RSI evaluator tests | `python3 scripts/test_rsi_eval.py` | PASS (`Ran 2 tests ... OK`) |
| Go module integrity | `go mod verify` | PASS: `all modules verified` |
| Go vulnerability scan | `/home/samurai/go/bin/govulncheck` (v1.11.0, DB 2026-12-16) on explicit packages | Default `go1.27.4`: 4 reachable stdlib findings + 2 unreachable imported-package findings, all fixed in `1.27.5`; `GOTOOLCHAIN=go1.26.12`: `No vulnerabilities found.`; `GOTOOLCHAIN=go1.27.5`: `No vulnerabilities found.`; `defense/server` under Go 1.27.5: clean |
| Node dependency audits | `npm audit` in `web/` and `defense/ui/` after `esbuild@0.28.2` bump | 0 vulnerabilities in both (`/tmp/opencode/npm-audit-web-after.json`, `/tmp/opencode/npm-audit-defense-ui-after.json`) |
| Secret scan | gitleaks on tracked-file archive | 0 findings; `no leaks found` (~3.18 MB scanned, `/tmp/opencode/gitleaks.json` `[]`) |
| Compose config | `docker compose config --quiet` | PASS, exit 0 |
| Docker image builds | `docker build -f Dockerfile -t ares-audit-platform:verify .`; `Dockerfile.egressproxy`; `Dockerfile.recorder`; `Dockerfile.worker` | Platform `59.5MB` sha256 `8aef1fdf...`; egress `14.5MB` sha256 `f98785f5...`; recorder `15.7MB` sha256 `e7c9ef50...`; worker `1.08GB` (`1,076,812,108` bytes) sha256 `9b289c29...` (`/tmp/opencode/docker-worker.log`, `EXIT=0`) |
| Platform container smoke test | `docker run --read-only --cap-drop ALL --security-opt no-new-privileges:true --tmpfs /tmp ... -e ARES_JWT_SECRET=... -e ARES_SECRET_KEY=... -e ARES_SETUP_TOKEN=... -e ARES_WORKSPACE_ROOT=/tmp/ws -p 127.0.0.1:18791:8790` | `/healthz`: `{"egress_mode":"enforced","ok":true,"sandbox_mode":"required"}`; `/readyz`: `{"ready":true}`; `/api/auth/status`: `needs_setup:true`, `beginner_mode:true`, `boundary_frame:true`; `/`: 200 HTML 362 bytes; `/app.js`: 200 JS 596,292 bytes; CSP + X-Frame-Options DENY + nosniff + Referrer-Policy no-referrer present; graceful startup log |
| Performance baseline | Isolated in-memory loopback runtime `/tmp/opencode/ares-audit-bin`; 30 iterations/endpoint | Startup to `/healthz` 17.3 ms; RSS 19,000 kB → 22,276 kB post-benchmark (HWM 22,348 kB); `/healthz` p50 0.471 ms; `/api/grc/overview` p50 1.183 ms; login p50 84.188 ms (bcrypt); exit 0 after SIGTERM. Details: `docs/PERFORMANCE_REPORT.md` |

Note: the Docker worker build log is long-lived because `nodejs`/`npm`/`chromium`
Debian packages expand heavily; it was built in the background during the audit
and its final result is recorded in section 5.

## 5. Docker deployment findings

- **Broken Docker build fixed.** `Dockerfile` previously copied `agent`,
  `db`, `server`, `report`, etc. but omitted `grc`, `ml`, `netcap`, and `siem`
  packages added to the Go module; the build stage failed on missing local
  imports. Added `COPY grc ./grc`, `COPY ml ./ml`, `COPY netcap ./netcap`,
  `COPY siem ./siem` (`Dockerfile`). Full image then built successfully.
- **Images built:** `ares-audit-platform:verify` (Go API + embedded dashboard +
  docker CLI), `ares-audit-egress:verify` (`Dockerfile.egressproxy`),
  `ares-audit-recorder:verify` (`Dockerfile.recorder`), and
  `ares-audit-worker:verify` (`Dockerfile.worker`; built successfully, 1.08 GB,
  sha256 `9b289c299f535287741d661cb37d54ffa28f52aa20fc93899a77352f27c594d3`,
  exit 0 in `/tmp/opencode/docker-worker.log`).
- **Worker image contents:** default `Dockerfile.worker` installs
  `ca-certificates curl git jq dnsutils openssl python3 python3-pip
  python3-venv nodejs npm nmap chromium` on `debian:bookworm-slim` and creates
  non-root user `worker` (uid 10002). Runtime inspection of
  `ares-audit-worker:verify` confirmed `id` = `uid=10002(worker)`, and
  `nmap`, `python3`, `node`, `npm`, `chromium`, `curl`, `git`, `jq`, `dig`,
  `openssl` present. It does **not** include nuclei, httpx, subfinder, katana,
  ffuf, sqlmap, dalfox, Playwright, or Ghidra (all confirmed absent); README
  and `docs/FEATURE_MATRIX.md` now state this explicitly so catalog tool names
  are not mistaken for bundled binaries.
- **Platform container smoke test** (table above) passed under read-only rootfs,
  `--cap-drop ALL`, and `no-new-privileges`, serving `/healthz`, `/readyz`,
  `/api/auth/status`, dashboard HTML, and `/app.js` with security headers.
- **Full compose runtime not started.** `docker compose config --quiet` passed,
  but the multi-container stack (`postgres`, `egress-proxy`, `ares-platform`,
  optional `recorder`, `ollama`, worker profile) was not launched during the
  audit because it requires operator `.env`/host workspace/Docker socket and
  would exercise real host integration. That remains **Implemented but
  untested**.
- **Base images are tag-pinned only** (not digest-pinned). Recommend digest
  pinning and image scanning in CI (documented in `docs/SECURITY_AUDIT.md`).

## 6. Security, secrets, and dependency findings

Detailed evidence in `docs/SECURITY_AUDIT.md`. Key points:

- Session cookie `Secure` flag made conditional on direct HTTPS or trusted
  proxy `X-Forwarded-Proto: https`, preserving local HTTP deployments; logout
  cookie matches; covered by `server/auth_cookie_test.go`.
- GRC CSV formula-injection fixed and tested
  (`TestRenderGRCCSVEscapesFormulaCells`).
- GRC governance validation fixes listed in section 1 and detailed in
  `docs/GRC_VALIDATION.md`.
- **No four-eyes GRC approval enforcement** by design decision (admin role
  required, same admin may request/decide, single-admin deployments viable);
  documented as residual risk in `docs/GRC_THREAT_MODEL.md`, `docs/GRC.md`,
  `docs/GRC_API.md`, README.
- **Vendor inventory edits recompute inherent risk**; documented that material
  changes should trigger reassessment, and assessment score interaction is
  explicit.
- Local default Go `1.27.4` toolchain has 4 reachable stdlib advisories fixed in
  `1.27.5`; `go1.26.12` (matching Docker build `golang:1.26-alpine` resolved
  version) and `1.27.5` both scan clean with govulncheck. No `go.mod` changes
  were made. Developer toolchains should be updated to 1.27.5+.
- `esbuild` low dev-only advisory bumped to `0.28.2` in both Node apps; builds
  pass and audits report 0 vulnerabilities.
- Python dependency audit tooling (`pip-audit`/`safety`) unavailable; no Python
  dependency vulnerability scan was performed. This remains a gap.
- Secret scan of tracked files (gitleaks) clean; `.dockerignore` excludes
  `.env*` (except `.env.example`), `data`, `keys`, `private`, build artifacts,
  `node_modules`, caches, and logs.

## 7. Performance/resource summary

Local in-memory baseline: startup 17.3 ms to `/healthz`, RSS ~19 MB at idle,
~22.3 MB after 390+ benchmark requests, 8–10 threads, exit 0 on SIGTERM.
Sequential loopback read endpoints p50 ~0.46–1.18 ms; login p50 84.2 ms
(bcrypt). Full methodology/caveats and endpoint table are in
`docs/PERFORMANCE_REPORT.md`. No PostgreSQL, concurrent/load, soak, large-dataset,
report-generation, SIEM-ingest, packet-analysis, or worker-execution performance
was measured — those remain unverified.

## 8. Residual gaps and untested behavior (explicit)

These are not claimed as verified:

- **Live external LLM providers / web search / provider test endpoints**: code
  paths exist; tests use stubs/mock HTTP servers; no real API keys/provider
  connectivity tested.
- **Real Docker worker task execution and full compose stack**: images build
  and platform container smoke test passed, but the platform was not driven to
  spawn worker containers against a live Docker socket; full compose up,
  Ollama, TLS reverse proxy, and recorder/egress wiring not run.
- **Live packet capture**: disabled by default; requires host privileges and
  tools; refusal paths tested only. Sample PCAP/PCAPNG parsing tested.
- **Browser E2E**: no Playwright/browser tests exist for the React dashboard
  (26 workspaces/GRC tabs/assistant UI); verification is type-check, build, and
  served-asset smoke test.
- **SOC incident CRUD/webhook test/audit-to-SIEM sync, packet upload/export/
  stream/analyze-SIEM routes, ML HTTP routes** exist but lack dedicated
  endpoint tests in the current repository.
- **GRC scheduler wall-clock cadence** not integration-tested; manual runs and
  deterministic evaluation tested. PostgreSQL GRC CRUD now tested, but full
  process crash/restart recovery against live PostgreSQL not exercised
  end-to-end (unit recovery + store CRUD tested).
- **Capture recorder/extension real MITM flow** (CA install in browser,
  extension ingest) untested; component-level tests and image build passed.
- **Performance/load/soak** untested beyond local in-memory baseline.
- **Python dependency audit / external KMS / digest-pinning / four-eyes** absent
  or documented residual risks as noted above.

## 9. Working tree changes

Modified: `Dockerfile`, `README.md`, `db/grc_memory.go`,
`defense/ui/package.json`, `defense/ui/package-lock.json`, `docs/GRC.md`,
`docs/GRC_API.md`, `docs/GRC_THREAT_MODEL.md`, `grc/evaluation.go`,
`grc/grc_test.go`, `report/grc.go`, `report/grc_test.go`, `server/auth.go`,
`server/grc.go`, `server/grc_test.go`, `server/server.go`,
`web/package.json`, `web/package-lock.json`, `web/dist/app.js`.

New: `db/grc_postgres_integration_test.go`, `server/auth_cookie_test.go`,
`docs/FULL_PROJECT_AUDIT.md`, `docs/FEATURE_MATRIX.md`,
`docs/SECURITY_AUDIT.md`, `docs/GRC_VALIDATION.md`,
`docs/PERFORMANCE_REPORT.md`, `docs/RELEASE_READINESS.md`.

No commits were made; all audit fixes remain in the working tree over
`b03b536`. `web/dist/app.js` is a rebuilt tracked artifact needed for
`//go:embed`; `web/dist` itself remains ignored except tracked files. No `.env`
or secret files were inspected, staged, or modified.

## 10. Audit conclusion

Within the scope and constraints above, the verified defects found by this audit
were fixed and covered by regression tests, and the full automated
test/race/vet, PostgreSQL integration, frontend build, dependency/secret scan,
and image-build checks pass on the final working tree. Feature classification
is honest about coverage: the codebase is substantially implemented and tested
at unit/API/domain/persistence level for core assistant, agent, GRC, SOC/SIEM,
sandbox/security, and static/concrete-report features, but several production
integration paths (live LLM providers, real worker launches/full compose,
browser E2E, live capture, sustained load) remain **Implemented but untested**
or **Missing** as listed in `docs/FEATURE_MATRIX.md`. This audit does not claim
certification or legal compliance, and no external systems were tested.
