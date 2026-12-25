# Security Audit

**ARES X — Most scanners detect. ARES proves.**

Date: 2026-12-24. Baseline commit `b03b536` (`feature/grc-platform`) plus
uncommitted audit fixes. Scope: authentication, authorization, session handling,
scope/target gates, control gate, sandbox/egress, MCP, evidence/report
integrity, GRC governance security, secret hygiene, and dependency security.

Method: source inspection, automated Go/race/vet tests, targeted regression
tests, isolated local runtime/container smoke tests, dependency scans, and a
gitleaks scan of tracked files. No unauthorized external systems were targeted;
`.env`, root-owned `data/`, and `keys/` were not read or modified.

## 1. Verified security controls

| Control | Implementation / evidence | Verification |
| --- | --- | --- |
| Authentication bootstrap | `POST /api/auth/setup` requires one-time setup token (`ARES_SETUP_TOKEN` or generated token logged at startup); password minimum 10 chars; bcrypt hashing (`server/auth.go` `hashPassword`/`checkPassword`). | `server/rbac_test.go`, `server/auth_cookie_test.go`, container smoke `/api/auth/status`. |
| Session cookie | `ares_session` cookie is `HttpOnly`, `SameSite=Strict`, `Path=/`, max-age 86400, and `Secure` is set only for direct TLS or when immediate peer is in `ARES_TRUSTED_PROXIES` and `X-Forwarded-Proto: https` (`server/auth.go` `setSessionCookie`, `requestIsHTTPS`); logout clears with matching conditional flag (`server/server.go`). | `TestSessionCookieSecureFlag`, `TestAuthSetupSetsSecureCookieOnlyOverHTTPS`. |
| JWT bearer auth | HS256 signed with `ARES_JWT_SECRET` (ephemeral random key generated if missing/too short; 24-hour expiry, issuer `ares-x`) (`server/auth.go` `signJWT`). | Auth handler tests; `rbac_test.go`. |
| RBAC | `requireRoles` wrappers: `read` (viewer/analyst/admin), `write` (analyst/admin), `admin` (admin) on every API route in `server/server.go`. | `TestRBACAndScopeValidation`, GRC role tests, `TestAgentConfigUpdateAndAudit`. |
| Auth rate limiting and proxy handling | Sliding-window per-IP limiter on auth endpoints; `X-Forwarded-For` honored only from trusted proxies, parsed right-to-left (`server/auth.go` `authLimiter`, `clientIP`). | `TestAuthRateLimitTrustedProxies`. |
| CSRF/origin and browser controls | Cross-origin state-changing requests (POST/PUT/DELETE/PATCH) rejected when `Origin` does not match host (`securityMiddleware`); CSP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, API `Cache-Control: no-store`. | Headers observed in container smoke test; origin middleware source-inspected (no dedicated cross-origin request test found — see residual gaps). |
| Scope and target authorization | Task scope allow/block rules, block precedence, wildcard subdomain behavior, non-empty scope required; project ownership verification via DNS TXT/well-known file/local repo marker; recorded permission metadata/expiry; `SCOPE.md` validation; task creation rejects unverified/unauthorized targets. | `TestTargetGateEnforcesScopeAndBlockRules`, `TestValidateScopeMarkdown`, `TestProjectAuthorizationGateFailClosed`, `TestOwnershipVerifiers`, `TestTargetGateEnforcedOnTaskCreate`, `TestTargetGateRulesPersistence`. |
| Control gate and approvals | `manual`/`auto_approve` modes; allow/deny/approval rules for `contains`/`regex`/`argv_prefix`; deny and hard-denied patterns always win; invalid config fails closed; shell approval required by default; exploitation requires explicit approval and safe payload validation. | `TestControlGateRuleKindsAndAutoApprove`, `TestParseGateConfigValidation`, `TestControlGateIntegration`, `TestControlGateSettingsAPI`, `TestCommandGateAllowsScopedSecurityToolsAndBlocksDestructivePatterns`, `TestExploitPayloadViolation`, `TestExploitPoCRequiresApprovalScopeAndSafePayload`. |
| Beginner Mode | Defaults on and fails closed; allows only safe workflows/tools and GET/HEAD fetches; disabling requires admin setting plus explicit confirmation token and audit entry. | `TestBeginnerModeDefaultsOnAndBlocksUnsafeTools`, `TestBeginnerSafetyEnforcementEndToEnd`; runtime smoke showed `beginner_mode:true`, `boundary_frame:true`. |
| Sandbox policy | `ARES_SANDBOX=required` default; insecure overrides rejected; lab mode requires all three flags including confirmation token; untrusted boundary cannot be disabled outside lab; budgets validated; container args harden capabilities/no-new-privileges/limits; untrusted output fences randomized; workspace read safety. | `TestPolicyDefaultsAndRejections`, `TestSandboxRejectsInsecureOverrides`, `TestContainerArgsHardeningAndSharedBrowser`, `TestFrameUntrustedIsRandomized`, `TestReadWorkspaceFileSafety`, `TestBudgetTracker`. |
| Egress governance | SSRF/private/link-local/metadata blocks; redirect validation; allowlist; noise pacing is app-governed HTTP only; egress proxy client policy. | `TestValidateURLBlocksPrivateAndMetadata`, `TestParseNoiseProfileIncludesOff`, `TestAllowListAndPublicAddrPolicy`, `TestValidateHostPortAndForwardPolicy`. |
| MCP | HTTP/SSE calls use governed egress client; stdio runs as one-shot sandboxed process; server config validation. | `TestHTTPAndSSETransports`, `TestStdioTransportRunsUnderSandboxPolicy`, `TestMCPStdioValidationAndLLMProfileFields`. |
| Evidence and audit integrity | Evidence references require stored evidence and valid scope; traffic receipts hash-chained and redacted; findings require proof fields; graded verification persists; audit log records mutations/decisions/exports. | `TestFindingRequiresProofAndCreatesVerification`, `TestGradedVerificationPersistenceAndReports`, `TestSealRedactionAndChainVerification`, `TestTaskRotationAndTrafficChain`, GRC evidence/approval tests. |
| GRC evaluation fail-closed | Unknown/missing/expired evidence never promoted to effective; pending AI proposals stay not assessed (including pending AI `not_applicable`); human `not_applicable` preserved; publication/closure/onboarding gates enforced; offboarded vendor onboarding approval rejected `409`; cross-project isolation `403`. | `TestEvaluateContinuousComplianceNeverPassesUnknown`, `TestLifecycleTransitionsAndClosureGates`, `TestGRCRiskRegisterScoringApprovalHeatmapAndIsolation`, `TestGRCPoliciesLifecycleAndExceptions`, `TestGRCTreatmentsVendorsAndIsolation`, `TestGRCVendorRejectionEvidenceVerificationAndPagination`. |
| Secret hygiene in Docker context | `.dockerignore` excludes `.env*` (except `.env.example`), data/keys/private dirs, caches, binaries, node_modules, `__pycache__`, logs; Docker builds do not copy `.env`/keys. | `docker compose config --quiet` passed; image builds inspect COPY lists; `.dockerignore` reviewed. |
| Secret scan | Gitleaks scan of tracked-file archive extracted under `/tmp/opencode/tracked-scan`. | `scanned ~3184275 bytes (3.18 MB)`, `no leaks found`, 0 findings (`/tmp/opencode/gitleaks.json`). |

## 2. Security defects fixed in this audit

| Defect | Impact before fix | Fix | Test evidence |
| --- | --- | --- | --- |
| Session cookie lacked `Secure` over HTTPS | Session cookie could be sent over plaintext HTTP if an operator terminated TLS at a trusted reverse proxy or served HTTPS directly. | Added conditional `Secure` flag based on direct TLS or trusted-proxy `X-Forwarded-Proto: https`; logout cookie matches (`server/auth.go`, `server/server.go`). Local HTTP deployments remain functional. | `server/auth_cookie_test.go` — direct HTTP (no Secure), direct HTTPS (Secure), trusted/untrusted proxy cases, setup flow. |
| GRC CSV exports vulnerable to spreadsheet formula injection | Cells starting with `=`, `+`, `-`, `@`, tab/CR could be interpreted as formulas when opened in Excel/LibreOffice. | `report/grc.go` `csvSafe` prefixes such cells with a single quote for all data cells. | `TestRenderGRCCSVEscapesFormulaCells` covers formula starts and tab. |
| GRC vendor status change through inventory update | Analyst could attempt to change vendor status bypassing approval/offboarding workflow. | Rejected differing status with `422`; approvals/offboarding endpoints remain the only status paths. | `TestGRCVendorRejectionEvidenceVerificationAndPagination`. |
| GRC offboarded vendor could be mutated by stale onboarding approval | Approved onboarding decision on an already offboarded vendor could overwrite terminal status. | Approval decision returns `409` before mutation when vendor is offboarded. | Same test. |
| GRC treatment verification accepted out-of-range residual scores / partial persistence | Invalid residual values could be persisted or verification applied inconsistently. | Validate expected residual 1–25 and verification residual likelihood/impact 1–5 before mutation; propagate store errors. | Residual-score tests in `server/grc_test.go`. |
| GRC pending AI `not_applicable` could be treated as assessed | AI proposal could bypass human validation in deterministic evaluation. | Pending AI proposals downgraded to `not_assessed` before status handling; explicit human `not_applicable` preserved. | `TestEvaluateContinuousComplianceNeverPassesUnknown`. |
| Platform Dockerfile omitted packages (`grc`, `ml`, `netcap`, `siem`) | Docker image build failed; documented deployment path broken. | Added missing `COPY` lines; platform image builds and passes read-only container smoke test. | `/tmp/opencode/docker-build-before.log` (failure), `/tmp/opencode/docker-build-after.log` (success), smoke test health/headers. |

## 3. Dependency and toolchain security

### Go vulnerability scan

Tool: `/home/samurai/go/bin/govulncheck v1.11.0` (DB updated 2026-12-16).

| Toolchain | Result | Notes |
| --- | --- | --- |
| Local `go1.27.4` (default PATH) | **4 reachable stdlib vulnerabilities** + 2 vulnerabilities in imported packages not reachable by code | Reachable: `GO-2026-7052` (ReverseProxy trailers CPU, `net/http/internal/http2`), `GO-2026-7051` (IDNA CPU, `net/http`), `GO-2026-7049` (HTTPS proxy HTTP/2 pooling, `net/http`), `GO-2026-7038` (JSON decoder memory, `encoding/json`). Unreachable imported-package findings: `GO-2026-7037`, `GO-2026-7039` (`mime/multipart`). All fixed in `go1.27.5`. 0 vulnerable required modules. |
| `GOTOOLCHAIN=go1.26.12` (matches Docker `golang:1.26-alpine`) | **No vulnerabilities found.** | `/tmp/opencode/govulncheck-go12612.log`; exit 0. |
| `GOTOOLCHAIN=go1.27.5` | **No vulnerabilities found.** | `/tmp/opencode/govulncheck-patched.log`; exit 0. Also clean for `defense/server` (Go 1.27.5). |
| `defense/server` (separate module) | **No vulnerabilities found** under Go 1.27.5; tests/race/vet passed. | `(cd defense/server && go test -race -count=1 ./... && go vet ./...)` passed. |

`go mod verify` passed (`all modules verified`). No `go.mod` changes were made.
**Action/condition:** developer machines using Go 1.27.4 should upgrade to
1.27.5+ (or use 1.26.12+); the release Docker build stage uses
`golang:1.26-alpine` which resolved to `go1.26.12` during audit and scans clean.
Base image tags are mutable and not digest-pinned (residual supply-chain risk).

### Node dependency audits

| Location | Before | After |
| --- | --- | --- |
| `web/` | 1 low dev-only advisory: `esbuild@0.27.7`, GHSA-g7r4-m6w7-qqqr (arbitrary file read when running dev server on Windows; CVSS 2.5; not used as a dev server in this project). | Bumped devDependency to `esbuild@0.28.2`; `npm audit` reports **0 vulnerabilities**; `tsc --noEmit` and `npm run build` passed. |
| `defense/ui/` | Same 1 low dev-only `esbuild` advisory. | Bumped to `esbuild@0.28.2`; `npm audit` reports **0 vulnerabilities**; build passed. |

Reports: `/tmp/opencode/npm-audit-web.json` (before),
`/tmp/opencode/npm-audit-web-after.json`, `/tmp/opencode/npm-audit-defense-ui-after.json`.

### Python dependencies

`pip-audit` and `safety` are not installed in the audit environment, so **no
Python dependency vulnerability scan was performed**. Python files exist under
`scripts/` (release/SBOM/RSI/security-review tooling) and under the separate
`defense/` review workbench; the main Go runtime does not depend on Python for
its API. The separate `defense/` Python application was not part of this
Go/GRC audit (README documents it as preserved as-is and not integrated into
the main UI). Python dependency auditing remains a tooling gap.

### Secret scan

`gitleaks` scanned the tracked-file tree (excluding untracked artifacts and
secrets directories as required): 0 leaks found. `.env` was intentionally never
opened; `.dockerignore` excludes it from build contexts.

## 4. Residual security risks and limitations

- **No four-eyes GRC approval.** Admin self-approval is permitted; single-admin
  deployments remain viable. Use distinct admin accounts or external governance
  where separation of duties is mandatory. Immutable approval history and
  `audit_log` provide accountability.
- **TLS termination not built in.** The Go server serves HTTP; operators must
  terminate TLS at a trusted reverse proxy configured in
  `ARES_TRUSTED_PROXIES`. `Secure` cookie behavior depends on correct proxy
  configuration (`X-Forwarded-Proto: https`). Direct internet exposure over
  plaintext HTTP is unsafe.
- **CSP uses `'unsafe-inline'` for styles.** Scripts are restricted to
  `'self'`, frames denied (`frame-ancestors 'none'`), objects disabled, base-uri
  none, but inline styles remain allowed for the Tailwind/React UI. Plan a
  nonce/style-hash migration if stricter CSP is required.
- **Origin check has no dedicated automated test.** Middleware is implemented
  and source-reviewed; add regression tests for cross-origin POST rejection and
  matching-origin allow.
- **Local Go 1.27.4 toolchain is vulnerable** to 4 reachable stdlib findings
  fixed in Go 1.27.5; developers must upgrade toolchains. The Docker build stage
  (`go1.26.12`) and go1.27.5 scan clean.
- **Mutable Docker base image tags** (`golang:1.26-alpine`, `node:22-alpine`,
  `alpine:3.21`, `debian:bookworm-slim`, `postgres:16-alpine`) are not pinned by
  digest; pin digests and run image scanning in CI for higher supply-chain
  assurance.
- **No Python dependency audit tooling.** Add `pip-audit`/lockfile scanning in
  CI if Python scripts/tooling are expanded.
- **Containers are not VMs; Docker socket is high-trust.** Worker escape/kernel
  risk and socket access remain deployment responsibilities, as documented in
  `README.md`, `SECURITY.md`, `THREAT_MODEL.md`.
- **Capture recorder and browser extension.** Recorder CA private key/data
  volume are high-value; redaction is pattern-based, not DLP. Browser extension
  is page-level and bypassable by page/worker traffic. Real browser CA/MITM
  flows were not tested.
- **Live packet capture is disabled by default** and requires host privileges
  and tools; not exercised in this audit.
- **Default worker image lacks scanner binaries** (`nuclei`, `httpx`,
  `subfinder`, `katana`, `ffuf`, `sqlmap`, `dalfox`, Playwright, Ghidra).
  Operators must extend it; tool catalog availability does not imply binary
  presence in the default worker.
- **GRC evidence references are metadata, not independent truth.** Evaluation
  validates existence, scope, and expiry; it does not cryptographically
  re-verify evidence at evaluation time. No active vendor testing or
  certification claims.
- **Governance actions are admin-only and single-organization by default.**
  Multi-tenant separation relies on deployment/database separation.
- **No browser E2E security tests** (XSS/CSRF/clickjacking regression testing in
  a real browser) and no load/soak security testing.

## 5. Verdict

No unresolved application-level security defect was verified in the audited
scope after fixes. The audit does **not** certify production readiness against
all threats: upgrade developer Go toolchains to 1.27.5+, verify reverse-proxy
TLS/trusted-proxy configuration, pin/scan base images, and retain documented
residual risks (notably single-admin GRC approvals and high-trust Docker
socket/recorder components).
