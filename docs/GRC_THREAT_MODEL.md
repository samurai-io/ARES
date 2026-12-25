# GRC Threat Model

This threat model extends `THREAT_MODEL.md` and `SECURITY.md` for the
`Security & Compliance` module. GRC increases the sensitivity of stored data:
it contains business risk details, policy content, vendor assessments, audit
evidence references, and explicit acceptance/approval decisions.

## 1. Assets and trust boundaries

| Asset | Sensitivity | Boundary / protection |
| --- | --- | --- |
| Risk register, policy content, vendor assessments, exceptions | Confidential organizational governance data | Authenticated API only; role checks; project/organization scope filtering; audit log |
| Control evidence references and digests | Confidential metadata; linked evidence artifacts may contain sensitive logs/reports | Only stored ARES evidence is linkable; cross-project evidence is rejected; assistant sends concise stored metadata, not raw confidential artifact content |
| Approval records and decision history | Integrity-critical | Only `admin` can decide; decisions are immutable after pending state; stored in `grc_approvals` and `audit_log` |
| Framework catalog/imported controls | Attribution/licensing-sensitive | Operator imports are admin-only and require explicit `license_acknowledged`; starter catalog uses concise original summaries with publisher/license/source metadata |
| Risk/treatment/policy/vendor status | Integrity-critical for reporting | Lifecycle and closure gates in domain code; AI recommendations are proposals only; no assistant mutation path |
| Report bundles (Markdown/JSON/CSV) | Confidential exports | Same auth/scope as source records; report exports are audited; reports include scope/unknowns/limitations |

Trust boundaries reused from ARES X:

- Browser/operator → server API: JWT/cookie auth, role wrappers, CSRF/origin
  checks, rate limiting.
- Server → database: PostgreSQL authenticated connection; parameterized SQL and
  JSONB encoding in `db/grc_postgres.go`; memory store for tests/local dev.
- Server → LLM/assistant: model output is untrusted; GRC assistant answers are
  formatted deterministically from stored facts. No confidential evidence
  content is automatically sent to a cloud model by the GRC module.
- Server → sandbox/worker: remediation tasks only use the existing task engine
  and safe workflows after ownership/permission checks; GRC adds no new agent
  tools or permissions.
- Server → analysis/import input: framework imports, risk/vendor payloads, and
  query parameters are validated with explicit bounds and types.

## 2. Threats and mitigations

| Threat | Example | Mitigation |
| --- | --- | --- |
| **Unauthorized GRC mutation** | Viewer tries to create a risk or analyst tries to approve vendor onboarding | `write` required for mutations; `admin` required for approval decisions and framework imports; tests cover role denials |
| **Privilege expansion via GRC/assistant** | User asks assistant to “create and publish a policy” or quickly accept risk | Assistant path is read-only and grounded; no new agents/tools; risk acceptance, publication, exceptions, vendor onboarding require admin approval; treatment tasks only start for verified, permission-active projects |
| **Cross-project data leakage** | Project A risk links a finding from Project B; Project A user lists evidence for Project B; updating a resource with another `project_id` | Project filters validated; link validation checks finding task project; mismatched project updates return `403`; project-scoped evidence/assessment checks; tests cover isolation |
| **Stale or falsely passing compliance claims** | Expired evidence or missing evidence counted as effective; AI claims control effective | `Evaluate` can only downgrade/mark unknown; missing evidence → `not_assessed`; expired mapping → `evidence_expired`; AI proposals stay `not_assessed`/`pending` until admin validation; reports/assistant explicitly disclaim certification |
| **Insecure risk scoring** | Using CVSS severity as business risk or arbitrary weights | Only 1–5 likelihood/business impact accepted; methods restricted to `likelihood_x_impact` and weighted 1–10 clamped 1–25; CVSS string is rejected as a scoring method; AI recommendations are `applied:false` |
| **Approval bypass or replay** | Directly transition draft→published; re-decide an already approved approval; publish without approval | Strict lifecycle transition table; publication requires an approved `policy_publication` matching policy/project; only `pending` approvals decide (else `409`); duplicate pending requests `409`; decisions audited |
| **Treatment closed without proof** | Mark treatment closed after AI says remediation succeeded | Direct `closed`/`verified` update rejected; verification requires known stored evidence IDs and records human verifier; closure requires verification; tasks never auto-close |
| **Vendor onboarding bypass / active testing abuse** | Change vendor status directly to approved; use GRC to scan a vendor | Status transitions require approval workflow/offboarding endpoint; vendor creation auto-creates pending approval; GRC has no active vendor testing capability |
| **Malicious or copyrighted framework import** | Upload huge/duplicate/oversized controls or unlicensed content | `admin` only; `license_acknowledged` required; publisher/license required; max 2000 controls; field length limits; duplicate control IDs rejected; upsert only creates/updates controls with validated fields |
| **Malformed / oversized input / injection** | Oversized control requirement, invalid timestamps, injected JSON/SQL | JSON decoding into typed structs; validation limits; PostgreSQL parameterized queries / JSON marshaling; Markdown table escaping and CSV writer quoting |
| **Sensitive data in assistant or cloud model** | Asking assistant about risk register sends confidential details to LLM | Runtime context is concise stored counts/gaps; deterministic formatting is used for recognized GRC questions; no raw evidence artifact content is added; operators should prefer local/private LLM endpoints for sensitive data |
| **Evidence integrity abuse** | Linking an arbitrary string as evidence; marking evidence valid with past expiry | `evidence_id` must reference stored evidence; `expires_at` for valid must be future; read path recomputes expiry status; unknown evidence references rejected |
| **Audit repudiation** | Unlogged GRC changes/approval decisions/exports | All mutations, approvals, imports, runs, and report exports call `grcAudit` writing actor/tool/target/command/result/status |
| **Scheduler abuse / resource exhaustion** | Frequent scheduled runs or huge project lists | Interval minimum 1 minute (invalid defaults to 15m); runs iterate existing projects; list pagination bound 500; fixed-size heatmaps |
| **Report misrepresentation** | Export with missing scope or hidden unknowns | Report builder always includes scope, framework versions, assessment date, evidence reference metadata, unknowns, gaps, and explicit limitations |

## 3. Authorization matrix

| Operation | Required role |
| --- | --- |
| All GRC GET/list/report endpoints | `read` (viewer/analyst/admin) |
| Risk/control/assessment/evidence/policy/treatment/vendor mutations and runs | `write` (analyst/admin) |
| Framework import | `admin` |
| Approval decisions (`/api/grc/approvals/{id}/decide`) | `admin` |
| Assistant GRC questions | existing assistant auth (no mutation permissions) |

GRC never expands the permissions of the bounded 20 agents or grants shell,
scanner, or network access.

## 4. Residual risks and limitations

- GRC data is stored in the same PostgreSQL database as the rest of ARES X;
  database/backup/host access is out of scope for application-level GRC
  controls. Protect database credentials and backups accordingly.
- Evidence mappings are metadata references; their truthfulness depends on the
  operator supplying real stored evidence. The system does not cryptographically
  re-verify evidence content at evaluation time beyond existing ARES evidence
  digests/records.
- Vendor assessments are self-reported or operator-entered questionnaires;
  GRC does not perform active vendor testing or independent audits.
- Framework starter controls are concise summaries, not authoritative legal or
  certification text. Imported framework content legality is the operator's
  responsibility; `license_acknowledged` records operator attestation only.
- Automated control evaluation can detect missing/expired evidence and linked
  verified findings, but cannot substitute for human/auditor judgment.
- AI score recommendations and assistant answers are proposals/grounded text;
  they remain subject to human review and never auto-apply.
- Single-organization default (`default`) is used; multi-tenant organization
  isolation relies on deployment/database separation and project scope checks.
- **No four-eyes approval enforcement.** Approval decisions require the `admin`
  role, but the same admin account may request and decide its own approval, and
  single-admin deployments are supported. Separation of duties therefore relies
  on operator process/account controls; use distinct admin accounts or external
  review where four-eyes governance is required. Decisions remain immutable in
  approval history and `audit_log`.
- **Vendor score interaction is explicit.** Editing a vendor's inventory fields
  recomputes its inherent risk score/rating; a previously validated
  assessment-adjusted score is not silently treated as re-validated and should
  be reassessed after material inventory changes.
- **CSV exports neutralize spreadsheet-formula prefixes.** Formula-leading cells
  (`=`, `+`, `-`, `@` and leading tab/CR) are prefixed with a single quote in
  exported CSV so spreadsheet tools treat them as text. Consumers parsing CSV
  programmatically must account for that text prefix; JSON/Markdown exports are
  unaffected.

## 5. Verification coverage

Tests in `grc/grc_test.go`, `server/grc_test.go`, `report/grc_test.go`,
`db/grc_postgres_integration_test.go`, and the assistant integration test cover:
score/threshold validation, residual score range and treatment verification
validation, framework import limits/licensing, lifecycle transitions, treatment
closure gates, deterministic evaluation never promoting unknown/expired evidence
(while preserving explicit human `not_applicable` and downgrading pending AI
`not_applicable` proposals), role-based API denials, project isolation and
pagination, vendor onboarding approval/rejection/status-conflict and offboarding,
evidence verification expiry rules, report metadata/unknowns/limits and
Markdown/JSON/CSV rendering including formula-cell neutralization, stored-data
assistant responses, and PostgreSQL CRUD for all GRC store methods (run with a
disposable PostgreSQL 16 database via `ARES_TEST_DATABASE_URL`).
