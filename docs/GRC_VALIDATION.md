# GRC Validation Report

**ARES X — Most scanners detect. ARES proves.**

Date: 2026-12-24. Baseline: commit `b03b536` (`feature/grc-platform`) plus
uncommitted audit fixes in the working tree. Scope: the six GRC modules
(Risk Register, Compliance/Controls/Evidence, Policy Lifecycle, Risk Treatment,
Vendor Risk, Continuous Compliance/Reporting/Assistant), their API/report/
PostgreSQL persistence paths, and their governance controls.

This report states only what was executed and observed locally. Automated GRC
evaluation, reports, and assistant answers do **not** establish certification
or legal compliance, and no active vendor testing was performed.

## 1. Verification executed

| Check | Command / environment | Result |
| --- | --- | --- |
| GRC domain tests | `go test -count=1 ./grc` | PASS (6 test functions) |
| GRC API/report tests | `go test -count=1 ./report ./server` (includes `server/grc_test.go`, `report/grc_test.go`) | PASS |
| Targeted GRC tests | `go test -count=1 ./grc ./report ./server -run 'GRC|Vendor|Risk|Policy|Treatment|Evaluate|Lifecycle|Framework'` | PASS |
| Full Go test matrix (explicit packages) | `go test -count=1` over all audited packages | PASS (details in `docs/FULL_PROJECT_AUDIT.md`) |
| Race detector | `go test -race -count=1` over all audited packages | PASS |
| `go vet` | explicit package list incl. `./db ./grc ./report ./server` | PASS |
| PostgreSQL 16.16 integration (disposable container) | `ARES_TEST_DATABASE_URL=... go test -count=1 -v ./db -run 'TestPostgresGRCStoreMethods|TestPostgresStoreAllMethods'` | PASS — `TestPostgresGRCStoreMethods` 29.23 s; `TestPostgresStoreAllMethods` 4.42 s; combined package pass 33.65 s |
| Frontend type-check/build (GRC page included) | `cd web && npx tsc --noEmit && npm run build` | PASS (`dist/app.js 582.3kb`) |
| Secret/dependency scans | gitleaks, govulncheck (Go 1.26.12/1.27.4/1.27.5), npm audit | See `docs/SECURITY_AUDIT.md` |

The PostgreSQL integration file added during this audit,
`db/grc_postgres_integration_test.go`, exercises CRUD for every GRC PostgreSQL
store method: framework/control upsert/get/list; control assessment
create/get/list/update; evidence mapping create/get/list/update; risk
create/get/list/update/delete; policy create/get/list/update; policy version
create/update/list; policy exception create/get/list/update; treatment
create/get/list/update; vendor create/get/list/update; vendor assessment
create/get/list/update including questionnaire/responses/evidence; GRC approval
create/get/list/update; and assessment run create/list including summary/gaps.
It is skipped when `ARES_TEST_DATABASE_URL` is unset.

## 2. Six-module validation matrix

| Module | Implemented scope | Endpoints | Tables | Automated evidence | Outcome |
| --- | --- | --- | --- | --- | --- |
| **1. Risk Register** | Unique risk IDs; project/asset/finding links (cross-project finding `403`); likelihood × business impact 1–5 with 1–25 score; weighted method; inherent/residual scores and bands; appetite/tolerance validation; review deadlines; 5×5 heatmaps; history; acceptance approval; AI recommendation `applied:false`; residual range validation | `GET/POST /api/grc/risks`, `GET/PUT/DELETE /api/grc/risks/{id}`, `POST /api/grc/risks/{id}/recommend`, `POST /api/grc/risks/{id}/accept`, `GET /api/grc/overview` | `grc_risks` | `TestComputeScoreAndThresholds`; `TestGRCRiskRegisterScoringApprovalHeatmapAndIsolation`; `TestPostgresGRCStoreMethods`; residual-score validation test (`expected_residual_score` >25 → `422`); `TestGRCReportBuilderScopeMetadataAndUnknowns` | PASS |
| **2. Compliance / Controls / Evidence** | 9 licensed-aware starter frameworks seeded idempotently; admin-only framework import with `license_acknowledged`, max 2000 controls, duplicate ID rejection; control/assessment/evidence mapping lifecycle; evidence IDs must reference stored evidence (scope-compatible); expiry-derived status; AI proposals pending until human validation; deterministic evaluation never promotes unknown/expired evidence; human `not_applicable` preserved; pending AI `not_applicable` stays `not_assessed`; linked verified high/critical findings produce drift gaps | `GET /api/grc/frameworks*`, `POST /api/grc/frameworks/import`, `GET /api/grc/controls*`, `GET/POST /api/grc/assessments`, `POST /api/grc/assessments/{id}/validate`, `GET/POST /api/grc/evidence`, `POST /api/grc/evidence/{id}/verify`, `POST /api/grc/runs` | `grc_frameworks`, `grc_controls`, `grc_control_assessments`, `grc_evidence_mappings`, `grc_assessment_runs` | `TestFrameworkCatalogAndImportValidation`; `TestEvaluateContinuousComplianceNeverPassesUnknown`; `TestGRCFrameworkSeedImportAndRoleChecks`; `TestGRCContinuousComplianceEvidenceAssessmentsAndReports`; `TestGRCVendorRejectionEvidenceVerificationAndPagination`; `TestPostgresGRCStoreMethods` | PASS |
| **3. Policy Lifecycle** | Lifecycle `draft → review → approval → published → periodic_review → archived` with strict transition table; version history; publication requires approved `policy_publication` approval; archived terminal; exceptions with reason/scope/compensating controls/future expiry and admin approval; expired approved exceptions reported as expired | `GET/POST /api/grc/policies`, `GET/PUT /api/grc/policies/{id}`, `GET/POST /api/grc/policies/{id}/versions`, `POST /api/grc/policies/{id}/transition`, `GET/POST /api/grc/policies/{id}/exceptions`, `GET /api/grc/exceptions` | `grc_policies`, `grc_policy_versions`, `grc_policy_exceptions` | `TestLifecycleTransitionsAndClosureGates`; `TestGRCPoliciesLifecycleAndExceptions`; `TestPostgresGRCStoreMethods` | PASS |
| **4. Risk Treatment** | Strategies `mitigate/accept/transfer/avoid`; owners, milestones, due dates, expected residual score 1–25; verification requirements; evidence-backed human verification before closure; verification validates residual ranges and propagates persistence errors before mutating; direct `verified`/`closed` update rejected; remediation task reuse only for verified project with active permission and safe workflows; never auto-closes | `GET/POST /api/grc/treatments`, `GET/PUT /api/grc/treatments/{id}`, `POST /api/grc/treatments/{id}/verify`, `POST /api/grc/treatments/{id}/task` | `grc_treatments` | `TestLifecycleTransitionsAndClosureGates`; `TestGRCTreatmentsVendorsAndIsolation`; residual score/treatment verify validation tests in `server/grc_test.go`; `TestPostgresGRCStoreMethods` | PASS |
| **5. Vendor Risk** | Inventory with criticality, data-access classification, contract/certification refs, assessment evidence IDs, supply-chain notes, review interval; deterministic inherent score (1–25) and band; onboarding approval auto-created; status edits rejected (`422`) including mismatched status; offboarding terminal and requires record; offboarded vendor onboarding approval returns `409` without mutating vendor; questionnaire assessments pending until human validation; validated assessment updates vendor rating/next review; no active vendor testing | `GET/POST /api/grc/vendors`, `GET/PUT /api/grc/vendors/{id}`, `GET/POST /api/grc/vendors/{id}/assessments`, `POST /api/grc/vendors/{id}/offboard`, `POST /api/grc/vendor-assessments/{id}/validate` | `grc_vendors`, `grc_vendor_assessments` | `TestVendorRiskScoring`; `TestGRCTreatmentsVendorsAndIsolation`; `TestGRCVendorRejectionEvidenceVerificationAndPagination` (direct status update `422`, offboard `409`, approval decision `409`); `TestPostgresGRCStoreMethods` | PASS |
| **6. Continuous Compliance, Reports, Assistant** | Deterministic evaluator over stored controls/assessments/mappings/risks/treatments/policies/exceptions/vendors/findings; manual runs persisted with summary/gaps; scheduled loop (`ARES_GRC_SCHEDULE_INTERVAL`, default 15m, min 1m, invalid falls back to 15m) broadcasts `grc_gaps` SSE event; 8 report types in Markdown/JSON/CSV with scope, framework versions, assessment date, evidence references, unknowns, gaps, limitations; CSV neutralizes formula-leading cells; assistant routes recognized GRC questions to existing roles using stored data only, read-only, with limitations/unknowns/recommendations separated | `GET /api/grc/overview`, `GET/POST /api/grc/runs`, `GET /api/grc/reports`, `GET /api/grc/reports/{type}`, `POST /api/assistant/message` (GRC questions), `GET /api/assistant/proposals` | `grc_assessment_runs`, `audit_log`, existing evidence/finding/asset/task tables | `TestGRCReportBuilderScopeMetadataAndUnknowns`; `TestRenderGRCCSVEscapesFormulaCells`; `TestGRCReportSectionsAndEmptyScopeUnknowns`; `TestGRCContinuousComplianceEvidenceAssessmentsAndReports`; `TestGRCAssistantUsesStoredGRCData`; `TestPostgresGRCStoreMethods` | PASS (scheduler loop cadence not integration-tested with wall clock; manual runs tested) |

## 3. Defects found and fixed during audit

| Defect | Root cause / impact | Fix | Regression test |
| --- | --- | --- | --- |
| GRC CSV formula injection | Cells beginning with `=`, `+`, `-`, `@`, tab/CR could execute formulas when opened in spreadsheet software | `report/grc.go` `csvSafe` applied to all data cells before CSV write; quotes preserved as text-safe prefix | `TestRenderGRCCSVEscapesFormulaCells` |
| Pending AI `not_applicable` proposal could escape downgrade | Evaluation order treated `not_applicable` specially before checking pending AI validation | Pending AI proposal downgraded to `not_assessed` first; explicit human `not_applicable` preserved without evidence | `TestEvaluateContinuousComplianceNeverPassesUnknown` |
| Vendor status could be changed through inventory update | `PUT /api/grc/vendors/{id}` accepted differing status values | Reject status edits not matching stored status with `422`; require approval/offboarding workflows | `TestGRCVendorRejectionEvidenceVerificationAndPagination` |
| Treatment expected residual score accepted out of range | Create/verify paths did not bound 1–25 | Validate expected residual score and verification residual likelihood/impact before persistence; propagate errors | `server/grc_test.go` residual score tests |
| Onboarding approval could mutate offboarded vendor | Approval decision path lacked terminal-state check | Return `409` when approving offboarded vendor onboarding without mutating vendor | `TestGRCVendorRejectionEvidenceVerificationAndPagination` |
| Memory store ordering/default parity | List ordering and trigger default differed from PostgreSQL semantics | Deterministic sort order and trigger default parity in `db/grc_memory.go` | Existing GRC API tests |
| Missing PostgreSQL GRC audit coverage | Only in-memory GRC path tested; production SQL store untested | Added `db/grc_postgres_integration_test.go`; full CRUD passes against PostgreSQL 16.16 | `TestPostgresGRCStoreMethods` |

## 4. Retained behaviors and documented residual risks

- **Vendor inventory edit recomputes inherent risk.** Retained per design;
  operators should re-validate vendor assessments after material inventory
  changes. Documented in `docs/GRC_THREAT_MODEL.md`, `docs/GRC.md`, `README.md`.
- **No four-eyes approval enforcement.** Only `admin` role is required to
  decide approvals; same admin can request and approve; single-admin deployments
  remain viable. Compensating controls: immutable approval history, `audit_log`,
  and external process controls where separation of duties is required.
- **Single-organization default (`default`).** Multi-tenant isolation relies on
  deployment/database separation and project scope checks.
- **Evidence references are not re-verified cryptographically at evaluation
  time.** GRC validates existence/scope/expiry metadata; truthfulness depends on
  stored ARES evidence records and human review.
- **Vendor assessments are self-reported / operator-entered.** No active vendor
  testing or independent audit.
- **Framework import licensing is operator attestation.** Built-in catalog uses
  concise original summaries; `license_acknowledged: true` records attestation.
- **Scheduled compliance loop was inspected and manual runs were tested**, but
  wall-clock scheduled execution in a long-running process was not integration-
  tested; `ARES_GRC_SCHEDULE_INTERVAL` parsing was verified by code inspection
  only (no automated test).
- **Frontend GRC workspace** compiles/type-checks and is served, but no browser
  E2E test exercises all 7 tabs.

## 5. Verdict

All six GRC modules are **Implemented and tested** at domain, API, report, and
PostgreSQL CRUD levels for the scope above. Defects identified during the audit
were fixed and regression-tested. Residual risks are documented above and in
`docs/GRC_THREAT_MODEL.md`; no claim of certification, legal compliance, or
independent audit is made.
