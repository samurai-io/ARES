# Security & Compliance (GRC) Guide

ARES X includes an integrated governance, risk, and compliance workspace under
the **Security & Compliance** sidebar item (`/grc`). It reuses ARES X's existing
authentication, project ownership, evidence, findings, task engine, approvals,
scheduler, audit log, reporting, and unified assistant.

## Starting up

- **Backend:** `go run ./cmd/ares` or `docker compose up -d`. Startup seeds the
  versioned starter framework catalog idempotently and registers `/api/grc/*`
  routes. PostgreSQL applies the additive GRC tables/indexes from `db/schema.sql`
  (`CREATE TABLE/INDEX IF NOT EXISTS`); the in-memory store is used for tests and
  local dev.
- **Scheduler:** `ARES_GRC_SCHEDULE_INTERVAL` controls scheduled continuous
  compliance runs (default `15m`, minimum `1m`; invalid values fall back to 15m).
  Scheduled runs evaluate every stored project and emit a `grc_gaps` activity
  event when gaps exist.
- **Frontend:** rebuild with `cd web && npm ci && npm run build`; open
  `Security & Compliance` in the dashboard. No extra npm dependencies or mock
  data were added.
- **Auth roles:** viewers can read/report; analysts can create/update GRC
  records and runs; admins can import frameworks and decide approvals.

## Workspace tabs

1. **Overview** — summary counts, deterministic gaps, inherent and residual 5×5
   heatmaps, recent runs, pending approvals, and report downloads.
2. **Risk Register** — create/edit/delete risks with asset/finding links,
   inherent/residual scoring, appetite/tolerance, review deadlines, acceptance
   workflow, AI recommendation review, and history.
3. **Compliance** — framework library/import, controls, control assessments,
   evidence mappings, AI proposal validation, and evidence verification.
4. **Policies** — policy lifecycle progression, version history, publication
   approval requests, and time-boxed exceptions with justification/compensating
   controls.
5. **Risk Treatment** — mitigation/accept/transfer/avoid plans, owners, due
   dates, milestones, verification requirements, evidence-backed verification
   and closure, and ARES task creation for verified projects.
6. **Vendors** — inventory, classification, contract/certification references,
   questionnaire assessments, approval workflow, deterministic risk rating,
   reviews, and offboarding records.
7. **Audit & Evidence** — GRC approvals, continuous runs and gaps, report
   exports, stored evidence mappings with verification, stored evidence library,
   and GRC audit trail.

## Key operating rules

- **Unknown/missing evidence is never passing.** Controls without current
  evidence stay `not_assessed`; expired evidence mappings surface as
  `evidence_expired` and cause assessments to be downgraded. Evaluation never
  promotes a control to effective.
- **AI is advisory.** Risk score recommendations return `applied:false` with
  rationale and are logged in history; AI assessment proposals remain pending
  until a human validates them; assistant answers separate verified stored data,
  AI recommendations, and unknowns and never mutate state.
- **Explicit human approvals.** Risk acceptance, policy publication, policy
  exceptions, and vendor onboarding require admin decisions. Only pending
  approvals can be decided; decisions and audit entries are preserved. No
  four-eyes requester/approver split is enforced, so single-admin deployments
  remain viable; where separation of duties is required, use distinct admin
  accounts or external review.
- **Validation boundaries.** Residual likelihood/impact and expected residual
  scores must stay within 1–25 (or 1–5 where applicable); treatment verification
  validates score ranges and stored evidence before persisting; vendors cannot
  have their status changed directly through inventory edits; approval of
  onboarding for an offboarded vendor returns `409`. Editing vendor inventory
  fields recomputes the inherent score/rating; re-validate assessments after
  material changes.
- **Human vs AI assessment states.** An explicit human `not_applicable`
  determination is preserved without evidence; a pending AI `not_applicable`
  proposal stays `not_assessed` until human validation.
- **No certification/legal claims.** Automated checks, framework starter
  summaries, and reports never establish certification or legal compliance.
  Consult official framework publishers and qualified reviewers/auditors.
- **Licensing.** Built-in framework entries are concise original summaries with
  publisher/license/source metadata. When importing licensed framework content,
  an admin must confirm `license_acknowledged: true`; the operator is
  responsible for lawful use. Limits: 2000 controls per import, unique control
  IDs, bounded field lengths.
- **Treatments reuse the task engine.** A remediation task can only start for a
  verified project with active permission and uses a safe workflow; task
  completion is not proof of remediation. Evidence and human verification are
  required before closure.
- **Vendors are not actively tested.** GRC records inventory/questionnaire/
  evidence references only; no scanning or active testing is performed against
  vendors.
- **Project boundaries.** Project filters validate stored projects; cross-project
  risk treatment/resource updates are rejected; finding links from another
  project return `403`; project-scoped evidence links are validated.

## Deterministic scoring

- Default risk method: `likelihood (1–5) × business_impact (1–5)` on 1–25.
- Optional weighted method: `likelihood × impact × likelihood_weight ×
  impact_weight`, weights 1–10, clamped to 1–25.
- Bands: 1–4 low, 5–9 medium, 10–16 high, 17–25 critical.
- Defaults: appetite threshold 6, tolerance threshold 12 (appetite cannot exceed
  tolerance).
- Role of CVSS: never used as business risk. Use business impact/likelihood and
  retain technical severity separately in findings.
- Vendor inherent score: criticality factor (low 1, medium 2, high 3, critical 4)
  × data-access sensitivity factor (none/public 1, internal/customer 3, PII/PHI/
  card/confidential 4, restricted/credential 5), clamped 1–25. Questionnaire
  unknown answers add +3 each, negative/partial answers +2 each, missing evidence
  +3, and two or more evidence IDs −2 (clamped ≥1). Scores are applied to vendor
  ratings only after human validation of the assessment.

## Reports

`GET /api/grc/reports` lists available types and formats. Export via
`GET /api/grc/reports/{type}?format=md|markdown|json|csv[&project_id=...]`:

- `enterprise_risk` — risk/treatment/policy/vendor/control assessment overview
- `treatment` — treatment plans and linked risks
- `compliance_gap` — controls, assessments, mappings, gaps
- `control_assessment` — control assessment detail
- `policy_review` — policies, exceptions, review status
- `vendor_risk` — vendor inventory and assessments
- `executive_security_summary` — executive summary with key risks/controls
- `audit_evidence` — evidence package with mappings, controls, assessments

Every report includes scope, framework versions, assessment date, evidence
references, unknowns, gaps, and limitations. CSV includes a summary row even for
empty scopes and neutralizes spreadsheet-formula-leading cells with a leading
single quote (text-safe for spreadsheets).

## Assistant usage

Ask the existing unified assistant (Personal Assistant) questions such as:

- “Show me the risk register heatmap”
- “What is our NIST CSF compliance gap?”
- “Which controls are missing or have expired evidence?”
- “What is our overdue remediation status?”
- “Summarize vendor questionnaire risk”
- “Are we audit ready?”

Recognized GRC questions reuse existing roles (Security Auditor, Data Analyst,
Researcher, Report Writer, Blue Team, Independent Verification Assistant,
Orchestrator), use stored records only, and clearly separate verified stored
data, AI recommendations, unknowns, limitations, and next steps. No new agent or
chatbot is added.

## Verification

Run explicit-package checks (avoid `./...` with root unreadable `data/`/`keys/`):

```bash
gofmt -l agent db grc report server web
go vet ./agent ./db ./grc ./report ./server
go test -count=1 ./grc ./db ./report ./server ./agent
cd web && npx tsc --noEmit && npm run build
```

PostgreSQL store verification (disposable PostgreSQL 16 database):

```bash
ARES_TEST_DATABASE_URL='postgres://ares:...@127.0.0.1:5432/ares?sslmode=disable' \
  go test -count=1 -v ./db -run 'TestPostgres(GRC)?Store'
```

Relevant tests:

- `grc/grc_test.go` — scoring/thresholds, vendor scoring, framework catalog and
  import validation, lifecycle/treatment closure gates, deterministic evaluation
  (missing/expired evidence, human vs pending AI `not_applicable`, drift, gaps).
- `server/grc_test.go` — framework seeding/import/roles, risk scoring/approval/
  heatmap/isolation, continuous compliance/evidence/reports, policy lifecycle/
  exceptions, treatments/vendors/offboarding/status-conflict, assistant
  grounding, vendor rejection/evidence verification/treatment validation/
  pagination.
- `report/grc_test.go` — report metadata, scope/unknowns/limitations, Markdown/
  JSON/CSV rendering and CSV formula-cell neutralization.
- `db/grc_postgres_integration_test.go` — CRUD coverage for all GRC PostgreSQL
  store methods (skipped unless `ARES_TEST_DATABASE_URL` is set).

Verified in the audit workspace: GRC/server/report/agent unit tests, full Go
test/race/vet matrix, both PostgreSQL integration tests against a disposable
PostgreSQL 16.16 container, and frontend type-check/build all passed. See
`docs/GRC_VALIDATION.md` and `docs/FULL_PROJECT_AUDIT.md` for exact scope and
results.

## Known limitations

- Evidence mappings reference stored ARES evidence; truthfulness depends on
  operators supplying real evidence and reviewing it. GRC does not re-perform
  live verification of evidence content.
- Vendor assessments are questionnaire/evidence-based; no active vendor testing
  or independent audit is performed.
- Built-in framework controls are concise summaries, not full standard text;
  import licensed content from official/authorized sources when needed.
- Automated evaluation and AI recommendations never establish certification or
  legal compliance; human/auditor review is required.
- Default organization ID is `default`; multi-tenant separation relies on
  deployment/database separation and existing project scope checks.
- Admin self-approval (no four-eyes split) is accepted to keep single-admin
  deployments usable; decisions are immutable in approval history/audit logs.
- GRC PostgreSQL store coverage is exercised by the integration test when a
  database URL is supplied; full browser E2E of the GRC workspace has not been
  run.
