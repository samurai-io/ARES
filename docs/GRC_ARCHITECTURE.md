# GRC Architecture

ARES X integrates governance, risk, and compliance as a modular domain package
(`grc/`) embedded into the existing store/server/agent/report/web structure. It
does not add agents, bypass authorization, or create a second assistant.

## 1. Package and integration map

| Path | Responsibility |
| --- | --- |
| `grc/types.go` | Domain records and status constants: frameworks, controls, mappings, assessments, risks, policies, versions, exceptions, treatments, vendors, vendor assessments, approvals, runs, gaps, summary |
| `grc/scoring.go` | Deterministic risk scoring (`likelihood_x_impact` default, weighted option), bands, thresholds, appetite decisions, 5×5 heatmaps, vendor inherent/assessment scoring |
| `grc/lifecycle.go` | Policy transition rules, treatment transitions/closure gates, approval decision validation, status normalization |
| `grc/frameworks.go` | License-aware starter framework catalog and `ValidateFrameworkImport` (limits, metadata, duplicate IDs) |
| `grc/evaluation.go` | `Evaluate` continuous compliance engine: evidence expiry, missing-evidence unknowns, AI-proposal hold, drift, risk/treatment/policy/vendor gaps, deterministic sorting |
| `grc/assistant.go` | `ClassifyAssistantQuestion` and `FormatAssistantAnswer` for grounded GRC answers using existing agent role names |
| `grc/errors.go` | `ValidationError` / `ErrValidation` / `IsValidationError` |
| `db/grc_memory.go`, `db/grc_postgres.go` | `grc.Store` persistence for memory and PostgreSQL stores |
| `db/store.go`, `db/memory.go`, `db/schema.sql` | Embeds `grc.Store` in `db.Store`; adds additive GRC tables/indexes |
| `server/grc.go` | REST handlers for all GRC resources, role checks, project scope checks, validation, audit, scheduler, seeding, evaluation orchestration |
| `server/grc_report.go` | Report catalog/build/export endpoints and scope-aware evidence references |
| `server/server.go` | Registers `/api/grc/*` routes, seeds starter frameworks at startup, starts `runGRCScheduleLoop` |
| `agent/grc_assistant.go`, `agent/chat.go` | Injects stored GRC facts into the unified assistant and answers GRC questions without mutations or new agents |
| `report/grc.go` | `GRCReportData`, `GRCReport`, `BuildGRCReport`, `RenderGRCJSON`, `RenderGRCMarkdown`, `RenderGRCCSV`, `ValidGRCReportTypes` |
| `web/src/pages/GRCPage.tsx` | Single `Security & Compliance` workspace with Overview, Risk Register, Compliance, Policies, Risk Treatment, Vendors, and Audit & Evidence tabs |
| `web/src/lib/types.ts`, `web/src/App.tsx` | Registers the `grc` route/sidebar item and renders `GRCPage` using real `/api/grc/` endpoints |

## 2. Data model (tables)

GRC tables added in `db/schema.sql` (all `CREATE TABLE IF NOT EXISTS` plus indexes;
the same schema is applied to PostgreSQL and mirrored in the in-memory store):

- `grc_frameworks` — unique `(name, version)`, publisher, license, source/license URLs, description, builtin flag, imported_by.
- `grc_controls` — belongs to framework, unique `(framework_id, control_id)`, title, requirement, category, guidance, applicability, default owner, method, remediation requirements.
- `grc_control_assessments` — project-scoped assessment status, applicability, owner, method, notes, assessor, evidence IDs, finding IDs, AI proposal fields (`proposed_status`, `proposed_by`, `proposal_rationale`, `validation_status`, `reviewed_by`), assessment/review timestamps.
- `grc_evidence_mappings` — control/assessment/evidence reference, evidence kind/digest/source, status (`valid|expired|unverified`), notes, linked_by, expiry, verification timestamp.
- `grc_risks` — project-scoped risk with asset/finding IDs, likelihood/business impact, inherent/residual scores and scoring config, owner, controls, treatment plan/strategy, review deadline, appetite/tolerance thresholds, acceptance workflow fields, history JSON.
- `grc_policies`, `grc_policy_versions`, `grc_policy_exceptions` — lifecycle state/current version/effective and review dates, version snapshots, exceptions with reason/scope/compensating controls/expiry/approval.
- `grc_treatments` — risk-linked strategy/status/owner/due date/milestones/remediation task/task ID/verification requirements/evidence/notes/verified-by/verified-at/expected residual/history.
- `grc_vendors`, `grc_vendor_assessments` — inventory/classification/contract/certification/evidence/supply-chain/review/approval/offboarding fields; questionnaire/responses/score/rating/review status.
- `grc_approvals` — project-scoped approval records for `risk_acceptance`, `policy_publication`, `policy_exception`, and `vendor_onboarding` (`pending|approved|rejected`), requester/decision fields.
- `grc_assessment_runs` — manual/scheduled evaluation snapshots (`summary`, `gaps`, notes, trigger, timestamps).

Indexes cover control/framework, project assessments/evidence, risk status,
policy lifecycle, treatment/risk, vendor/status, approvals/status, and run
history.

## 3. Domain rules

### Risk register

- `likelihood` and `business_impact` are integers 1–5.
- Default scoring method is `likelihood × business_impact` (1–25). Optional
  `weighted` method uses weights 1–10 and clamps to 1–25. Unsupported methods
  (including treating CVSS severity as business risk) are rejected.
- Defaults: appetite threshold `6`, tolerance threshold `12`; appetite must not
  exceed tolerance. `AppetiteDecision` classifies `within_appetite`,
  `within_tolerance`, or `exceeds_tolerance`.
- Residual inputs default to inherent inputs when omitted; residual score uses
  the same configured deterministic method.
- Asset and finding links are validated against stored records. Cross-project
  finding links return `403`; unknown IDs return `422`.
- `POST /api/grc/risks/{id}/recommend` deterministically computes a proposed
  score from supplied inputs plus rationale, appends a history entry, returns
  `applied: false`, and requires an authorized human to edit/save the risk.
- Risk acceptance requests create a pending `risk_acceptance` approval. Only an
  administrator decision approves/rejects and updates risk acceptance fields.
- Heatmaps return all 25 cells (including zero counts) for inherent/residual
  distributions.

### Compliance controls and evidence

- Control statuses: `not_assessed`, `effective`, `partially_effective`,
  `ineffective`, `not_applicable`, `evidence_expired`.
- Human assessments claiming `effective`, `partially_effective`, or
  `ineffective` require at least one known stored evidence ID or an existing
  evidence mapping for the control.
- AI-originated assessments (`proposed_by: "ai"`) require a rationale, are
  stored as `not_assessed` with `validation_status: "pending"`, and never count
  as assessed until an authorized human validates or rejects them.
- Evidence creation rejects future-required expiry timestamps in the past and
  unknown/cross-project evidence references. Verification rejects `valid` with
  an expiry in the past or a non-`valid|expired|unverified` status.
- `EffectiveLinkStatus` derives expiry at read time so stale stored `valid`
  values do not mask an expired mapping.
- `Evaluate` only downgrades/marks unknown or expired: missing evidence URLs
  become `not_assessed`/`evidence_expired`; pending AI proposals remain
  `not_assessed`; linked verified `high`/`critical` findings downgrade
  effective/partial controls to `partially_effective` and emit `control_drift`;
  expired evidence mappings emit `evidence_expired`. It never promotes a
  control to effective.

### Policies

- Lifecycle: `draft → review → approval → published → periodic_review → archived`.
  Illegal jumps (e.g. `draft → published`) return `422`; `archived` is terminal.
- Creating a policy starts at version 1 in `draft`; version creation increments
  `current_version` and writes a version snapshot. Updates cannot directly set
  lifecycle state/version through the generic update endpoint.
- Publishing to `published` requires an approved `policy_publication` approval
  for that policy; absence returns `409`. Approval sets approver, publication
  timestamp, effective date, next review date (default +1 year), and marks the
  latest version published.
- Exceptions require reason, scope, compensating controls, and a future expiry;
  they start `pending` with a `policy_exception` approval. Approved exceptions
  past expiry are surfaced as expired/high gaps.

### Risk treatments

- Strategies: `mitigate`, `accept`, `transfer`, `avoid`.
- Statuses: `planned`, `in_progress`, `blocked`, `verification_pending`,
  `verified`, `closed`, `cancelled`. Transitions use
  `CanTransitionTreatment`; direct closure is rejected.
- Treatment creation updates the linked risk to `treatment_planned` and records
  history.
- Verification requires known stored evidence IDs and records `verified_by` and
  `verified_at`; closure additionally requires human verification. Closing
  updates linked risk residual/status (`closed` if residual ≤ appetite,
  otherwise `monitored`) and history.
- `POST /api/grc/treatments/{id}/task` reuses an existing linked task or starts
  one through the task engine using a safe workflow only when the project is
  verified and has active permission (`403` otherwise). Tasks never auto-close
  treatments; evidence and human verification are still required.

### Vendors

- Inherent vendor score combines business criticality and data-access
  sensitivity on the same 1–25 scale/bands as risks.
- Creating a vendor stores `status: onboarding`, `onboarding_status:
  pending_approval`, and automatically creates a pending `vendor_onboarding`
  `GRCApproval`. Only an administrator decision changes it to `approved` or
  `rejected`.
- Updating inventory recomputes the inherent score and cannot bypass the
  approval/offboarding workflow.
- Assessments accept `questionnaire` answers or `responses`; unknown or missing
  answers and missing evidence increase the deterministic score. Evidence IDs
  must reference stored evidence. New assessments are `pending_review`;
  validation (`validate`/`reject`) is a separate human step, and only validated
  assessments update the vendor's applied score/rating.
- Offboarding requires an offboarding record and is terminal; offboarded
  vendors are excluded from overdue-review gaps. No active testing is performed
  against vendors.

### Continuous compliance runs

- `collectGRCEvaluation` gathers controls, project assessments, evidence
  mappings, risks, treatments, policies, exceptions, vendors, and linked
  findings (filtered to the requested project where applicable).
- Gap kinds include `missing_control_assessment`,
  `missing_evidence_or_assessment`, `ai_proposal_unvalidated`,
  `evidence_expired`, `control_ineffective`, `control_drift`,
  `overdue_control_review`, `risk_above_tolerance`, `risk_above_appetite`,
  `overdue_risk_review`, `overdue_treatment`,
  `treatment_verification_pending`, `overdue_policy_review`,
  `policy_exception_expired`, and `overdue_vendor_review`.
- Manual runs (`POST /api/grc/runs`) always persist a run and assessment
  downgrades. Scheduled runs (`runGRCScheduleLoop`, interval
  `ARES_GRC_SCHEDULE_INTERVAL`, default 15m, minimum 1m) evaluate each stored
  project and broadcast a `grc_gaps` activity event when gaps are found.
- `GET /api/grc/overview` evaluates current state without persisting a run and
  returns summary, counts, gaps, heatmaps, recent runs, pending approvals, and a
  certification caveat.

## 4. Authorization, project scope, and audit

- Auth wrappers: all GRC GET routes require `read` (viewer/analyst/admin); all
  mutations require `write` (analyst/admin); framework import and approval
  decisions require `admin`.
- Unknown `project_id` filters return `422`. Mutations that include a project
  ID different from the stored resource project return `403`. Evidence or
  control links from another project are rejected as validation errors (`422`).
- GRC does not expand agent tools or permissions. The assistant path is
  read-only and grounded in stored facts; no GRC assistant reply creates or
  mutates policy/risk/control/vendor data.
- Every GRC mutation, approval request/decision, run, framework import, and
  report export writes an `audit_log` entry through `grcAudit`.

## 5. Assistant integration

`agent/chat.go` adds a concise GRC runtime context (stored counts and top gaps)
to the existing unified assistant context. `agent/grc_assistant.go` classifies
GRC questions and formats answers using existing role names:

- risk/posture questions → Data Analyst / Orchestrator
- framework/NIST/policy questions → Security Auditor
- missing/expired evidence → Independent Verification Assistant
- overdue remediation → Blue Team
- vendor questionnaire → Researcher
- audit readiness → Report Writer

Answers separate **verified stored data**, **AI recommendations (proposals
only)**, **unknown/missing data**, limitations, and next steps, and explicitly
state that automation/AI never establishes certification or legal compliance.

## 6. Reporting

`report/grc.go` defines 8 report types: `enterprise_risk`, `treatment`,
`compliance_gap`, `control_assessment`, `policy_review`, `vendor_risk`,
`executive_security_summary`, `audit_evidence`. Every report includes report
type/title, generated/assessment timestamps, organization/project scope,
framework versions (or `none stored`), summary, executive summary, relevant
entity sections, evidence references, gaps, unknowns, and limitations. Markdown
escapes table pipes/newlines; JSON is a full structured bundle; CSV has stable
columns and a summary row for empty scopes.

## 7. Frontend workspace

`web/src/pages/GRCPage.tsx` is the single `Security & Compliance` workspace
(route `/grc`, sidebar group Work). It loads real `/api/grc/` endpoints and
offers Overview, Risk Register, Compliance, Policies, Risk Treatment, Vendors,
and Audit & Evidence tabs, progressive form disclosure, accessible tables with
captions/scope headers, risk heatmaps, status badges, evidence pickers, report
downloads, approval decisions, and audit/evidence drill-down. No mock/fictional
GRC data is displayed; empty states explain what records are missing.

## 8. Startup and scheduling

- At server startup, `seedGRCFrameworks` idempotently installs the starter
  framework catalog and controls (keyed by lowercased name + version).
- `StartBackground` launches `runGRCScheduleLoop` alongside existing loops.
- `ARES_GRC_SCHEDULE_INTERVAL` configures the interval; invalid or sub-minute
  values fall back to 15 minutes. Scheduled runs evaluate all stored projects.
- Schema is applied from `db/schema.sql`; on existing PostgreSQL deployments all
  new statements are additive `CREATE TABLE/INDEX IF NOT EXISTS`.
