# GRC API Reference

All endpoints are under `/api/grc/` and require authenticated access (JWT bearer
or session cookie) unless noted. Roles:

- `read` = viewer, analyst, admin
- `write` = analyst, admin
- `admin` = admin only

Responses are JSON unless a report `format` selects Markdown or CSV. List
endpoints return:

```json
{ "items": [], "total": 0, "limit": 100, "offset": 0 }
```

List query parameters: `limit` (1–500, default 100), `offset` (≥0, default 0),
optional `project_id` (must exist; otherwise `422`), and endpoint-specific
filters. Validation/domain errors return `422`; missing resources `404`;
cross-project operations `403`; conflicts `409`; unauthenticated `401`; role
failures `403`.

## 1. Overview

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/api/grc/overview` | `read` | Scope params: `project_id` (optional). Evaluates current state without persisting a run; returns `summary`, `frameworks_total`, `controls_total`, `heatmap_inherent`, `heatmap_residual`, `gaps`, `recent_runs`, `pending_approvals`, `certification_note`, `unknown_is_not_pass`, `generated_at`. |

## 2. Frameworks and controls

| Method | Path | Auth | Body / Query | Description |
| --- | --- | --- | --- | --- |
| `GET` | `/api/grc/frameworks` | `read` | `?q=&limit=&offset=` | List versioned frameworks. |
| `GET` | `/api/grc/frameworks/{id}` | `read` | — | Framework plus `controls`. |
| `POST` | `/api/grc/frameworks/import` | `admin` | `{"framework":{"name":"...","version":"...","publisher":"...","license":"...","source_url":"...","license_url":"...","description":"..."},"controls":[{"control_id":"...","title":"...","requirement":"...","category":"...","guidance":"...","applicability":"...","default_owner":"...","method":"...","remediation_requirements":"..."}],"license_acknowledged":true}` | Imports operator-authorized framework content (max 2000 controls, unique control IDs per framework). Creates/updates framework by name+version and upserts controls. Returns `{framework, controls_imported}` (`201`). Requires `license_acknowledged: true`. |
| `GET` | `/api/grc/controls` | `read` | `?framework_id=&q=&category=&limit=&offset=` | List controls. |
| `GET` | `/api/grc/controls/{id}` | `read` | `?project_id=` | Control plus project-scoped `assessments` and `evidence` mappings. |

Built-in catalog (seeded at startup; original concise summaries only):
NIST CSF 2.0, NIST SP 800-53 Rev. 5, ISO/IEC 27001:2022, CIS Controls v8.1,
SOC 2, PCI DSS v4.0.1, GDPR, India DPDP Act 2023, OWASP ASVS 5.0.

## 3. Control assessments

| Method | Path | Auth | Body / Query | Description |
| --- | --- | --- | --- | --- |
| `GET` | `/api/grc/assessments` | `read` | `?project_id=&control_id=&status=&limit=&offset=` | List assessments. |
| `POST` | `/api/grc/assessments` | `write` | `{"project_id":"...","control_id":"...","status":"effective|partially_effective|ineffective|not_applicable|not_assessed|evidence_expired","applicability":"...","owner":"...","method":"...","notes":"...","evidence_ids":["..."],"finding_ids":["..."],"proposed_by":"human|ai","proposal_rationale":"...","proposed_status":"...","review_deadline":"...","next_review_at":"..."}` | Create assessment. Human `effective`/`partially_effective`/`ineffective` requires known evidence IDs or an existing control mapping. `proposed_by: "ai"` requires `proposal_rationale`, stores `status: not_assessed`, `validation_status: pending`, `assessed_at: null`. Returns `201`. |
| `POST` | `/api/grc/assessments/{id}/validate` | `write` | `{"decision":"validate|reject","status":"...","notes":"...","review_deadline":"...","next_review_at":"..."}` | Validate or reject a pending AI proposal. Validation of effective/partial/ineffective still requires stored evidence or mapping (`422` otherwise). Returns updated assessment; non-pending returns `409`. Pending AI proposals remain `not_assessed` during evaluation even when proposing `not_applicable`; an explicit human `not_applicable` status is preserved without evidence. |

## 4. Evidence mappings

| Method | Path | Auth | Body / Query | Description |
| --- | --- | --- | --- | --- |
| `GET` | `/api/grc/evidence` | `read` | `?project_id=&control_id=&assessment_id=&limit=&offset=` | List mappings with expiry-derived status (`valid|expired|unverified`). |
| `POST` | `/api/grc/evidence` | `write` | `{"project_id":"...","control_id":"...","assessment_id":"...","evidence_id":"...","evidence_digest":"...","evidence_kind":"...","evidence_source":"...","expires_at":"...","notes":"..."}` | Create mapping. Requires `control_id` and at least one of `evidence_id`/`evidence_digest`/`evidence_kind`. If `evidence_id` is supplied it must reference stored scope-compatible evidence; digest/kind/source/notes are filled from stored evidence when omitted. `expires_at` must be in the future. Returns `201`. |
| `POST` | `/api/grc/evidence/{id}/verify` | `write` | `{"status":"valid|expired|unverified","expires_at":"...","notes":"..."}` | Update verification. `valid` cannot use a past expiry (`422`); invalid status returns `422`. Returns updated mapping. |

## 5. Risk register

| Method | Path | Auth | Body / Query | Description |
| --- | --- | --- | --- | --- |
| `GET` | `/api/grc/risks` | `read` | `?project_id=&status=&band=low|medium|high|critical&q=&limit=&offset=` | List risks. |
| `POST` | `/api/grc/risks` | `write` | `{"project_id":"...","title":"...","description":"...","category":"...","owner":"...","likelihood":1-5,"business_impact":1-5,"residual_likelihood":1-5,"residual_impact":1-5,"scoring_config":{"method":"likelihood_x_impact|weighted","likelihood_weight":1-10,"impact_weight":1-10},"existing_controls":"...","treatment_plan":"...","treatment_strategy":"...","asset_ids":["..."],"finding_ids":["..."],"review_deadline":"...","appetite_threshold":6,"tolerance_threshold":12}` | Create risk. Title, description, owner, valid 1–5 ratings required. Residual defaults to inherent. Asset/finding links validated; cross-project finding link `403`. Returns `201`. |
| `GET` | `/api/grc/risks/{id}` | `read` | — | Get risk. |
| `PUT` | `/api/grc/risks/{id}` | `write` | Same fields as create | Update risk (recomputes scores/history); mismatched `project_id` returns `403`. |
| `DELETE` | `/api/grc/risks/{id}` | `write` | — | Delete risk (`{"ok":true}`). |
| `POST` | `/api/grc/risks/{id}/recommend` | `write` | `{"likelihood":1-5,"business_impact":1-5,"rationale":"..."}` | Deterministic AI-score proposal only: returns recommended score/band and `applied:false`, `requires_human_review:true`; appends history. Never changes stored scores. |
| `POST` | `/api/grc/risks/{id}/accept` | `write` | `{"justification":"..."}` (or `rationale`) | Create pending `risk_acceptance` approval; sets risk acceptance status pending. Duplicate pending/decided conflict returns `409`. Returns `{risk, approval}` (`201`). |

## 6. Policies

| Method | Path | Auth | Body / Query | Description |
| --- | --- | --- | --- | --- |
| `GET` | `/api/grc/policies` | `read` | `?project_id=&lifecycle_state=&category=&limit=&offset=` | List policies. |
| `POST` | `/api/grc/policies` | `write` | `{"project_id":"...","title":"...","category":"information_security|access_control|data_protection|incident_response|vulnerability_management|ai_governance|business_continuity|vendor_security|acceptable_use","description":"...","owner":"...","content":"...","change_summary":"...","review_deadline":"...","next_review_at":"..."}` | Create draft policy (version 1). Title/category/owner required. Returns `201`. |
| `GET` | `/api/grc/policies/{id}` | `read` | — | Returns `{policy, versions, exceptions}`. |
| `PUT` | `/api/grc/policies/{id}` | `write` | Policy fields plus optional `content`, `change_summary` | Update metadata; supplying `content` appends a new version. Direct lifecycle/version changes return `422` (use transition/version endpoints). Mismatched project `403`. |
| `GET` | `/api/grc/policies/{id}/versions` | `read` | — | List version snapshots. |
| `POST` | `/api/grc/policies/{id}/versions` | `write` | `{"title":"...","content":"...","change_summary":"..."}` | Add new draft version and increment `current_version`. Returns `201`. Archived policies return `409`. |
| `POST` | `/api/grc/policies/{id}/transition` | `write` | `{"to":"review|approval|published|periodic_review|archived","approval_id":"...","effective_at":"...","review_deadline":"...","next_review_at":"...","note":"..."}` | Transition lifecycle. Publication requires an approved `policy_publication` approval for this policy (`409` otherwise). Archived is terminal. |
| `GET` | `/api/grc/policies/{id}/exceptions` | `read` | — | List exceptions for policy (approved but past-expiry shown as `expired`). |
| `POST` | `/api/grc/policies/{id}/exceptions` | `write` | `{"reason":"...","scope":"...","compensating_controls":"...","expires_at":"future RFC3339","project_id":"..."}` | Request exception; creates pending `policy_exception` approval. Returns `{exception, approval}` (`201`). |
| `GET` | `/api/grc/exceptions` | `read` | `?project_id=&limit=&offset=` | List all exceptions in scope. |

## 7. Risk treatments

| Method | Path | Auth | Body / Query | Description |
| --- | --- | --- | --- | --- |
| `GET` | `/api/grc/treatments` | `read` | `?project_id=&risk_id=&status=&limit=&offset=` | List treatments. |
| `POST` | `/api/grc/treatments` | `write` | `{"risk_id":"...","strategy":"mitigate|accept|transfer|avoid","description":"...","owner":"...","due_date":"...","milestones":[{"title":"...","due_date":"...","done":false}],"verification_requirements":["..."],"expected_residual_score":1-25}` | Create treatment; links risk/status/history. Returns `201`. |
| `GET` | `/api/grc/treatments/{id}` | `read` | — | Get treatment. |
| `PUT` | `/api/grc/treatments/{id}` | `write` | Optional strategy/description/owner/due_date/milestones/remediation_task/verification_requirements/expected_residual_score/status | Update treatment. Cannot directly set `verified`/`closed` (`422` use verify); invalid transitions rejected. Mismatched project `403`. |
| `POST` | `/api/grc/treatments/{id}/verify` | `write` | `{"verification_evidence_ids":["..."],"verification_notes":"...","close":true,"residual_likelihood":1-5,"residual_impact":1-5}` | Record human verification with known stored evidence; optionally close. Updates linked risk residual/status/history. Missing/unknown evidence returns `422`; already closed/cancelled returns `409`. |
| `POST` | `/api/grc/treatments/{id}/task` | `write` | `{}` | Reuse existing linked task (`200`, `reused:true`) or start an ARES remediation task (`201`) via the task engine using a safe workflow. Requires a verified project with active permission (`403`). |

## 8. Vendors

| Method | Path | Auth | Body / Query | Description |
| --- | --- | --- | --- | --- |
| `GET` | `/api/grc/vendors` | `read` | `?project_id=&status=&q=&limit=&offset=` | List vendor inventory. |
| `POST` | `/api/grc/vendors` | `write` | `{"project_id":"...","name":"...","service_description":"...","business_criticality":"low|medium|high|critical","data_access_classification":"...","owner":"...","contract_refs":["..."],"certification_refs":["..."],"assessment_evidence_ids":["..."],"supply_chain_risk_notes":"...","review_interval_days":7-3650}` | Add vendor; computes deterministic score/rating, sets onboarding pending, creates pending `vendor_onboarding` approval. Returns `{vendor, approval}` (`201`). |
| `GET` | `/api/grc/vendors/{id}` | `read` | — | Returns `{vendor, assessments}`. |
| `PUT` | `/api/grc/vendors/{id}` | `write` | Vendor inventory fields | Update inventory, recompute inherent score/rating (existing validation stays intact). Cannot bypass approval/offboarding status (`422`), including attempts to set a different status than stored. Mismatched project `403`. |
| `GET` | `/api/grc/vendors/{id}/assessments` | `read` | `?limit=&offset=` | List assessments for vendor. |
| `POST` | `/api/grc/vendors/{id}/assessments` | `write` | `{"project_id":"...","questionnaire":[{"question":"...","answer":"yes|partial|no|not_applicable|"}],"responses":{"q1":"yes"},"evidence_ids":["..."],"notes":"...","next_review_at":"..."}` | Record assessment; requires questionnaire or responses; evidence IDs must reference stored evidence. Stores `pending_review` with deterministic score/rating. Returns `201`. |
| `POST` | `/api/grc/vendor-assessments/{id}/validate` | `write` | `{"decision":"validate|reject","notes":"..."}` | Human validation of a pending assessment; validated updates vendor applied score/rating and next review. Non-pending returns `409`. |
| `POST` | `/api/grc/vendors/{id}/offboard` | `write` | `{"offboarding_record":"..."}` | Terminal offboarding with required record; already offboarded returns `409`. |

## 9. Approvals

| Method | Path | Auth | Body / Query | Description |
| --- | --- | --- | --- | --- |
| `GET` | `/api/grc/approvals` | `read` | `?project_id=&status=pending|approved|rejected&limit=&offset=` | List GRC approvals. |
| `POST` | `/api/grc/approvals` | `write` | `{"project_id":"...","resource_type":"risk|policy|policy_exception|vendor","resource_id":"...","action":"risk_acceptance|policy_publication|policy_exception|vendor_onboarding","rationale":"..."}` | Request approval. Action/resource pair validated; policy publication requires policy in `approval` state; duplicate pending approval returns `409`; mismatched project `403`. Returns `201`. |
| `GET` | `/api/grc/approvals/{id}` | `read` | — | Get approval. |
| `POST` | `/api/grc/approvals/{id}/decide` | `admin` | `{"decision":"approve|reject","note":"..."}` | Decide pending approval. Applies action side effects (risk acceptance, policy publication approval fields, exception status, vendor onboarding approved/rejected) and writes audit. Non-pending returns `409`; approving onboarding for an already offboarded vendor returns `409`. Note: no four-eyes requester/approver split is enforced; single-admin deployments remain supported. |

## 10. Continuous compliance runs

| Method | Path | Auth | Body / Query | Description |
| --- | --- | --- | --- | --- |
| `GET` | `/api/grc/runs` | `read` | `?project_id=&limit=&offset=` | List stored runs (newest first per store ordering). |
| `POST` | `/api/grc/runs` | `write` | `{"project_id":"...","notes":"..."}` (optional body) | Run deterministic evaluation, persist run/summary/gaps, and update downgraded control assessment statuses. Returns run (`201`). |

Scheduled runs are created in the background for all stored projects; see
`docs/GRC.md` for `ARES_GRC_SCHEDULE_INTERVAL`.

## 11. Reports

| Method | Path | Auth | Query | Description |
| --- | --- | --- | --- | --- |
| `GET` | `/api/grc/reports` | `read` | — | Report catalog: `{formats:["json","md","markdown","csv"], reports:[{type,title}], notes}` |
| `GET` | `/api/grc/reports/{type}` | `read` | `?project_id=&format=json|md|markdown|csv` | Generate report for the requested type; default format JSON. `project_id` must exist. Unknown type returns `404`. |

Supported types: `enterprise_risk`, `treatment`, `compliance_gap`,
`control_assessment`, `policy_review`, `vendor_risk`,
`executive_security_summary`, `audit_evidence`. Every report includes scope,
framework versions, assessment date, evidence references, unknowns, gaps, and
limitations; automated checks never claim certification or legal compliance.
CSV exports neutralize cells beginning with spreadsheet-formula characters
(`=`, `+`, `-`, `@`, leading tab/CR) with a leading single quote so they are
treated as text by spreadsheet software.

## 12. Assistant integration (existing endpoint)

The unified assistant (`POST /api/assistant/message`) recognizes GRC questions
using stored data and existing roles, without creating/mutating GRC records or
adding agents. Responses separate verified stored data, AI recommendations,
unknown/missing data, limitations, and next steps.
