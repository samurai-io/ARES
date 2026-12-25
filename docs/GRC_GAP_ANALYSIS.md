# GRC Gap Analysis (Phase 0)

> Scope: repository inspection performed before adding the GRC package on branch
> `feature/grc-platform`. The goal was to reuse ARES X's existing authorization,
> evidence, task, approval, scheduler, audit, report, and assistant primitives
> instead of rebuilding them. This document records what existed, what was
> partial, what was missing, and how the implemented GRC module closes each gap.

## 1. Baseline capability classification

| Capability | Baseline status | Existing pieces inspected | Gap closed by this work |
| --- | --- | --- | --- |
| **Enterprise Risk Register** | **Missing** (only supporting primitives existed) | Assets (`server/server.go:handleListAssets`, `handleUpsertAsset`, `handleAssetGraph`, `server/import.go:handleImportAssets`), findings (`handleCreateFinding`, `handleVerifyFinding`), evidence (`handleListEvidence`, `handleAddEvidence`), tables `assets`, `asset_edges`, `findings`, `verifications`, `evidence_artifacts`, `projects`; endpoints `/api/assets*`, `/api/findings*`, `/api/evidence` | Added first-class risk records with unique IDs, asset/finding links, 1–5 likelihood and business impact, inherent/residual scoring, owner, existing controls, treatment plan, review deadline, appetite/tolerance, immutable history, acceptance approvals, and 5×5 heatmaps (`grc_risks`; `/api/grc/risks*`, `/api/grc/overview`) |
| **Compliance Framework Mapping** | **Missing** | No framework/control tables or endpoints existed. Evidence, findings, assets, and task reports existed as source data (`evidence_artifacts`, `findings`, `report/report.go:BuildBundle`) but had no control/framework linkage | Added versioned framework library (concise licensed-aware starter catalog plus operator import), controls, control assessments, evidence mappings, AI-proposal validation queue, and deterministic status/gap evaluation (`grc_frameworks`, `grc_controls`, `grc_control_assessments`, `grc_evidence_mappings`; `/api/grc/frameworks*`, `/api/grc/controls*`, `/api/grc/assessments*`, `/api/grc/evidence*`) |
| **Organizational Policy Lifecycle** | **Missing** | No policy tables/endpoints. Existing `settings` table (`server/server.go:handleGetSettings`, `handleSetSetting`) and `SCOPE.md` validation (`handleValidateScope`) were not a policy lifecycle. Generic approval queue existed only for task/tool approvals (`db.Approval`, `/api/approvals*`) | Added versioned policy records with lifecycle `draft → review → approval → published → periodic_review → archived`, version history, owners, effective dates, review deadlines, publication approval gate, and justified/time-boxed exceptions with compensating controls (`grc_policies`, `grc_policy_versions`, `grc_policy_exceptions`; `/api/grc/policies*`, `/api/grc/exceptions`) |
| **Risk Treatment Workflows** | **Partial** | Existing task engine (`agent/engine.go` `Engine.StartTask`, task workflows/presets), task API (`/api/tasks*`), generic approval queue (`server/server.go:handleListApprovals`, `handleCreateApproval`, `handleDecideApproval`), scheduler (`runScheduleLoop`, `runDueSchedules`), audit log (`audit_log`, `/api/audit`), and task reports existed. There were no risk treatment records, remediation milestones, expected residual risk, or evidence-verified closure controls | Added treatments for `mitigate`, `accept`, `transfer`, `avoid` with owners, due dates, milestones, expected residual score, verification requirements, linked findings/controls, history, overdue gaps, and explicit human evidence-backed verification before closure. Remediation tasks reuse the existing task engine only for verified projects with active permission (`grc_treatments`; `/api/grc/treatments*`) |
| **Vendor Risk Management** | **Missing** (supply-chain release evidence only) | No vendor inventory, questionnaire, assessment, or onboarding approval data existed. Release SBOM/provenance and supply-chain controls lived in `scripts/release.sh`, `scripts/verify_release.py`, and `SECURITY.md` / `THREAT_MODEL.md`; assets could hold arbitrary values but had no vendor semantics | Added vendor inventory with criticality, data-access classification, contract/certification references, stored assessment evidence, supply-chain notes, review schedule, deterministic inherent and assessment-adjusted risk scores, mandatory admin onboarding approval, reassessment validation, and terminal offboarding records (`grc_vendors`, `grc_vendor_assessments`; `/api/grc/vendors*`, `/api/grc/vendor-assessments/{id}/validate`) |
| **Continuous Compliance Assessment** | **Partial** | Existing periodic task scheduler (`server/server.go:runScheduleLoop`, `runDueSchedules`), SIEM/detection correlation (`siem`, `server/soc.go`), audit logs (`audit_log`), asset/finding/evidence records, and task report exports existed. There was no control-evidence expiry, gap engine, drift check, or scheduled compliance snapshot | Added deterministic evaluator that consumes stored controls, assessments, evidence mappings, risks, treatments, policies, exceptions, vendors, and verified findings. Scheduled and manual runs persist snapshots/gaps, downgrade expired evidence, never promote unknown evidence to effective, and broadcast gap activity events (`grc_assessment_runs`; `/api/grc/runs`, scheduled loop `runGRCScheduleLoop`) |

## 2. Reuse map

| Existing ARES X function | Reused by GRC for |
| --- | --- |
| JWT/cookie auth, role wrappers (`read`, `write`, `admin`) in `server/server.go` | Every `/api/grc/*` route; approval decisions and framework imports are admin-only |
| `db.Store` + `db.MemoryStore` + `db.PostgresStore` | `grc.Store` interface embedded in `db.Store`; memory and PostgreSQL implementations in `db/grc_memory.go` and `db/grc_postgres.go` |
| `audit_log` (`db.Store.AddAudit`, `/api/audit`) | `server/grc.go:grcAudit` records create/update/approval/import/run/report events with the authenticated actor |
| Evidence store (`evidence_artifacts`, `/api/evidence`) | Evidence mappings reference stored evidence IDs/digests/kinds/sources; unknown IDs are rejected; cross-project evidence is rejected where project-scoped |
| Findings (`findings`, `/api/findings`) | Risk links validate stored findings; deterministic control drift detects linked verified high/critical findings |
| Task engine (`agent/engine.go`) | Treatment remediation task creation uses `Engine.StartTask` with safe verified-project workflows; no new agent permissions are granted |
| Scheduler (`runScheduleLoop`) | A separate GRC scheduler loop (`runGRCScheduleLoop`, `ARES_GRC_SCHEDULE_INTERVAL`) creates scheduled compliance runs |
| Reports (`report/`) | `report/grc.go` adds eight GRC report types with Markdown/JSON/CSV renderers |
| Assistant roles (`agent/registry.go`, `agent/chat.go`) | `grc/assistant.go` + `agent/grc_assistant.go` route GRC questions to existing roles (Security Auditor, Data Analyst, Researcher, Report Writer, Blue Team, Independent Verification Assistant, Orchestrator) with no new agent or chatbot |
| SSE hub (`sse.go`) | Scheduled runs with gaps broadcast a `grc_gaps` activity event |
| Project ownership verification (`db.Project.IsVerified`) | Treatment remediation task creation requires a verified project with active permission |

## 3. Existing data and API inventory checked

- **Tables in `db/schema.sql`:** `projects`, `tasks`, `goals`, `intents`, `facts`, `assets`, `asset_edges`, `observations`, `findings`, `verifications`, `evidence_artifacts`, `traffic_receipts`, `approvals`, `schedules`, `agent_triggers`, `audit_log`, `activity_events`, `settings`, `lessons`, `siem_events`, `detection_rules`, `soc_alerts`, `soc_incidents`, `packet_captures`.
- **Existing endpoints inspected:** `/api/projects*`, `/api/tasks*`, `/api/assets*`, `/api/findings*`, `/api/evidence`, `/api/approvals*`, `/api/reports/{taskId}`, `/api/audit`, `/api/activity`, `/api/schedules`, `/api/triggers`, `/api/soc/*`, `/api/siem/*`, `/api/assistant/*`.
- **Existing package layout:** `agent`, `server`, `db`, `report`, `web`, `siem`, `traffic`, `intercept`, `egress`, `sandbox`, `llmpool`, `netcap`, `ml`, plus standalone `defense/` (left untouched).

## 4. What was intentionally not changed

- The exact 20 internal agents, workflow catalog, control gates, sandbox/egress/sandbox policy, Beginner Mode, untrusted-content fencing, evidence integrity, emergency stop, and existing approval system remain intact.
- Existing task-tool approvals remain under `/api/approvals`; GRC approvals are isolated under `/api/grc/approvals` with distinct domain types to avoid collisions.
- No existing tables were dropped or renamed. GRC additions are additive tables/indexes in `db/schema.sql`, and the memory store mirrors them.
- No copyrighted framework standard text was bundled: built-in catalog entries are original concise summaries with publisher/license/source metadata; operator imports require `license_acknowledged: true`.
