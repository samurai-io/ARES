# ARES X Automation API Bridge (`automation/API.md`)

> Real REST and SSE endpoints verified directly from `server/server.go`, `server/beginner.go`, and `server/soc.go`. Use these contracts when connecting **n8n** (see `/home/samurai/Downloads/ares-n8n`), scripts, or external SIEM forwarders.

## Authentication & Safety Rules
- **Auth header:** `Authorization: Bearer <JWT>` (obtained via `POST /api/auth/login`; or HttpOnly session cookie for browser clients).
- **Roles:**
  - `read`: `viewer`, `analyst`, `admin`
  - `write`: `analyst`, `admin`
  - `admin`: `admin`
- **Non-negotiable invariants:**
  - Keep `ARES_SANDBOX=required` and `EGRESS_MODE=enforced`.
  - Use a dedicated least-privilege `analyst` token for n8n log ingestion and task creation (store it in n8n Credentials, never in workflow JSON).
  - Detection alerts are evaluated deterministically by `siem.EvaluateCorrelation` — never decided by an AI model.
  - Containment proposals **never auto-execute**; they create a `pending` record in `/api/approvals` requiring explicit human review.
  - Live packet capture is disabled by default (`ARES_NETCAP_ENABLED=1` + `ARES_NETCAP_INTERFACES` allowlist + `admin` role + `confirm_authorized: true`).
  - Set timeouts and retry **reads only**; never blindly retry `POST /api/tasks` or `POST /api/siem/ingest`.

---

## SOC & Alert Triage Endpoints

| Method | Path | Auth | Body / Query | Purpose |
| --- | --- | --- | --- | --- |
| `GET` | `/api/soc/summary` | `read` | — | Real-time counts (`total_events`, `open_alerts`, `critical_alerts`, `active_incidents`, `enabled_rules`, `events_by_severity`, `alerts_by_status`, `mitre_counts`). |
| `GET` | `/api/soc/alerts` | `read` | `?status=&severity=&limit=200` | List SOC alerts. |
| `POST` | `/api/soc/alerts/{id}/update` | `write` | `{"status":"investigating","assignee":"","notes":""}` | Update status (`new\|investigating\|contained\|resolved\|false_positive`), assignee, or redacted notes. |
| `POST` | `/api/soc/alerts/{id}/escalate` | `write` | `{}` | Create a SOC Incident linked to the alert. |
| `POST` | `/api/soc/alerts/{id}/propose-containment` | `write` | `{"action":"","reason":""}` | Queue a **pending approval** item in `/api/approvals` (never auto-executes). |
| `GET` | `/api/soc/incidents` | `read` | — | List SOC incidents. |
| `POST` | `/api/soc/incidents` | `write` | `{"title":"...","severity":"high","summary":"..."}` | Open a new incident manually. |
| `POST` | `/api/soc/incidents/{id}/update` | `write` | `{"status":"contained","note":"...","owner":""}` | Update incident status/owner and append a timeline entry. |
| `POST` | `/api/soc/webhooks/test` | `admin` | `{"url":"https://..."}` | Send an HMAC-SHA256-signed test event via ARES egress governor (uses `ARES_SOC_WEBHOOK_URL` / `ARES_SOC_WEBHOOK_SECRET`). |

## SIEM & Detection Rule Endpoints

| Method | Path | Auth | Body / Query | Purpose |
| --- | --- | --- | --- | --- |
| `GET` | `/api/siem/events` | `read` | `?q=&category=&severity=&source=&limit=200` | Query normalized, redacted SIEM events. |
| `POST` | `/api/siem/ingest` | `write` | `{"format":"syslog\|eve\|cef\|json\|jsonl","source":"...","payload":"..."}` *(or raw body with `?format=&source=`)* | Ingest up to 2 MiB / 2,000 events, redact secrets, run deterministic correlation rules, emit SSE `soc_alert` events. |
| `POST` | `/api/siem/sync-audit` | `write` | `{}` | Mirror recent ARES `audit_log` entries into SIEM events and correlate denials/blocks. |
| `GET` | `/api/siem/rules` | `read` | — | List 8 built-in + custom Sigma-style rules. |
| `POST` | `/api/siem/rules` | `admin` | `DetectionRule` JSON | Create or update a rule (regex validated before save). |
| `POST` | `/api/siem/rules/import-sigma` | `admin` | `{"yaml":"title: ..."}` | Import a Sigma YAML rule safely into deterministic detection rules. |
| `DELETE` | `/api/siem/rules/{id}` | `admin` | — | Delete a custom rule. |
| `POST` | `/api/siem/rules/test` | `write` | `{"rule":{...},"lines":["normal...","malicious..."]}` | Safely test a rule against synthetic lines without emitting live alerts. |

## Packet Analyzer Endpoints (Wireshark-style)

| Method | Path | Auth | Body / Query | Purpose |
| --- | --- | --- | --- | --- |
| `GET` | `/api/packets/status` | `read` | — | Check if live capture is enabled (`enabled`, `tool`, `allowed_interfaces`, `reason`). |
| `GET` | `/api/packets/interfaces` | `write` | — | List host interfaces and whether `ARES_NETCAP_INTERFACES` allows capture. |
| `GET` | `/api/packets/captures` | `read` | — | List saved captures. |
| `POST` | `/api/packets/captures/sample` | `write` | `{}` | Generate & dissect benign lab PCAP (ARP/DNS/HTTP redacted/TLS SNI/ICMP/SYN burst) and feed SIEM. |
| `POST` | `/api/packets/captures/upload` | `write` | `{"name":"...","data_b64":"...","feed_siem":true}` *(or raw `.pcap`/`.pcapng` up to 16 MiB)* | Parse PCAP/PCAPNG in pure Go, redact HTTP auth/cookies, optionally correlate in SIEM. |
| `POST` | `/api/packets/captures/live` | `admin` | `{"interface":"lo","filter":"","duration_sec":15,"max_packets":500,"confirm_authorized":true}` | Start bounded live capture via `dumpcap`/`tshark` (fixed argv, requires `ARES_NETCAP_ENABLED=1` + allowlist + explicit confirmation). |
| `POST` | `/api/packets/captures/{id}/stop` | `write` | `{}` | Stop an active live capture. |
| `POST` | `/api/packets/captures/{id}/analyze-siem` | `write` | `{}` | Feed capture packets into SIEM & evaluate detection rules. |
| `GET` | `/api/packets/captures/{id}` | `read` | `?filter=<display filter>&limit=500&offset=0` | Dissected packets matching Wireshark display filter + protocol/talker/conversation stats. |
| `GET` | `/api/packets/captures/{id}/stream` | `read` | `?key=<stream_key>` | Redacted Follow TCP/UDP Stream reassembly. |
| `GET` | `/api/packets/captures/{id}/export` | `read` | — | Export capture as redacted `.pcap` bytes for desktop Wireshark. |
| `DELETE` | `/api/packets/captures/{id}` | `admin` | — | Delete a capture (and stop it if running). |

## Deep Learning / ML Endpoints (Supplemental)

| Method | Path | Auth | Body / Query | Purpose |
| --- | --- | --- | --- | --- |
| `GET` | `/api/ml/models` | `read` | — | Return architecture, parameters, dataset provenance, train/val metrics, and loss curve for all 3 pure-Go neural networks (`netflow-autoencoder-v1`, `packet-mlp-v1`, `log-mlp-v1`). |
| `POST` | `/api/ml/retrain` | `admin` | `{"capture_id":"","feedback_logs":[{"message":"...","label":"benign"}]}` | Retrain all 3 neural networks live on CPU (with optional benign capture flows & SOC feedback labels) and snapshot previous weights. |
| `POST` | `/api/ml/rollback` | `admin` | `{}` | Restore previous persisted neural-network snapshot (`ares_ml_models.prev.json`). |
| `POST` | `/api/ml/score/capture/{id}` | `read` | `{}` | Run Autoencoder + Flow Attack MLP on every IP→IP flow in a capture. |
| `POST` | `/api/ml/score/logs` | `write` | `{"lines":["..."]}` *(empty = recent SIEM events)* | Run Log Threat MLP scoring (`benign`, `brute_force`, `injection`, `shell_exec`, `dns_exfil`). |
| `GET` | `/api/ml/ollama-presets` | `read` | — | List pre-installed local Ollama model presets (`qwen3.5:4b`, `qwen3:0.6b`, `ares-cyber-*`). |

## Security & Compliance (GRC) Endpoints

> All `/api/grc/*` routes require auth; reads use `read` (viewer/analyst/admin), mutations use `write` (analyst/admin), and framework import plus approval decisions use `admin`. Lists return `{items,total,limit,offset}` with optional `project_id` filtering (unknown project → 422); cross-project updates/links → 403. Full contracts: [`docs/GRC_API.md`](../docs/GRC_API.md).

| Method | Path | Auth | Body / Query | Purpose |
| --- | --- | --- | --- | --- |
| `GET` | `/api/grc/overview` | `read` | `?project_id=` | Current summary, deterministic gaps, inherent/residual heatmaps, recent runs, pending approvals. |
| `GET` | `/api/grc/frameworks` | `read` | `?q=&limit=&offset=` | List versioned framework catalog. |
| `GET` | `/api/grc/frameworks/{id}` | `read` | — | Framework plus controls. |
| `POST` | `/api/grc/frameworks/import` | `admin` | `{"framework":{...},"controls":[...],"license_acknowledged":true}` | Import operator-authorized controls (max 2000, unique IDs). |
| `GET` | `/api/grc/controls` | `read` | `?framework_id=&q=&category=&limit=&offset=` | List controls. |
| `GET` | `/api/grc/controls/{id}` | `read` | `?project_id=` | Control + assessments + evidence mappings. |
| `GET` | `/api/grc/assessments` | `read` | `?project_id=&control_id=&status=&limit=&offset=` | List control assessments. |
| `POST` | `/api/grc/assessments` | `write` | `{"project_id":"","control_id":"","status":"effective","owner":"","evidence_ids":[],"proposed_by":"human\|ai","proposal_rationale":""}` | Record assessment; human effective/partial/ineffective requires evidence; AI proposals stay pending/not_assessed. |
| `POST` | `/api/grc/assessments/{id}/validate` | `write` | `{"decision":"validate\|reject","status":"...","notes":""}` | Human validation of pending AI proposal (still requires evidence for effective statuses). |
| `GET` | `/api/grc/evidence` | `read` | `?project_id=&control_id=&assessment_id=&limit=&offset=` | List evidence mappings with expiry-derived status. |
| `POST` | `/api/grc/evidence` | `write` | `{"project_id":"","control_id":"","evidence_id":"","evidence_digest":"","evidence_kind":"","expires_at":"..."}` | Map stored evidence/digest to control; expiry must be future. |
| `POST` | `/api/grc/evidence/{id}/verify` | `write` | `{"status":"valid\|expired\|unverified","expires_at":"...","notes":""}` | Verify/update mapping; valid with past expiry rejected (422). |
| `GET` | `/api/grc/risks` | `read` | `?project_id=&status=&band=&q=&limit=&offset=` | List risk register. |
| `POST` | `/api/grc/risks` | `write` | `{"project_id":"","title":"","description":"","owner":"","likelihood":3,"business_impact":4,"appetite_threshold":6,"tolerance_threshold":12,"asset_ids":[],"finding_ids":[]}` | Create risk; deterministic 1–25 scoring; validated links. |
| `GET`/`PUT`/`DELETE` | `/api/grc/risks/{id}` | `read` / `write` / `write` | Risk fields | Get/update/delete risk (history retained on update). |
| `POST` | `/api/grc/risks/{id}/recommend` | `write` | `{"likelihood":4,"business_impact":4,"rationale":"..."}` | Proposal-only score recommendation (`applied:false`). |
| `POST` | `/api/grc/risks/{id}/accept` | `write` | `{"justification":"..."}` | Request admin risk-acceptance approval. |
| `GET`/`POST` | `/api/grc/policies` | `read` / `write` | `{"project_id":"","title":"","category":"access_control","owner":"","content":""}` | List/create draft policies (v1). |
| `GET`/`PUT` | `/api/grc/policies/{id}` | `read` / `write` | Policy fields + optional `content`/`change_summary` | Detail (policy+versions+exceptions) / update metadata or append version. |
| `GET`/`POST` | `/api/grc/policies/{id}/versions` | `read` / `write` | `{"title":"","content":"","change_summary":""}` | List/add policy versions. |
| `POST` | `/api/grc/policies/{id}/transition` | `write` | `{"to":"review\|approval\|published\|periodic_review\|archived","approval_id":"","note":""}` | Strict lifecycle; publication requires approved publication approval. |
| `GET`/`POST` | `/api/grc/policies/{id}/exceptions` | `read` / `write` | `{"reason":"","scope":"","compensating_controls":"","expires_at":"future"}` | List/request time-boxed exception (creates approval). |
| `GET` | `/api/grc/exceptions` | `read` | `?project_id=&limit=&offset=` | All policy exceptions in scope. |
| `GET`/`POST` | `/api/grc/treatments` | `read` / `write` | `{"risk_id":"","strategy":"mitigate\|accept\|transfer\|avoid","description":"","owner":"","due_date":"","verification_requirements":[]}` | List/create treatment plans. |
| `GET`/`PUT` | `/api/grc/treatments/{id}` | `read` / `write` | Treatment fields | Get/update treatment; cannot directly set verified/closed. |
| `POST` | `/api/grc/treatments/{id}/verify` | `write` | `{"verification_evidence_ids":[],"verification_notes":"","close":true,"residual_likelihood":2,"residual_impact":3}` | Evidence-backed human verification + optional closure; updates linked risk. |
| `POST` | `/api/grc/treatments/{id}/task` | `write` | `{}` | Reuse/start ARES remediation task for a verified, permission-active project. |
| `GET`/`POST` | `/api/grc/vendors` | `read` / `write` | `{"project_id":"","name":"","business_criticality":"high","data_access_classification":"pii","owner":""}` | List/create vendor; creation auto-creates pending `vendor_onboarding` approval. |
| `GET`/`PUT` | `/api/grc/vendors/{id}` | `read` / `write` | Vendor fields | Vendor detail (vendor+assessments) / update inventory (recomputes inherent score). |
| `GET`/`POST` | `/api/grc/vendors/{id}/assessments` | `read` / `write` | `{"questionnaire":[{"question":"","answer":"yes"}],"responses":{},"evidence_ids":[],"notes":""}` | List/record pending-review vendor assessment (deterministic score). |
| `POST` | `/api/grc/vendor-assessments/{id}/validate` | `write` | `{"decision":"validate\|reject","notes":""}` | Human validate/reject; validated assessment applies rating. |
| `POST` | `/api/grc/vendors/{id}/offboard` | `write` | `{"offboarding_record":"..."}` | Terminal offboarding with required record. |
| `GET`/`POST` | `/api/grc/approvals` | `read` / `write` | `{"project_id":"","resource_type":"risk\|policy\|policy_exception\|vendor","resource_id":"","action":"risk_acceptance\|policy_publication\|policy_exception\|vendor_onboarding","rationale":""}` | List/request GRC approvals. |
| `GET` | `/api/grc/approvals/{id}` | `read` | — | Get approval record. |
| `POST` | `/api/grc/approvals/{id}/decide` | `admin` | `{"decision":"approve\|reject","note":""}` | Decide pending approval and apply side effects (audited). |
| `GET`/`POST` | `/api/grc/runs` | `read` / `write` | `{"project_id":"","notes":""}` | List/run deterministic continuous compliance evaluation (persists gaps/downgrades). |
| `GET` | `/api/grc/reports` | `read` | — | Report catalog/formats. |
| `GET` | `/api/grc/reports/{type}` | `read` | `?project_id=&format=json\|md\|markdown\|csv` | Export report: `enterprise_risk`, `treatment`, `compliance_gap`, `control_assessment`, `policy_review`, `vendor_risk`, `executive_security_summary`, `audit_evidence`. |

## Core ARES Endpoints Used by Orchestration Workflows
- **Auth:** `GET /api/auth/status`, `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`
- **Scope & Projects:** `GET /api/projects`, `POST /api/projects`, `POST /api/projects/{id}/verify`, `POST /api/scope/validate`, `GET /api/targets/rules`, `GET /api/approvals`, `POST /api/approvals/{id}/decide`
- **Tasks & Emergency Stop:** `GET /api/tasks`, `POST /api/tasks` (requires verified `project_id`), `GET /api/tasks/{id}/graph`, `GET /api/tasks/{id}/transcript`, `POST /api/tasks/{id}/pause|resume|cancel`, `POST /api/stop` (cancels active tasks **and** active live packet captures!)
- **Live Events (SSE):** `GET /api/events` (event name `activity`; kinds include `soc_alert`, `packet_captured`, `capture_finished`, `task_*`, `assistant_reply`).
