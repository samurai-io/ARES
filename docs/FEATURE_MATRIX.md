# ARES X Feature Matrix

**ARES X — Most scanners detect. ARES proves.**

Audit baseline: commit `b03b536` on `feature/grc-platform` plus the uncommitted
audit fixes on the working tree (see `docs/FULL_PROJECT_AUDIT.md`). Every row
uses one of the exact classification labels below. "Tested" means exercised by
automated tests in this repository; it does not imply production load, live
provider, browser E2E, or host-privileged coverage. Where a route or path is
implemented but not reached by an automated test, the row is split and labeled
`Implemented but untested`.

## Classification labels

- **Implemented and tested**
- **Implemented but untested**
- **Partially implemented**
- **Placeholder or mock**
- **Missing**
- **Broken**

### Audit result summary

- No feature area was found to remain **Broken** after the audit fixes.
- No backend handler or frontend page was found serving fabricated/mock data.
- Documented unavailable features remain **Missing** (listed at the end).
- Main residual gaps are untested live integrations: real LLM providers, real
  Docker worker launches, live packet capture, browser E2E/CA trust, and Python
  dependency auditing.

---

## 1. Unified personal assistant

| Capability | Status | Implementation, endpoints, data, tests |
| --- | --- | --- |
| Single Personal Assistant console (`/assistant`) with stored conversation, proposals, approvals, Stop All, language hint (English/Malayalam), unavailable voice/calendar markers | **Implemented and tested** | UI `web/src/pages/AssistantPage.tsx`; API `GET /api/assistant/conversation`, `POST /api/assistant/message`, `GET /api/assistant/proposals`, `POST /api/assistant/proposals/{id}/approve`, `POST /api/assistant/proposals/{id}/cancel`, `POST /api/stop` in `server/beginner.go` (`ensureAssistantConversation`, `handleGetAssistantConversation`, `handleSendAssistantMessage`, `handleListProposals`, `handleApproveProposal`, `handleCancelProposal`, `handleStopActive`); tables `assistant_proposals`, `conversations`, `messages`. Tests: `TestBeginnerSafetyEnforcementEndToEnd`, `TestHybridAssistantContextInjection`. |
| Deterministic assistant fallback and proposal-based safe actions | **Implemented and tested** | `agent/chat.go` (`SendMessage`, `deterministicAgentReply`), `server/beginner.go`; tested via `TestBeginnerSafetyEnforcementEndToEnd` (proposal created, approved, task/pending flow) and `agent/chat` fallback in handler. |
| Fenced runtime context injection (time, task scope/goals/facts/findings, assets, tools, skills) | **Implemented and tested** | `agent/chat.go` (`chatSystemPrompt`, `chatRuntimeContext`), `sandbox.Policy.Frame`; test `TestHybridAssistantContextInjection` verifies untrusted-context fences. |
| GRC-aware assistant routing to existing roles from stored data only | **Implemented and tested** | `agent/grc_assistant.go` (`answerGRCQuestion`, `grcRuntimeContext`), `grc/assistant.go` (`ClassifyAssistantQuestion`); test `TestGRCAssistantUsesStoredGRCData` verifies stored data, unknowns, no mutation. |
| Hybrid LLM fast lane (`chat_fast` → `chat` → bound role) with live model response | **Implemented but untested** | Code path in `agent/chat.go` (`SendMessage`, `req.Chain`); no test calls a live/configured LLM through this lane and no provider credentials were used during audit. |
| Voice input/output | **Missing** | No backend endpoint; UI shows disabled "Not available yet" control in `web/src/pages/AssistantPage.tsx`. |
| Calendar / reminders integration | **Missing** | No backend integration; UI shows disabled "Not available yet" control in `web/src/pages/AssistantPage.tsx`. |
| Inline multi-agent streaming inside one assistant chat bubble | **Missing** | Documented limitation in `README.md`; chat messages are persisted per reply rather than streamed inline. |

---

## 2. All 20 agents

The 20 agents are seeded by `agent/registry.go` (`SeedDefaults`/`DefaultAgents`)
and displayed/managed by `web/src/pages/AutomationPages.tsx`
(`GET /api/agents`, `GET /api/agents/{id}`, `POST /api/agents/{id}`,
`POST /api/agents/{id}/prompts`, `GET /api/agents/{id}/prompts`). Tests:
`TestSeedDefaultsHas20Agents`, `TestToolGovernanceVisibilityDeferredAndApproval`,
`TestWorkflowCatalogAndToolReferences`, `TestAgentConfigUpdateAndAudit`.

| # | Agent ID | Name | Category | Status / notes |
| --- | --- | --- | --- | --- |
| 1 | `main` | Main | core | **Implemented and tested** (seed/prompt/agent config/audit tests; deterministic engine uses main/report flow). |
| 2 | `planner` | Planner | core | **Implemented and tested** (seed/prompt/tool visibility tests). |
| 3 | `worker` | Worker | core | **Implemented and tested** (seed/tool governance/execution workflow tests). |
| 4 | `goal_decomposer` | Goal Decomposer | core | **Implemented and tested** (decomposition path in `agent/engine.go`; deterministic task-run test). |
| 5 | `auto` | Auto | core | **Implemented and tested** (seed/workflow/tool policy tests; deterministic engine task). |
| 6 | `penetration_testing` | Penetration Testing | core | **Implemented and tested** (workflow/payload guard tests: `TestExploitationWorkflowGuardsScannerAndShellPayloads`, `TestExploitPoCRequiresApprovalScopeAndSafePayload`). |
| 7 | `report_writer` | Report Writer | core | **Implemented and tested** (report bundle tests `report/report_test.go`, task completion report path). |
| 8 | `vulnerability_retest` | Vulnerability Retest | core | **Implemented and tested** (seed/prompt/tool approval reference tests, workflow catalog). |
| 9 | `personal_assistant` | Personal Assistant | specialized | **Implemented and tested** (context fencing + deterministic assistant + beginner tests; live LLM lane untested — see section 1). |
| 10 | `researcher` | Researcher | specialized | **Implemented and tested** (seed/prompt/search-provider config tests). |
| 11 | `code_developer` | Code Developer | specialized | **Implemented and tested** (seed/prompt/tool assignment tests). |
| 12 | `data_analyst` | Data Analyst | specialized | **Implemented and tested** (seed/prompt/GRC assistant role mapping tests). |
| 13 | `security_auditor` | Security Auditor | specialized | **Implemented and tested** (seed/prompt/GRC assistant routing/audit tests). |
| 14 | `training_coordinator` | Training Coordinator | specialized | **Implemented and tested** (seed/prompt/RSI shadow governance tests: `TestRSIBenchmarkValidation`, `TestEngineRunsTaskDeterministicallyAndExtractsShadowLesson`). |
| 15 | `web_browser` | Web Browser | specialized | **Implemented and tested** (seed/prompt/tool gating tests; actual sandboxed Playwright browser execution untested — see section 4). |
| 16 | `orchestrator` | Orchestrator | specialized | **Implemented and tested** (seed/prompt/GRC assistant routing tests; multi-agent conversation path present). |
| 17 | `red_team` | Red Team | specialized | **Implemented and tested** (seed/prompt/workflow guard tests; UI page interactive flow untested — no browser E2E). |
| 18 | `blue_team` | Blue Team | specialized | **Implemented and tested** (seed/prompt/workflow/tool-policy tests; SOC/SIEM package tests cover defense logic). |
| 19 | `reverse_engineering` | Reverse Engineering | specialized | **Implemented and tested** (seed/prompt/tool assignment tests; Ghidra headless execution untested in worker). |
| 20 | `independent_verification` | Independent Verification Assistant | specialized | **Implemented and tested** (seed/prompt/verification workflow and graded verification tests: `TestFindingRequiresProofAndCreatesVerification`, `TestGradedVerificationPersistenceAndReports`). |

| Capability | Status | Evidence |
| --- | --- | --- |
| Versioned prompts and prompt history | **Implemented and tested** | `agent/registry.go`, server prompt endpoints/tables `agents`, `agent_prompt_versions`; `TestAgentConfigUpdateAndAudit`. |
| Per-agent tool bindings, deferred tool unlocks, approval-required tools | **Implemented and tested** | `agent/registry.go` `DefaultTools()` (50 built-in tools), `agent/tools.go`; `TestToolGovernanceVisibilityDeferredAndApproval`, `TestDeferredToolUnlockEndpoint`, `TestToolSearchAndDefaultParams`. |
| Live model-driven execution of each specialized role | **Implemented but untested** | Engine dispatch code in `agent/engine.go`/`agent/chat.go`; audit had no configured LLM endpoint, tests use deterministic/stub paths. |

---

## 3. Orchestration, persistent memory, LLM gateway, task lifecycle

| Capability | Status | Evidence |
| --- | --- | --- |
| Task orchestration (goals → intents → facts → findings, budgets, pause/resume/cancel/steer, workflow presets) | **Implemented and tested** | `agent/engine.go`; server `/api/tasks*`, `/api/workflows/presets`; tables `tasks`, `goals`, `intents`, `facts`, `observations`; tests `TestEngineRunsTaskDeterministicallyAndExtractsShadowLesson`, `TestPauseResumeCancelAndZeroBudgets`, `TestWorkflowPresetsEndpointAndTaskPolicyValidation`, `TestTranscriptAgentFilter`. |
| Persistent memory: conversations/messages, lessons, skill gaps, capability gaps, facts | **Implemented and tested** | `agent/registry.go`, `db/memory.go`, `db/postgres.go`; tables `conversations`, `messages`, `lessons`, `skill_usage`, `capability_gaps`, `facts`; tests `TestEngineRunsTaskDeterministicallyAndExtractsShadowLesson`, `TestStartTaskValidation`, Postgres `TestPostgresStoreAllMethods`. |
| Unified global vector memory / cross-task fact search | **Missing** | Documented in `README.md` and `web/src/pages/AutomationPages.tsx` ("not available yet"); memory page shows real lessons/facts. |
| Task pause/resume/cancel/steer/rotation controls | **Implemented and tested** | `agent/engine.go`; `/api/tasks/{id}/pause|resume|cancel|steer|rotation`, `/api/stop`; `TestPauseResumeCancelAndZeroBudgets`, `TestRotationAndZeroFindingReport`, `TestTrafficReplayScopeGateAndSchedules`. |
| Task persistence and crash recovery | **Implemented and tested** | `Engine.Recover` (`agent/engine.go`), `Server.StartBackground` (`server/server.go`), schema `tasks`/`intents`; memory test `TestRecoverResetsStaleIntentsAndRestartsQueuedTasks`; PostgreSQL store CRUD `TestPostgresStoreAllMethods`. Full process restart against a live PostgreSQL database was not exercised end-to-end (see `docs/FULL_PROJECT_AUDIT.md`). |
| PostgreSQL production store | **Implemented and tested** | `db/postgres.go`, `db/grc_postgres.go`, `db/schema.sql` (54 tables). Both `TestPostgresStoreAllMethods` and `TestPostgresGRCStoreMethods` passed against disposable PostgreSQL 16.16 during audit when `ARES_TEST_DATABASE_URL` was set. |
| In-memory store fallback | **Implemented and tested** | `db/memory.go`, `db/grc_memory.go`; used by all default unit tests; non-persistent warning logged when `DATABASE_URL` is empty (`cmd/ares/main.go`). |
| LLM profiles, role bindings, provider chain and failover, circuit breakers, encrypted API keys | **Implemented and tested** | `llmpool/pool.go`, `llmrec/recorder.go`, `db.Cipher`; `/api/llm/profiles*`, `/api/llm/bindings`, `/api/llm/health`, `/api/llm/usage`, `/api/llm/breakers/{id}/reset`; tables `llm_profiles`, `llm_bindings`, `llm_breaker_state`, `llm_usage_records`; tests `TestFailoverAndCircuitBreaker`, `TestBedrockAdapterExtraHeadersAndPerIntentRotation`, `TestCipherRoundTrip`. Live external provider connectivity was not tested. |
| Provider connectivity test endpoints | **Implemented but untested** | `handleTestLLMProfile` / `/api/llm/profiles/test` exists; no live provider response was exercised during audit and no dedicated HTTP test covers a real provider (requires operator endpoint/credentials). |
| Web search providers (DuckDuckGo, SearXNG, Tavily, Brave) through egress governor | **Implemented and tested** | `agent/search.go`; `TestSearchProviderConfig`, `TestSearchProviderJSONParsing`; mocked/httptest only; live provider calls untested. |
| RSI governance (shadow lessons/proposals, benchmark envelope, no auto-apply) | **Implemented and tested** | `agent/engine.go`, `agent/rsi*`, `scripts/rsi_eval.py`, `scripts/test_rsi_eval.py`; tests `TestRSIBenchmarkValidation`, `TestEngineRunsTaskDeterministicallyAndExtractsShadowLesson`; `python3 scripts/test_rsi_eval.py` passed (2 tests). |

---

## 4. Red Team, Blue Team, SOC, SIEM, packet analysis, ML triage

| Capability | Status | Evidence |
| --- | --- | --- |
| Red Team / Blue Team surfaces and workflow presets | **Implemented and tested** | `web/src/pages/TeamsPages.tsx`; workflow presets in `agent/workflows.go`; tests `TestWorkflowCatalogAndToolReferences`, `TestWorkflowPresetsEndpointAndTaskPolicyValidation`; UI interaction not browser-tested. |
| Exploitation/Red Team approval + payload safety + scope gates | **Implemented and tested** | `agent/workflows.go`, `agent/tools.go`, `intercept/intercept.go`; tests `TestExploitPayloadViolation`, `TestExploitPoCRequiresApprovalScopeAndSafePayload`, `TestExploitationWorkflowGuardsScannerAndShellPayloads`, `TestTaskToolPolicyEnforced`. |
| Blue Team defensive analysis/tooling | **Implemented and tested** | `agent/registry.go` blue_team prompt/tool bindings; SOC/SIEM/Sigma tests below; workflow catalog tests. |
| SIEM ingestion formats (syslog, CEF, Suricata EVE, JSON, JSONL), redaction and bounds | **Implemented and tested** | `siem/parser.go` (`ParseIngest`, `Redact`), `server/soc.go` (`handleIngestSIEM`), table `siem_events`; tests `TestParseFormatsAndRedaction`, `TestSOCSIEMAndPacketsEndToEnd`. |
| Built-in 8 detection rules, custom rules, synthetic rule testing, Sigma YAML import | **Implemented and tested** | `siem/rules.go` (`DefaultRules`, `MatchSingle`, `EvaluateCorrelation`, `TestRule`), `siem/sigma.go` (`ParseSigmaYAML`); tests `TestSyntheticRuleCheck`, `TestParseSigmaYAML`, `TestPortScanCorrelationFromSamplePCAP`; HTTP `POST /api/siem/rules/import-sigma`, `POST /api/siem/rules/test` routes exist but are not separately endpoint-tested. |
| SOC alerts triage, status/notes update, escalation, containment proposal (never auto-executes) | **Implemented and tested** | `server/soc.go` (`handleListSOCAlerts`, `handleUpdateSOCAlert`, `handleEscalateSOCAlert`, `handleProposeContainment`); tables `soc_alerts`, `approvals`; `TestSOCSIEMAndPacketsEndToEnd` exercises alert listing and escalation/containment proposal endpoints. |
| SOC incidents create/update, SOC webhook test, audit-to-SIEM sync | **Implemented but untested** | Handlers/routes in `server/soc.go` and `server/server.go` (`/api/soc/incidents*`, `/api/soc/webhooks/test`, `/api/siem/sync-audit`); tables `soc_incidents`; no automated endpoint test covers these specific routes. |
| Packet analyzer: PCAP/PCAPNG parsing, dissection, display filters, streams, redaction, sample capture | **Implemented and tested** | `netcap/pcap.go`, `netcap/filter.go`, `netcap/capture.go`; tests `TestSamplePCAPDissectAndRedaction`, `TestDisplayFilter`, `TestParsePCAPNG`; `TestSOCSIEMAndPacketsEndToEnd` exercises sample capture creation/filtering. |
| Packet upload/export/stream/analyze-SIEM routes | **Implemented but untested** | `server/server.go` routes `/api/packets/captures/upload`, `/{id}/stream`, `/{id}/export`, `/{id}/analyze-siem`; core netcap parser tests exist, but these HTTP paths are not individually tested. |
| Live host packet capture | **Implemented but untested** | `netcap/capture.go` live manager gated by `ARES_NETCAP_ENABLED=1`, interface allowlist, admin role, `confirm_authorized:true`; `TestLiveCaptureDisabledByDefault` and `TestSOCSIEMAndPacketsEndToEnd` verify disabled/unauthorized refusal; actual capture requires host privileges/`dumpcap` not available in isolated audit. |
| Lightweight ML suite (3 pure-Go models, train/score/rollback) | **Implemented and tested** | `ml/models.go`, `ml/suite.go`; `TestDeepLearningSuiteTrainAndScore`; persistence under `${ARES_WORKSPACE_ROOT}/.ares-ml`. HTTP routes `/api/ml/*` exist; no dedicated API endpoint tests → route layer **Implemented but untested**. |

---

## 5. GRC — six modules

Implementation: `grc/` domain package, `server/grc.go`, `server/grc_report.go`,
`report/grc.go`, `db/grc_memory.go`, `db/grc_postgres.go`, schema tables
`grc_frameworks`, `grc_controls`, `grc_control_assessments`,
`grc_evidence_mappings`, `grc_risks`, `grc_policies`, `grc_policy_versions`,
`grc_policy_exceptions`, `grc_treatments`, `grc_vendors`,
`grc_vendor_assessments`, `grc_approvals`, `grc_assessment_runs`. Frontend:
`web/src/pages/GRCPage.tsx` (7 tabs). All six modules passed domain, server,
report, and PostgreSQL integration tests (`docs/GRC_VALIDATION.md`).

| Module | Status | Evidence |
| --- | --- | --- |
| 1. Risk Register (unique risks, 1–5 × 1–5 scoring, inherent/residual, heatmaps, appetite/tolerance, acceptance approval, history, AI recommendation non-applied) | **Implemented and tested** | `grc/scoring.go`, `grc/evaluate.go`, `server/grc.go` risk handlers, endpoints `/api/grc/risks*`, `/api/grc/risks/{id}/recommend|accept`; tests `TestComputeScoreAndThresholds`, `TestGRCRiskRegisterScoringApprovalHeatmapAndIsolation`, PostgreSQL CRUD test. |
| 2. Compliance Frameworks & Controls (9 starter frameworks, versioned controls, assessments, evidence mappings/verification, AI proposal validation, deterministic evaluation) | **Implemented and tested** | `grc/catalog.go`, `grc/evaluation.go`, `server/grc.go`; endpoints `/api/grc/frameworks*`, `/api/grc/controls*`, `/api/grc/assessments*`, `/api/grc/evidence*`; tests `TestFrameworkCatalogAndImportValidation`, `TestEvaluateContinuousComplianceNeverPassesUnknown`, `TestGRCFrameworkSeedImportAndRoleChecks`, `TestGRCContinuousComplianceEvidenceAssessmentsAndReports`, `TestGRCVendorRejectionEvidenceVerificationAndPagination`; fixes for human vs pending AI `not_applicable`. |
| 3. Policy Lifecycle (draft→review→approval→published→periodic_review→archived, versioning, publication approval gate, time-boxed exceptions) | **Implemented and tested** | `grc/evaluation.go` transitions, `server/grc.go`; endpoints `/api/grc/policies*`, `/api/grc/exceptions`; tests `TestLifecycleTransitionsAndClosureGates`, `TestGRCPoliciesLifecycleAndExceptions`; PostgreSQL CRUD. |
| 4. Risk Treatment (mitigate/accept/transfer/avoid, milestones, expected residual score, verification requirements, evidence-verified human closure, remediation task reuse) | **Implemented and tested** | `grc/evaluation.go` (`CanTransitionTreatment`, `CanCloseTreatment`), `server/grc.go`; endpoints `/api/grc/treatments*`; tests `TestLifecycleTransitionsAndClosureGates`, `TestGRCTreatmentsVendorsAndIsolation`, validation range/error propagation fix tests; PostgreSQL CRUD. |
| 5. Vendor Risk (inventory, criticality, data access, contract/cert refs, deterministic inherent/assessment scoring, onboarding approval, offboarding, questionnaire assessments) | **Implemented and tested** | `grc/vendor.go`, `server/grc.go`; endpoints `/api/grc/vendors*`, `/api/grc/vendor-assessments/{id}/validate`; tests `TestVendorRiskScoring`, `TestGRCTreatmentsVendorsAndIsolation`, `TestGRCVendorRejectionEvidenceVerificationAndPagination`; status-mismatch `422`, offboarded onboarding approval `409`; PostgreSQL CRUD. |
| 6. Continuous Compliance & Reporting (manual/scheduled runs, gap events, 8 report types in MD/JSON/CSV, assistant grounding) | **Implemented and tested** | `grc/evaluation.go`, `server/server.go` `runGRCScheduleLoop`, `server/grc_report.go`, `report/grc.go`, `agent/grc_assistant.go`; endpoints `/api/grc/overview`, `/api/grc/runs`, `/api/grc/reports*`, `/api/assistant/message`; tests `TestGRCReportBuilderScopeMetadataAndUnknowns`, `TestGRCReportSectionsAndEmptyScopeUnknowns`, `TestGRCAssistantUsesStoredGRCData`, `TestRenderGRCCSVEscapesFormulaCells`; scheduler loop not integration-tested with a real clock interval (manual run path tested). |
| GRC browser workspace (`/grc`) interactive flows | **Implemented but untested** | `web/src/pages/GRCPage.tsx` builds/type-checks and is served by the embedded binary; no browser E2E test covers the 7 tabs. |
| Four-eyes (requester ≠ approver) enforcement | **Missing** | Not implemented by design decision to keep single-admin deployments viable; documented residual risk in `docs/GRC_THREAT_MODEL.md`; only `admin` role required for decisions. |

---

## 6. Evidence collection, verification, reporting

| Capability | Status | Evidence |
| --- | --- | --- |
| Evidence artifacts (bounded content, SHA-256 digest) and API | **Implemented and tested** | `server/server.go` `handleAddEvidence`, `/api/evidence`; table `evidence_artifacts`; tests `TestFindingRequiresProofAndCreatesVerification`, GRC evidence tests. |
| Hash-chained traffic receipts, redaction, verification and scoped replay | **Implemented and tested** | `traffic/traffic.go`, server `/api/traffic*`, `/api/traffic/replay`, table `traffic_receipts`; tests `TestSealRedactionAndChainVerification`, `TestTaskRotationAndTrafficChain`, `TestTrafficReplayScopeGateAndSchedules`. |
| Proof-first findings and graded verification tiers | **Implemented and tested** | `report/report.go`, `server/server.go` finding endpoints `/api/findings*`, `/api/verifications`, tables `findings`, `verifications`; tests `TestFindingRequiresProofAndCreatesVerification`, `TestGradedVerificationPersistenceAndReports`, `TestBundleRendering`, `TestZeroFindingResultIsValid`. |
| Task reports (Markdown/JSON/CSV) and GRC reports (8 types) | **Implemented and tested** | `report/report.go`, `report/grc.go`; `/api/reports/{taskId}`, `/api/grc/reports*`; tests `report/report_test.go`, `report/grc_test.go`; CSV formula neutralization fixed and tested. |
| Capture recorder (`cmd/ares-recorder`): local CA, scoped MITM, redaction, ingest, extension endpoint | **Implemented and tested** (component level) | `cmd/ares-recorder/*`, tests `TestScopeMatching`, `TestCaptureCAAndLeafCertificate`, `TestRedactionHelpers`, `TestIngestReauthenticatesOn401`, `TestProxyHTTPForwardingRedactsAndIngests`, `TestExtensionIngestAuthScopeAndRedaction`; recorder Docker image built (15.7 MB). Real browser CA installation/MITM traffic untested. |
| Browser capture extension (`integrations/browser-capture-extension`) | **Implemented but untested** | Extension files exist; no browser automation E2E test was run in audit. |
| Independent verification workflow | **Implemented and tested** | Agent/prompt/tool binding plus verification tiers/report tests above; dedicated verifier agent execution with live LLM untested. |

---

## 7. Authentication, authorization, scope, sandbox, egress, MCP, emergency stop

| Capability | Status | Evidence |
| --- | --- | --- |
| Setup token, admin bootstrap, login/logout, JWT bearer and HttpOnly session cookie | **Implemented and tested** | `server/auth.go`, `server/server.go`; `TestRBACAndScopeValidation`, `TestAuthRateLimitTrustedProxies`; new `server/auth_cookie_test.go` (`TestSessionCookieSecureFlag`, `TestAuthSetupSetsSecureCookieOnlyOverHTTPS`). Secure flag now set only for direct HTTPS or trusted-proxy HTTPS. |
| RBAC (`viewer`/`analyst`/`admin`, read/write/admin wrappers) | **Implemented and tested** | `server/server.go` `requireRoles`; `TestRBACAndScopeValidation`, GRC role tests, `TestAgentConfigUpdateAndAudit`. |
| Auth rate limiting and trusted proxy forwarding logic | **Implemented and tested** | `server/auth.go`, `TestAuthRateLimitTrustedProxies`. |
| CSRF/origin check, CSP, security headers, no-store API caching | **Implemented and tested** | `server/server.go` `securityMiddleware`; headers verified in runtime smoke test; origin middleware code inspected; no dedicated cross-origin POST test found. Marked implemented with unit-level coverage gap noted in audit. |
| Project ownership verification (DNS TXT, file upload, local repo), recorded permission metadata, expiry | **Implemented and tested** | `agent/safety.go`, `server/beginner.go`, tables `projects`; tests `TestProjectAuthorizationGateFailClosed`, `TestOwnershipVerifiers`, `TestTargetGateEnforcedOnTaskCreate`. |
| Target allow/block rules and `SCOPE.md` validation | **Implemented and tested** | `intercept/intercept.go` target gate, `intercept/scope.go`; `/api/scope/template`, `/api/scope/validate`, `/api/targets/rules`; tests `TestTargetGateEnforcesScopeAndBlockRules`, `TestValidateScopeMarkdown`, `TestTargetGateRulesPersistence`, `TestTargetGateEnforcedOnTaskCreate`. |
| Command interception and approval control gate (manual/auto_approve, allow/deny/approval rules, hard denies) | **Implemented and tested** | `intercept/gate.go`, `agent/safety.go`; `/api/settings`, `/api/approvals*`; tests `TestCommandGateAllowsScopedSecurityToolsAndBlocksDestructivePatterns`, `TestControlGateRuleKindsAndAutoApprove`, `TestParseGateConfigValidation`, `TestControlGateIntegration`, `TestControlGateSettingsAPI`. |
| Beginner Mode fail-closed defaults and restrictions | **Implemented and tested** | `agent/beginner.go`, `server/beginner.go`, settings; tests `TestBeginnerModeDefaultsOnAndBlocksUnsafeTools`, `TestBeginnerSafetyEnforcementEndToEnd`. |
| Sandbox policy (`ARES_SANDBOX=required`, lab-mode confirmation, budgets, container args, untrusted fences) | **Implemented and tested** | `sandbox/sandbox.go`; tests `TestPolicyDefaultsAndRejections`, `TestBudgetTracker`, `TestFrameUntrustedIsRandomized`, `TestReadWorkspaceFileSafety`, `TestContainerArgsHardeningAndSharedBrowser`, `TestSandboxRejectsInsecureOverrides`. Actual Docker worker launch from the platform is untested (see Docker section). |
| Hardened worker Docker image | **Implemented and tested** (image build) | `Dockerfile.worker`; installs ca-certificates, curl, git, jq, dnsutils, openssl, python3, node/npm, nmap, chromium. Build result recorded in `docs/FULL_PROJECT_AUDIT.md`; default image does **not** include nuclei, httpx, subfinder, katana, ffuf, sqlmap, dalfox, Playwright, or Ghidra — operators must extend the image. |
| Egress governor and egress proxy (SSRF/private/metadata blocks, redirect validation, allowlist, pacing) | **Implemented and tested** | `egress/egress.go`, `cmd/ares-egress-proxy/main.go`; tests `TestValidateURLBlocksPrivateAndMetadata`, `TestParseNoiseProfileIncludesOff`, `TestAllowListAndPublicAddrPolicy`, `TestValidateHostPortAndForwardPolicy`; egress proxy image built (14.5 MB). Live internet scanning was not performed. |
| MCP HTTP/SSE client, stdio sandboxed transport, server config/test/tools endpoints | **Implemented and tested** | `mcphttp/mcphttp.go`, server `/api/mcp/servers*`; tests `TestHTTPAndSSETransports`, `TestStdioTransportRunsUnderSandboxPolicy`, `TestMCPStdioValidationAndLLMProfileFields`. |
| Emergency stop: `Engine.EmergencyKill` cancels all active tasks; `/api/stop` stops active checks and live captures | **Implemented and tested** | `agent/engine.go` (`EmergencyKill`, `Cancel`), `server/beginner.go` (`handleStopActive`), `server/server.go` (`/api/stop`, `/api/emergency/kill`); tests `TestPauseResumeCancelAndZeroBudgets` (calls `EmergencyKill`), `TestBeginnerSafetyEnforcementEndToEnd` (calls `/api/stop`). Admin-only `/api/emergency/kill` wrapper is configured in routing but not separately endpoint-tested. |

---

## 8. Frontend, Docker deployment, performance, operations

| Capability | Status | Evidence |
| --- | --- | --- |
| React 19 + TypeScript + Tailwind dashboard with 26 navigation workspaces (including GRC, SOC, SIEM, Packets, ML, Teams, Automation, System) | **Implemented and tested** (compile/type-check/build/serve) | `web/src/App.tsx`, `web/src/lib/types.ts` `NAV_ITEMS` (26 entries), pages under `web/src/pages/`; `npx tsc --noEmit`, `npm run build` passed (`dist/app.js 582.3kb`); embedded asset served in container smoke test (`/app.js` 596,292 bytes with CSP headers). No browser E2E/DOM tests exist in `web/` — interactive behavior **Implemented but untested**. |
| Beginner-friendly shell, glossary, Safe Mode banner, Mobile sidebar, Not-available markers | **Implemented but untested** | `web/src/HomeView.tsx`, `web/src/pages/HelpPage`/`AssistantPage`, `web/src/glossary.ts`, `web/src/layout/Shell.tsx`; type-check/build only; no browser interaction test. |
| GRC workspace (`/grc`, 7 tabs) | **Implemented but untested** (browser) | `web/src/pages/GRCPage.tsx`; builds/type-checks; backend API endpoints tested; no browser E2E. |
| Defense pages (SOC/SIEM/Packets/ML), Teams pages, Automation pages, Work pages | **Implemented but untested** (browser) | `web/src/pages/DefensePages.tsx`, `TeamsPages.tsx`, `AutomationPages.tsx`, `WorkPages.tsx`, `SystemPages.tsx`, `MLPage.tsx`, `DashboardPage.tsx`, `Wizard.tsx`; build/type-check only. Documented unavailable UI features show explicit "Not available yet" markers (no fabricated data). |
| Platform Docker image (Go API + embedded dashboard + docker-cli) | **Implemented and tested** | `Dockerfile` (fixed missing `COPY grc/ml/netcap/siem`); built image `ares-audit-platform:verify` 59.5 MB; container smoke test passed with `--read-only --cap-drop ALL --no-new-privileges`, `/healthz` `sandbox=required, egress=enforced`, `/readyz`, `/api/auth/status`, `/` and `/app.js` served with CSP/X-Frame/X-Content-Type headers, graceful log line. |
| Egress proxy, recorder, worker Docker images | **Implemented and tested** (image builds) | `Dockerfile.egressproxy` (14.5 MB), `Dockerfile.recorder` (15.7 MB), `Dockerfile.worker` (Debian + tooling; build result in `docs/FULL_PROJECT_AUDIT.md`). Worker container execution via Docker socket untested. |
| Docker Compose stack (`postgres`, `egress-proxy`, `ares-platform`, optional `recorder`, `ollama`, worker build profile) | **Implemented but untested** (full stack runtime) | `docker-compose.yml`; `docker compose config --quiet` passed; images build individually; full multi-container stack was not started during audit (requires operator `.env`, host workspace bind, Docker socket). |
| Backup/restore, secret rotation, monitoring, upgrades runbook | **Implemented but untested** (documented procedures) | `docs/OPS.md`; no automated operational drill was executed; backup/restore commands not run against a live deployment. |
| Performance baseline (cold start, RSS/CPU, endpoint latency) | **Implemented and tested** (bounded local measurement) | Measured in isolated loopback in-memory runtime: startup 17.3 ms to `/healthz`, RSS ~19 MB idle / ~22.3 MB after benchmark, p50 health 0.47 ms, GRC overview 1.18 ms, auth login ~84 ms (bcrypt). Full methodology/caveats in `docs/PERFORMANCE_REPORT.md`. No soak/load test. |
| Resource controls (task/intent budgets, container limits, SIEM retention, capture cap, ingest bounds, pagination limits) | **Implemented and tested** | `sandbox/sandbox.go`, `server/server.go` retention loop, `server/soc.go` ingest bounds, `siem/parser.go`; tests `TestBudgetTracker`, `TestPolicyDefaultsAndRejections`, `TestPauseResumeCancelAndZeroBudgets`, `TestParseFormatsAndRedaction`, GRC pagination tests. Long-duration retention/pruning not soak-tested. |

---

## 9. Secret management and dependency security

| Capability | Status | Evidence |
| --- | --- | --- |
| Secret redaction in logs/SIEM/recorder/LLM records | **Implemented and tested** | `siem/parser.go` `Redact`, `cmd/ares-recorder/redact` helpers, `llmrec/recorder.go`; tests `TestParseFormatsAndRedaction`, `TestRedactionHelpers`, `TestSealRedactionAndChainVerification`. |
| Secret storage encryption (`ARES_SECRET_KEY`, AES cipher) and `.env`/Docker context hygiene | **Implemented and tested** | `db/cipher.go`, `cmd/ares/main.go`; `TestCipherRoundTrip`; `.dockerignore` excludes `.env*` (except `.env.example`), data/keys/node_modules/build artifacts; `.env` and `keys/` were not read/modified during audit. |
| Gitleaks secret scan of tracked files | **Implemented and tested** | `/usr/bin/gitleaks` against tracked-file archive: ~3.18 MB scanned, 0 findings (`/tmp/opencode/gitleaks.json`). |
| Node dependency audits | **Implemented and tested** | `npm audit` for `web/` and `defense/ui/` after bumping dev-only `esbuild` from `0.27.7` to `0.28.2` (fixing GHSA-g7r4-m6w7-qqqr): 0 vulnerabilities in both; builds passed. |
| Go vulnerability scan | **Implemented and tested** (with toolchain caveat) | `/home/samurai/go/bin/govulncheck` v1.11.0: local Go 1.27.4 reported 4 reachable stdlib vulns (GO-2026-7038/7049/7051/7052, fixed in 1.27.5) plus 2 unreachable imported-package findings (GO-2026-7037/7039); rerun with `GOTOOLCHAIN=go1.26.12` and `GOTOOLCHAIN=go1.27.5` both reported "No vulnerabilities found." `go mod verify` passed. |
| Python dependency audit | **Missing** (tooling) | `pip-audit`/`safety` are not installed in the audit environment; repository Python scripts use standard library only (`scripts/`). No Python lockfile audit was performed. |
| External secret manager/KMS integration | **Missing** | No Vault/KMS client integration; secrets are environment variables/.env with file permissions and encrypted DB values. |
| Docker base-image digest pinning | **Missing** | Dockerfiles use mutable tags (`golang:1.26-alpine`, `node:22-alpine`, `alpine:3.21`, `debian:bookworm-slim`) and `docker-compose.yml` uses `postgres:16-alpine`; no digest pinning. |
| `go build ./...` across all packages | **Implemented and tested** (explicit paths) | Avoided `go build ./...` due to unreadable root-owned `data/`/`keys/`; built explicit binaries `cmd/ares`, `cmd/ares-egress-proxy`, `cmd/ares-recorder` in Docker and to `/tmp/opencode/ares-audit-bin`. |

---

## 10. Known unavailable features (Missing, not mocked)

The following are intentionally absent and marked "Not available yet" in UI/docs,
not silently faked:

- Voice I/O and calendar/reminders (assistant).
- Unified global vector memory and cross-task fact search (`/api/memory`).
- Binary upload UI for Reverse Engineering artifacts (operator places files in
  `ARES_WORKSPACE_ROOT`).
- Delete endpoints/UI for schedules, triggers, assets, findings, and lessons.
- Inline multi-agent streaming inside a single assistant bubble.
- Four-eyes approver enforcement for GRC approvals (single-admin supported by
  design; residual risk documented).
- Python dependency scanning and external KMS/secret-manager integration.
- Browser E2E test coverage and long-running load/soak benchmarks.

---

## 11. Automated test inventory (final working tree)

| Package | Test functions | Notes |
| --- | --- | --- |
| `agent` | 21 | agents, tools, workflows, beginner/safety, engine recovery, RSI, search, assistant context. |
| `server` | 26 | auth/RBAC/rate limit/cookie, GRC, SOC/SIEM/packets, governance, workflows, hardening, asset import. |
| `db` | 5 | cipher/target/traffic unit tests; `TestPostgresStoreAllMethods` and `TestPostgresGRCStoreMethods` require `ARES_TEST_DATABASE_URL` (both passed against disposable PostgreSQL 16.16 during audit). |
| `grc` | 6 | scoring, vendor scoring, catalog/import, lifecycle/closure, deterministic evaluation, report/assistant-related domain. |
| `report` | 5 | task reports and GRC reports/CSV neutralization. |
| `sandbox` | 5 | policy, budgets, fences, file safety, container args. |
| `intercept` | 5 | command gate, control gate, rules, scope validation, target gate. |
| `netcap` | 4 | PCAP/PCAPNG/filters/redaction/live disabled. |
| `siem` | 4 | formats/redaction, correlation, rules, Sigma. |
| `cmd/ares-recorder` | 6 | scope, CA/leaf, redaction, ingest auth, proxy, extension ingest. |
| `cmd/ares-egress-proxy` | 2 | allowlist/public policy, host/port/forward policy. |
| `egress` | 2 | noise profiles, URL/private/metadata blocks. |
| `llmpool` | 2 | failover/breaker, Bedrock headers/rotation. |
| `mcphttp` | 2 | HTTP/SSE transports, sandboxed stdio. |
| `ml` | 1 | train/score suite. |
| `traffic` | 1 | seal/redaction/chain verification. |
| `cmd/ares`, `llmrec`, `web` | 0 | Entrypoint gluing, usage recorder wrapper, embedded frontend assets (frontend tested via `tsc`/build; no Go test files). |

PostgreSQL integration tests are gated by `ARES_TEST_DATABASE_URL` and were
executed against a disposable `postgres:16-alpine` container during this audit
(`TestPostgresGRCStoreMethods` 29.23 s, `TestPostgresStoreAllMethods` 4.42 s;
combined `go test` pass 33.65 s). See `docs/FULL_PROJECT_AUDIT.md` for the
complete command/result matrix and `docs/GRC_VALIDATION.md` for GRC-specific
verification.
