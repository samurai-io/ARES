package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/samurai-io/ares/agent"
	"github.com/samurai-io/ares/db"
	"github.com/samurai-io/ares/egress"
	"github.com/samurai-io/ares/intercept"
	"github.com/samurai-io/ares/llmpool"
	"github.com/samurai-io/ares/llmrec"
	"github.com/samurai-io/ares/mcphttp"
	"github.com/samurai-io/ares/ml"
	"github.com/samurai-io/ares/netcap"
	"github.com/samurai-io/ares/report"
	"github.com/samurai-io/ares/sandbox"
	"github.com/samurai-io/ares/siem"
	"github.com/samurai-io/ares/traffic"
)

const scopeTemplate = `# Scope (copy to SCOPE.md in your project root)
Owner:
Authorization (who, date, reference):
In-scope targets:
Out of scope:
Test window:
Test accounts:
Production testing allowed: no
Emergency contact:
`

type Config struct {
	Store      db.Store
	Policy     sandbox.Policy
	Governor   *egress.Governor
	JWTSecret  []byte
	SetupToken string
	StaticFS   fs.FS
}

type Server struct {
	store     db.Store
	policy    sandbox.Policy
	gov       *egress.Governor
	pool      *llmpool.Pool
	recorder  *llmrec.Recorder
	mcpClient *mcphttp.Client
	engine    *agent.Engine
	hub       *SSEHub
	jwtKey    []byte
	staticFS  fs.FS
	limiter   *authLimiter
	verifier  *agent.OwnershipVerifier
	netcapMgr *netcap.Manager
	mlSuite   *ml.Suite
	// trustedProxies controls whether X-Forwarded-For/X-Real-IP are honored.
	trustedProxies []netip.Prefix

	setupMu    sync.Mutex
	setupToken string
}

func New(ctx context.Context, cfg Config) (*Server, error) {
	if cfg.Store == nil {
		return nil, errors.New("server: store is required")
	}
	if cfg.Governor == nil {
		cfg.Governor = egress.NewGovernor(egress.Config{})
	}
	jwtKey := cfg.JWTSecret
	if len(jwtKey) < 16 {
		jwtKey = []byte(generateTokenHex(32))
	}
	hub := NewSSEHub()
	recorder := llmrec.NewRecorder(func(rec llmrec.Record) { _ = cfg.Store.AddLLMUsage(context.Background(), rec) })
	pool := llmpool.NewPool(cfg.Governor, recorder, func(b llmpool.BreakerState) { _ = cfg.Store.SaveBreakerState(context.Background(), b) })
	mcpClient := mcphttp.NewClient(cfg.Governor)
	engine := agent.NewEngine(cfg.Store, pool, mcpClient, cfg.Policy, hub.Broadcast)
	engine.SetGovernor(cfg.Governor)
	if err := agent.SeedDefaults(ctx, cfg.Store); err != nil {
		return nil, err
	}
	maxHits, window, err := authRateLimitFromEnv()
	if err != nil {
		return nil, err
	}
	trusted, err := parseTrustedProxies(os.Getenv("ARES_TRUSTED_PROXIES"))
	if err != nil {
		return nil, err
	}
	if _, err := agent.ControlGateConfig(ctx, cfg.Store); err != nil {
		return nil, fmt.Errorf("control gate configuration: %w", err)
	}
	s := &Server{
		store: cfg.Store, policy: cfg.Policy, gov: cfg.Governor, pool: pool,
		recorder: recorder, mcpClient: mcpClient, engine: engine, hub: hub,
		jwtKey: jwtKey, staticFS: cfg.StaticFS, setupToken: cfg.SetupToken,
		limiter: newAuthLimiter(maxHits, window), trustedProxies: trusted,
	}
	s.netcapMgr = netcap.NewManager(
		netcap.LoadLiveConfigFromEnv(os.Getenv),
		func(pkt netcap.Packet) {
			s.hub.Broadcast(db.ActivityEvent{
				ID:        fmt.Sprintf("pkt-%s-%d", pkt.CaptureID, pkt.Index),
				AgentID:   "netcap",
				Kind:      "packet_captured",
				Message:   fmt.Sprintf("%s %s → %s %s", pkt.Protocol, pkt.SrcIP, pkt.DstIP, pkt.Info),
				Metadata:  map[string]any{"capture_id": pkt.CaptureID, "index": pkt.Index, "protocol": pkt.Protocol, "packet": pkt},
				CreatedAt: pkt.Timestamp,
			})
		},
		func(capRec netcap.Capture, pkts []netcap.Packet) {
			_, _ = s.store.SavePacketCapture(context.Background(), capRec, pkts)
			if len(pkts) > 0 {
				evs := siem.EventsFromPackets(capRec.ID, pkts)
				_, _, _ = s.ingestSIEMEvents(context.Background(), evs, "netcap-live")
			}
			s.hub.Broadcast(db.ActivityEvent{
				ID:        "cap-done-" + capRec.ID,
				AgentID:   "netcap",
				Kind:      "capture_finished",
				Message:   fmt.Sprintf("Capture %q %s (%d packet(s))", capRec.Name, capRec.Status, capRec.PacketCount),
				Metadata:  map[string]any{"capture_id": capRec.ID, "status": capRec.Status},
				CreatedAt: time.Now().UTC(),
			})
		},
	)
	if err := s.seedDefaultDetectionRules(ctx); err != nil {
		return nil, err
	}
	mlDir := ""
	if cfg.Policy.WorkspaceRoot != "" {
		mlDir = filepath.Join(cfg.Policy.WorkspaceRoot, ".ares-ml")
	}
	s.mlSuite = ml.NewSuite(mlDir)
	if err := s.seedDefaultLLM(ctx); err != nil {
		return nil, err
	}
	if err := s.seedGRCFrameworks(ctx); err != nil {
		return nil, err
	}
	if err := s.reloadPool(ctx); err != nil {
		return nil, err
	}
	if count, err := cfg.Store.UserCount(ctx); err == nil && count == 0 && s.setupToken == "" {
		s.setupToken = generateTokenHex(24)
		log.Printf("Setup token: %s", s.setupToken)
	}
	return s, nil
}

func (s *Server) reloadPool(ctx context.Context) error {
	profiles, err := s.store.ListLLMProfiles(ctx, true)
	if err != nil {
		return err
	}
	bindings, err := s.store.GetLLMBindings(ctx)
	if err != nil {
		return err
	}
	breakers, err := s.store.ListBreakerStates(ctx)
	if err != nil {
		return err
	}
	s.pool.UpdateSnapshots(profiles, bindings, breakers)
	return nil
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "sandbox_mode": s.policy.SandboxMode, "egress_mode": s.policy.EgressMode})
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if _, err := s.store.UserCount(r.Context()); err != nil {
			writeErr(w, http.StatusServiceUnavailable, "store unavailable")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ready": true})
	})
	mux.HandleFunc("GET /api/auth/status", s.handleAuthStatus)
	mux.HandleFunc("POST /api/auth/setup", s.handleAuthSetup)
	mux.HandleFunc("POST /api/auth/login", s.handleAuthLogin)
	mux.HandleFunc("POST /api/auth/logout", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: cookieName, Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: s.requestIsHTTPS(r)})
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})

	read := func(h http.HandlerFunc) http.HandlerFunc { return s.requireRoles(h, "viewer", "analyst", "admin") }
	write := func(h http.HandlerFunc) http.HandlerFunc { return s.requireRoles(h, "analyst", "admin") }
	admin := func(h http.HandlerFunc) http.HandlerFunc { return s.requireRoles(h, "admin") }

	mux.HandleFunc("GET /api/auth/me", read(s.handleMe))
	mux.HandleFunc("GET /api/dashboard", read(s.handleDashboard))
	mux.HandleFunc("GET /api/events", read(s.hub.ServeHTTP))
	mux.HandleFunc("GET /api/activity", read(s.handleListActivity))

	// SCOPE.md gatekeeper
	mux.HandleFunc("GET /api/scope/template", read(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		_, _ = w.Write([]byte(scopeTemplate))
	}))
	mux.HandleFunc("POST /api/scope/validate", read(s.handleValidateScope))

	// Verified projects & single-assistant console
	mux.HandleFunc("GET /api/projects", read(s.handleListProjects))
	mux.HandleFunc("POST /api/projects", write(s.handleCreateProject))
	mux.HandleFunc("GET /api/projects/{id}", read(s.handleGetProject))
	mux.HandleFunc("DELETE /api/projects/{id}", write(s.handleDeleteProject))
	mux.HandleFunc("POST /api/projects/{id}/verify", write(s.handleVerifyProject))
	mux.HandleFunc("POST /api/projects/{id}/permission", write(s.handleRecordProjectPermission))
	mux.HandleFunc("POST /api/projects/{id}/revoke", write(s.handleRevokeProject))
	mux.HandleFunc("GET /api/assistant/conversation", read(s.handleGetAssistantConversation))
	mux.HandleFunc("POST /api/assistant/message", write(s.handleSendAssistantMessage))
	mux.HandleFunc("GET /api/assistant/proposals", read(s.handleListProposals))
	mux.HandleFunc("POST /api/assistant/proposals/{id}/approve", write(s.handleApproveProposal))
	mux.HandleFunc("POST /api/assistant/proposals/{id}/cancel", write(s.handleCancelProposal))
	mux.HandleFunc("POST /api/stop", write(s.handleStopActive))

	// Tasks & autonomous control
	mux.HandleFunc("GET /api/tasks", read(s.handleListTasks))
	mux.HandleFunc("GET /api/workflows/presets", read(s.handleWorkflowPresets))
	mux.HandleFunc("POST /api/tasks", write(s.handleCreateTask))
	mux.HandleFunc("GET /api/tasks/{id}", read(s.handleGetTask))
	mux.HandleFunc("GET /api/tasks/{id}/graph", read(s.handleTaskGraph))
	mux.HandleFunc("GET /api/tasks/{id}/transcript", read(s.handleTaskTranscript))
	mux.HandleFunc("POST /api/tasks/{id}/pause", write(s.handleTaskPause))
	mux.HandleFunc("POST /api/tasks/{id}/resume", write(s.handleTaskResume))
	mux.HandleFunc("POST /api/tasks/{id}/cancel", write(s.handleTaskCancel))
	mux.HandleFunc("POST /api/tasks/{id}/steer", write(s.handleTaskSteer))
	mux.HandleFunc("POST /api/tasks/{id}/rotation", admin(s.handleTaskRotation))
	mux.HandleFunc("POST /api/emergency/kill", admin(s.handleEmergencyKill))

	// Asset graph
	mux.HandleFunc("GET /api/companies", read(s.handleListCompanies))
	mux.HandleFunc("POST /api/companies", write(s.handleCreateCompany))
	mux.HandleFunc("GET /api/assets", read(s.handleListAssets))
	mux.HandleFunc("POST /api/assets", write(s.handleUpsertAsset))
	mux.HandleFunc("POST /api/assets/import", write(s.handleImportAssets))
	mux.HandleFunc("POST /api/assets/edges", write(s.handleAddAssetEdge))
	mux.HandleFunc("GET /api/assets/graph", read(s.handleAssetGraph))

	// Findings, reports, evidence, traffic
	mux.HandleFunc("GET /api/findings", read(s.handleListFindings))
	mux.HandleFunc("POST /api/findings", write(s.handleCreateFinding))
	mux.HandleFunc("POST /api/findings/{id}/verify", write(s.handleVerifyFinding))
	mux.HandleFunc("GET /api/reports/{taskId}", read(s.handleExportReport))

	// GRC (Security & Compliance) APIs
	mux.HandleFunc("GET /api/grc/overview", read(s.handleGRCOverview))
	mux.HandleFunc("GET /api/grc/frameworks", read(s.handleGRCFrameworks))
	mux.HandleFunc("POST /api/grc/frameworks/import", admin(s.handleGRCImportFramework))
	mux.HandleFunc("GET /api/grc/frameworks/{id}", read(s.handleGRCFramework))
	mux.HandleFunc("GET /api/grc/controls", read(s.handleGRCControls))
	mux.HandleFunc("GET /api/grc/controls/{id}", read(s.handleGRCControl))
	mux.HandleFunc("GET /api/grc/assessments", read(s.handleGRCAssessments))
	mux.HandleFunc("POST /api/grc/assessments", write(s.handleGRCCreateAssessment))
	mux.HandleFunc("POST /api/grc/assessments/{id}/validate", write(s.handleGRCValidateAssessment))
	mux.HandleFunc("GET /api/grc/evidence", read(s.handleGRCEvidence))
	mux.HandleFunc("POST /api/grc/evidence", write(s.handleGRCCreateEvidence))
	mux.HandleFunc("POST /api/grc/evidence/{id}/verify", write(s.handleGRCVerifyEvidence))
	mux.HandleFunc("GET /api/grc/risks", read(s.handleGRCRisks))
	mux.HandleFunc("POST /api/grc/risks", write(s.handleGRCCreateRisk))
	mux.HandleFunc("GET /api/grc/risks/{id}", read(s.handleGRCRisk))
	mux.HandleFunc("PUT /api/grc/risks/{id}", write(s.handleGRCUpdateRisk))
	mux.HandleFunc("DELETE /api/grc/risks/{id}", write(s.handleGRCDeleteRisk))
	mux.HandleFunc("POST /api/grc/risks/{id}/recommend", write(s.handleGRCRiskRecommendation))
	mux.HandleFunc("POST /api/grc/risks/{id}/accept", write(s.handleGRCRiskAcceptance))
	mux.HandleFunc("GET /api/grc/policies", read(s.handleGRCPolicies))
	mux.HandleFunc("POST /api/grc/policies", write(s.handleGRCCreatePolicy))
	mux.HandleFunc("GET /api/grc/policies/{id}", read(s.handleGRCPolicy))
	mux.HandleFunc("PUT /api/grc/policies/{id}", write(s.handleGRCUpdatePolicy))
	mux.HandleFunc("GET /api/grc/policies/{id}/versions", read(s.handleGRCPolicyVersions))
	mux.HandleFunc("POST /api/grc/policies/{id}/versions", write(s.handleGRCCreatePolicyVersion))
	mux.HandleFunc("POST /api/grc/policies/{id}/transition", write(s.handleGRCPolicyTransition))
	mux.HandleFunc("GET /api/grc/policies/{id}/exceptions", read(s.handleGRCPolicyExceptions))
	mux.HandleFunc("POST /api/grc/policies/{id}/exceptions", write(s.handleGRCCreatePolicyException))
	mux.HandleFunc("GET /api/grc/exceptions", read(s.handleGRCAllPolicyExceptions))
	mux.HandleFunc("GET /api/grc/treatments", read(s.handleGRCTreatments))
	mux.HandleFunc("POST /api/grc/treatments", write(s.handleGRCCreateTreatment))
	mux.HandleFunc("GET /api/grc/treatments/{id}", read(s.handleGRCTreatment))
	mux.HandleFunc("PUT /api/grc/treatments/{id}", write(s.handleGRCUpdateTreatment))
	mux.HandleFunc("POST /api/grc/treatments/{id}/verify", write(s.handleGRCVerifyTreatment))
	mux.HandleFunc("POST /api/grc/treatments/{id}/task", write(s.handleGRCTreatmentTask))
	mux.HandleFunc("GET /api/grc/vendors", read(s.handleGRCVendors))
	mux.HandleFunc("POST /api/grc/vendors", write(s.handleGRCCreateVendor))
	mux.HandleFunc("GET /api/grc/vendors/{id}", read(s.handleGRCVendor))
	mux.HandleFunc("PUT /api/grc/vendors/{id}", write(s.handleGRCUpdateVendor))
	mux.HandleFunc("GET /api/grc/vendors/{id}/assessments", read(s.handleGRCVendorAssessments))
	mux.HandleFunc("POST /api/grc/vendors/{id}/assessments", write(s.handleGRCCreateVendorAssessment))
	mux.HandleFunc("POST /api/grc/vendors/{id}/offboard", write(s.handleGRCVendorOffboard))
	mux.HandleFunc("POST /api/grc/vendor-assessments/{id}/validate", write(s.handleGRCValidateVendorAssessment))
	mux.HandleFunc("GET /api/grc/approvals", read(s.handleGRCApprovals))
	mux.HandleFunc("POST /api/grc/approvals", write(s.handleGRCCreateApproval))
	mux.HandleFunc("GET /api/grc/approvals/{id}", read(s.handleGRCApproval))
	mux.HandleFunc("POST /api/grc/approvals/{id}/decide", admin(s.handleGRCDecideApproval))
	mux.HandleFunc("GET /api/grc/runs", read(s.handleGRCRuns))
	mux.HandleFunc("POST /api/grc/runs", write(s.handleGRCCreateRun))
	mux.HandleFunc("GET /api/grc/reports", read(s.handleGRCReports))
	mux.HandleFunc("GET /api/grc/reports/{type}", read(s.handleGRCReport))
	mux.HandleFunc("GET /api/evidence", read(s.handleListEvidence))
	mux.HandleFunc("POST /api/evidence", write(s.handleAddEvidence))
	mux.HandleFunc("GET /api/traffic", read(s.handleListTraffic))
	mux.HandleFunc("POST /api/traffic", write(s.handleAppendTraffic))
	mux.HandleFunc("GET /api/traffic/verify", read(s.handleVerifyTraffic))
	mux.HandleFunc("POST /api/traffic/replay", write(s.handleReplayTraffic))

	// LLM gateway
	mux.HandleFunc("GET /api/llm/profiles", read(s.handleListLLMProfiles))
	mux.HandleFunc("POST /api/llm/profiles", admin(s.handleUpsertLLMProfile))
	mux.HandleFunc("POST /api/llm/profiles/test", admin(s.handleTestLLMProfile))
	mux.HandleFunc("DELETE /api/llm/profiles/{id}", admin(s.handleDeleteLLMProfile))
	mux.HandleFunc("GET /api/llm/bindings", read(s.handleGetLLMBindings))
	mux.HandleFunc("POST /api/llm/bindings", admin(s.handleSetLLMBinding))
	mux.HandleFunc("GET /api/llm/health", read(s.handleLLMHealth))
	mux.HandleFunc("GET /api/llm/usage", read(s.handleLLMUsage))
	mux.HandleFunc("POST /api/llm/breakers/{id}/reset", admin(s.handleResetBreaker))

	// Agents, prompts, tools, MCP, skills
	mux.HandleFunc("GET /api/agents", read(s.handleListAgents))
	mux.HandleFunc("GET /api/agents/{id}", read(s.handleGetAgent))
	mux.HandleFunc("POST /api/agents/{id}/prompts", admin(s.handleUpdatePrompt))
	mux.HandleFunc("GET /api/agents/{id}/prompts", read(s.handleListPromptVersions))
	mux.HandleFunc("POST /api/agents/{id}", admin(s.handleUpdateAgent))
	mux.HandleFunc("GET /api/tools", read(s.handleListTools))
	mux.HandleFunc("POST /api/tools", admin(s.handleUpsertTool))
	mux.HandleFunc("GET /api/tools/unlocks", read(s.handleListToolUnlocks))
	mux.HandleFunc("POST /api/tools/{id}/unlock", admin(s.handleUnlockTool))
	mux.HandleFunc("GET /api/audit", read(s.handleListAudit))
	mux.HandleFunc("GET /api/verifications", read(s.handleListVerifications))
	mux.HandleFunc("POST /api/verifications", write(s.handleAddVerification))
	mux.HandleFunc("GET /api/mcp/servers", read(s.handleListMCPServers))
	mux.HandleFunc("POST /api/mcp/servers", admin(s.handleUpsertMCPServer))
	mux.HandleFunc("DELETE /api/mcp/servers/{id}", admin(s.handleDeleteMCPServer))
	mux.HandleFunc("POST /api/mcp/servers/{id}/test", admin(s.handleTestMCPServer))
	mux.HandleFunc("GET /api/mcp/servers/{id}/tools", read(s.handleMCPTools))
	mux.HandleFunc("GET /api/skills", read(s.handleListSkills))
	mux.HandleFunc("GET /api/skills/gaps", read(s.handleListGaps))
	mux.HandleFunc("POST /api/skills/gaps", write(s.handleAddGap))

	// Conversations & council chat
	mux.HandleFunc("GET /api/conversations", read(s.handleListConversations))
	mux.HandleFunc("POST /api/conversations", write(s.handleCreateConversation))
	mux.HandleFunc("GET /api/conversations/{id}/messages", read(s.handleListMessages))
	mux.HandleFunc("POST /api/conversations/{id}/messages", write(s.handleSendMessage))

	// Governance, lessons, triggers, schedules, settings
	mux.HandleFunc("GET /api/targets/rules", read(s.handleListTargetRules))
	mux.HandleFunc("POST /api/targets/rules", admin(s.handleAddTargetRule))
	mux.HandleFunc("DELETE /api/targets/rules/{id}", admin(s.handleDeleteTargetRule))
	mux.HandleFunc("GET /api/approvals", read(s.handleListApprovals))
	mux.HandleFunc("POST /api/approvals", write(s.handleCreateApproval))
	mux.HandleFunc("POST /api/approvals/{id}/decide", admin(s.handleDecideApproval))
	mux.HandleFunc("GET /api/lessons", read(s.handleListLessons))
	mux.HandleFunc("POST /api/lessons", write(s.handleAddLesson))
	mux.HandleFunc("POST /api/lessons/{id}/decide", admin(s.handleDecideLesson))
	mux.HandleFunc("GET /api/triggers", read(s.handleListTriggers))
	mux.HandleFunc("POST /api/triggers", admin(s.handleUpsertTrigger))
	mux.HandleFunc("POST /api/triggers/{id}/fire", write(s.handleFireTrigger))
	mux.HandleFunc("GET /api/schedules", read(s.handleListSchedules))
	mux.HandleFunc("POST /api/schedules", admin(s.handleUpsertSchedule))
	mux.HandleFunc("GET /api/settings", read(s.handleGetSettings))
	mux.HandleFunc("POST /api/settings", admin(s.handleSetSetting))

	// SOC, SIEM & Packet Analyzer
	mux.HandleFunc("GET /api/soc/summary", read(s.handleSOCSummary))
	mux.HandleFunc("GET /api/soc/alerts", read(s.handleListSOCAlerts))
	mux.HandleFunc("POST /api/soc/alerts/{id}/update", write(s.handleUpdateSOCAlert))
	mux.HandleFunc("POST /api/soc/alerts/{id}/escalate", write(s.handleEscalateSOCAlert))
	mux.HandleFunc("POST /api/soc/alerts/{id}/propose-containment", write(s.handleProposeContainment))
	mux.HandleFunc("GET /api/soc/incidents", read(s.handleListSOCIncidents))
	mux.HandleFunc("POST /api/soc/incidents", write(s.handleCreateSOCIncident))
	mux.HandleFunc("POST /api/soc/incidents/{id}/update", write(s.handleUpdateSOCIncident))
	mux.HandleFunc("POST /api/soc/webhooks/test", admin(s.handleTestSOCWebhook))

	mux.HandleFunc("GET /api/siem/events", read(s.handleListSIEMEvents))
	mux.HandleFunc("POST /api/siem/ingest", write(s.handleIngestSIEM))
	mux.HandleFunc("POST /api/siem/sync-audit", write(s.handleSyncAuditToSIEM))
	mux.HandleFunc("GET /api/siem/rules", read(s.handleListDetectionRules))
	mux.HandleFunc("POST /api/siem/rules", admin(s.handleUpsertDetectionRule))
	mux.HandleFunc("POST /api/siem/rules/import-sigma", admin(s.handleImportSigmaRule))
	mux.HandleFunc("DELETE /api/siem/rules/{id}", admin(s.handleDeleteDetectionRule))
	mux.HandleFunc("POST /api/siem/rules/test", write(s.handleTestDetectionRule))

	mux.HandleFunc("GET /api/packets/status", read(s.handlePacketsStatus))
	mux.HandleFunc("GET /api/packets/interfaces", write(s.handleListInterfaces))
	mux.HandleFunc("GET /api/packets/captures", read(s.handleListPacketCaptures))
	mux.HandleFunc("POST /api/packets/captures/sample", write(s.handleCreateSampleCapture))
	mux.HandleFunc("POST /api/packets/captures/upload", write(s.handleUploadCapture))
	mux.HandleFunc("POST /api/packets/captures/live", admin(s.handleStartLiveCapture))
	mux.HandleFunc("POST /api/packets/captures/{id}/stop", write(s.handleStopCapture))
	mux.HandleFunc("POST /api/packets/captures/{id}/analyze-siem", write(s.handleAnalyzeCaptureSIEM))
	mux.HandleFunc("GET /api/packets/captures/{id}", read(s.handleGetPacketCapture))
	mux.HandleFunc("GET /api/packets/captures/{id}/stream", read(s.handleGetPacketStream))
	mux.HandleFunc("GET /api/packets/captures/{id}/export", read(s.handleExportPacketCapture))
	mux.HandleFunc("DELETE /api/packets/captures/{id}", admin(s.handleDeletePacketCapture))

	// Deep Learning / ML models (supplemental — never replaces deterministic rules)
	mux.HandleFunc("GET /api/ml/models", read(s.handleListMLModels))
	mux.HandleFunc("POST /api/ml/retrain", admin(s.handleRetrainMLModels))
	mux.HandleFunc("POST /api/ml/rollback", admin(s.handleRollbackMLModels))
	mux.HandleFunc("POST /api/ml/score/capture/{id}", read(s.handleScoreCaptureML))
	mux.HandleFunc("POST /api/ml/score/logs", write(s.handleScoreLogsML))
	mux.HandleFunc("GET /api/ml/ollama-presets", read(s.handleOllamaPresets))

	if s.staticFS != nil {
		fileServer := http.FileServer(http.FS(s.staticFS))
		mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				writeErr(w, http.StatusNotFound, "API endpoint not found")
				return
			}
			clean := strings.TrimPrefix(r.URL.Path, "/")
			if clean == "" {
				clean = "index.html"
			}
			if _, err := fs.Stat(s.staticFS, clean); err != nil {
				r2 := r.Clone(r.Context())
				r2.URL.Path = "/"
				fileServer.ServeHTTP(w, r2)
				return
			}
			fileServer.ServeHTTP(w, r)
		})
	}
	return s.securityMiddleware(mux)
}

func (s *Server) securityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodDelete || r.Method == http.MethodPatch {
			if origin := r.Header.Get("Origin"); origin != "" && origin != "http://"+r.Host && origin != "https://"+r.Host {
				writeErr(w, http.StatusForbidden, "cross-origin state-changing request denied")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requireRoles(next http.HandlerFunc, roles ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		claims, err := s.parseJWT(r)
		if err != nil {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeErr(w, http.StatusUnauthorized, err.Error())
			return
		}
		allowed := false
		for _, role := range roles {
			if strings.EqualFold(claims.Role, role) {
				allowed = true
				break
			}
		}
		if !allowed {
			writeErr(w, http.StatusForbidden, "insufficient role permissions")
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), userCtxKey, claims)))
	}
}

type ctxKey string

const userCtxKey ctxKey = "ares_user"

func currentUser(r *http.Request) *authClaims {
	c, _ := r.Context().Value(userCtxKey).(*authClaims)
	return c
}
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
func readJSON(r *http.Request, out any) error {
	defer r.Body.Close()
	return json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(out)
}
func limitSlice[T any](in []T, n int) []T {
	if len(in) <= n {
		return in
	}
	return in[:n]
}

func (s *Server) handleValidateScope(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Markdown string `json:"markdown"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	doc := intercept.ValidateScopeMarkdown(body.Markdown)
	status := http.StatusOK
	if !doc.Valid {
		status = http.StatusUnprocessableEntity
	}
	writeJSON(w, status, doc)
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	n, err := s.store.UserCount(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	claims, authErr := s.parseJWT(r)
	resp := map[string]any{
		"needs_setup": n == 0, "authenticated": authErr == nil,
		"sandbox_mode": s.policy.SandboxMode, "egress_mode": s.policy.EgressMode, "boundary_frame": s.policy.UntrustedBoundary,
		"beginner_mode": agent.BeginnerModeEnabled(r.Context(), s.store),
	}
	if authErr == nil && claims != nil {
		ready, label := s.llmStatusLabel()
		resp["username"] = claims.Username
		resp["role"] = claims.Role
		resp["llm_ready"] = ready
		resp["llm_provider_label"] = label
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAuthSetup(w http.ResponseWriter, r *http.Request) {
	if !s.limiter.allow(s.clientIP(r)) {
		writeErr(w, http.StatusTooManyRequests, "too many authentication attempts")
		return
	}
	n, err := s.store.UserCount(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if n > 0 {
		writeErr(w, http.StatusConflict, "administrator account already initialized")
		return
	}
	var body struct {
		SetupToken string `json:"setup_token"`
		Username   string `json:"username"`
		Password   string `json:"password"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	s.setupMu.Lock()
	ok := constantTimeEq(strings.TrimSpace(body.SetupToken), s.setupToken)
	if ok {
		s.setupToken = ""
	}
	s.setupMu.Unlock()
	if !ok {
		writeErr(w, http.StatusForbidden, "invalid setup token")
		return
	}
	hash, err := hashPassword(body.Password)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	user, err := s.store.CreateUser(r.Context(), db.User{Username: strings.TrimSpace(body.Username), PasswordHash: hash, Role: "admin"})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	tok, err := s.signJWT(user.ID, user.Username, user.Role)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.setSessionCookie(w, r, tok)
	writeJSON(w, http.StatusCreated, map[string]any{"token": tok, "user": user})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	if !s.limiter.allow(s.clientIP(r)) {
		writeErr(w, http.StatusTooManyRequests, "too many authentication attempts")
		return
	}
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	u, err := s.store.GetUserByUsername(r.Context(), strings.TrimSpace(body.Username))
	if err != nil || !checkPassword(u.PasswordHash, body.Password) {
		writeErr(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	tok, err := s.signJWT(u.ID, u.Username, u.Role)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.setSessionCookie(w, r, tok)
	writeJSON(w, http.StatusOK, map[string]any{"token": tok, "user": u})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	c := currentUser(r)
	writeJSON(w, http.StatusOK, map[string]any{"id": c.UserID, "username": c.Username, "role": c.Role})
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tasks, _ := s.store.ListTasks(ctx)
	assets, _ := s.store.ListAssets(ctx, "")
	findings, _ := s.store.ListFindings(ctx, "")
	agents, _ := s.store.ListAgents(ctx)
	evidence, _ := s.store.ListEvidence(ctx, "")
	approvals, _ := s.store.ListApprovals(ctx)
	lessons, _ := s.store.ListLessons(ctx)
	pending, verified := 0, 0
	for _, a := range approvals {
		if a.Status == "pending" {
			pending++
		}
	}
	for _, f := range findings {
		if f.Status == "verified" {
			verified++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"counts": map[string]int{"tasks": len(tasks), "assets": len(assets), "findings": len(findings), "verified_findings": verified, "agents": len(agents), "evidence": len(evidence), "pending_approvals": pending, "lessons": len(lessons)},
		"policy": s.policy, "llm_health": s.pool.Health(), "llm_summary": s.recorder.Summary(),
		"recent_tasks": limitSlice(tasks, 8), "recent_findings": limitSlice(findings, 8),
	})
}

func (s *Server) handleListActivity(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	list, err := s.store.ListActivity(r.Context(), r.URL.Query().Get("task_id"), limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, list)
}
func (s *Server) handleListTasks(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListTasks(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, list)
}
func (s *Server) handleCreateTask(w http.ResponseWriter, r *http.Request) {
	var req db.Task
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	t, err := s.engine.StartTask(r.Context(), req)
	if err != nil {
		st := http.StatusBadRequest
		if errors.Is(err, intercept.ErrTargetDenied) ||
			errors.Is(err, agent.ErrWorkflowAuthorizationRequired) ||
			errors.Is(err, agent.ErrOwnershipRequired) ||
			errors.Is(err, agent.ErrPermissionRequired) ||
			errors.Is(err, agent.ErrScopeMismatch) ||
			errors.Is(err, agent.ErrBeginnerModeBlocked) {
			st = http.StatusForbidden
		}
		writeErr(w, st, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, t)
}

func (s *Server) handleWorkflowPresets(w http.ResponseWriter, r *http.Request) {
	beginner := agent.BeginnerModeEnabled(r.Context(), s.store)
	phases := agent.WorkflowPhases()
	presets := agent.WorkflowPresets()
	if beginner {
		safePhases := make([]agent.WorkflowPhase, 0, len(phases))
		for _, ph := range phases {
			if ph.ID != "exploitation" {
				safePhases = append(safePhases, ph)
			}
		}
		phases = safePhases
		safe := make([]agent.WorkflowPreset, 0, len(presets))
		for _, p := range presets {
			if p.BeginnerSafe {
				safe = append(safe, p)
			}
		}
		presets = safe
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"phases":        phases,
		"presets":       presets,
		"beginner_mode": beginner,
	})
}
func (s *Server) handleGetTask(w http.ResponseWriter, r *http.Request) {
	t, err := s.store.GetTask(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, t)
}
func (s *Server) handleTaskGraph(w http.ResponseWriter, r *http.Request) {
	g, err := s.store.GetExplorationGraph(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, g)
}
func (s *Server) handleTaskTranscript(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListActivity(r.Context(), r.PathValue("id"), 500)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if agentFilter := strings.TrimSpace(r.URL.Query().Get("agent_id")); agentFilter != "" {
		filtered := make([]db.ActivityEvent, 0, len(list))
		for _, ev := range list {
			if ev.AgentID == agentFilter {
				filtered = append(filtered, ev)
			}
		}
		list = filtered
	}
	writeJSON(w, http.StatusOK, list)
}
func (s *Server) handleTaskPause(w http.ResponseWriter, r *http.Request) {
	if err := s.engine.Pause(r.Context(), r.PathValue("id")); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
func (s *Server) handleTaskResume(w http.ResponseWriter, r *http.Request) {
	if err := s.engine.Resume(r.Context(), r.PathValue("id")); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
func (s *Server) handleTaskCancel(w http.ResponseWriter, r *http.Request) {
	if err := s.engine.Cancel(r.Context(), r.PathValue("id")); err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
func (s *Server) handleTaskSteer(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Note string `json:"note"`
	}
	if err := readJSON(r, &body); err != nil || strings.TrimSpace(body.Note) == "" {
		writeErr(w, http.StatusBadRequest, "note is required")
		return
	}
	t, err := s.engine.Steer(r.Context(), r.PathValue("id"), body.Note)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, t)
}
func (s *Server) handleTaskRotation(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ProviderChain   []string `json:"provider_chain"`
		RotateProviders bool     `json:"rotate_providers"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	t, err := s.store.GetTask(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	t.ProviderChain, t.RotateProviders = body.ProviderChain, body.RotateProviders
	if err := s.store.UpdateTask(r.Context(), t); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, t)
}
func (s *Server) handleEmergencyKill(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]int{"stopped": s.engine.EmergencyKill(r.Context())})
}
func (s *Server) handleListCompanies(w http.ResponseWriter, r *http.Request) {
	l, err := s.store.ListCompanies(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, l)
}
func (s *Server) handleCreateCompany(w http.ResponseWriter, r *http.Request) {
	var c db.Company
	if err := readJSON(r, &c); err != nil || strings.TrimSpace(c.Name) == "" {
		writeErr(w, http.StatusBadRequest, "company name is required")
		return
	}
	s2, err := s.store.CreateCompany(r.Context(), c)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, s2)
}
func (s *Server) handleListAssets(w http.ResponseWriter, r *http.Request) {
	l, err := s.store.ListAssets(r.Context(), r.URL.Query().Get("q"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, l)
}
func (s *Server) handleUpsertAsset(w http.ResponseWriter, r *http.Request) {
	var a db.Asset
	if err := readJSON(r, &a); err != nil || strings.TrimSpace(a.Value) == "" {
		writeErr(w, http.StatusBadRequest, "asset value is required")
		return
	}
	if a.Kind == "" {
		a.Kind = "service"
	}
	saved, err := s.store.UpsertAsset(r.Context(), a)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, saved)
}
func (s *Server) handleAddAssetEdge(w http.ResponseWriter, r *http.Request) {
	var e db.AssetEdge
	if err := readJSON(r, &e); err != nil || e.FromAssetID == "" || e.ToAssetID == "" {
		writeErr(w, http.StatusBadRequest, "from_asset_id and to_asset_id required")
		return
	}
	if e.Relation == "" {
		e.Relation = "depends_on"
	}
	saved, err := s.store.AddAssetEdge(r.Context(), e)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, saved)
}
func (s *Server) handleAssetGraph(w http.ResponseWriter, r *http.Request) {
	g, err := s.store.GetAssetGraph(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, g)
}
func (s *Server) handleListFindings(w http.ResponseWriter, r *http.Request) {
	l, err := s.store.ListFindings(r.Context(), r.URL.Query().Get("task_id"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, l)
}
func (s *Server) handleCreateFinding(w http.ResponseWriter, r *http.Request) {
	var f report.Finding
	if err := readJSON(r, &f); err != nil || strings.TrimSpace(f.Title) == "" || strings.TrimSpace(f.TaskID) == "" {
		writeErr(w, http.StatusBadRequest, "task_id and title are required")
		return
	}
	if f.Severity == "" {
		f.Severity = "info"
	}
	if f.Status == "" {
		f.Status = "candidate"
	}
	if strings.TrimSpace(f.VerificationTier) != "" {
		tier, terr := report.ParseVerificationTier(f.VerificationTier)
		if terr != nil {
			writeErr(w, http.StatusBadRequest, terr.Error())
			return
		}
		f.VerificationTier = tier
	}
	if err := s.validateFindingEvidence(r, f); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	saved, err := s.store.CreateFinding(r.Context(), f)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, saved)
}
func (s *Server) validateFindingEvidence(r *http.Request, f report.Finding) error {
	required := map[string]string{
		"tested_route": f.TestedRoute, "preconditions": f.Preconditions, "outcome": f.Outcome,
		"measured_impact": f.MeasuredImpact, "counterevidence": f.Counterevidence,
		"confidence_rationale": f.ConfidenceRationale, "test_bounds": f.TestBounds,
	}
	for name, value := range required {
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("finding requires non-empty %s", name)
		}
	}
	if len(f.EvidenceIDs) == 0 && len(f.TrafficIDs) == 0 {
		return errors.New("finding requires at least one live evidence or traffic reference")
	}
	evList, _ := s.store.ListEvidence(r.Context(), f.TaskID)
	knownEv := map[string]bool{}
	for _, ev := range evList {
		knownEv[ev.ID] = true
	}
	for _, id := range f.EvidenceIDs {
		if !knownEv[id] {
			return fmt.Errorf("evidence reference %q not found for task", id)
		}
	}
	trList, _ := s.store.ListTraffic(r.Context(), f.TaskID)
	knownTr := map[string]bool{}
	for _, tr := range trList {
		knownTr[tr.ID] = true
	}
	for _, id := range f.TrafficIDs {
		if !knownTr[id] {
			return fmt.Errorf("traffic reference %q not found for task", id)
		}
	}
	return nil
}

func (s *Server) handleVerifyFinding(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Status              string `json:"status"`
		Counterevidence     string `json:"counterevidence"`
		ConfidenceRationale string `json:"confidence_rationale"`
		RetestStatus        string `json:"retest_status"`
		VerificationTier    string `json:"verification_tier"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	f, err := s.store.GetFinding(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	if body.Status != "verified" && body.Status != "refuted" && body.Status != "needs_review" && body.Status != "candidate" {
		writeErr(w, http.StatusBadRequest, "invalid status")
		return
	}
	suppliedTier := strings.TrimSpace(body.VerificationTier) != ""
	var suppliedParsed string
	if suppliedTier {
		tier, terr := report.ParseVerificationTier(body.VerificationTier)
		if terr != nil {
			writeErr(w, http.StatusBadRequest, terr.Error())
			return
		}
		suppliedParsed = tier
	}
	f.Status, f.VerifiedBy = body.Status, currentUser(r).Username
	if body.Counterevidence != "" {
		f.Counterevidence = body.Counterevidence
	}
	if body.ConfidenceRationale != "" {
		f.ConfidenceRationale = body.ConfidenceRationale
	}
	if body.RetestStatus != "" {
		f.RetestStatus = body.RetestStatus
	}
	if body.Status == "verified" || body.Status == "refuted" {
		result := "confirmed"
		if body.Status == "refuted" {
			result = "refuted"
		}
		tier := report.DefaultTierForResult(result, "operator_review")
		if suppliedTier {
			tier = suppliedParsed
		} else if report.VerificationTierRank(f.VerificationTier) > report.VerificationTierRank(tier) {
			tier = f.VerificationTier
		}
		if suppliedTier || report.VerificationTierRank(tier) >= report.VerificationTierRank(f.VerificationTier) {
			f.VerificationTier = tier
		}
		if v, verr := s.store.AddVerification(r.Context(), db.Verification{
			FindingID: f.ID, TaskID: f.TaskID, Verifier: f.VerifiedBy, Method: "operator_review",
			Result: result, Tier: tier, EvidenceIDs: f.EvidenceIDs, TrafficIDs: f.TrafficIDs,
			Notes: strings.TrimSpace(body.Counterevidence), Counterevidence: f.Counterevidence,
		}); verr == nil {
			f.VerificationID = v.ID
		}
	} else if suppliedTier && report.VerificationTierRank(suppliedParsed) > report.VerificationTierRank(f.VerificationTier) {
		f.VerificationTier = suppliedParsed
	}
	if err := s.store.UpdateFinding(r.Context(), f); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, f)
}
func (s *Server) handleExportReport(w http.ResponseWriter, r *http.Request) {
	t, err := s.store.GetTask(r.Context(), r.PathValue("taskId"))
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	findings, err := s.store.ListFindings(r.Context(), t.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	bundle := report.BuildBundle(t.ID, t.Title, t.Goal, t.Status, t.Scope, findings)
	bundle.Summary = t.Summary
	switch strings.ToLower(r.URL.Query().Get("format")) {
	case "csv":
		if t.Status == "incomplete" || t.Status == "failed" {
			writeErr(w, http.StatusConflict, "cannot export CSV for incomplete review: "+t.Summary)
			return
		}
		data, _ := report.RenderCSV(bundle.Findings)
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		_, _ = w.Write(data)
	case "md", "markdown":
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		_, _ = w.Write([]byte(report.RenderMarkdown(bundle)))
	default:
		data, _ := report.RenderJSON(bundle)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(data)
	}
}
func (s *Server) handleListEvidence(w http.ResponseWriter, r *http.Request) {
	l, err := s.store.ListEvidence(r.Context(), r.URL.Query().Get("task_id"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, l)
}
func (s *Server) handleAddEvidence(w http.ResponseWriter, r *http.Request) {
	var ev db.Evidence
	if err := readJSON(r, &ev); err != nil || strings.TrimSpace(ev.Content) == "" {
		writeErr(w, http.StatusBadRequest, "content is required")
		return
	}
	if ev.Kind == "" {
		ev.Kind = "document"
	}
	if ev.Source == "" {
		ev.Source = currentUser(r).Username
	}
	saved, err := s.store.AddEvidence(r.Context(), ev)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, saved)
}
func (s *Server) handleListTraffic(w http.ResponseWriter, r *http.Request) {
	l, err := s.store.ListTraffic(r.Context(), r.URL.Query().Get("task_id"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, l)
}
func (s *Server) handleAppendTraffic(w http.ResponseWriter, r *http.Request) {
	var tr traffic.Receipt
	if err := readJSON(r, &tr); err != nil || strings.TrimSpace(tr.Target) == "" {
		writeErr(w, http.StatusBadRequest, "target is required")
		return
	}
	saved, err := s.store.AppendTraffic(r.Context(), tr)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, saved)
}
func (s *Server) handleVerifyTraffic(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListTraffic(r.Context(), "")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	ok, idx, verr := traffic.VerifyChain(list)
	msg := ""
	if verr != nil {
		msg = verr.Error()
	}
	writeJSON(w, http.StatusOK, map[string]any{"valid": ok, "count": len(list), "failing_index": idx, "error": msg})
}
func (s *Server) handleListLLMProfiles(w http.ResponseWriter, r *http.Request) {
	l, err := s.store.ListLLMProfiles(r.Context(), false)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, l)
}
func (s *Server) handleUpsertLLMProfile(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID            string            `json:"id"`
		Name          string            `json:"name"`
		Provider      string            `json:"provider"`
		BaseURL       string            `json:"base_url"`
		Model         string            `json:"model"`
		APIKey        string            `json:"api_key"`
		Enabled       bool              `json:"enabled"`
		Priority      int               `json:"priority"`
		ContextWindow int               `json:"context_window"`
		MaxRetries    int               `json:"max_retries"`
		BreakerThresh int               `json:"breaker_threshold"`
		CooldownSec   int               `json:"cooldown_seconds"`
		AWSRegion     string            `json:"aws_region"`
		ExtraHeaders  map[string]string `json:"extra_headers"`
	}
	if err := readJSON(r, &body); err != nil || strings.TrimSpace(body.Name) == "" || strings.TrimSpace(body.BaseURL) == "" {
		writeErr(w, http.StatusBadRequest, "name and base_url are required")
		return
	}
	saved, err := s.store.UpsertLLMProfile(r.Context(), llmpool.Profile{ID: body.ID, Name: body.Name, Provider: body.Provider, BaseURL: body.BaseURL, Model: body.Model, APIKey: body.APIKey, Enabled: body.Enabled, Priority: body.Priority, ContextWindow: body.ContextWindow, MaxRetries: body.MaxRetries, BreakerThresh: body.BreakerThresh, CooldownSec: body.CooldownSec, AWSRegion: body.AWSRegion, ExtraHeaders: body.ExtraHeaders})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.reloadPool(r.Context())
	writeJSON(w, http.StatusCreated, saved)
}
func (s *Server) handleDeleteLLMProfile(w http.ResponseWriter, r *http.Request) {
	if err := s.store.DeleteLLMProfile(r.Context(), r.PathValue("id")); err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	_ = s.reloadPool(r.Context())
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
func (s *Server) handleGetLLMBindings(w http.ResponseWriter, r *http.Request) {
	b, err := s.store.GetLLMBindings(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, b)
}
func (s *Server) handleSetLLMBinding(w http.ResponseWriter, r *http.Request) {
	var body struct{ RoleName, ProfileID string }
	if err := readJSON(r, &body); err != nil || body.RoleName == "" || body.ProfileID == "" {
		writeErr(w, http.StatusBadRequest, "role_name and profile_id required")
		return
	}
	if err := s.store.SetLLMBinding(r.Context(), body.RoleName, body.ProfileID); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.reloadPool(r.Context())
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
func (s *Server) handleLLMHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.pool.Health())
}
func (s *Server) handleLLMUsage(w http.ResponseWriter, r *http.Request) {
	recs, err := s.store.ListLLMUsage(r.Context(), 100)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"summary": s.recorder.Summary(), "records": recs})
}
func (s *Server) handleResetBreaker(w http.ResponseWriter, r *http.Request) {
	if err := s.pool.ResetBreaker(r.PathValue("id")); err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
func (s *Server) handleListAgents(w http.ResponseWriter, r *http.Request) {
	l, err := s.store.ListAgents(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, l)
}
func (s *Server) handleGetAgent(w http.ResponseWriter, r *http.Request) {
	a, err := s.store.GetAgent(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, a)
}
func (s *Server) handleUpdatePrompt(w http.ResponseWriter, r *http.Request) {
	var body struct{ Prompt, Note string }
	if err := readJSON(r, &body); err != nil || strings.TrimSpace(body.Prompt) == "" {
		writeErr(w, http.StatusBadRequest, "prompt is required")
		return
	}
	a, pv, err := s.store.UpdateAgentPrompt(r.Context(), r.PathValue("id"), body.Prompt, currentUser(r).Username, body.Note)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"agent": a, "version": pv})
}
func (s *Server) handleListPromptVersions(w http.ResponseWriter, r *http.Request) {
	l, err := s.store.ListPromptVersions(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, l)
}
func (s *Server) handleListTools(w http.ResponseWriter, r *http.Request) {
	l, err := s.store.ListTools(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, l)
}
func (s *Server) handleUpsertTool(w http.ResponseWriter, r *http.Request) {
	var t db.ToolRecord
	if err := readJSON(r, &t); err != nil || strings.TrimSpace(t.Name) == "" {
		writeErr(w, http.StatusBadRequest, "name is required")
		return
	}
	saved, err := s.store.UpsertTool(r.Context(), t)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, saved)
}
func (s *Server) handleListMCPServers(w http.ResponseWriter, r *http.Request) {
	l, err := s.store.ListMCPServers(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, l)
}
func (s *Server) handleUpsertMCPServer(w http.ResponseWriter, r *http.Request) {
	var cfg mcphttp.ServerConfig
	if err := readJSON(r, &cfg); err != nil || strings.TrimSpace(cfg.Name) == "" {
		writeErr(w, http.StatusBadRequest, "name is required")
		return
	}
	if cfg.Transport == "" {
		cfg.Transport = "http"
	}
	cfg.Transport = strings.ToLower(strings.TrimSpace(cfg.Transport))
	switch cfg.Transport {
	case "stdio":
		if strings.TrimSpace(cfg.Command) == "" {
			writeErr(w, http.StatusBadRequest, "stdio MCP server requires command")
			return
		}
	case "http", "sse":
		if strings.TrimSpace(cfg.Endpoint) == "" {
			writeErr(w, http.StatusBadRequest, "http/sse MCP server requires endpoint")
			return
		}
	default:
		writeErr(w, http.StatusBadRequest, "transport must be http, sse, or stdio")
		return
	}
	saved, err := s.store.UpsertMCPServer(r.Context(), cfg)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, saved)
}
func (s *Server) handleDeleteMCPServer(w http.ResponseWriter, r *http.Request) {
	if err := s.store.DeleteMCPServer(r.Context(), r.PathValue("id")); err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
func (s *Server) handleListSkills(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, agent.LoadSkills(s.policy.WorkspaceRoot))
}
func (s *Server) handleListGaps(w http.ResponseWriter, r *http.Request) {
	l, err := s.store.ListCapabilityGaps(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, l)
}
func (s *Server) handleAddGap(w http.ResponseWriter, r *http.Request) {
	var g db.CapabilityGap
	if err := readJSON(r, &g); err != nil || strings.TrimSpace(g.Title) == "" {
		writeErr(w, http.StatusBadRequest, "title is required")
		return
	}
	saved, err := s.store.AddCapabilityGap(r.Context(), g)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, saved)
}
func (s *Server) handleListConversations(w http.ResponseWriter, r *http.Request) {
	l, err := s.store.ListConversations(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, l)
}
func (s *Server) handleCreateConversation(w http.ResponseWriter, r *http.Request) {
	var c db.Conversation
	if err := readJSON(r, &c); err != nil || strings.TrimSpace(c.Title) == "" {
		writeErr(w, http.StatusBadRequest, "title is required")
		return
	}
	saved, err := s.store.CreateConversation(r.Context(), c)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, saved)
}
func (s *Server) handleListMessages(w http.ResponseWriter, r *http.Request) {
	l, err := s.store.ListMessages(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, l)
}
func (s *Server) handleSendMessage(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Content  string `json:"content"`
		Parallel bool   `json:"parallel"`
	}
	if err := readJSON(r, &body); err != nil || strings.TrimSpace(body.Content) == "" {
		writeErr(w, http.StatusBadRequest, "content is required")
		return
	}
	msgs, err := s.engine.SendMessage(r.Context(), r.PathValue("id"), body.Content, body.Parallel)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, msgs)
}
func (s *Server) handleListTargetRules(w http.ResponseWriter, r *http.Request) {
	l, err := s.store.ListTargetRules(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, l)
}
func (s *Server) handleAddTargetRule(w http.ResponseWriter, r *http.Request) {
	var rule intercept.TargetRule
	if err := readJSON(r, &rule); err != nil || strings.TrimSpace(rule.Pattern) == "" || (rule.Action != intercept.ActionAllow && rule.Action != intercept.ActionBlock) {
		writeErr(w, http.StatusBadRequest, "valid pattern and action (allow|block) required")
		return
	}
	saved, err := s.store.AddTargetRule(r.Context(), rule)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, saved)
}
func (s *Server) handleDeleteTargetRule(w http.ResponseWriter, r *http.Request) {
	if err := s.store.DeleteTargetRule(r.Context(), r.PathValue("id")); err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
func (s *Server) handleListApprovals(w http.ResponseWriter, r *http.Request) {
	l, err := s.store.ListApprovals(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, l)
}
func (s *Server) handleCreateApproval(w http.ResponseWriter, r *http.Request) {
	var a db.Approval
	if err := readJSON(r, &a); err != nil || strings.TrimSpace(a.Action) == "" {
		writeErr(w, http.StatusBadRequest, "action is required")
		return
	}
	saved, err := s.store.CreateApproval(r.Context(), a)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, saved)
}
func (s *Server) handleDecideApproval(w http.ResponseWriter, r *http.Request) {
	var body struct{ Status string }
	if err := readJSON(r, &body); err != nil || (body.Status != "approved" && body.Status != "denied") {
		writeErr(w, http.StatusBadRequest, "status must be approved or denied")
		return
	}
	saved, err := s.store.DecideApproval(r.Context(), r.PathValue("id"), body.Status, currentUser(r).Username)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, saved)
}
func (s *Server) handleListLessons(w http.ResponseWriter, r *http.Request) {
	l, err := s.store.ListLessons(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, l)
}
func (s *Server) handleAddLesson(w http.ResponseWriter, r *http.Request) {
	var l db.Lesson
	if err := readJSON(r, &l); err != nil || strings.TrimSpace(l.Summary) == "" {
		writeErr(w, http.StatusBadRequest, "summary is required")
		return
	}
	switch l.Kind {
	case "", "lesson", "prompt_proposal", "skill_proposal":
	default:
		writeErr(w, http.StatusBadRequest, "kind must be lesson, prompt_proposal, or skill_proposal")
		return
	}
	if l.Kind == "prompt_proposal" || l.Kind == "skill_proposal" {
		if strings.TrimSpace(l.TargetAgentID) == "" || strings.TrimSpace(l.ProposedChange) == "" {
			writeErr(w, http.StatusBadRequest, "proposals require target_agent_id and proposed_change")
			return
		}
	}
	l.Status = "shadow"
	if strings.TrimSpace(l.BenchmarkEvidence) != "" {
		ev, err := agent.ParseBenchmarkEvidence(l.BenchmarkEvidence)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		_ = ev
	}
	saved, err := s.store.AddLesson(r.Context(), l)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, saved)
}

func (s *Server) handleDecideLesson(w http.ResponseWriter, r *http.Request) {
	var body struct{ Status string }
	if err := readJSON(r, &body); err != nil || (body.Status != "approved" && body.Status != "rejected") {
		writeErr(w, http.StatusBadRequest, "status must be approved or rejected")
		return
	}
	id := r.PathValue("id")
	if body.Status == "approved" {
		var target db.Lesson
		found := false
		if list, err := s.store.ListLessons(r.Context()); err == nil {
			for _, l := range list {
				if l.ID == id {
					target, found = l, true
					break
				}
			}
		}
		if !found {
			writeErr(w, http.StatusNotFound, "lesson not found")
			return
		}
		if err := agent.ValidateLessonApproval(target.Kind, target.BenchmarkEvidence); err != nil {
			writeErr(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
	}
	saved, err := s.store.DecideLesson(r.Context(), id, body.Status, currentUser(r).Username)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, saved)
}
func (s *Server) handleListTriggers(w http.ResponseWriter, r *http.Request) {
	l, err := s.store.ListTriggers(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, l)
}
func (s *Server) handleUpsertTrigger(w http.ResponseWriter, r *http.Request) {
	var t db.Trigger
	if err := readJSON(r, &t); err != nil || strings.TrimSpace(t.Name) == "" {
		writeErr(w, http.StatusBadRequest, "name is required")
		return
	}
	saved, err := s.store.UpsertTrigger(r.Context(), t)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, saved)
}
func (s *Server) handleFireTrigger(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct{ Event string }
	_ = readJSON(r, &body)
	triggers, err := s.store.ListTriggers(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, tr := range triggers {
		if tr.ID == id {
			conv, err := s.engine.FireTrigger(r.Context(), tr, body.Event)
			if err != nil {
				writeErr(w, http.StatusInternalServerError, err.Error())
				return
			}
			writeJSON(w, http.StatusCreated, conv)
			return
		}
	}
	writeErr(w, http.StatusNotFound, "trigger not found")
}
func (s *Server) handleListSchedules(w http.ResponseWriter, r *http.Request) {
	l, err := s.store.ListSchedules(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, l)
}
func (s *Server) handleUpsertSchedule(w http.ResponseWriter, r *http.Request) {
	var sch db.Schedule
	if err := readJSON(r, &sch); err != nil || strings.TrimSpace(sch.Name) == "" {
		writeErr(w, http.StatusBadRequest, "name is required")
		return
	}
	if sch.NextRunAt == nil && sch.Enabled {
		next := time.Now().UTC().Add(time.Duration(max(60, sch.IntervalSeconds)) * time.Second)
		sch.NextRunAt = &next
	}
	saved, err := s.store.UpsertSchedule(r.Context(), sch)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, saved)
}
func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	settings, err := s.store.ListSettings(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	ready, label := s.llmStatusLabel()
	resp := map[string]any{
		"policy": s.policy, "settings": settings, "egress_profile": s.gov.Profile(),
		"private_llm_endpoints": s.gov.AllowedPrivateEndpoints(),
		"beginner_mode":         agent.BeginnerModeEnabled(r.Context(), s.store),
		"llm_ready":             ready,
		"llm_provider_label":    label,
	}
	if gateCfg, gerr := agent.ControlGateConfig(r.Context(), s.store); gerr == nil {
		resp["control_gate"] = gateCfg
	} else {
		resp["control_gate_error"] = gerr.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}
func (s *Server) handleSetSetting(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Key       string `json:"key"`
		Value     string `json:"value"`
		Encrypted bool   `json:"encrypted"`
		Confirm   string `json:"confirm"`
	}
	if err := readJSON(r, &body); err != nil || strings.TrimSpace(body.Key) == "" {
		writeErr(w, http.StatusBadRequest, "key is required")
		return
	}
	switch body.Key {
	case agent.SettingBeginnerMode:
		low := strings.ToLower(strings.TrimSpace(body.Value))
		switch low {
		case "true", "1", "on", "yes":
			body.Value = "true"
		case "false", "0", "off", "no":
			if body.Confirm != agent.BeginnerDisableConfirmToken {
				writeErr(w, http.StatusBadRequest, "disabling Beginner Mode requires explicit confirm token")
				return
			}
			body.Value = "false"
		default:
			writeErr(w, http.StatusBadRequest, "safety.beginner_mode must be true or false")
			return
		}
		_, _ = s.store.AddAudit(r.Context(), db.AuditEntry{
			Actor: currentUser(r).Username, Tool: "safety_mode", Target: agent.SettingBeginnerMode,
			Command: "set beginner_mode=" + body.Value, Result: "updated", Status: "ok",
		})
	case agent.SettingGateMode:
		if _, err := intercept.ParseGateMode(body.Value); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	case agent.SettingGateRules:
		if _, err := intercept.ParseGateRules(body.Value); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if err := s.store.SetSetting(r.Context(), body.Key, body.Value, body.Encrypted); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// StartBackground restarts unfinished tasks from persistent state and runs the
// periodic schedule runner. Call once during process startup.
func (s *Server) StartBackground(ctx context.Context) {
	s.engine.Recover(ctx)
	go s.runScheduleLoop(ctx)
	go s.runRetentionLoop(ctx)
	go s.runGRCScheduleLoop(ctx)
}

func (s *Server) runRetentionLoop(ctx context.Context) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	prune := func() {
		days := 30
		if v, err := strconv.Atoi(strings.TrimSpace(os.Getenv("ARES_SIEM_RETENTION_DAYS"))); err == nil && v >= 1 {
			days = v
		}
		maxCaps := 50
		if v, err := strconv.Atoi(strings.TrimSpace(os.Getenv("ARES_MAX_CAPTURES"))); err == nil && v >= 1 {
			maxCaps = v
		}
		_, _ = s.store.PruneSIEMEvents(ctx, time.Now().UTC().Add(-time.Duration(days)*24*time.Hour).Unix())
		_, _ = s.store.PrunePacketCaptures(ctx, maxCaps)
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			prune()
		}
	}
}

func (s *Server) runScheduleLoop(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.runDueSchedules(ctx)
		}
	}
}

func (s *Server) runDueSchedules(ctx context.Context) {
	schedules, err := s.store.ListSchedules(ctx)
	if err != nil {
		return
	}
	now := time.Now().UTC()
	for _, sch := range schedules {
		if !sch.Enabled || sch.NextRunAt == nil || sch.NextRunAt.After(now) {
			continue
		}
		if strings.TrimSpace(sch.Goal) != "" {
			_, _ = s.engine.StartTask(ctx, db.Task{
				Title: sch.Name, Goal: sch.Goal, Scope: sch.Scope, MaxRounds: 4, Concurrency: 4,
			})
		}
		last := now
		next := now.Add(time.Duration(max(60, sch.IntervalSeconds)) * time.Second)
		sch.LastRunAt = &last
		sch.NextRunAt = &next
		_, _ = s.store.UpsertSchedule(ctx, sch)
	}
}

// seedDefaultLLM installs the operator-configured default profile and default
// role bindings when no LLM profiles exist yet.
func (s *Server) seedDefaultLLM(ctx context.Context) error {
	profiles, err := s.store.ListLLMProfiles(ctx, false)
	if err != nil {
		return err
	}
	if len(profiles) > 0 {
		return nil
	}
	model := strings.TrimSpace(os.Getenv("ARES_DEFAULT_LLM_MODEL"))
	provider := strings.TrimSpace(os.Getenv("ARES_DEFAULT_LLM_PROVIDER"))
	baseURL := strings.TrimSpace(os.Getenv("ARES_DEFAULT_LLM_BASE_URL"))
	if model == "" && provider == "" && baseURL == "" {
		return nil
	}
	if provider == "" {
		provider = llmpool.ProviderOllama
	}
	if model == "" {
		model = "qwen3.5:4b"
	}
	if baseURL == "" {
		baseURL = "http://host.docker.internal:11434/v1"
	}
	prof, err := s.store.UpsertLLMProfile(ctx, llmpool.Profile{
		Name: "Default " + provider, Provider: provider, BaseURL: baseURL, Model: model,
		APIKey: os.Getenv("ARES_DEFAULT_LLM_API_KEY"), Enabled: true, Priority: 1,
		ContextWindow: 32768, MaxRetries: 2, BreakerThresh: 3, CooldownSec: 60,
		AWSRegion: os.Getenv("ARES_DEFAULT_LLM_AWS_REGION"),
	})
	if err != nil {
		return err
	}
	for _, role := range []string{"planner", "worker", "main", "goals", "chat"} {
		if err := s.store.SetLLMBinding(ctx, role, prof.ID); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) handleUpdateAgent(w http.ResponseWriter, r *http.Request) {
	existing, err := s.store.GetAgent(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	var body struct {
		Name             *string   `json:"name"`
		Category         *string   `json:"category"`
		RoleSummary      *string   `json:"role_summary"`
		SystemPrompt     *string   `json:"system_prompt"`
		BoundProfileRole *string   `json:"bound_profile_role"`
		AllowedTools     *[]string `json:"allowed_tools"`
		AllowedMCP       *[]string `json:"allowed_mcp"`
		WebSearchEnabled *bool     `json:"web_search_enabled"`
		ShellEnabled     *bool     `json:"shell_enabled"`
		Enabled          *bool     `json:"enabled"`
		Note             string    `json:"note"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if body.Name != nil && strings.TrimSpace(*body.Name) != "" {
		existing.Name = strings.TrimSpace(*body.Name)
	}
	if body.Category != nil && strings.TrimSpace(*body.Category) != "" {
		existing.Category = strings.TrimSpace(*body.Category)
	}
	if body.RoleSummary != nil {
		existing.RoleSummary = *body.RoleSummary
	}
	if body.SystemPrompt != nil {
		existing.SystemPrompt = *body.SystemPrompt
	}
	if body.BoundProfileRole != nil {
		existing.BoundProfileRole = strings.TrimSpace(*body.BoundProfileRole)
	}
	if body.AllowedTools != nil {
		existing.AllowedTools = *body.AllowedTools
	}
	if body.AllowedMCP != nil {
		existing.AllowedMCP = *body.AllowedMCP
	}
	if body.WebSearchEnabled != nil {
		existing.WebSearchEnabled = *body.WebSearchEnabled
	}
	if body.ShellEnabled != nil {
		existing.ShellEnabled = *body.ShellEnabled
	}
	if body.Enabled != nil {
		existing.Enabled = *body.Enabled
	}
	saved, err := s.store.UpdateAgentConfig(r.Context(), existing, currentUser(r).Username, body.Note)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_, _ = s.store.AddAudit(r.Context(), db.AuditEntry{
		Actor: currentUser(r).Username, AgentID: saved.ID, Tool: "agent_config", Target: saved.ID,
		Command: "update agent configuration", Arguments: body.Note, Result: "agent configuration updated", Status: "ok",
	})
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) handleListToolUnlocks(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListUnlockedTools(r.Context(), r.URL.Query().Get("agent_id"), r.URL.Query().Get("task_id"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleUnlockTool(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if agent.BeginnerModeEnabled(r.Context(), s.store) {
		_, _ = s.store.AddAudit(r.Context(), db.AuditEntry{
			Actor: currentUser(r).Username, Tool: id, Command: "tool_unlock " + id,
			Status: "denied", Error: agent.ErrBeginnerModeBlocked.Error(),
		})
		writeErr(w, http.StatusForbidden, agent.ErrBeginnerModeBlocked.Error())
		return
	}
	tl, err := s.store.GetTool(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	var body struct {
		AgentID string `json:"agent_id"`
		TaskID  string `json:"task_id"`
		Note    string `json:"note"`
	}
	_ = readJSON(r, &body)
	if strings.TrimSpace(body.AgentID) == "" {
		writeErr(w, http.StatusBadRequest, "agent_id is required")
		return
	}
	u := db.ToolUnlock{AgentID: body.AgentID, ToolName: tl.Name, TaskID: body.TaskID}
	if err := s.store.UnlockTool(r.Context(), u); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_, _ = s.store.AddAudit(r.Context(), db.AuditEntry{
		Actor: currentUser(r).Username, TaskID: body.TaskID, AgentID: body.AgentID, Tool: tl.Name,
		Target: body.AgentID, Command: "tool_unlock " + tl.Name, Arguments: body.Note, Result: "deferred tool unlocked", Status: "ok",
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "unlock": u})
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	list, err := s.store.ListAudit(r.Context(), limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleListVerifications(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListVerifications(r.Context(), r.URL.Query().Get("finding_id"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleAddVerification(w http.ResponseWriter, r *http.Request) {
	var v db.Verification
	if err := readJSON(r, &v); err != nil || strings.TrimSpace(v.FindingID) == "" || strings.TrimSpace(v.Result) == "" {
		writeErr(w, http.StatusBadRequest, "finding_id and result are required")
		return
	}
	if v.Verifier == "" {
		v.Verifier = currentUser(r).Username
	}
	if v.Result != "confirmed" && v.Result != "refuted" && v.Result != "inconclusive" {
		writeErr(w, http.StatusBadRequest, "result must be confirmed, refuted, or inconclusive")
		return
	}
	if strings.TrimSpace(v.Tier) == "" {
		v.Tier = report.DefaultTierForResult(v.Result, v.Method)
	} else {
		tier, terr := report.ParseVerificationTier(v.Tier)
		if terr != nil {
			writeErr(w, http.StatusBadRequest, terr.Error())
			return
		}
		v.Tier = tier
	}
	f, err := s.store.GetFinding(r.Context(), v.FindingID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "finding not found")
		return
	}
	if v.TaskID == "" {
		v.TaskID = f.TaskID
	}
	saved, err := s.store.AddVerification(r.Context(), v)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	f.VerificationID = saved.ID
	if report.VerificationTierRank(saved.Tier) >= report.VerificationTierRank(f.VerificationTier) {
		f.VerificationTier = saved.Tier
	}
	if saved.Result == "confirmed" {
		f.Status = "verified"
	} else if saved.Result == "refuted" {
		f.Status = "refuted"
	}
	f.VerifiedBy = saved.Verifier
	if err := s.store.UpdateFinding(r.Context(), f); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, saved)
}

func (s *Server) findMCPServer(r *http.Request) (mcphttp.ServerConfig, bool) {
	servers, err := s.store.ListMCPServers(r.Context())
	if err != nil {
		return mcphttp.ServerConfig{}, false
	}
	id := r.PathValue("id")
	for _, srv := range servers {
		if srv.ID == id || srv.Name == id {
			return srv, true
		}
	}
	return mcphttp.ServerConfig{}, false
}

func (s *Server) handleTestMCPServer(w http.ResponseWriter, r *http.Request) {
	srv, ok := s.findMCPServer(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "MCP server not found")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	start := time.Now()
	tools, err := s.mcpClient.ListTools(ctx, srv)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "tools": tools, "count": len(tools), "duration_ms": time.Since(start).Milliseconds()})
}

func (s *Server) handleMCPTools(w http.ResponseWriter, r *http.Request) {
	srv, ok := s.findMCPServer(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "MCP server not found")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	tools, err := s.mcpClient.ListTools(ctx, srv)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, tools)
}

// handleReplayTraffic actively replays an HTTP request against an in-scope
// target. It enforces both the task/global target gate and egress SSRF policy,
// records the response as a hash-chained receipt, and audits the operator.
func (s *Server) handleReplayTraffic(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TaskID  string            `json:"task_id"`
		Target  string            `json:"target"`
		Method  string            `json:"method"`
		Headers map[string]string `json:"headers"`
		Body    string            `json:"body"`
	}
	if err := readJSON(r, &body); err != nil || strings.TrimSpace(body.Target) == "" {
		writeErr(w, http.StatusBadRequest, "target is required")
		return
	}
	if body.Method == "" {
		body.Method = http.MethodGet
	}
	var scope []string
	var taskRec db.Task
	if strings.TrimSpace(body.TaskID) != "" {
		t, err := s.store.GetTask(r.Context(), body.TaskID)
		if err != nil {
			writeErr(w, http.StatusNotFound, "task not found")
			return
		}
		taskRec = t
		scope = t.Scope
	} else {
		writeErr(w, http.StatusBadRequest, "task_id is required for scoped replay")
		return
	}
	if _, err := agent.ValidateProjectAuthorization(r.Context(), s.store, taskRec.ProjectID, []string{body.Target}); err != nil {
		_, _ = s.store.AddAudit(r.Context(), db.AuditEntry{Actor: currentUser(r).Username, TaskID: body.TaskID, Tool: "traffic_replay", Target: body.Target, Command: body.Method + " " + body.Target, Result: "", Status: "denied", Error: err.Error()})
		writeErr(w, http.StatusForbidden, err.Error())
		return
	}
	methodUpper := strings.ToUpper(strings.TrimSpace(body.Method))
	if (agent.BeginnerModeEnabled(r.Context(), s.store) || taskRec.BeginnerMode) && methodUpper != http.MethodGet && methodUpper != http.MethodHead {
		msg := agent.ErrBeginnerModeBlocked.Error() + ": only GET and HEAD requests allowed in Beginner Mode"
		_, _ = s.store.AddAudit(r.Context(), db.AuditEntry{Actor: currentUser(r).Username, TaskID: body.TaskID, Tool: "traffic_replay", Target: body.Target, Command: methodUpper + " " + body.Target, Result: "", Status: "denied", Error: msg})
		writeErr(w, http.StatusForbidden, msg)
		return
	}
	rules, err := s.store.ListTargetRules(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	gate := intercept.NewTargetGate(rules, len(scope) == 0)
	if len(scope) == 0 && len(rules) > 0 {
		for _, rule := range rules {
			if rule.Action == intercept.ActionAllow {
				gate = intercept.NewTargetGate(rules, false)
				break
			}
		}
	}
	if err := gate.Check(body.Target, scope); err != nil {
		_, _ = s.store.AddAudit(r.Context(), db.AuditEntry{Actor: currentUser(r).Username, TaskID: body.TaskID, Tool: "traffic_replay", Target: body.Target, Command: body.Method + " " + body.Target, Result: "", Status: "denied", Error: err.Error()})
		writeErr(w, http.StatusForbidden, err.Error())
		return
	}
	if _, err := s.gov.ValidateURL(r.Context(), body.Target, false); err != nil {
		_, _ = s.store.AddAudit(r.Context(), db.AuditEntry{Actor: currentUser(r).Username, TaskID: body.TaskID, Tool: "traffic_replay", Target: body.Target, Command: body.Method + " " + body.Target, Result: "", Status: "denied", Error: err.Error()})
		writeErr(w, http.StatusForbidden, err.Error())
		return
	}
	var reqBody io.Reader
	if body.Body != "" {
		reqBody = strings.NewReader(body.Body)
	}
	req, err := http.NewRequestWithContext(r.Context(), strings.ToUpper(body.Method), body.Target, reqBody)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	for k, v := range body.Headers {
		req.Header.Set(k, v)
	}
	resp, err := s.gov.NewClient(false).Do(req)
	if err != nil {
		_, _ = s.store.AddAudit(r.Context(), db.AuditEntry{Actor: currentUser(r).Username, TaskID: body.TaskID, Tool: "traffic_replay", Target: body.Target, Command: body.Method + " " + body.Target, Result: "", Status: "error", Error: err.Error()})
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	defer resp.Body.Close()
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	hdrs := map[string]string{}
	for k := range resp.Header {
		if strings.EqualFold(k, "set-cookie") || strings.EqualFold(k, "authorization") {
			hdrs[k] = "[REDACTED]"
			continue
		}
		hdrs[k] = resp.Header.Get(k)
	}
	receipt := traffic.Receipt{
		TaskID: body.TaskID, Protocol: "https", Method: strings.ToUpper(body.Method), Target: body.Target,
		StatusCode: resp.StatusCode, Headers: hdrs, RequestBody: body.Body, ResponseBody: string(respBytes),
		Source: "replay:" + currentUser(r).Username,
	}
	saved, err := s.store.AppendTraffic(r.Context(), receipt)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_, _ = s.store.AddAudit(r.Context(), db.AuditEntry{Actor: currentUser(r).Username, TaskID: body.TaskID, Tool: "traffic_replay", Target: body.Target, Command: body.Method + " " + body.Target, Result: strconv.Itoa(resp.StatusCode), Status: "ok"})
	writeJSON(w, http.StatusCreated, saved)
}
