package db

import (
	"context"
	"errors"

	"github.com/samurai-io/ares/grc"
	"github.com/samurai-io/ares/intercept"
	"github.com/samurai-io/ares/llmpool"
	"github.com/samurai-io/ares/llmrec"
	"github.com/samurai-io/ares/mcphttp"
	"github.com/samurai-io/ares/netcap"
	"github.com/samurai-io/ares/report"
	"github.com/samurai-io/ares/siem"
	"github.com/samurai-io/ares/traffic"
)

var (
	ErrNotFound = errors.New("db: record not found")
	ErrConflict = errors.New("db: record conflict")
)

// Store abstracts PostgreSQL 16 and in-memory persistence backends.
type Store interface {
	Close()

	// Auth & settings
	UserCount(ctx context.Context) (int, error)
	CreateUser(ctx context.Context, u User) (User, error)
	GetUserByUsername(ctx context.Context, username string) (User, error)
	GetSetting(ctx context.Context, key string) (string, bool, error)
	SetSetting(ctx context.Context, key, value string, encrypted bool) error
	ListSettings(ctx context.Context) (map[string]string, error)

	// Target governance & verified projects
	ListTargetRules(ctx context.Context) ([]intercept.TargetRule, error)
	AddTargetRule(ctx context.Context, r intercept.TargetRule) (intercept.TargetRule, error)
	DeleteTargetRule(ctx context.Context, id string) error
	CreateProject(ctx context.Context, p Project) (Project, error)
	GetProject(ctx context.Context, id string) (Project, error)
	ListProjects(ctx context.Context) ([]Project, error)
	UpdateProject(ctx context.Context, p Project) error
	DeleteProject(ctx context.Context, id string) error
	CreateProposal(ctx context.Context, ap AssistantProposal) (AssistantProposal, error)
	GetProposal(ctx context.Context, id string) (AssistantProposal, error)
	ListProposals(ctx context.Context, conversationID string) ([]AssistantProposal, error)
	UpdateProposal(ctx context.Context, ap AssistantProposal) error

	// Asset graph
	CreateCompany(ctx context.Context, c Company) (Company, error)
	ListCompanies(ctx context.Context) ([]Company, error)
	UpsertAsset(ctx context.Context, a Asset) (Asset, error)
	ListAssets(ctx context.Context, query string) ([]Asset, error)
	AddAssetEdge(ctx context.Context, e AssetEdge) (AssetEdge, error)
	ListAssetEdges(ctx context.Context) ([]AssetEdge, error)
	AddObservation(ctx context.Context, o Observation) (Observation, error)
	GetAssetGraph(ctx context.Context) (AssetGraph, error)

	// Tasks & exploration graph
	CreateTask(ctx context.Context, t Task) (Task, error)
	GetTask(ctx context.Context, id string) (Task, error)
	ListTasks(ctx context.Context) ([]Task, error)
	UpdateTask(ctx context.Context, t Task) error
	FinishReview(ctx context.Context, t Task) error
	CreateGoal(ctx context.Context, g Goal) (Goal, error)
	ListGoals(ctx context.Context, taskID string) ([]Goal, error)
	UpdateGoal(ctx context.Context, g Goal) error
	CreateIntent(ctx context.Context, in Intent) (Intent, error)
	ListIntents(ctx context.Context, taskID string) ([]Intent, error)
	UpdateIntent(ctx context.Context, in Intent) error
	ClaimIntent(ctx context.Context, id string) (Intent, error)
	AddFact(ctx context.Context, f Fact) (Fact, error)
	ListFacts(ctx context.Context, taskID string) ([]Fact, error)
	GetExplorationGraph(ctx context.Context, taskID string) (ExplorationGraph, error)

	// Evidence, traffic, findings & verification
	AddEvidence(ctx context.Context, e Evidence) (Evidence, error)
	ListEvidence(ctx context.Context, taskID string) ([]Evidence, error)
	AppendTraffic(ctx context.Context, r traffic.Receipt) (traffic.Receipt, error)
	ListTraffic(ctx context.Context, taskID string) ([]traffic.Receipt, error)
	CreateFinding(ctx context.Context, f report.Finding) (report.Finding, error)
	GetFinding(ctx context.Context, id string) (report.Finding, error)
	ListFindings(ctx context.Context, taskID string) ([]report.Finding, error)
	UpdateFinding(ctx context.Context, f report.Finding) error
	AddVerification(ctx context.Context, v Verification) (Verification, error)
	GetVerification(ctx context.Context, id string) (Verification, error)
	ListVerifications(ctx context.Context, findingID string) ([]Verification, error)
	AppendActivity(ctx context.Context, ev ActivityEvent) (ActivityEvent, error)
	ListActivity(ctx context.Context, taskID string, limit int) ([]ActivityEvent, error)

	// Audit log
	AddAudit(ctx context.Context, a AuditEntry) (AuditEntry, error)
	ListAudit(ctx context.Context, limit int) ([]AuditEntry, error)

	// LLM gateway
	UpsertLLMProfile(ctx context.Context, p llmpool.Profile) (llmpool.Profile, error)
	ListLLMProfiles(ctx context.Context, includeSecrets bool) ([]llmpool.Profile, error)
	DeleteLLMProfile(ctx context.Context, id string) error
	SetLLMBinding(ctx context.Context, roleName, profileID string) error
	GetLLMBindings(ctx context.Context) (map[string]string, error)
	SaveBreakerState(ctx context.Context, b llmpool.BreakerState) error
	ListBreakerStates(ctx context.Context) ([]llmpool.BreakerState, error)
	AddLLMUsage(ctx context.Context, rec llmrec.Record) error
	ListLLMUsage(ctx context.Context, limit int) ([]llmrec.Record, error)

	// Agents, prompts, tools, MCP, skills
	UpsertAgent(ctx context.Context, a AgentRecord) (AgentRecord, error)
	ListAgents(ctx context.Context) ([]AgentRecord, error)
	GetAgent(ctx context.Context, id string) (AgentRecord, error)
	UpdateAgentPrompt(ctx context.Context, agentID, prompt, author, note string) (AgentRecord, PromptVersion, error)
	UpdateAgentConfig(ctx context.Context, a AgentRecord, author, note string) (AgentRecord, error)
	ListPromptVersions(ctx context.Context, agentID string) ([]PromptVersion, error)
	UpsertMCPServer(ctx context.Context, s mcphttp.ServerConfig) (mcphttp.ServerConfig, error)
	ListMCPServers(ctx context.Context) ([]mcphttp.ServerConfig, error)
	DeleteMCPServer(ctx context.Context, id string) error
	UpsertTool(ctx context.Context, t ToolRecord) (ToolRecord, error)
	ListTools(ctx context.Context) ([]ToolRecord, error)
	GetTool(ctx context.Context, nameOrID string) (ToolRecord, error)
	IncrementToolUsage(ctx context.Context, toolID string) error
	UnlockTool(ctx context.Context, u ToolUnlock) error
	ListUnlockedTools(ctx context.Context, agentID, taskID string) ([]ToolUnlock, error)
	AddSkillUsage(ctx context.Context, s SkillUsage) error
	AddCapabilityGap(ctx context.Context, g CapabilityGap) (CapabilityGap, error)
	ListCapabilityGaps(ctx context.Context) ([]CapabilityGap, error)

	// Memory, conversations, lessons, approvals
	CreateConversation(ctx context.Context, c Conversation) (Conversation, error)
	GetConversation(ctx context.Context, id string) (Conversation, error)
	ListConversations(ctx context.Context) ([]Conversation, error)
	AddMessage(ctx context.Context, m Message) (Message, error)
	ListMessages(ctx context.Context, conversationID string) ([]Message, error)
	AddLesson(ctx context.Context, l Lesson) (Lesson, error)
	ListLessons(ctx context.Context) ([]Lesson, error)
	DecideLesson(ctx context.Context, id, status, reviewer string) (Lesson, error)
	CreateApproval(ctx context.Context, a Approval) (Approval, error)
	GetApproval(ctx context.Context, id string) (Approval, error)
	ListApprovals(ctx context.Context) ([]Approval, error)
	DecideApproval(ctx context.Context, id, status, reviewer string) (Approval, error)

	// Triggers & schedules
	UpsertTrigger(ctx context.Context, t Trigger) (Trigger, error)
	ListTriggers(ctx context.Context) ([]Trigger, error)
	UpsertSchedule(ctx context.Context, s Schedule) (Schedule, error)
	ListSchedules(ctx context.Context) ([]Schedule, error)

	// SOC, SIEM & Packet Analyzer
	AddSIEMEvents(ctx context.Context, events []siem.Event) ([]siem.Event, error)
	ListSIEMEvents(ctx context.Context, limit int) ([]siem.Event, error)
	QuerySIEMEvents(ctx context.Context, q, category, severity, source string, limit int) ([]siem.Event, error)
	PruneSIEMEvents(ctx context.Context, olderThan int64) (int64, error)
	PrunePacketCaptures(ctx context.Context, maxKeep int) (int64, error)
	UpsertDetectionRule(ctx context.Context, r siem.DetectionRule) (siem.DetectionRule, error)
	ListDetectionRules(ctx context.Context) ([]siem.DetectionRule, error)
	GetDetectionRule(ctx context.Context, id string) (siem.DetectionRule, error)
	DeleteDetectionRule(ctx context.Context, id string) error
	CreateSOCAlert(ctx context.Context, a siem.Alert) (siem.Alert, error)
	GetSOCAlert(ctx context.Context, id string) (siem.Alert, error)
	ListSOCAlerts(ctx context.Context, limit int) ([]siem.Alert, error)
	UpdateSOCAlert(ctx context.Context, a siem.Alert) error
	CreateSOCIncident(ctx context.Context, inc siem.Incident) (siem.Incident, error)
	GetSOCIncident(ctx context.Context, id string) (siem.Incident, error)
	ListSOCIncidents(ctx context.Context) ([]siem.Incident, error)
	UpdateSOCIncident(ctx context.Context, inc siem.Incident) error
	SavePacketCapture(ctx context.Context, cap netcap.Capture, pkts []netcap.Packet) (netcap.Capture, error)
	ListPacketCaptures(ctx context.Context) ([]netcap.Capture, error)
	GetPacketCapture(ctx context.Context, id string) (netcap.Capture, []netcap.Packet, error)
	DeletePacketCapture(ctx context.Context, id string) error

	// GRC platform persistence
	grc.Store
}

func fromReportFinding(f report.Finding) Finding {
	return Finding{
		ID: f.ID, TaskID: f.TaskID, Title: f.Title, Severity: f.Severity, Status: f.Status,
		TestedRoute: f.TestedRoute, Preconditions: f.Preconditions, Outcome: f.Outcome,
		MeasuredImpact: f.MeasuredImpact, Counterevidence: f.Counterevidence,
		ConfidenceRationale: f.ConfidenceRationale, TestBounds: f.TestBounds,
		ProofBasis: f.ProofBasis, Remediation: f.Remediation,
		EvidenceIDs: f.EvidenceIDs, TrafficIDs: f.TrafficIDs,
		AssetIDs: f.AssetIDs, VerificationID: f.VerificationID,
		VerificationTier: f.VerificationTier,
		VerifiedBy:       f.VerifiedBy, RetestStatus: f.RetestStatus,
		CreatedAt: f.CreatedAt, UpdatedAt: f.UpdatedAt,
	}
}
