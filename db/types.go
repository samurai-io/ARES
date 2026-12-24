package db

import (
	"strings"
	"time"
)

type Project struct {
	ID                   string     `json:"id"`
	Name                 string     `json:"name"`
	Kind                 string     `json:"kind"` // website, local_repo
	Target               string     `json:"target"`
	ExcludedPaths        []string   `json:"excluded_paths"`
	OwnerName            string     `json:"owner_name"`
	PermissionNote       string     `json:"permission_note"`
	PermissionRecordedBy string     `json:"permission_recorded_by,omitempty"`
	PermissionRecordedAt *time.Time `json:"permission_recorded_at,omitempty"`
	PermissionExpiresAt  *time.Time `json:"permission_expires_at,omitempty"`
	VerificationMethod   string     `json:"verification_method"` // dns_txt, file_upload, local_repo
	VerificationToken    string     `json:"verification_token"`
	VerificationStatus   string     `json:"verification_status"` // pending, verified, failed, revoked
	VerificationError    string     `json:"verification_error,omitempty"`
	VerifiedAt           *time.Time `json:"verified_at,omitempty"`
	LastCheckedAt        *time.Time `json:"last_checked_at,omitempty"`
	CreatedAt            time.Time  `json:"created_at"`
	UpdatedAt            time.Time  `json:"updated_at"`
}

func (p Project) IsVerified() bool {
	return p.VerificationStatus == "verified" && p.VerifiedAt != nil
}

func (p Project) HasValidPermission(now time.Time) bool {
	return p.PermissionRecordedAt != nil &&
		strings.TrimSpace(p.PermissionRecordedBy) != "" &&
		strings.TrimSpace(p.OwnerName) != "" &&
		(p.PermissionExpiresAt == nil || p.PermissionExpiresAt.After(now))
}

type GlossaryTerm struct {
	Term       string `json:"term"`
	Definition string `json:"definition"`
}

type AssistantProposal struct {
	ID             string         `json:"id"`
	ConversationID string         `json:"conversation_id,omitempty"`
	ProjectID      string         `json:"project_id,omitempty"`
	FindingID      string         `json:"finding_id,omitempty"`
	ActionKind     string         `json:"action_kind"` // safe_website_check, safe_code_review, safe_retest
	Title          string         `json:"title"`
	What           string         `json:"what"`
	Why            string         `json:"why"`
	Risk           string         `json:"risk"` // safe, low
	RiskNote       string         `json:"risk_note"`
	Glossary       []GlossaryTerm `json:"glossary"`
	Scope          []string       `json:"scope"`
	Goal           string         `json:"goal"`
	Status         string         `json:"status"` // pending, approved, cancelled, executed
	DecidedBy      string         `json:"decided_by,omitempty"`
	DecidedAt      *time.Time     `json:"decided_at,omitempty"`
	TaskID         string         `json:"task_id,omitempty"`
	CreatedAt      time.Time      `json:"created_at"`
}

type User struct {
	ID           string    `json:"id"`
	Username     string    `json:"username"`
	PasswordHash string    `json:"-"`
	Role         string    `json:"role"`
	CreatedAt    time.Time `json:"created_at"`
}

type Company struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	CreatedAt   time.Time `json:"created_at"`
}

type Asset struct {
	ID        string            `json:"id"`
	CompanyID string            `json:"company_id,omitempty"`
	Kind      string            `json:"kind"` // domain, ip, service, endpoint, repo, host
	Value     string            `json:"value"`
	Owner     string            `json:"owner"`
	Labels    []string          `json:"labels"`
	Metadata  map[string]string `json:"metadata"`
	CreatedAt time.Time         `json:"created_at"`
}

type AssetEdge struct {
	ID          string    `json:"id"`
	FromAssetID string    `json:"from_asset_id"`
	ToAssetID   string    `json:"to_asset_id"`
	Relation    string    `json:"relation"`
	CreatedAt   time.Time `json:"created_at"`
}

type Observation struct {
	ID        string         `json:"id"`
	AssetID   string         `json:"asset_id"`
	Source    string         `json:"source"`
	Summary   string         `json:"summary"`
	Data      map[string]any `json:"data"`
	CreatedAt time.Time      `json:"created_at"`
}

type Task struct {
	ID                 string    `json:"id"`
	ParentTaskID       string    `json:"parent_task_id,omitempty"`
	ProjectID          string    `json:"project_id,omitempty"`
	PermissionRecordID string    `json:"permission_record_id,omitempty"`
	BeginnerMode       bool      `json:"beginner_mode"`
	Title              string    `json:"title"`
	Goal              string    `json:"goal"`
	Status            string    `json:"status"` // queued, running, paused, completed, incomplete, cancelled, failed
	Phase             string    `json:"phase"`  // decompose, plan, execute, evaluate, done
	Round             int       `json:"round"`
	MaxRounds         int       `json:"max_rounds"`
	Scope             []string  `json:"scope"`
	Workflow          string    `json:"workflow,omitempty"`
	ToolPolicy        []string  `json:"tool_policy,omitempty"`
	Authorized        bool      `json:"authorized,omitempty"` // request-only authorization confirmation for approval-gated workflows
	ProviderChain     []string  `json:"provider_chain"`
	RotateProviders   bool      `json:"rotate_providers"`
	Concurrency       int       `json:"concurrency"`
	TokensUsed        int       `json:"tokens_used"`
	TurnsUsed         int       `json:"turns_used"`
	TokenBudget       int       `json:"token_budget"` // 0 = unlimited
	TurnBudget        int       `json:"turn_budget"`  // 0 = unlimited
	IntentTokenBudget int       `json:"intent_token_budget"`
	IntentTurnBudget  int       `json:"intent_turn_budget"`
	SteerNotes        []string  `json:"steer_notes"`
	Summary           string    `json:"summary"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

func (t Task) Active() bool {
	return t.Status == "queued" || t.Status == "running" || t.Status == "paused"
}

// closingStates maps a terminal task status to unfinished graph node states.
func (t Task) closingStates() (goal, intent string, err error) {
	switch t.Status {
	case "completed":
		return "satisfied", "", nil
	case "incomplete", "failed":
		return "blocked", "failed", nil
	case "cancelled":
		return "skipped", "cancelled", nil
	default:
		return "", "", ErrConflict
	}
}

type Goal struct {
	ID            string    `json:"id"`
	TaskID        string    `json:"task_id"`
	Title         string    `json:"title"`
	Description   string    `json:"description"`
	Status        string    `json:"status"` // open, satisfied, blocked, skipped
	ProofCriteria string    `json:"proof_criteria"`
	ProofSummary  string    `json:"proof_summary"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

type Intent struct {
	ID              string    `json:"id"`
	TaskID          string    `json:"task_id"`
	GoalID          string    `json:"goal_id"`
	AgentID         string    `json:"agent_id"`
	Title           string    `json:"title"`
	Status          string    `json:"status"` // pending, running, completed, failed, cancelled, awaiting_approval
	AssignedProfile string    `json:"assigned_profile"`
	Result          string    `json:"result"`
	ApprovalID      string    `json:"approval_id,omitempty"`
	Attempts        int       `json:"attempts"`
	TokensUsed      int       `json:"tokens_used"`
	TurnsUsed       int       `json:"turns_used"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

type Fact struct {
	ID         string    `json:"id"`
	TaskID     string    `json:"task_id"`
	GoalID     string    `json:"goal_id,omitempty"`
	IntentID   string    `json:"intent_id,omitempty"`
	Statement  string    `json:"statement"`
	Source     string    `json:"source"`
	Confidence float64   `json:"confidence"`
	CreatedAt  time.Time `json:"created_at"`
}

type Evidence struct {
	ID        string    `json:"id"`
	TaskID    string    `json:"task_id,omitempty"`
	Title     string    `json:"title"`
	Kind      string    `json:"kind"` // http, command, document, screenshot, ...
	Content   string    `json:"content"`
	Digest    string    `json:"digest"`
	Source    string    `json:"source"`
	CreatedAt time.Time `json:"created_at"`
}

type ActivityEvent struct {
	Seq       int64          `json:"seq"`
	ID        string         `json:"id"`
	TaskID    string         `json:"task_id,omitempty"`
	AgentID   string         `json:"agent_id,omitempty"`
	Kind      string         `json:"kind"`
	Message   string         `json:"message"`
	Metadata  map[string]any `json:"metadata,omitempty"`
	CreatedAt time.Time      `json:"created_at"`
}

type AgentRecord struct {
	ID               string    `json:"id"`
	Name             string    `json:"name"`
	Category         string    `json:"category"` // core, specialized
	RoleSummary      string    `json:"role_summary"`
	SystemPrompt     string    `json:"system_prompt"`
	PromptVersion    int       `json:"prompt_version"`
	BoundProfileRole string    `json:"bound_profile_role"`
	AllowedTools     []string  `json:"allowed_tools"`
	AllowedMCP       []string  `json:"allowed_mcp"`
	WebSearchEnabled bool      `json:"web_search_enabled"`
	ShellEnabled     bool      `json:"shell_enabled"`
	Enabled          bool      `json:"enabled"`
	UpdatedAt        time.Time `json:"updated_at"`
}

type PromptVersion struct {
	ID        string    `json:"id"`
	AgentID   string    `json:"agent_id"`
	Version   int       `json:"version"`
	Prompt    string    `json:"prompt"`
	Author    string    `json:"author"`
	Note      string    `json:"note"`
	CreatedAt time.Time `json:"created_at"`
}

type ToolRecord struct {
	ID               string            `json:"id"`
	Name             string            `json:"name"`
	Description      string            `json:"description"`
	Category         string            `json:"category"` // graph, shell, scm, python, recon, web, browser, mcp, assistant
	Builtin          bool              `json:"builtin"`
	Enabled          bool              `json:"enabled"`
	Deferred         bool              `json:"deferred"`
	RequiresScope    bool              `json:"requires_scope"`
	ApprovalRequired bool              `json:"approval_required"`
	Defaults         map[string]string `json:"defaults"`
	AllowedAgents    []string          `json:"allowed_agents"`
	UsageCount       int64             `json:"usage_count"`
	UpdatedAt        time.Time         `json:"updated_at"`
}

type ToolUnlock struct {
	AgentID   string    `json:"agent_id"`
	ToolName  string    `json:"tool_name"`
	TaskID    string    `json:"task_id"`
	CreatedAt time.Time `json:"created_at"`
}

type SkillUsage struct {
	ID        string    `json:"id"`
	SkillName string    `json:"skill_name"`
	AgentID   string    `json:"agent_id"`
	TaskID    string    `json:"task_id,omitempty"`
	Outcome   string    `json:"outcome"`
	CreatedAt time.Time `json:"created_at"`
}

type CapabilityGap struct {
	ID          string    `json:"id"`
	Title       string    `json:"title"`
	Description string    `json:"description"`
	TaskID      string    `json:"task_id,omitempty"`
	Status      string    `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
}

type Conversation struct {
	ID        string    `json:"id"`
	Title     string    `json:"title"`
	Mode      string    `json:"mode"` // individual, council, task
	TaskID    string    `json:"task_id,omitempty"`
	AgentIDs  []string  `json:"agent_ids"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type Message struct {
	ID             string    `json:"id"`
	ConversationID string    `json:"conversation_id"`
	Role           string    `json:"role"`
	AgentID        string    `json:"agent_id,omitempty"`
	Content        string    `json:"content"`
	CreatedAt      time.Time `json:"created_at"`
}

type Lesson struct {
	ID                string    `json:"id"`
	TaskID            string    `json:"task_id,omitempty"`
	Summary           string    `json:"summary"`
	EvidenceRef       string    `json:"evidence_ref"`
	Kind              string    `json:"kind"` // lesson, prompt_proposal, skill_proposal
	TargetAgentID     string    `json:"target_agent_id,omitempty"`
	ProposedChange    string    `json:"proposed_change,omitempty"`
	BenchmarkEvidence string    `json:"benchmark_evidence,omitempty"`
	Status            string    `json:"status"` // shadow, approved, rejected
	ReviewedBy        string    `json:"reviewed_by,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

type Approval struct {
	ID        string     `json:"id"`
	TaskID    string     `json:"task_id,omitempty"`
	AgentID   string     `json:"agent_id,omitempty"`
	Action    string     `json:"action"` // tool name or command
	Payload   string     `json:"payload,omitempty"`
	Reason    string     `json:"reason"`
	Status    string     `json:"status"` // pending, approved, denied, consumed
	DecidedBy string     `json:"decided_by,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	DecidedAt *time.Time `json:"decided_at,omitempty"`
}

type Trigger struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	EventKind      string    `json:"event_kind"`
	AgentIDs       []string  `json:"agent_ids"`
	ExecutionMode  string    `json:"execution_mode"` // serial, parallel
	PromptTemplate string    `json:"prompt_template"`
	Enabled        bool      `json:"enabled"`
	CreatedAt      time.Time `json:"created_at"`
}

type Schedule struct {
	ID              string     `json:"id"`
	Name            string     `json:"name"`
	Goal            string     `json:"goal"`
	Scope           []string   `json:"scope"`
	IntervalSeconds int        `json:"interval_seconds"`
	Enabled         bool       `json:"enabled"`
	NextRunAt       *time.Time `json:"next_run_at,omitempty"`
	LastRunAt       *time.Time `json:"last_run_at,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
}

// AuditEntry records every tool invocation with actor, target, command, and
// bounded result for governance review.
type AuditEntry struct {
	ID         string    `json:"id"`
	Actor      string    `json:"actor"`
	TaskID     string    `json:"task_id,omitempty"`
	AgentID    string    `json:"agent_id,omitempty"`
	Tool       string    `json:"tool"`
	Target     string    `json:"target"`
	Command    string    `json:"command"`
	Arguments  string    `json:"arguments,omitempty"`
	Result     string    `json:"result"`
	Status     string    `json:"status"` // ok, denied, error, pending_approval
	Error      string    `json:"error,omitempty"`
	DurationMs int64     `json:"duration_ms"`
	CreatedAt  time.Time `json:"created_at"`
}

// Verification is an optional independent verification record linked from a
// finding.
type Verification struct {
	ID              string    `json:"id"`
	FindingID       string    `json:"finding_id"`
	TaskID          string    `json:"task_id"`
	Verifier        string    `json:"verifier"`
	Method          string    `json:"method"`
	Result          string    `json:"result"`         // confirmed, refuted, inconclusive
	Tier            string    `json:"tier,omitempty"` // graded verification tier
	EvidenceIDs     []string  `json:"evidence_ids"`
	TrafficIDs      []string  `json:"traffic_ids"`
	Notes           string    `json:"notes"`
	Counterevidence string    `json:"counterevidence"`
	CreatedAt       time.Time `json:"created_at"`
}

type ExplorationGraph struct {
	Task     Task            `json:"task"`
	Goals    []Goal          `json:"goals"`
	Intents  []Intent        `json:"intents"`
	Facts    []Fact          `json:"facts"`
	Findings []Finding       `json:"findings"`
	Evidence []Evidence      `json:"evidence,omitempty"`
	Activity []ActivityEvent `json:"activity"`
}

type AssetGraph struct {
	Companies    []Company     `json:"companies"`
	Assets       []Asset       `json:"assets"`
	Edges        []AssetEdge   `json:"edges"`
	Observations []Observation `json:"observations,omitempty"`
}

type Finding = struct {
	ID                  string    `json:"id"`
	TaskID              string    `json:"task_id"`
	Title               string    `json:"title"`
	Severity            string    `json:"severity"`
	Status              string    `json:"status"`
	TestedRoute         string    `json:"tested_route"`
	Preconditions       string    `json:"preconditions"`
	Outcome             string    `json:"outcome"`
	MeasuredImpact      string    `json:"measured_impact"`
	Counterevidence     string    `json:"counterevidence"`
	ConfidenceRationale string    `json:"confidence_rationale"`
	TestBounds          string    `json:"test_bounds"`
	ProofBasis          string    `json:"proof_basis"`
	Remediation         string    `json:"remediation"`
	EvidenceIDs         []string  `json:"evidence_ids"`
	TrafficIDs          []string  `json:"traffic_ids"`
	AssetIDs            []string  `json:"asset_ids,omitempty"`
	VerificationID      string    `json:"verification_id,omitempty"`
	VerificationTier    string    `json:"verification_tier,omitempty"`
	VerifiedBy          string    `json:"verified_by,omitempty"`
	RetestStatus        string    `json:"retest_status,omitempty"`
	CreatedAt           time.Time `json:"created_at"`
	UpdatedAt           time.Time `json:"updated_at"`
}
