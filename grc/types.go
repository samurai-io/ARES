// Package grc implements ARES X's deterministic governance, risk, and
// compliance (GRC) domain: risk register, framework library, control
// assessments, policies, treatment plans, vendors, approvals, and continuous
// compliance evaluation.
//
// GRC never expands agent permissions. All state-changing workflows require
// authenticated API calls, role checks, project/organization ownership checks,
// and audit records; risk acceptance, policy publication, exceptions, and
// vendor onboarding additionally require an explicit human approval.
package grc

import "time"

const DefaultOrganization = "default"

// Evidence and assessment states. Unknown or missing evidence is never treated
// as an effective control.
const (
	ControlNotAssessed     = "not_assessed"
	ControlEffective       = "effective"
	ControlPartial         = "partially_effective"
	ControlIneffective     = "ineffective"
	ControlNotApplicable   = "not_applicable"
	ControlEvidenceExpired = "evidence_expired"
)

var ValidControlStatuses = []string{
	ControlNotAssessed, ControlEffective, ControlPartial, ControlIneffective,
	ControlNotApplicable, ControlEvidenceExpired,
}

// Policy lifecycle states.
const (
	PolicyDraft          = "draft"
	PolicyReview         = "review"
	PolicyApproval       = "approval"
	PolicyPublished      = "published"
	PolicyPeriodicReview = "periodic_review"
	PolicyArchived       = "archived"
)

// Risk treatment strategies and statuses.
const (
	StrategyMitigate = "mitigate"
	StrategyAccept   = "accept"
	StrategyTransfer = "transfer"
	StrategyAvoid    = "avoid"
)

var ValidStrategies = []string{StrategyMitigate, StrategyAccept, StrategyTransfer, StrategyAvoid}

const (
	RiskStatusOpen        = "open"
	RiskStatusAssessed    = "assessed"
	RiskStatusTreatment   = "treatment_planned"
	RiskStatusInTreatment = "in_treatment"
	RiskStatusAccepted    = "accepted"
	RiskStatusMonitored   = "monitored"
	RiskStatusClosed      = "closed"
)

// Treatment statuses. A treatment cannot be closed until evidence-backed human
// verification is recorded.
const (
	TreatmentPlanned             = "planned"
	TreatmentInProgress          = "in_progress"
	TreatmentBlocked             = "blocked"
	TreatmentVerificationPending = "verification_pending"
	TreatmentVerified            = "verified"
	TreatmentClosed              = "closed"
	TreatmentCancelled           = "cancelled"
)

// GRCApproval statuses.
const (
	ApprovalPending  = "pending"
	ApprovalApproved = "approved"
	ApprovalRejected = "rejected"
)

type Framework struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Version     string    `json:"version"`
	Publisher   string    `json:"publisher"`
	License     string    `json:"license"`
	LicenseURL  string    `json:"license_url,omitempty"`
	SourceURL   string    `json:"source_url,omitempty"`
	Description string    `json:"description"`
	Builtin     bool      `json:"builtin"`
	ImportedBy  string    `json:"imported_by,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

type Control struct {
	ID                      string    `json:"id"`
	FrameworkID             string    `json:"framework_id"`
	FrameworkName           string    `json:"framework_name,omitempty"`
	FrameworkVersion        string    `json:"framework_version,omitempty"`
	ControlID               string    `json:"control_id"`
	Title                   string    `json:"title"`
	Requirement             string    `json:"requirement"`
	Category                string    `json:"category,omitempty"`
	Guidance                string    `json:"guidance,omitempty"`
	Applicability           string    `json:"applicability,omitempty"`
	DefaultOwner            string    `json:"default_owner,omitempty"`
	Method                  string    `json:"method,omitempty"`
	RemediationRequirements string    `json:"remediation_requirements,omitempty"`
	CreatedAt               time.Time `json:"created_at"`
}

type EvidenceMapping struct {
	ID             string     `json:"id"`
	ProjectID      string     `json:"project_id,omitempty"`
	OrganizationID string     `json:"organization_id"`
	ControlID      string     `json:"control_id"`
	AssessmentID   string     `json:"assessment_id,omitempty"`
	EvidenceID     string     `json:"evidence_id,omitempty"`
	EvidenceKind   string     `json:"evidence_kind,omitempty"`
	EvidenceDigest string     `json:"evidence_digest,omitempty"`
	EvidenceSource string     `json:"evidence_source,omitempty"`
	Status         string     `json:"status"` // valid, expired, unverified
	Notes          string     `json:"notes,omitempty"`
	LinkedBy       string     `json:"linked_by"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
	VerifiedAt     *time.Time `json:"verified_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

type ControlAssessment struct {
	ID                string     `json:"id"`
	ProjectID         string     `json:"project_id,omitempty"`
	OrganizationID    string     `json:"organization_id"`
	ControlID         string     `json:"control_id"`
	Status            string     `json:"status"`
	Applicability     string     `json:"applicability,omitempty"`
	Owner             string     `json:"owner,omitempty"`
	Method            string     `json:"method,omitempty"`
	Notes             string     `json:"notes,omitempty"`
	AssessedBy        string     `json:"assessed_by,omitempty"`
	EvidenceIDs       []string   `json:"evidence_ids"`
	FindingIDs        []string   `json:"finding_ids"`
	ProposedStatus    string     `json:"proposed_status,omitempty"`
	ProposedBy        string     `json:"proposed_by,omitempty"` // ai, human
	ProposalRationale string     `json:"proposal_rationale,omitempty"`
	ValidationStatus  string     `json:"validation_status"` // not_required, pending, validated, rejected
	ReviewedBy        string     `json:"reviewed_by,omitempty"`
	AssessedAt        *time.Time `json:"assessed_at,omitempty"`
	ReviewDeadline    *time.Time `json:"review_deadline,omitempty"`
	NextReviewAt      *time.Time `json:"next_review_at,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

type ScoringConfig struct {
	Method           string  `json:"method,omitempty"` // likelihood_x_impact (default) or weighted
	LikelihoodWeight float64 `json:"likelihood_weight,omitempty"`
	ImpactWeight     float64 `json:"impact_weight,omitempty"`
}

type RiskHistoryEntry struct {
	At            time.Time `json:"at"`
	Actor         string    `json:"actor"`
	Action        string    `json:"action"`
	Detail        string    `json:"detail,omitempty"`
	InherentScore int       `json:"inherent_score,omitempty"`
	ResidualScore int       `json:"residual_score,omitempty"`
	Status        string    `json:"status,omitempty"`
}

type Risk struct {
	ID                      string             `json:"id"`
	ProjectID               string             `json:"project_id,omitempty"`
	OrganizationID          string             `json:"organization_id"`
	Title                   string             `json:"title"`
	Description             string             `json:"description"`
	Category                string             `json:"category,omitempty"`
	AssetIDs                []string           `json:"asset_ids"`
	FindingIDs              []string           `json:"finding_ids"`
	BusinessImpact          int                `json:"business_impact"` // 1..5
	Likelihood              int                `json:"likelihood"`      // 1..5
	InherentScore           int                `json:"inherent_score"`
	ResidualLikelihood      int                `json:"residual_likelihood"`
	ResidualImpact          int                `json:"residual_impact"`
	ResidualScore           int                `json:"residual_score"`
	ScoringMethod           string             `json:"scoring_method"`
	ScoringConfig           ScoringConfig      `json:"scoring_config"`
	Status                  string             `json:"status"`
	Owner                   string             `json:"owner"`
	ExistingControls        string             `json:"existing_controls,omitempty"`
	TreatmentPlan           string             `json:"treatment_plan,omitempty"`
	TreatmentStrategy       string             `json:"treatment_strategy,omitempty"`
	ReviewDeadline          *time.Time         `json:"review_deadline,omitempty"`
	AppetiteThreshold       int                `json:"appetite_threshold"`
	ToleranceThreshold      int                `json:"tolerance_threshold"`
	AcceptanceStatus        string             `json:"acceptance_status"` // none, pending, approved, rejected
	AcceptanceApprovalID    string             `json:"acceptance_approval_id,omitempty"`
	AcceptanceApprovedBy    string             `json:"acceptance_approved_by,omitempty"`
	AcceptanceApprovedAt    *time.Time         `json:"acceptance_approved_at,omitempty"`
	AcceptanceJustification string             `json:"acceptance_justification,omitempty"`
	History                 []RiskHistoryEntry `json:"history"`
	CreatedBy               string             `json:"created_by"`
	CreatedAt               time.Time          `json:"created_at"`
	UpdatedAt               time.Time          `json:"updated_at"`
}

type Policy struct {
	ID             string     `json:"id"`
	ProjectID      string     `json:"project_id,omitempty"`
	OrganizationID string     `json:"organization_id"`
	Title          string     `json:"title"`
	Category       string     `json:"category"` // e.g. information_security, access_control, ...
	Description    string     `json:"description,omitempty"`
	Owner          string     `json:"owner"`
	LifecycleState string     `json:"lifecycle_state"`
	CurrentVersion int        `json:"current_version"`
	EffectiveAt    *time.Time `json:"effective_at,omitempty"`
	ReviewDeadline *time.Time `json:"review_deadline,omitempty"`
	NextReviewAt   *time.Time `json:"next_review_at,omitempty"`
	PublishedAt    *time.Time `json:"published_at,omitempty"`
	ApprovedBy     string     `json:"approved_by,omitempty"`
	ApprovalID     string     `json:"approval_id,omitempty"`
	CreatedBy      string     `json:"created_by"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

type PolicyVersion struct {
	ID            string     `json:"id"`
	PolicyID      string     `json:"policy_id"`
	Version       int        `json:"version"`
	Title         string     `json:"title"`
	Content       string     `json:"content"`
	ChangeSummary string     `json:"change_summary,omitempty"`
	Status        string     `json:"status"`
	CreatedBy     string     `json:"created_by"`
	ApprovedBy    string     `json:"approved_by,omitempty"`
	ApprovedAt    *time.Time `json:"approved_at,omitempty"`
	EffectiveAt   *time.Time `json:"effective_at,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
}

type PolicyException struct {
	ID                   string     `json:"id"`
	ProjectID            string     `json:"project_id,omitempty"`
	OrganizationID       string     `json:"organization_id"`
	PolicyID             string     `json:"policy_id"`
	Reason               string     `json:"reason"`
	Scope                string     `json:"scope"`
	CompensatingControls string     `json:"compensating_controls"`
	ExpiresAt            *time.Time `json:"expires_at"`
	Status               string     `json:"status"` // pending, approved, rejected, expired
	RequestedBy          string     `json:"requested_by"`
	DecidedBy            string     `json:"decided_by,omitempty"`
	DecisionNote         string     `json:"decision_note,omitempty"`
	DecidedAt            *time.Time `json:"decided_at,omitempty"`
	ApprovalID           string     `json:"approval_id,omitempty"`
	CreatedAt            time.Time  `json:"created_at"`
	UpdatedAt            time.Time  `json:"updated_at"`
}

type TreatmentMilestone struct {
	Title       string     `json:"title"`
	DueDate     *time.Time `json:"due_date,omitempty"`
	Done        bool       `json:"done"`
	CompletedAt *time.Time `json:"completed_at,omitempty"`
}

type TreatmentHistoryEntry struct {
	At     time.Time `json:"at"`
	Actor  string    `json:"actor"`
	Action string    `json:"action"`
	Detail string    `json:"detail,omitempty"`
}

type Treatment struct {
	ID                       string                  `json:"id"`
	ProjectID                string                  `json:"project_id,omitempty"`
	OrganizationID           string                  `json:"organization_id"`
	RiskID                   string                  `json:"risk_id"`
	Strategy                 string                  `json:"strategy"`
	Description              string                  `json:"description"`
	Owner                    string                  `json:"owner"`
	Status                   string                  `json:"status"`
	DueDate                  *time.Time              `json:"due_date,omitempty"`
	Milestones               []TreatmentMilestone    `json:"milestones"`
	RemediationTask          string                  `json:"remediation_task,omitempty"`
	TaskID                   string                  `json:"task_id,omitempty"`
	VerificationRequirements []string                `json:"verification_requirements"`
	VerificationEvidenceIDs  []string                `json:"verification_evidence_ids"`
	VerificationNotes        string                  `json:"verification_notes,omitempty"`
	VerifiedBy               string                  `json:"verified_by,omitempty"`
	VerifiedAt               *time.Time              `json:"verified_at,omitempty"`
	ExpectedResidualScore    int                     `json:"expected_residual_score"`
	ApprovalID               string                  `json:"approval_id,omitempty"`
	History                  []TreatmentHistoryEntry `json:"history"`
	CreatedBy                string                  `json:"created_by"`
	CreatedAt                time.Time               `json:"created_at"`
	UpdatedAt                time.Time               `json:"updated_at"`
}

type Vendor struct {
	ID                       string     `json:"id"`
	ProjectID                string     `json:"project_id,omitempty"`
	OrganizationID           string     `json:"organization_id"`
	Name                     string     `json:"name"`
	ServiceDescription       string     `json:"service_description"`
	BusinessCriticality      string     `json:"business_criticality"` // low, medium, high, critical
	DataAccessClassification string     `json:"data_access_classification"`
	Owner                    string     `json:"owner"`
	Status                   string     `json:"status"` // onboarding, approved, rejected, offboarded
	OnboardingStatus         string     `json:"onboarding_status"`
	RiskRating               string     `json:"risk_rating"`
	RiskScore                int        `json:"risk_score"`
	ContractRefs             []string   `json:"contract_refs"`
	CertificationRefs        []string   `json:"certification_refs"`
	AssessmentEvidenceIDs    []string   `json:"assessment_evidence_ids"`
	SupplyChainRiskNotes     string     `json:"supply_chain_risk_notes,omitempty"`
	OffboardingRecord        string     `json:"offboarding_record,omitempty"`
	ReviewIntervalDays       int        `json:"review_interval_days"`
	NextReviewAt             *time.Time `json:"next_review_at,omitempty"`
	ApprovalID               string     `json:"approval_id,omitempty"`
	ApprovedBy               string     `json:"approved_by,omitempty"`
	ApprovedAt               *time.Time `json:"approved_at,omitempty"`
	CreatedBy                string     `json:"created_by"`
	CreatedAt                time.Time  `json:"created_at"`
	UpdatedAt                time.Time  `json:"updated_at"`
}

type VendorAnswer struct {
	Question   string `json:"question"`
	Answer     string `json:"answer"`
	EvidenceID string `json:"evidence_id,omitempty"`
}

type VendorAssessment struct {
	ID             string            `json:"id"`
	VendorID       string            `json:"vendor_id"`
	ProjectID      string            `json:"project_id,omitempty"`
	OrganizationID string            `json:"organization_id"`
	Questionnaire  []VendorAnswer    `json:"questionnaire"`
	Responses      map[string]string `json:"responses,omitempty"`
	EvidenceIDs    []string          `json:"evidence_ids"`
	Score          int               `json:"score"`
	RiskRating     string            `json:"risk_rating"`
	Status         string            `json:"status"` // pending_review, completed
	Assessor       string            `json:"assessor"`
	Notes          string            `json:"notes,omitempty"`
	AssessedAt     time.Time         `json:"assessed_at"`
	NextReviewAt   *time.Time        `json:"next_review_at,omitempty"`
	CreatedAt      time.Time         `json:"created_at"`
}

type GRCApproval struct {
	ID             string     `json:"id"`
	ProjectID      string     `json:"project_id,omitempty"`
	OrganizationID string     `json:"organization_id"`
	ResourceType   string     `json:"resource_type"` // risk, policy, policy_exception, vendor, treatment
	ResourceID     string     `json:"resource_id"`
	Action         string     `json:"action"` // risk_acceptance, policy_publication, policy_exception, vendor_onboarding
	RequestedBy    string     `json:"requested_by"`
	Rationale      string     `json:"rationale"`
	Status         string     `json:"status"`
	DecidedBy      string     `json:"decided_by,omitempty"`
	DecisionNote   string     `json:"decision_note,omitempty"`
	DecidedAt      *time.Time `json:"decided_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

type Gap struct {
	Kind          string `json:"kind"`
	Severity      string `json:"severity"` // low, medium, high, critical
	ResourceType  string `json:"resource_type"`
	ResourceID    string `json:"resource_id"`
	Message       string `json:"message"`
	Deterministic bool   `json:"deterministic"`
}

type AssessmentSummary struct {
	ControlsTotal      int `json:"controls_total"`
	ControlsAssessed   int `json:"controls_assessed"`
	Effective          int `json:"effective"`
	PartiallyEffective int `json:"partially_effective"`
	Ineffective        int `json:"ineffective"`
	NotApplicable      int `json:"not_applicable"`
	EvidenceExpired    int `json:"evidence_expired"`
	Unknown            int `json:"unknown"`
	OpenRisks          int `json:"open_risks"`
	HighRisks          int `json:"high_risks"`
	OverdueRisks       int `json:"overdue_risks"`
	OverdueTreatments  int `json:"overdue_treatments"`
	OpenTreatments     int `json:"open_treatments"`
	OverduePolicies    int `json:"overdue_policies"`
	PublishedPolicies  int `json:"published_policies"`
	OverdueVendors     int `json:"overdue_vendors"`
	PendingApprovals   int `json:"pending_approvals"`
	GapCount           int `json:"gap_count"`
}

type AssessmentRun struct {
	ID             string            `json:"id"`
	ProjectID      string            `json:"project_id,omitempty"`
	OrganizationID string            `json:"organization_id"`
	Trigger        string            `json:"trigger"` // manual, scheduled
	Status         string            `json:"status"`
	StartedAt      time.Time         `json:"started_at"`
	CompletedAt    *time.Time        `json:"completed_at,omitempty"`
	Summary        AssessmentSummary `json:"summary"`
	Gaps           []Gap             `json:"gaps"`
	Notes          string            `json:"notes,omitempty"`
	CreatedAt      time.Time         `json:"created_at"`
}

// HeatmapCell is a deterministic count for likelihood x impact cells (1..5).
type HeatmapCell struct {
	Likelihood int  `json:"likelihood"`
	Impact     int  `json:"impact"`
	Count      int  `json:"count"`
	Residual   bool `json:"residual,omitempty"`
}
