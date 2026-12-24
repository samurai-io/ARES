package grc

import "context"

// Store is the persistence contract for GRC records. It is embedded in
// db.Store and implemented by both PostgreSQL 16 and in-memory backends.
type Store interface {
	UpsertFramework(ctx context.Context, f Framework) (Framework, error)
	GetFramework(ctx context.Context, id string) (Framework, error)
	ListFrameworks(ctx context.Context) ([]Framework, error)

	UpsertControl(ctx context.Context, c Control) (Control, error)
	GetControl(ctx context.Context, id string) (Control, error)
	ListControls(ctx context.Context, frameworkID string) ([]Control, error)

	CreateControlAssessment(ctx context.Context, a ControlAssessment) (ControlAssessment, error)
	GetControlAssessment(ctx context.Context, id string) (ControlAssessment, error)
	ListControlAssessments(ctx context.Context, projectID, controlID string) ([]ControlAssessment, error)
	UpdateControlAssessment(ctx context.Context, a ControlAssessment) error

	CreateEvidenceMapping(ctx context.Context, m EvidenceMapping) (EvidenceMapping, error)
	GetEvidenceMapping(ctx context.Context, id string) (EvidenceMapping, error)
	ListEvidenceMappings(ctx context.Context, projectID, controlID, assessmentID string) ([]EvidenceMapping, error)
	UpdateEvidenceMapping(ctx context.Context, m EvidenceMapping) error

	CreateRisk(ctx context.Context, r Risk) (Risk, error)
	GetRisk(ctx context.Context, id string) (Risk, error)
	ListRisks(ctx context.Context, projectID string) ([]Risk, error)
	UpdateRisk(ctx context.Context, r Risk) error
	DeleteRisk(ctx context.Context, id string) error

	CreatePolicy(ctx context.Context, p Policy) (Policy, error)
	GetPolicy(ctx context.Context, id string) (Policy, error)
	ListPolicies(ctx context.Context, projectID string) ([]Policy, error)
	UpdatePolicy(ctx context.Context, p Policy) error
	CreatePolicyVersion(ctx context.Context, v PolicyVersion) (PolicyVersion, error)
	UpdatePolicyVersion(ctx context.Context, v PolicyVersion) error
	ListPolicyVersions(ctx context.Context, policyID string) ([]PolicyVersion, error)
	CreatePolicyException(ctx context.Context, e PolicyException) (PolicyException, error)
	GetPolicyException(ctx context.Context, id string) (PolicyException, error)
	ListPolicyExceptions(ctx context.Context, policyID, projectID string) ([]PolicyException, error)
	UpdatePolicyException(ctx context.Context, e PolicyException) error

	CreateTreatment(ctx context.Context, t Treatment) (Treatment, error)
	GetTreatment(ctx context.Context, id string) (Treatment, error)
	ListTreatments(ctx context.Context, projectID, riskID string) ([]Treatment, error)
	UpdateTreatment(ctx context.Context, t Treatment) error

	CreateVendor(ctx context.Context, v Vendor) (Vendor, error)
	GetVendor(ctx context.Context, id string) (Vendor, error)
	ListVendors(ctx context.Context, projectID string) ([]Vendor, error)
	UpdateVendor(ctx context.Context, v Vendor) error
	CreateVendorAssessment(ctx context.Context, a VendorAssessment) (VendorAssessment, error)
	GetVendorAssessment(ctx context.Context, id string) (VendorAssessment, error)
	ListVendorAssessments(ctx context.Context, vendorID string) ([]VendorAssessment, error)
	UpdateVendorAssessment(ctx context.Context, a VendorAssessment) error

	CreateGRCApproval(ctx context.Context, a GRCApproval) (GRCApproval, error)
	GetGRCApproval(ctx context.Context, id string) (GRCApproval, error)
	ListGRCApprovals(ctx context.Context, projectID, status string) ([]GRCApproval, error)
	UpdateGRCApproval(ctx context.Context, a GRCApproval) error

	CreateAssessmentRun(ctx context.Context, r AssessmentRun) (AssessmentRun, error)
	ListAssessmentRuns(ctx context.Context, projectID string) ([]AssessmentRun, error)
}
