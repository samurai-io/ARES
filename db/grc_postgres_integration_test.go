package db

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/samurai-io/ares/grc"
)

// TestPostgresGRCStoreMethods runs only when ARES_TEST_DATABASE_URL is set
// (intended for a disposable PostgreSQL 16 database). It exercises the GRC
// SQL store methods that are not covered by TestPostgresStoreAllMethods.
func TestPostgresGRCStoreMethods(t *testing.T) {
	dsn := os.Getenv("ARES_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("ARES_TEST_DATABASE_URL not set; skipping PostgreSQL GRC store integration test")
	}
	ctx := context.Background()
	c, err := NewCipher("integration-secret")
	if err != nil {
		t.Fatal(err)
	}
	p, err := OpenPostgres(ctx, dsn, c)
	if err != nil {
		t.Fatalf("OpenPostgres: %v", err)
	}
	defer p.Close()

	now := time.Now().UTC().Truncate(time.Second)
	future := now.Add(48 * time.Hour)
	uname := "Audit Framework " + now.Format("20060102150405.000000000")
	fw, err := p.UpsertFramework(ctx, grc.Framework{
		Name: uname, Version: "1.0", Publisher: "Audit", License: "Internal",
		Description: "integration test framework", Builtin: false, ImportedBy: "tester",
	})
	if err != nil || fw.ID == "" {
		t.Fatalf("UpsertFramework: %+v %v", fw, err)
	}
	if got, err := p.GetFramework(ctx, fw.ID); err != nil || got.Name != uname {
		t.Fatalf("GetFramework: %+v %v", got, err)
	}
	if list, err := p.ListFrameworks(ctx); err != nil || len(list) == 0 {
		t.Fatalf("ListFrameworks: %d %v", len(list), err)
	}
	// Upserting the same name/version updates the existing record.
	updatedFW, err := p.UpsertFramework(ctx, grc.Framework{Name: uname, Version: "1.0", Publisher: "Audit2", License: "Internal"})
	if err != nil || updatedFW.ID != fw.ID {
		t.Fatalf("UpsertFramework existing: %+v %v", updatedFW, err)
	}

	ctrl, err := p.UpsertControl(ctx, grc.Control{
		FrameworkID: fw.ID, ControlID: "AUD-1", Title: "Audit control", Requirement: "Keep evidence", Category: "governance",
		DefaultOwner: "sec", Method: "manual", Applicability: "all", RemediationRequirements: "fix",
	})
	if err != nil || ctrl.ID == "" {
		t.Fatalf("UpsertControl: %+v %v", ctrl, err)
	}
	if got, err := p.GetControl(ctx, ctrl.ID); err != nil || got.ControlID != "AUD-1" {
		t.Fatalf("GetControl: %+v %v", got, err)
	}
	if list, err := p.ListControls(ctx, fw.ID); err != nil || len(list) != 1 {
		t.Fatalf("ListControls: %d %v", len(list), err)
	}

	assessedAt := now
	assessment, err := p.CreateControlAssessment(ctx, grc.ControlAssessment{
		ProjectID: "proj-audit", OrganizationID: grc.DefaultOrganization, ControlID: ctrl.ID,
		Status: grc.ControlEffective, Applicability: "all", Owner: "sec", Method: "manual", Notes: "note",
		AssessedBy: "alice", EvidenceIDs: []string{"ev-1", "ev-2"}, FindingIDs: []string{"f-1"},
		ProposedStatus: grc.ControlEffective, ProposedBy: "ai", ProposalRationale: "rationale",
		ValidationStatus: "pending", AssessedAt: &assessedAt, ReviewDeadline: &future, NextReviewAt: &future,
	})
	if err != nil || assessment.ID == "" {
		t.Fatalf("CreateControlAssessment: %+v %v", assessment, err)
	}
	if got, err := p.GetControlAssessment(ctx, assessment.ID); err != nil || got.Notes != "note" || len(got.EvidenceIDs) != 2 {
		t.Fatalf("GetControlAssessment: %+v %v", got, err)
	}
	if list, err := p.ListControlAssessments(ctx, "proj-audit", ctrl.ID); err != nil || len(list) != 1 {
		t.Fatalf("ListControlAssessments: %d %v", len(list), err)
	}
	assessment.Status = grc.ControlPartial
	if err := p.UpdateControlAssessment(ctx, assessment); err != nil {
		t.Fatalf("UpdateControlAssessment: %v", err)
	}
	if got, err := p.GetControlAssessment(ctx, assessment.ID); err != nil || got.Status != grc.ControlPartial {
		t.Fatalf("GetControlAssessment after update: %+v %v", got, err)
	}

	mapping, err := p.CreateEvidenceMapping(ctx, grc.EvidenceMapping{
		ProjectID: "proj-audit", OrganizationID: grc.DefaultOrganization, ControlID: ctrl.ID,
		AssessmentID: assessment.ID, EvidenceID: "ev-1", EvidenceKind: "screenshot", EvidenceDigest: "sha256:abc",
		EvidenceSource: "api", Status: "valid", Notes: "mapping", LinkedBy: "alice", ExpiresAt: &future,
	})
	if err != nil || mapping.ID == "" {
		t.Fatalf("CreateEvidenceMapping: %+v %v", mapping, err)
	}
	if got, err := p.GetEvidenceMapping(ctx, mapping.ID); err != nil || got.EvidenceID != "ev-1" {
		t.Fatalf("GetEvidenceMapping: %+v %v", got, err)
	}
	if list, err := p.ListEvidenceMappings(ctx, "proj-audit", ctrl.ID, assessment.ID); err != nil || len(list) != 1 {
		t.Fatalf("ListEvidenceMappings: %d %v", len(list), err)
	}
	mapping.Status = "expired"
	if err := p.UpdateEvidenceMapping(ctx, mapping); err != nil {
		t.Fatalf("UpdateEvidenceMapping: %v", err)
	}
	if got, err := p.GetEvidenceMapping(ctx, mapping.ID); err != nil || got.Status != "expired" || got.VerifiedAt != nil {
		t.Fatalf("GetEvidenceMapping after update: %+v %v", got, err)
	}

	risk, err := p.CreateRisk(ctx, grc.Risk{
		ProjectID: "proj-audit", OrganizationID: grc.DefaultOrganization, Title: "Risk one", Description: "desc",
		Category: "ops", AssetIDs: []string{"a1"}, FindingIDs: []string{"f1"}, BusinessImpact: 4, Likelihood: 3,
		InherentScore: 12, ResidualLikelihood: 2, ResidualImpact: 3, ResidualScore: 6, ScoringMethod: "likelihood_x_impact",
		ScoringConfig: grc.ScoringConfig{Method: "likelihood_x_impact"}, Status: grc.RiskStatusOpen, Owner: "bob",
		ExistingControls: "control", TreatmentPlan: "plan", TreatmentStrategy: grc.StrategyMitigate,
		ReviewDeadline: &future, AppetiteThreshold: 6, ToleranceThreshold: 12, AcceptanceStatus: "none",
		History: []grc.RiskHistoryEntry{{At: now, Actor: "bob", Action: "created"}}, CreatedBy: "bob",
	})
	if err != nil || risk.ID == "" {
		t.Fatalf("CreateRisk: %+v %v", risk, err)
	}
	if got, err := p.GetRisk(ctx, risk.ID); err != nil || got.Title != "Risk one" || len(got.History) != 1 {
		t.Fatalf("GetRisk: %+v %v", got, err)
	}
	if list, err := p.ListRisks(ctx, "proj-audit"); err != nil || len(list) != 1 {
		t.Fatalf("ListRisks: %d %v", len(list), err)
	}
	risk.Title = "Risk one updated"
	risk.Status = grc.RiskStatusTreatment
	if err := p.UpdateRisk(ctx, risk); err != nil {
		t.Fatalf("UpdateRisk: %v", err)
	}
	if got, err := p.GetRisk(ctx, risk.ID); err != nil || got.Title != "Risk one updated" || got.Status != grc.RiskStatusTreatment {
		t.Fatalf("GetRisk after update: %+v %v", got, err)
	}

	pol, err := p.CreatePolicy(ctx, grc.Policy{
		ProjectID: "proj-audit", OrganizationID: grc.DefaultOrganization, Title: "Policy one", Category: "access_control",
		Description: "desc", Owner: "alice", LifecycleState: grc.PolicyDraft, CurrentVersion: 1,
		EffectiveAt: &future, ReviewDeadline: &future, NextReviewAt: &future, CreatedBy: "alice",
	})
	if err != nil || pol.ID == "" {
		t.Fatalf("CreatePolicy: %+v %v", pol, err)
	}
	if got, err := p.GetPolicy(ctx, pol.ID); err != nil || got.Title != "Policy one" {
		t.Fatalf("GetPolicy: %+v %v", got, err)
	}
	if list, err := p.ListPolicies(ctx, "proj-audit"); err != nil || len(list) != 1 {
		t.Fatalf("ListPolicies: %d %v", len(list), err)
	}
	pol.LifecycleState = grc.PolicyReview
	if err := p.UpdatePolicy(ctx, pol); err != nil {
		t.Fatalf("UpdatePolicy: %v", err)
	}
	if got, err := p.GetPolicy(ctx, pol.ID); err != nil || got.LifecycleState != grc.PolicyReview {
		t.Fatalf("GetPolicy after update: %+v %v", got, err)
	}

	ver, err := p.CreatePolicyVersion(ctx, grc.PolicyVersion{
		PolicyID: pol.ID, Version: 1, Title: "Policy one", Content: "policy body", ChangeSummary: "initial",
		Status: "draft", CreatedBy: "alice",
	})
	if err != nil || ver.ID == "" {
		t.Fatalf("CreatePolicyVersion: %+v %v", ver, err)
	}
	approvedAt := now
	ver.Status = "approved"
	ver.ApprovedBy = "admin"
	ver.ApprovedAt = &approvedAt
	if err := p.UpdatePolicyVersion(ctx, ver); err != nil {
		t.Fatalf("UpdatePolicyVersion: %v", err)
	}
	if list, err := p.ListPolicyVersions(ctx, pol.ID); err != nil || len(list) != 1 || list[0].Status != "approved" {
		t.Fatalf("ListPolicyVersions: %+v %v", list, err)
	}

	exc, err := p.CreatePolicyException(ctx, grc.PolicyException{
		ProjectID: "proj-audit", OrganizationID: grc.DefaultOrganization, PolicyID: pol.ID,
		Reason: "legacy", Scope: "one host", CompensatingControls: "monitoring", ExpiresAt: &future,
		Status: "pending", RequestedBy: "alice",
	})
	if err != nil || exc.ID == "" {
		t.Fatalf("CreatePolicyException: %+v %v", exc, err)
	}
	if got, err := p.GetPolicyException(ctx, exc.ID); err != nil || got.PolicyID != pol.ID {
		t.Fatalf("GetPolicyException: %+v %v", got, err)
	}
	if list, err := p.ListPolicyExceptions(ctx, pol.ID, "proj-audit"); err != nil || len(list) != 1 {
		t.Fatalf("ListPolicyExceptions: %d %v", len(list), err)
	}
	decidedAt := now
	exc.Status = "approved"
	exc.DecidedBy = "admin"
	exc.DecisionNote = "ok"
	exc.DecidedAt = &decidedAt
	if err := p.UpdatePolicyException(ctx, exc); err != nil {
		t.Fatalf("UpdatePolicyException: %v", err)
	}
	if got, err := p.GetPolicyException(ctx, exc.ID); err != nil || got.Status != "approved" || got.DecidedBy != "admin" {
		t.Fatalf("GetPolicyException after update: %+v %v", got, err)
	}

	tr, err := p.CreateTreatment(ctx, grc.Treatment{
		ProjectID: "proj-audit", OrganizationID: grc.DefaultOrganization, RiskID: risk.ID,
		Strategy: grc.StrategyMitigate, Description: "fix it", Owner: "bob", Status: grc.TreatmentPlanned,
		DueDate: &future, Milestones: []grc.TreatmentMilestone{{Title: "step 1"}}, RemediationTask: "task",
		VerificationRequirements: []string{"scan"}, VerificationEvidenceIDs: []string{"ev-1"},
		ExpectedResidualScore: 4, History: []grc.TreatmentHistoryEntry{{At: now, Actor: "bob", Action: "created"}},
		CreatedBy: "bob",
	})
	if err != nil || tr.ID == "" {
		t.Fatalf("CreateTreatment: %+v %v", tr, err)
	}
	if got, err := p.GetTreatment(ctx, tr.ID); err != nil || got.RiskID != risk.ID || len(got.Milestones) != 1 {
		t.Fatalf("GetTreatment: %+v %v", got, err)
	}
	if list, err := p.ListTreatments(ctx, "proj-audit", risk.ID); err != nil || len(list) != 1 {
		t.Fatalf("ListTreatments: %d %v", len(list), err)
	}
	verifiedAt := now
	tr.Status = grc.TreatmentVerified
	tr.VerifiedBy = "alice"
	tr.VerifiedAt = &verifiedAt
	if err := p.UpdateTreatment(ctx, tr); err != nil {
		t.Fatalf("UpdateTreatment: %v", err)
	}
	if got, err := p.GetTreatment(ctx, tr.ID); err != nil || got.Status != grc.TreatmentVerified || got.VerifiedBy != "alice" {
		t.Fatalf("GetTreatment after update: %+v %v", got, err)
	}

	vendor, err := p.CreateVendor(ctx, grc.Vendor{
		ProjectID: "proj-audit", OrganizationID: grc.DefaultOrganization, Name: "Vendor one",
		ServiceDescription: "service", BusinessCriticality: "high", DataAccessClassification: "pii",
		Owner: "alice", Status: "onboarding", OnboardingStatus: "pending_approval", RiskRating: "high",
		RiskScore: 12, ContractRefs: []string{"contract"}, CertificationRefs: []string{"soc2"},
		AssessmentEvidenceIDs: []string{"ev-1"}, SupplyChainRiskNotes: "notes", ReviewIntervalDays: 180,
		NextReviewAt: &future, CreatedBy: "alice",
	})
	if err != nil || vendor.ID == "" {
		t.Fatalf("CreateVendor: %+v %v", vendor, err)
	}
	if got, err := p.GetVendor(ctx, vendor.ID); err != nil || got.Name != "Vendor one" || len(got.ContractRefs) != 1 {
		t.Fatalf("GetVendor: %+v %v", got, err)
	}
	if list, err := p.ListVendors(ctx, "proj-audit"); err != nil || len(list) != 1 {
		t.Fatalf("ListVendors: %d %v", len(list), err)
	}
	vendor.Status = "approved"
	vendor.OnboardingStatus = "approved"
	if err := p.UpdateVendor(ctx, vendor); err != nil {
		t.Fatalf("UpdateVendor: %v", err)
	}
	if got, err := p.GetVendor(ctx, vendor.ID); err != nil || got.Status != "approved" {
		t.Fatalf("GetVendor after update: %+v %v", got, err)
	}

	va, err := p.CreateVendorAssessment(ctx, grc.VendorAssessment{
		VendorID: vendor.ID, ProjectID: "proj-audit", OrganizationID: grc.DefaultOrganization,
		Questionnaire: []grc.VendorAnswer{{Question: "MFA?", Answer: "yes", EvidenceID: "ev-1"}},
		Responses:     map[string]string{"note": "ok"}, EvidenceIDs: []string{"ev-1"}, Score: 7,
		RiskRating: "medium", Status: "pending_review", Assessor: "alice", Notes: "reviewed",
		NextReviewAt: &future,
	})
	if err != nil || va.ID == "" {
		t.Fatalf("CreateVendorAssessment: %+v %v", va, err)
	}
	if got, err := p.GetVendorAssessment(ctx, va.ID); err != nil || got.Score != 7 || len(got.Questionnaire) != 1 {
		t.Fatalf("GetVendorAssessment: %+v %v", got, err)
	}
	if list, err := p.ListVendorAssessments(ctx, vendor.ID); err != nil || len(list) != 1 {
		t.Fatalf("ListVendorAssessments: %d %v", len(list), err)
	}
	va.Status = "completed"
	if err := p.UpdateVendorAssessment(ctx, va); err != nil {
		t.Fatalf("UpdateVendorAssessment: %v", err)
	}
	if got, err := p.GetVendorAssessment(ctx, va.ID); err != nil || got.Status != "completed" {
		t.Fatalf("GetVendorAssessment after update: %+v %v", got, err)
	}

	approval, err := p.CreateGRCApproval(ctx, grc.GRCApproval{
		ProjectID: "proj-audit", OrganizationID: grc.DefaultOrganization, ResourceType: "risk",
		ResourceID: risk.ID, Action: "risk_acceptance", RequestedBy: "alice", Rationale: "accept", Status: grc.ApprovalPending,
	})
	if err != nil || approval.ID == "" {
		t.Fatalf("CreateGRCApproval: %+v %v", approval, err)
	}
	if got, err := p.GetGRCApproval(ctx, approval.ID); err != nil || got.ResourceID != risk.ID {
		t.Fatalf("GetGRCApproval: %+v %v", got, err)
	}
	if list, err := p.ListGRCApprovals(ctx, "proj-audit", grc.ApprovalPending); err != nil || len(list) != 1 {
		t.Fatalf("ListGRCApprovals: %d %v", len(list), err)
	}
	approval.Status = grc.ApprovalApproved
	approval.DecidedBy = "admin"
	approval.DecisionNote = "approved"
	approval.DecidedAt = &decidedAt
	if err := p.UpdateGRCApproval(ctx, approval); err != nil {
		t.Fatalf("UpdateGRCApproval: %v", err)
	}
	if got, err := p.GetGRCApproval(ctx, approval.ID); err != nil || got.Status != grc.ApprovalApproved || got.DecidedBy != "admin" {
		t.Fatalf("GetGRCApproval after update: %+v %v", got, err)
	}

	completedAt := now
	run, err := p.CreateAssessmentRun(ctx, grc.AssessmentRun{
		ProjectID: "proj-audit", OrganizationID: grc.DefaultOrganization, Trigger: "manual", Status: "completed",
		StartedAt: now, CompletedAt: &completedAt,
		Summary: grc.AssessmentSummary{ControlsTotal: 1, GapCount: 1, Unknown: 1},
		Gaps:    []grc.Gap{{Kind: "missing_evidence", Severity: "medium", ResourceType: "control", ResourceID: ctrl.ID, Message: "missing", Deterministic: true}},
		Notes:   "run note",
	})
	if err != nil || run.ID == "" {
		t.Fatalf("CreateAssessmentRun: %+v %v", run, err)
	}
	if list, err := p.ListAssessmentRuns(ctx, "proj-audit"); err != nil || len(list) != 1 || len(list[0].Gaps) != 1 {
		t.Fatalf("ListAssessmentRuns: %+v %v", list, err)
	}

	if err := p.DeleteRisk(ctx, risk.ID); err != nil {
		t.Fatalf("DeleteRisk: %v", err)
	}
	if _, err := p.GetRisk(ctx, risk.ID); err != ErrNotFound {
		t.Fatalf("GetRisk after delete err = %v, want ErrNotFound", err)
	}
}
