package grc

import (
	"strings"
	"testing"
	"time"
)

func TestComputeScoreAndThresholds(t *testing.T) {
	score, err := ComputeScore(3, 4, ScoringConfig{})
	if err != nil || score != 12 {
		t.Fatalf("default score = %d err=%v, want 12", score, err)
	}
	if BandForScore(score) != ScoreBandHigh {
		t.Fatalf("band for 12 = %s", BandForScore(score))
	}
	if BandForScore(1) != ScoreBandLow || BandForScore(6) != ScoreBandMedium || BandForScore(20) != ScoreBandCritical {
		t.Fatal("unexpected deterministic score bands")
	}
	if _, err := ComputeScore(0, 4, ScoringConfig{}); err == nil {
		t.Fatal("likelihood 0 must be rejected")
	}
	if _, err := ComputeScore(4, 6, ScoringConfig{}); err == nil {
		t.Fatal("business impact 6 must be rejected")
	}
	weighted, err := ComputeScore(4, 5, ScoringConfig{Method: "weighted", LikelihoodWeight: 2, ImpactWeight: 3})
	if err != nil || weighted != 25 {
		t.Fatalf("weighted score clamped = %d err=%v, want 25", weighted, err)
	}
	if err := ValidateScoringConfig(NormalizeScoringConfig(ScoringConfig{Method: "cvss"})); err == nil {
		t.Fatal("expected unsupported scoring method error")
	}
	app, tol, err := NormalizeThresholds(0, 0)
	if err != nil || app != DefaultAppetiteThreshold || tol != DefaultToleranceThreshold {
		t.Fatalf("default thresholds = %d/%d err=%v", app, tol, err)
	}
	if _, _, err := NormalizeThresholds(15, 10); err == nil {
		t.Fatal("appetite > tolerance must fail")
	}
	if AppetiteDecision(5, 6, 12) != "within_appetite" || AppetiteDecision(10, 6, 12) != "within_tolerance" || AppetiteDecision(20, 6, 12) != "exceeds_tolerance" {
		t.Fatal("unexpected appetite decisions")
	}
	cells := HeatmapRisks([]Risk{{Likelihood: 2, BusinessImpact: 3, ResidualLikelihood: 1, ResidualImpact: 1}}, false)
	if len(cells) != 25 {
		t.Fatalf("heatmap cells = %d, want 25", len(cells))
	}
	count := 0
	for _, c := range cells {
		if c.Likelihood == 2 && c.Impact == 3 {
			count = c.Count
		}
	}
	if count != 1 {
		t.Fatalf("expected heatmap cell (2,3) count 1, got %d", count)
	}
}

func TestVendorRiskScoring(t *testing.T) {
	score, band := ComputeVendorRisk("critical", "restricted credentials")
	if score != 20 || band != ScoreBandCritical {
		t.Fatalf("vendor inherent score=%d band=%s", score, band)
	}
	low, _ := ComputeVendorRisk("low", "public")
	if low != 1 {
		t.Fatalf("low/public vendor score=%d want 1", low)
	}
	v := Vendor{BusinessCriticality: "high", DataAccessClassification: "pii", RiskScore: 12}
	a := VendorAssessment{
		Questionnaire: []VendorAnswer{{Question: "MFA enforced", Answer: "no"}, {Question: "Encryption at rest", Answer: ""}},
		EvidenceIDs:   nil,
	}
	assessed, band := ScoreVendorAssessment(v, a)
	if assessed <= 12 {
		t.Fatalf("missing answers/evidence must increase vendor risk, got %d", assessed)
	}
	if band == "" {
		t.Fatal("missing band")
	}
	b := VendorAssessment{
		Questionnaire: []VendorAnswer{{Question: "MFA enforced", Answer: "yes"}, {Question: "Encryption at rest", Answer: "yes"}},
		EvidenceIDs:   []string{"e1", "e2"},
	}
	better, _ := ScoreVendorAssessment(v, b)
	if better >= assessed {
		t.Fatalf("answered/evidence-backed questionnaire should lower risk: %d vs %d", better, assessed)
	}
}

func TestFrameworkCatalogAndImportValidation(t *testing.T) {
	catalog := BuiltinFrameworkCatalog()
	if len(catalog) < 9 {
		t.Fatalf("expected starter framework catalog, got %d", len(catalog))
	}
	seenFW := map[string]bool{}
	for _, seed := range catalog {
		key := strings.ToLower(seed.Framework.Name + "|" + seed.Framework.Version)
		if seenFW[key] {
			t.Fatalf("duplicate builtin framework %s", key)
		}
		seenFW[key] = true
		if seed.Framework.Publisher == "" || seed.Framework.License == "" || seed.Framework.SourceURL == "" {
			t.Fatalf("framework %s missing publisher/license/source", seed.Framework.Name)
		}
		if len(seed.Controls) == 0 {
			t.Fatalf("framework %s has no controls", seed.Framework.Name)
		}
		seen := map[string]bool{}
		for _, c := range seed.Controls {
			if c.ControlID == "" || c.Title == "" || c.Requirement == "" {
				t.Fatalf("incomplete builtin control in %s: %+v", seed.Framework.Name, c)
			}
			if seen[strings.ToLower(c.ControlID)] {
				t.Fatalf("duplicate control %s in %s", c.ControlID, seed.Framework.Name)
			}
			seen[strings.ToLower(c.ControlID)] = true
		}
	}
	req := FrameworkImport{
		Framework: Framework{Name: "Custom Standard", Version: "1.0", Publisher: "Org", License: "Internal"},
		Controls:  []Control{{ControlID: "C-1", Title: "Control one", Requirement: "Do the thing"}},
	}
	if _, _, err := ValidateFrameworkImport(req); err == nil {
		t.Fatal("import without license_acknowledged must fail")
	}
	req.LicenseAcknowledged = true
	f, controls, err := ValidateFrameworkImport(req)
	if err != nil || f.Name != "Custom Standard" || len(controls) != 1 {
		t.Fatalf("valid import failed: f=%+v controls=%d err=%v", f, len(controls), err)
	}
	req.Controls = append(req.Controls, Control{ControlID: "c-1", Title: "Dup", Requirement: "Dup"})
	if _, _, err := ValidateFrameworkImport(req); err == nil {
		t.Fatal("duplicate control IDs must fail import")
	}
	req.Controls = make([]Control, 2001)
	for i := range req.Controls {
		req.Controls[i] = Control{ControlID: "C", Title: "T", Requirement: "R"}
	}
	if _, _, err := ValidateFrameworkImport(req); err == nil {
		t.Fatal("over-2000 control import must fail")
	}
}

func TestLifecycleTransitionsAndClosureGates(t *testing.T) {
	for _, pair := range [][2]string{
		{PolicyDraft, PolicyReview}, {PolicyReview, PolicyApproval}, {PolicyApproval, PolicyPublished},
		{PolicyPublished, PolicyPeriodicReview}, {PolicyPeriodicReview, PolicyArchived},
	} {
		if err := CanTransitionPolicy(pair[0], pair[1]); err != nil {
			t.Fatalf("expected transition %s -> %s: %v", pair[0], pair[1], err)
		}
	}
	if err := CanTransitionPolicy(PolicyDraft, PolicyPublished); err == nil {
		t.Fatal("draft -> published must be rejected without lifecycle steps")
	}
	if err := CanTransitionPolicy(PolicyArchived, PolicyDraft); err == nil {
		t.Fatal("archived policies must be terminal")
	}
	if !PolicyTransitionRequiresApproval(PolicyPublished) {
		t.Fatal("publication must require approval")
	}
	if err := CanTransitionTreatment(TreatmentPlanned, TreatmentInProgress); err != nil {
		t.Fatalf("planned -> in_progress failed: %v", err)
	}
	if err := CanTransitionTreatment(TreatmentPlanned, TreatmentClosed); err == nil {
		t.Fatal("treatment cannot jump directly to closed")
	}
	if err := CanCloseTreatment(Treatment{Status: TreatmentVerified}); err == nil {
		t.Fatal("closure without verification must fail")
	}
	now := time.Now().UTC()
	if err := CanCloseTreatment(Treatment{VerifiedBy: "alice", VerifiedAt: &now}); err == nil {
		t.Fatal("closure without evidence must fail")
	}
	if err := CanCloseTreatment(Treatment{VerifiedBy: "alice", VerifiedAt: &now, VerificationEvidenceIDs: []string{"ev-1"}}); err != nil {
		t.Fatalf("evidence-backed human verification should allow closure: %v", err)
	}
	if _, err := NormalizeControlStatus("bogus"); err == nil {
		t.Fatal("unknown control status must be rejected")
	}
	if st, err := NormalizeControlStatus(""); err != nil || st != ControlNotAssessed {
		t.Fatalf("empty control status = %q err=%v", st, err)
	}
	if st, err := ValidateApprovalDecision("approve"); err != nil || st != ApprovalApproved {
		t.Fatalf("approve decision = %q err=%v", st, err)
	}
	if _, err := ValidateApprovalDecision("maybe"); err == nil {
		t.Fatal("invalid approval decision must fail")
	}
}

func TestEvaluateContinuousComplianceNeverPassesUnknown(t *testing.T) {
	now := time.Now().UTC()
	past := now.Add(-48 * time.Hour)
	future := now.Add(24 * time.Hour)
	controls := []Control{{ID: "c1", ControlID: "AC-1", Title: "Access"}, {ID: "c2", ControlID: "AC-2", Title: "No assessment"}}
	assessments := []ControlAssessment{
		{ID: "a1", ProjectID: "p1", ControlID: "c1", Status: ControlEffective, EvidenceIDs: []string{}},
		{ID: "a2", ProjectID: "p1", ControlID: "c1", Status: ControlNotAssessed, ProposedBy: "ai", ProposedStatus: ControlEffective, ValidationStatus: "pending"},
	}
	res := Evaluate(EvaluationInput{Now: now, ProjectID: "p1", Controls: controls, Assessments: assessments})
	if len(res.Assessments) != 2 {
		t.Fatalf("assessments returned = %d", len(res.Assessments))
	}
	for _, a := range res.Assessments {
		if a.Status == ControlEffective {
			t.Fatalf("automation must not treat missing evidence or pending AI proposal as effective: %+v", a)
		}
	}
	if res.Summary.Unknown < 2 {
		t.Fatalf("expected unknown counts, got %+v", res.Summary)
	}
	if res.Summary.Effective != 0 {
		t.Fatalf("effective count must stay 0, got %d", res.Summary.Effective)
	}
	foundMissingAssessment := false
	for _, g := range res.Gaps {
		if g.Kind == "missing_control_assessment" || g.Kind == "missing_evidence_or_assessment" || g.Kind == "ai_proposal_unvalidated" {
			foundMissingAssessment = true
		}
	}
	if !foundMissingAssessment {
		t.Fatalf("expected missing assessment / unvalidated proposal gaps, got %+v", res.Gaps)
	}

	// Expired evidence downgrades.
	expired := Evaluate(EvaluationInput{
		Now: now, ProjectID: "p1", Controls: controls[:1],
		Assessments: []ControlAssessment{{ID: "a3", ProjectID: "p1", ControlID: "c1", Status: ControlEffective, EvidenceIDs: []string{"ev-old"}}},
		Evidence:    []EvidenceMapping{{ID: "m1", ProjectID: "p1", ControlID: "c1", Status: "valid", ExpiresAt: &past}},
	})
	if expired.Assessments[0].Status != ControlEvidenceExpired {
		t.Fatalf("expired evidence status = %s", expired.Assessments[0].Status)
	}

	// A human not_applicable determination is preserved without requiring
	// evidence, but an unvalidated AI proposal is still not treated as assessed.
	na := Evaluate(EvaluationInput{
		Now: now, ProjectID: "p1", Controls: controls[:1],
		Assessments: []ControlAssessment{
			{ID: "a-na", ProjectID: "p1", ControlID: "c1", Status: ControlNotApplicable},
			{ID: "a-ai-na", ProjectID: "p1", ControlID: "c1", Status: ControlNotApplicable, ProposedBy: "ai", ValidationStatus: "pending"},
		},
	})
	if na.Assessments[0].Status != ControlNotApplicable {
		t.Fatalf("not_applicable should be preserved, got %s", na.Assessments[0].Status)
	}
	if na.Summary.NotApplicable != 1 {
		t.Fatalf("not_applicable summary = %+v", na.Summary)
	}
	if na.Assessments[1].Status != ControlNotAssessed {
		t.Fatalf("pending AI not_applicable proposal should stay not_assessed, got %s", na.Assessments[1].Status)
	}
	for _, g := range na.Gaps {
		if g.ResourceID == "a-na" {
			t.Fatalf("not_applicable assessment must not produce a gap, got %+v", g)
		}
	}

	// Linked verified high finding causes drift and gap.
	drift := Evaluate(EvaluationInput{
		Now: now, ProjectID: "p1", Controls: controls[:1],
		Assessments: []ControlAssessment{{ID: "a4", ProjectID: "p1", ControlID: "c1", Status: ControlEffective, EvidenceIDs: []string{"ev-1"}, FindingIDs: []string{"f1"}}},
		Evidence:    []EvidenceMapping{{ID: "m2", ProjectID: "p1", ControlID: "c1", Status: "valid", ExpiresAt: &future}},
		Findings:    []LinkedFinding{{ID: "f1", Title: "Bypass", Severity: "high", Status: "verified", TaskID: "t1"}},
	})
	if drift.Assessments[0].Status != ControlPartial {
		t.Fatalf("control with linked verified high finding should downgrade to partial, got %s", drift.Assessments[0].Status)
	}
	foundDrift := false
	for _, g := range drift.Gaps {
		if g.Kind == "control_drift" {
			foundDrift = true
		}
	}
	if !foundDrift {
		t.Fatal("expected control_drift gap")
	}

	// Risk/treatment/policy/vendor gap detection + cross-project filtering.
	tol := 10
	risks := []Risk{
		{ID: "r1", ProjectID: "p1", Title: "R1", Status: RiskStatusOpen, ResidualScore: 15, ToleranceThreshold: tol, AppetiteThreshold: 6, ReviewDeadline: &past},
		{ID: "r2", ProjectID: "p2", Title: "Other project", Status: RiskStatusOpen, ResidualScore: 20, ToleranceThreshold: 10},
	}
	treats := []Treatment{{ID: "t1", ProjectID: "p1", RiskID: "r1", Status: TreatmentInProgress, DueDate: &past}}
	pols := []Policy{{ID: "pol1", ProjectID: "p1", Title: "Policy", LifecycleState: PolicyPublished, NextReviewAt: &past}}
	ven := []Vendor{{ID: "v1", ProjectID: "p1", Name: "V", Status: "approved", NextReviewAt: &past}}
	exs := []PolicyException{{ID: "ex1", ProjectID: "p1", PolicyID: "pol1", Status: "approved", ExpiresAt: &past}}
	posture := Evaluate(EvaluationInput{Now: now, ProjectID: "p1", Risks: risks, Treatments: treats, Policies: pols, Vendors: ven, Exceptions: exs})
	if posture.Summary.OpenRisks != 1 || posture.Summary.OverdueTreatments != 1 || posture.Summary.OverduePolicies != 1 || posture.Summary.OverdueVendors != 1 {
		t.Fatalf("unexpected summary counts: %+v", posture.Summary)
	}
	kinds := map[string]bool{}
	for _, g := range posture.Gaps {
		kinds[g.Kind] = true
		if g.ResourceID == "r2" {
			t.Fatal("cross-project risk leaked into p1 evaluation")
		}
	}
	for _, k := range []string{"risk_above_tolerance", "overdue_risk_review", "overdue_treatment", "overdue_policy_review", "overdue_vendor_review", "policy_exception_expired"} {
		if !kinds[k] {
			t.Fatalf("missing gap kind %s in %+v", k, posture.Gaps)
		}
	}
}

func TestAssistantClassificationAndFormatting(t *testing.T) {
	cases := map[string]string{
		"Show me the risk register heatmap":                           "risk_register",
		"How are we doing on NIST CSF?":                               "framework_assessment",
		"Which controls are missing evidence?":                        "missing_evidence",
		"Help me create a policy for access control":                  "policy_lifecycle",
		"What remediation is overdue?":                                "overdue_remediation",
		"Send the vendor questionnaire to Acme":                       "vendor_questionnaire",
		"Are we audit ready?":                                         "audit_readiness",
		"What is our compliance posture and what should I fix first?": "posture",
	}
	for q, want := range cases {
		topic, role, roleName, ok := ClassifyAssistantQuestion(q)
		if !ok || topic != want || role == "" || roleName == "" {
			t.Fatalf("question %q => topic=%s role=%s roleName=%s ok=%v, want %s", q, topic, role, roleName, ok, want)
		}
	}
	if _, _, _, ok := ClassifyAssistantQuestion("hello there"); ok {
		t.Fatal("non-GRC question should not be classified as GRC")
	}
	out := FormatAssistantAnswer("risk_register", "data_analyst", "Data Analyst", AssistantFactSet{
		ProjectID: "p1", VerifiedStored: []string{"Risk R-1 residual 12"},
		AIRecommendations: []string{"Treat risk R-1"}, Unknowns: []string{"Risk R-2 missing owner"},
		Limitations: []string{"Stored data only"}, NextSteps: []string{"Open Risk Register"},
	})
	for _, want := range []string{"Verified stored data", "AI recommendations", "Unknown / missing data", "Limitations", "Risk R-1 residual 12", "Treat risk R-1", "Risk R-2 missing owner"} {
		if !strings.Contains(out, want) {
			t.Fatalf("formatted answer missing %q:\n%s", want, out)
		}
	}
	if !strings.Contains(out, "never establish certification") {
		t.Fatalf("formatted answer missing certification limitation:\n%s", out)
	}
}
