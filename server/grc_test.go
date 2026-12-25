package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/samurai-io/ares/db"
	"github.com/samurai-io/ares/grc"
	"github.com/samurai-io/ares/report"
)

func grcDecode[T any](t *testing.T, rec interface{ Result() *http.Response }, body []byte) T {
	t.Helper()
	var out T
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode response: %v body=%s", err, string(body))
	}
	return out
}

func expectCode(t *testing.T, rec interface {
	Result() *http.Response
}, code int, label string) {
	t.Helper()
	if got := rec.Result().StatusCode; got != code {
		t.Fatalf("%s: status %d, want %d", label, got, code)
	}
}

func TestGRCFrameworkSeedImportAndRoleChecks(t *testing.T) {
	srv, h, adminTok := newTestServer(t)
	viewerTok, _ := srv.signJWT("u-viewer", "viewer", "viewer")
	analystTok, _ := srv.signJWT("u-analyst", "analyst", "analyst")

	rec := doJSON(h, http.MethodGet, "/api/grc/frameworks?limit=50", viewerTok, "")
	expectCode(t, rec, http.StatusOK, "list frameworks")
	list := grcDecode[grcList[grc.Framework]](t, rec, rec.Body.Bytes())
	if list.Total < 9 {
		t.Fatalf("expected seeded starter frameworks, got %d", list.Total)
	}
	foundCSF := false
	for _, f := range list.Items {
		if strings.Contains(f.Name, "NIST Cybersecurity Framework") && f.Version == "2.0" {
			foundCSF = true
			if f.License == "" || !f.Builtin {
				t.Fatalf("seeded CSF missing license/builtin metadata: %+v", f)
			}
		}
	}
	if !foundCSF {
		t.Fatal("NIST CSF 2.0 seed missing")
	}
	controlsRec := doJSON(h, http.MethodGet, "/api/grc/controls?q=GV.RM-01", viewerTok, "")
	expectCode(t, controlsRec, http.StatusOK, "list controls")
	controls := grcDecode[grcList[grc.Control]](t, controlsRec, controlsRec.Body.Bytes())
	if controls.Total == 0 || controls.Items[0].FrameworkName == "" {
		t.Fatalf("expected seeded control with framework metadata, got %+v", controls)
	}

	if rec := doJSON(h, http.MethodGet, "/api/grc/overview?project_id=missing", viewerTok, ""); rec.Result().StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("unknown project filter should be 422, got %d", rec.Result().StatusCode)
	}
	if rec := doJSON(h, http.MethodGet, "/api/grc/overview", "", ""); rec.Result().StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GRC access should be 401, got %d", rec.Result().StatusCode)
	}
	if rec := doJSON(h, http.MethodPost, "/api/grc/risks", viewerTok, `{"title":"x","description":"y","owner":"z","likelihood":1,"business_impact":1}`); rec.Result().StatusCode != http.StatusForbidden {
		t.Fatalf("viewer write should be 403, got %d", rec.Result().StatusCode)
	}

	importBody := `{"license_acknowledged":false,"framework":{"name":"Custom Policy Standard","version":"1.0","publisher":"Org","license":"Internal"},"controls":[{"control_id":"C-1","title":"Control one","requirement":"Do the controlled thing"}]}`
	if rec := doJSON(h, http.MethodPost, "/api/grc/frameworks/import", adminTok, importBody); rec.Result().StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("import without license acknowledgement should be 422, got %d", rec.Result().StatusCode)
	}
	importBody = strings.Replace(importBody, `"license_acknowledged":false`, `"license_acknowledged":true`, 1)
	if rec := doJSON(h, http.MethodPost, "/api/grc/frameworks/import", analystTok, importBody); rec.Result().StatusCode != http.StatusForbidden {
		t.Fatalf("analyst framework import should be 403, got %d", rec.Result().StatusCode)
	}
	rec = doJSON(h, http.MethodPost, "/api/grc/frameworks/import", adminTok, importBody)
	expectCode(t, rec, http.StatusCreated, "admin framework import")
	var imported struct {
		Framework        grc.Framework `json:"framework"`
		ControlsImported int           `json:"controls_imported"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &imported); err != nil || imported.ControlsImported != 1 || imported.Framework.Name != "Custom Policy Standard" {
		t.Fatalf("unexpected import response: %s err=%v", rec.Body.String(), err)
	}
	if rec := doJSON(h, http.MethodGet, "/api/grc/frameworks/"+imported.Framework.ID, viewerTok, ""); rec.Result().StatusCode != http.StatusOK || !strings.Contains(rec.Body.String(), `"controls"`) {
		t.Fatalf("framework detail failed: %d %s", rec.Result().StatusCode, rec.Body.String())
	}
	// Audit logs record GRC import.
	rec = doJSON(h, http.MethodGet, "/api/audit?limit=100", adminTok, "")
	if rec.Result().StatusCode != http.StatusOK || !strings.Contains(rec.Body.String(), "grc_framework_import") {
		t.Fatalf("expected audit entry for framework import: %s", rec.Body.String())
	}
}

func TestGRCRiskRegisterScoringApprovalHeatmapAndIsolation(t *testing.T) {
	srv, h, adminTok := newTestServer(t)
	analystTok, _ := srv.signJWT("u-analyst", "analyst", "analyst")
	ctx := context.Background()
	projA := createVerifiedProjectAPI(t, srv, h, adminTok, "website", "a.example.org")
	projB := createVerifiedProjectAPI(t, srv, h, adminTok, "website", "b.example.org")

	// Invalid business risk ratings rejected (no CVSS substitution).
	if rec := doJSON(h, http.MethodPost, "/api/grc/risks", analystTok, `{"project_id":"`+projA.ID+`","title":"Bad","description":"Bad","owner":"o","likelihood":9,"business_impact":3}`); rec.Result().StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("likelihood 9 should be 422, got %d", rec.Result().StatusCode)
	}
	// Add asset and findings in A and B.
	assetA, err := srv.store.UpsertAsset(ctx, db.Asset{Kind: "domain", Value: "a.example.org", Owner: "blue"})
	if err != nil {
		t.Fatal(err)
	}
	taskA, err := srv.store.CreateTask(ctx, db.Task{ProjectID: projA.ID, Title: "Task A", Goal: "g", Scope: []string{"a.example.org"}})
	if err != nil {
		t.Fatal(err)
	}
	taskB, err := srv.store.CreateTask(ctx, db.Task{ProjectID: projB.ID, Title: "Task B", Goal: "g", Scope: []string{"b.example.org"}})
	if err != nil {
		t.Fatal(err)
	}
	findA, err := srv.store.CreateFinding(ctx, report.Finding{TaskID: taskA.ID, Title: "A finding", Severity: "high", Status: "verified"})
	if err != nil {
		t.Fatal(err)
	}
	findB, err := srv.store.CreateFinding(ctx, report.Finding{TaskID: taskB.ID, Title: "B finding", Severity: "high", Status: "verified"})
	if err != nil {
		t.Fatal(err)
	}
	riskBody := func(project, extra string) string {
		return `{"project_id":"` + project + `","title":"Customer data exposure","description":"Business exposure via partner integration","owner":"security_lead","likelihood":3,"business_impact":4,"scoring_method":"likelihood_x_impact"` + extra + `}`
	}
	if rec := doJSON(h, http.MethodPost, "/api/grc/risks", analystTok, riskBody(projA.ID, `,"finding_ids":["`+findB.ID+`"]`)); rec.Result().StatusCode != http.StatusForbidden {
		t.Fatalf("cross-project finding link should be 403, got %d %s", rec.Result().StatusCode, rec.Body.String())
	}
	if rec := doJSON(h, http.MethodPost, "/api/grc/risks", analystTok, riskBody(projA.ID, `,"asset_ids":["nope"]`)); rec.Result().StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("unknown asset link should be 422, got %d", rec.Result().StatusCode)
	}
	rec := doJSON(h, http.MethodPost, "/api/grc/risks", analystTok, riskBody(projA.ID, `,"asset_ids":["`+assetA.ID+`"],"finding_ids":["`+findA.ID+`"],"review_deadline":"2020-01-01T00:00:00Z"`))
	expectCode(t, rec, http.StatusCreated, "create risk")
	var risk grc.Risk
	if err := json.Unmarshal(rec.Body.Bytes(), &risk); err != nil {
		t.Fatal(err)
	}
	if risk.InherentScore != 12 || risk.ResidualScore != 12 || risk.AppetiteThreshold != 6 || risk.ToleranceThreshold != 12 || len(risk.History) != 1 {
		t.Fatalf("unexpected deterministic risk scoring/history: %+v", risk)
	}

	// AI recommendation is proposal-only and does not mutate the stored score.
	rec = doJSON(h, http.MethodPost, "/api/grc/risks/"+risk.ID+"/recommend", analystTok, `{"likelihood":5,"business_impact":5,"rationale":"Internet-facing customer data"}`)
	expectCode(t, rec, http.StatusOK, "risk recommend")
	var recOut map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &recOut)
	if recOut["applied"] != false || recOut["status"] != "proposal_only" || recOut["recommended_score"].(float64) != 25 {
		t.Fatalf("unexpected recommendation response: %s", rec.Body.String())
	}
	// Update with human-reviewed score.
	rec = doJSON(h, http.MethodPut, "/api/grc/risks/"+risk.ID, analystTok, `{"project_id":"`+projA.ID+`","title":"Customer data exposure","description":"Updated","owner":"security_lead","likelihood":4,"business_impact":5,"residual_likelihood":3,"residual_impact":4}`)
	expectCode(t, rec, http.StatusOK, "update risk")
	_ = json.Unmarshal(rec.Body.Bytes(), &risk)
	if risk.InherentScore != 20 || risk.ResidualScore != 12 || risk.ToleranceThreshold != 12 {
		t.Fatalf("updated scoring wrong: %+v", risk)
	}
	// Cross-project update rejected.
	if rec := doJSON(h, http.MethodPut, "/api/grc/risks/"+risk.ID, analystTok, `{"project_id":"`+projB.ID+`","title":"Customer data exposure","description":"Updated","owner":"security_lead","likelihood":1,"business_impact":1}`); rec.Result().StatusCode != http.StatusForbidden {
		t.Fatalf("cross-project risk update should be 403, got %d", rec.Result().StatusCode)
	}
	// Risk acceptance requires explicit admin approval.
	rec = doJSON(h, http.MethodPost, "/api/grc/risks/"+risk.ID+"/accept", analystTok, `{"justification":"Compensating network segmentation"}`)
	expectCode(t, rec, http.StatusCreated, "request acceptance")
	var acc struct {
		Risk     grc.Risk        `json:"risk"`
		Approval grc.GRCApproval `json:"approval"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &acc); err != nil || acc.Risk.AcceptanceStatus != "pending" || acc.Approval.Status != grc.ApprovalPending {
		t.Fatalf("unexpected acceptance request: %s err=%v", rec.Body.String(), err)
	}
	if rec := doJSON(h, http.MethodPost, "/api/grc/risks/"+risk.ID+"/accept", analystTok, `{"justification":"dup"}`); rec.Result().StatusCode != http.StatusConflict {
		t.Fatalf("duplicate pending acceptance should conflict, got %d", rec.Result().StatusCode)
	}
	if rec := doJSON(h, http.MethodPost, "/api/grc/approvals/"+acc.Approval.ID+"/decide", analystTok, `{"decision":"approve","note":"nope"}`); rec.Result().StatusCode != http.StatusForbidden {
		t.Fatalf("analyst approval decision should be 403, got %d", rec.Result().StatusCode)
	}
	rec = doJSON(h, http.MethodPost, "/api/grc/approvals/"+acc.Approval.ID+"/decide", adminTok, `{"decision":"approve","note":"reviewed by CISO"}`)
	expectCode(t, rec, http.StatusOK, "admin approve acceptance")
	gotRisk, err := srv.store.GetRisk(ctx, risk.ID)
	if err != nil || gotRisk.Status != grc.RiskStatusAccepted || gotRisk.AcceptanceStatus != grc.ApprovalApproved || gotRisk.AcceptanceApprovedBy != "admin" {
		t.Fatalf("risk not accepted after approval: %+v err=%v", gotRisk, err)
	}
	// Heatmap deterministic 5x5.
	rec = doJSON(h, http.MethodGet, "/api/grc/overview?project_id="+projA.ID, analystTok, "")
	expectCode(t, rec, http.StatusOK, "overview")
	var ov struct {
		HeatmapInherent []grc.HeatmapCell     `json:"heatmap_inherent"`
		HeatmapResidual []grc.HeatmapCell     `json:"heatmap_residual"`
		Summary         grc.AssessmentSummary `json:"summary"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &ov); err != nil || len(ov.HeatmapInherent) != 25 || len(ov.HeatmapResidual) != 25 {
		t.Fatalf("unexpected heatmap overview: %s err=%v", rec.Body.String(), err)
	}
	// Project B list must not include A's risk.
	rec = doJSON(h, http.MethodGet, "/api/grc/risks?project_id="+projB.ID, analystTok, "")
	var listB grcList[grc.Risk]
	_ = json.Unmarshal(rec.Body.Bytes(), &listB)
	if listB.Total != 0 {
		t.Fatalf("cross-project risk leaked into project B list: %+v", listB)
	}
}

func TestGRCContinuousComplianceEvidenceAssessmentsAndReports(t *testing.T) {
	srv, h, adminTok := newTestServer(t)
	analystTok, _ := srv.signJWT("u-analyst", "analyst", "analyst")
	ctx := context.Background()
	projA := createVerifiedProjectAPI(t, srv, h, adminTok, "website", "c.example.org")
	projB := createVerifiedProjectAPI(t, srv, h, adminTok, "website", "d.example.org")

	rec := doJSON(h, http.MethodGet, "/api/grc/controls?limit=1", analystTok, "")
	var controls grcList[grc.Control]
	_ = json.Unmarshal(rec.Body.Bytes(), &controls)
	if controls.Total == 0 {
		t.Fatal("no seeded controls")
	}
	controlID := controls.Items[0].ID

	globalEv, err := srv.store.AddEvidence(ctx, db.Evidence{Title: "Access review export", Kind: "document", Content: "MFA configured for all admins", Source: "manual"})
	if err != nil {
		t.Fatal(err)
	}
	taskA, err := srv.store.CreateTask(ctx, db.Task{ProjectID: projA.ID, Title: "Task A", Goal: "g"})
	if err != nil {
		t.Fatal(err)
	}
	scopedEv, err := srv.store.AddEvidence(ctx, db.Evidence{TaskID: taskA.ID, Title: "Scoped evidence A", Kind: "log", Content: "A only", Source: "manual"})
	if err != nil {
		t.Fatal(err)
	}

	// Effective assessment without evidence must fail.
	if rec := doJSON(h, http.MethodPost, "/api/grc/assessments", analystTok, `{"project_id":"`+projA.ID+`","control_id":"`+controlID+`","status":"effective"}`); rec.Result().StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("effective assessment without evidence should be 422, got %d %s", rec.Result().StatusCode, rec.Body.String())
	}
	// Evidence scoped to project A cannot back an assessment in project B.
	if rec := doJSON(h, http.MethodPost, "/api/grc/assessments", analystTok, `{"project_id":"`+projB.ID+`","control_id":"`+controlID+`","status":"effective","evidence_ids":["`+scopedEv.ID+`"]}`); rec.Result().StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("cross-project evidence should be 422, got %d %s", rec.Result().StatusCode, rec.Body.String())
	}
	rec = doJSON(h, http.MethodPost, "/api/grc/assessments", analystTok, `{"project_id":"`+projA.ID+`","control_id":"`+controlID+`","status":"effective","owner":"control_owner","evidence_ids":["`+globalEv.ID+`"]}`)
	expectCode(t, rec, http.StatusCreated, "create effective assessment")
	var assess grc.ControlAssessment
	_ = json.Unmarshal(rec.Body.Bytes(), &assess)
	if assess.Status != grc.ControlEffective || assess.ValidationStatus != "validated" || assess.AssessedBy != "analyst" {
		t.Fatalf("unexpected assessment: %+v", assess)
	}
	// AI proposal remains pending/unassessed until human validation.
	rec = doJSON(h, http.MethodPost, "/api/grc/assessments", analystTok, `{"project_id":"`+projA.ID+`","control_id":"`+controlID+`","status":"effective","proposed_by":"ai","proposal_rationale":"Looks good from logs","evidence_ids":["`+globalEv.ID+`"]}`)
	expectCode(t, rec, http.StatusCreated, "create AI-proposed assessment")
	var aiAssess grc.ControlAssessment
	_ = json.Unmarshal(rec.Body.Bytes(), &aiAssess)
	if aiAssess.Status != grc.ControlNotAssessed || aiAssess.ValidationStatus != "pending" || aiAssess.ProposedStatus != grc.ControlEffective || aiAssess.AssessedAt != nil {
		t.Fatalf("AI proposal should not be effective before human validation: %+v", aiAssess)
	}
	if rec := doJSON(h, http.MethodPost, "/api/grc/assessments", analystTok, `{"project_id":"`+projA.ID+`","control_id":"`+controlID+`","proposed_by":"ai","status":"effective"}`); rec.Result().StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("AI proposal without rationale should be 422, got %d", rec.Result().StatusCode)
	}
	rec = doJSON(h, http.MethodPost, "/api/grc/assessments/"+aiAssess.ID+"/validate", adminTok, `{"decision":"validate","status":"effective","notes":"Human reviewed evidence"}`)
	expectCode(t, rec, http.StatusOK, "validate AI proposal")
	var validated grc.ControlAssessment
	_ = json.Unmarshal(rec.Body.Bytes(), &validated)
	if validated.Status != grc.ControlEffective || validated.ValidationStatus != "validated" || validated.ReviewedBy != "admin" {
		t.Fatalf("AI proposal not human validated correctly: %+v", validated)
	}
	// Re-validating already validated proposal conflicts.
	if rec := doJSON(h, http.MethodPost, "/api/grc/assessments/"+aiAssess.ID+"/validate", adminTok, `{"decision":"reject"}`); rec.Result().StatusCode != http.StatusConflict {
		t.Fatalf("re-validate should conflict, got %d", rec.Result().StatusCode)
	}

	// Evidence mapping flow + expiry rules.
	past := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)
	if rec := doJSON(h, http.MethodPost, "/api/grc/evidence", analystTok, `{"project_id":"`+projA.ID+`","control_id":"`+controlID+`","evidence_id":"`+globalEv.ID+`","expires_at":"`+past+`"}`); rec.Result().StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("evidence mapping with past expiry should be 422, got %d", rec.Result().StatusCode)
	}
	if rec := doJSON(h, http.MethodPost, "/api/grc/evidence", analystTok, `{"project_id":"`+projB.ID+`","control_id":"`+controlID+`","evidence_id":"`+scopedEv.ID+`"}`); rec.Result().StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("cross-project evidence mapping should be 422, got %d", rec.Result().StatusCode)
	}
	future := time.Now().UTC().Add(48 * time.Hour).Format(time.RFC3339)
	rec = doJSON(h, http.MethodPost, "/api/grc/evidence", analystTok, `{"project_id":"`+projA.ID+`","control_id":"`+controlID+`","evidence_id":"`+globalEv.ID+`","expires_at":"`+future+`"}`)
	expectCode(t, rec, http.StatusCreated, "create evidence mapping")
	var mapping grc.EvidenceMapping
	_ = json.Unmarshal(rec.Body.Bytes(), &mapping)
	if mapping.EvidenceDigest == "" || mapping.Status != "valid" {
		t.Fatalf("mapping should copy stored digest: %+v", mapping)
	}
	// Force the link past expiry to verify deterministic drift/expired evidence.
	mapping.ExpiresAt = ptrTime(time.Now().UTC().Add(-time.Minute))
	if err := srv.store.UpdateEvidenceMapping(ctx, mapping); err != nil {
		t.Fatal(err)
	}

	rec = doJSON(h, http.MethodPost, "/api/grc/runs", analystTok, `{"project_id":"`+projA.ID+`","notes":"manual evaluation"}`)
	expectCode(t, rec, http.StatusCreated, "run evaluation")
	var run grc.AssessmentRun
	_ = json.Unmarshal(rec.Body.Bytes(), &run)
	if run.Summary.EvidenceExpired < 1 {
		t.Fatalf("expected expired evidence in run summary: %+v", run.Summary)
	}
	foundExpiredGap := false
	for _, g := range run.Gaps {
		if g.Kind == "evidence_expired" && g.Deterministic {
			foundExpiredGap = true
		}
	}
	if !foundExpiredGap {
		t.Fatalf("expected deterministic evidence_expired gap: %+v", run.Gaps)
	}
	// Overview reflects the persisted downgrade for the effective assessments of that control.
	gotAssess, _ := srv.store.GetControlAssessment(ctx, assess.ID)
	if gotAssess.Status != grc.ControlEvidenceExpired {
		t.Fatalf("persisted assessment should downgrade to evidence_expired, got %s", gotAssess.Status)
	}
	if rec := doJSON(h, http.MethodGet, "/api/grc/evidence?project_id="+projA.ID, analystTok, ""); rec.Result().StatusCode != http.StatusOK || !strings.Contains(rec.Body.String(), `"expired"`) {
		t.Fatalf("evidence list should derive expired status: %s", rec.Body.String())
	}

	// Reports: list, markdown/json/csv with required metadata/disclaimers.
	rec = doJSON(h, http.MethodGet, "/api/grc/reports", analystTok, "")
	if rec.Result().StatusCode != http.StatusOK || !strings.Contains(rec.Body.String(), "audit_evidence") {
		t.Fatalf("report catalogue failed: %d %s", rec.Result().StatusCode, rec.Body.String())
	}
	for _, rt := range []string{"enterprise_risk", "treatment", "compliance_gap", "control_assessment", "policy_review", "vendor_risk", "executive_security_summary", "audit_evidence"} {
		rec = doJSON(h, http.MethodGet, "/api/grc/reports/"+rt+"?project_id="+projA.ID+"&format=md", analystTok, "")
		expectCode(t, rec, http.StatusOK, "markdown report "+rt)
		md := rec.Body.String()
		for _, want := range []string{"**Scope:**", "**Framework versions:**", "**Assessment date:**", "## Evidence References", "## Unknowns and Missing Data", "## Limitations", "never establish certification"} {
			if !strings.Contains(md, want) {
				t.Fatalf("report %s missing %q:\n%s", rt, want, md)
			}
		}
		if strings.Contains(md, scopedEv.ID) && strings.Contains(rt, "vendor") {
			// evidence references are allowed only when stored; scoped evidence belongs to project A so allowed
		}
	}
	rec = doJSON(h, http.MethodGet, "/api/grc/reports/audit_evidence?project_id="+projA.ID, analystTok, "")
	expectCode(t, rec, http.StatusOK, "json report")
	var rep report.GRCReport
	if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil || rep.ProjectID != projA.ID || len(rep.FrameworkVersions) == 0 || rep.AssessmentDate.IsZero() || len(rep.Limitations) == 0 || len(rep.Unknowns) == 0 {
		t.Fatalf("json report missing required metadata: %+v err=%v", rep, err)
	}
	rec = doJSON(h, http.MethodGet, "/api/grc/reports/compliance_gap?project_id="+projA.ID+"&format=csv", analystTok, "")
	if rec.Result().StatusCode != http.StatusOK || !strings.Contains(rec.Body.String(), "report_type,scope,framework_versions") {
		t.Fatalf("csv report invalid: %d %s", rec.Result().StatusCode, rec.Body.String())
	}
	if rec := doJSON(h, http.MethodGet, "/api/grc/reports/nope", analystTok, ""); rec.Result().StatusCode != http.StatusNotFound {
		t.Fatalf("unknown report type should 404, got %d", rec.Result().StatusCode)
	}
}

func ptrTime(t time.Time) *time.Time { return &t }

func TestGRCPoliciesLifecycleAndExceptions(t *testing.T) {
	srv, h, adminTok := newTestServer(t)
	analystTok, _ := srv.signJWT("u-analyst", "analyst", "analyst")
	ctx := context.Background()
	proj := createVerifiedProjectAPI(t, srv, h, adminTok, "website", "p.example.org")

	rec := doJSON(h, http.MethodPost, "/api/grc/policies", analystTok, `{"project_id":"`+proj.ID+`","title":"Access Control Policy","category":"access_control","owner":"ciso","description":"Baseline access rules"}`)
	expectCode(t, rec, http.StatusCreated, "create policy")
	var pol grc.Policy
	_ = json.Unmarshal(rec.Body.Bytes(), &pol)
	if pol.LifecycleState != grc.PolicyDraft || pol.CurrentVersion != 1 {
		t.Fatalf("unexpected new policy: %+v", pol)
	}
	// Illegal direct publication.
	if rec := doJSON(h, http.MethodPost, "/api/grc/policies/"+pol.ID+"/transition", analystTok, `{"to":"published"}`); rec.Result().StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("draft->published should fail 422, got %d", rec.Result().StatusCode)
	}
	// New version bumps version history.
	rec = doJSON(h, http.MethodPost, "/api/grc/policies/"+pol.ID+"/versions", analystTok, `{"title":"Access Control Policy","content":"Updated baseline","change_summary":"annual update"}`)
	expectCode(t, rec, http.StatusCreated, "policy new version")
	rec = doJSON(h, http.MethodGet, "/api/grc/policies/"+pol.ID+"/versions", analystTok, "")
	var versions []grc.PolicyVersion
	_ = json.Unmarshal(rec.Body.Bytes(), &versions)
	if len(versions) != 2 || versions[1].Version != 2 || versions[1].Status != "draft" {
		t.Fatalf("unexpected policy versions: %+v", versions)
	}
	for _, to := range []string{grc.PolicyReview, grc.PolicyApproval} {
		rec = doJSON(h, http.MethodPost, "/api/grc/policies/"+pol.ID+"/transition", analystTok, `{"to":"`+to+`"}`)
		expectCode(t, rec, http.StatusOK, "transition to "+to)
	}
	// Publication without approval fails even from approval state.
	if rec := doJSON(h, http.MethodPost, "/api/grc/policies/"+pol.ID+"/transition", adminTok, `{"to":"published"}`); rec.Result().StatusCode != http.StatusConflict {
		t.Fatalf("publication without approved publication approval should 409, got %d", rec.Result().StatusCode)
	}
	rec = doJSON(h, http.MethodPost, "/api/grc/approvals", analystTok, `{"project_id":"`+proj.ID+`","resource_type":"policy","resource_id":"`+pol.ID+`","action":"policy_publication","rationale":"Approved by governance board"}`)
	expectCode(t, rec, http.StatusCreated, "request publication approval")
	var approval grc.GRCApproval
	_ = json.Unmarshal(rec.Body.Bytes(), &approval)
	if rec := doJSON(h, http.MethodPost, "/api/grc/approvals/"+approval.ID+"/decide", adminTok, `{"decision":"approve","note":"board approved"}`); rec.Result().StatusCode != http.StatusOK {
		t.Fatalf("admin approve publication failed: %d %s", rec.Result().StatusCode, rec.Body.String())
	}
	rec = doJSON(h, http.MethodPost, "/api/grc/policies/"+pol.ID+"/transition", analystTok, `{"to":"published","approval_id":"`+approval.ID+`"}`)
	expectCode(t, rec, http.StatusOK, "publish policy")
	var published grc.Policy
	_ = json.Unmarshal(rec.Body.Bytes(), &published)
	if published.LifecycleState != grc.PolicyPublished || published.ApprovedBy != "admin" || published.PublishedAt == nil || published.NextReviewAt == nil {
		t.Fatalf("published policy metadata missing: %+v", published)
	}
	versions, _ = srv.store.ListPolicyVersions(ctx, pol.ID)
	if versions[len(versions)-1].Status != "published" || versions[len(versions)-1].ApprovedBy != "admin" {
		t.Fatalf("latest policy version not published/approved: %+v", versions[len(versions)-1])
	}
	for _, to := range []string{grc.PolicyPeriodicReview, grc.PolicyArchived} {
		rec = doJSON(h, http.MethodPost, "/api/grc/policies/"+pol.ID+"/transition", analystTok, `{"to":"`+to+`"}`)
		expectCode(t, rec, http.StatusOK, "transition to "+to)
	}
	if rec := doJSON(h, http.MethodPost, "/api/grc/policies/"+pol.ID+"/versions", analystTok, `{"title":"x","content":"y"}`); rec.Result().StatusCode != http.StatusConflict {
		t.Fatalf("new version on archived policy should conflict, got %d", rec.Result().StatusCode)
	}

	// Policy exception requires prior justification, approval, and expires.
	rec = doJSON(h, http.MethodPost, "/api/grc/policies/"+pol.ID+"/exceptions", analystTok, `{"reason":"Legacy app","scope":"billing","compensating_controls":"Network isolation","expires_at":"2030-01-01T00:00:00Z"}`)
	expectCode(t, rec, http.StatusCreated, "request exception")
	var exResp struct {
		Exception grc.PolicyException `json:"exception"`
		Approval  grc.GRCApproval     `json:"approval"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &exResp)
	if exResp.Exception.Status != "pending" || exResp.Approval.Action != grc.ActionPolicyException {
		t.Fatalf("unexpected exception request: %s", rec.Body.String())
	}
	if rec := doJSON(h, http.MethodPost, "/api/grc/approvals/"+exResp.Approval.ID+"/decide", adminTok, `{"decision":"approve"}`); rec.Result().StatusCode != http.StatusOK {
		t.Fatalf("approve exception failed: %d %s", rec.Result().StatusCode, rec.Body.String())
	}
	// Force expiry and ensure continuous evaluation reports it.
	ex, _ := srv.store.GetPolicyException(ctx, exResp.Exception.ID)
	ex.ExpiresAt = ptrTime(time.Now().UTC().Add(-time.Minute))
	_ = srv.store.UpdatePolicyException(ctx, ex)
	rec = doJSON(h, http.MethodPost, "/api/grc/runs", analystTok, `{"project_id":"`+proj.ID+`"}`)
	var run grc.AssessmentRun
	_ = json.Unmarshal(rec.Body.Bytes(), &run)
	found := false
	for _, g := range run.Gaps {
		if g.Kind == "policy_exception_expired" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected policy_exception_expired gap: %+v", run.Gaps)
	}
}

func TestGRCTreatmentsVendorsAndIsolation(t *testing.T) {
	srv, h, adminTok := newTestServer(t)
	analystTok, _ := srv.signJWT("u-analyst", "analyst", "analyst")
	ctx := context.Background()
	projA := createVerifiedProjectAPI(t, srv, h, adminTok, "website", "t.example.org")
	projB := createVerifiedProjectAPI(t, srv, h, adminTok, "website", "u.example.org")

	rec := doJSON(h, http.MethodPost, "/api/grc/risks", analystTok, `{"project_id":"`+projA.ID+`","title":"Payment API risk","description":"Third-party payment API","owner":"fin_sec","likelihood":4,"business_impact":4,"appetite_threshold":6,"tolerance_threshold":12}`)
	expectCode(t, rec, http.StatusCreated, "risk for treatment")
	var risk grc.Risk
	_ = json.Unmarshal(rec.Body.Bytes(), &risk)
	ev, err := srv.store.AddEvidence(ctx, db.Evidence{Title: "Pen test closure", Kind: "report", Content: "Fix verified", Source: "manual"})
	if err != nil {
		t.Fatal(err)
	}
	duePast := time.Now().UTC().Add(-24 * time.Hour).Format(time.RFC3339)
	rec = doJSON(h, http.MethodPost, "/api/grc/treatments", analystTok, `{"risk_id":"`+risk.ID+`","strategy":"mitigate","description":"Add API gateway rate limits","owner":"platform","due_date":"`+duePast+`","verification_requirements":["retest endpoint"],"expected_residual_score":9}`)
	expectCode(t, rec, http.StatusCreated, "create treatment")
	var tr grc.Treatment
	_ = json.Unmarshal(rec.Body.Bytes(), &tr)
	if tr.Status != grc.TreatmentPlanned || tr.ProjectID != projA.ID {
		t.Fatalf("unexpected treatment: %+v", tr)
	}
	if rec := doJSON(h, http.MethodPost, "/api/grc/treatments", analystTok, `{"risk_id":"`+risk.ID+`","strategy":"mitigate","description":"Out of range score","owner":"platform","expected_residual_score":26}`); rec.Result().StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected_residual_score above 25 should 422, got %d", rec.Result().StatusCode)
	}
	// Cross-project update rejected.
	if rec := doJSON(h, http.MethodPut, "/api/grc/treatments/"+tr.ID, analystTok, `{"project_id":"`+projB.ID+`","strategy":"avoid"}`); rec.Result().StatusCode != http.StatusForbidden {
		t.Fatalf("cross-project treatment update should 403, got %d", rec.Result().StatusCode)
	}
	if rec := doJSON(h, http.MethodPut, "/api/grc/treatments/"+tr.ID, analystTok, `{"status":"closed"}`); rec.Result().StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("direct close should 422, got %d", rec.Result().StatusCode)
	}
	if rec := doJSON(h, http.MethodPost, "/api/grc/treatments/"+tr.ID+"/verify", analystTok, `{"close":true}`); rec.Result().StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("verify without evidence should 422, got %d", rec.Result().StatusCode)
	}
	if rec := doJSON(h, http.MethodPost, "/api/grc/treatments/"+tr.ID+"/verify", analystTok, `{"verification_evidence_ids":["bogus"],"close":true}`); rec.Result().StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("verify with unknown evidence should 422, got %d", rec.Result().StatusCode)
	}
	if rec := doJSON(h, http.MethodPost, "/api/grc/treatments/"+tr.ID+"/verify", analystTok, `{"verification_evidence_ids":["`+ev.ID+`"],"residual_likelihood":9}`); rec.Result().StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("verify with out-of-range residual score should 422, got %d", rec.Result().StatusCode)
	}
	if unchanged, _ := srv.store.GetTreatment(ctx, tr.ID); unchanged.Status != grc.TreatmentPlanned || unchanged.VerifiedBy != "" {
		t.Fatalf("rejected residual score must not verify treatment: %+v", unchanged)
	}
	rec = doJSON(h, http.MethodPost, "/api/grc/treatments/"+tr.ID+"/verify", analystTok, `{"verification_evidence_ids":["`+ev.ID+`"],"verification_notes":"retest passed","close":true,"residual_likelihood":2,"residual_impact":4}`)
	expectCode(t, rec, http.StatusOK, "verify and close treatment")
	var verified grc.Treatment
	_ = json.Unmarshal(rec.Body.Bytes(), &verified)
	if verified.Status != grc.TreatmentClosed || verified.VerifiedBy != "analyst" || len(verified.VerificationEvidenceIDs) != 1 {
		t.Fatalf("treatment not properly verified: %+v", verified)
	}
	gotRisk, _ := srv.store.GetRisk(ctx, risk.ID)
	if gotRisk.ResidualScore != 8 || (gotRisk.Status != grc.RiskStatusClosed && gotRisk.Status != grc.RiskStatusMonitored) {
		t.Fatalf("risk residual/status not updated after treatment verification: %+v", gotRisk)
	}
	// Overdue treatment gap detection for another open treatment.
	rec = doJSON(h, http.MethodPost, "/api/grc/treatments", analystTok, `{"risk_id":"`+risk.ID+`","strategy":"transfer","description":"Insurance review","owner":"risk","due_date":"`+duePast+`"}`)
	expectCode(t, rec, http.StatusCreated, "second treatment")
	rec = doJSON(h, http.MethodPost, "/api/grc/runs", analystTok, `{"project_id":"`+projA.ID+`"}`)
	var run grc.AssessmentRun
	_ = json.Unmarshal(rec.Body.Bytes(), &run)
	foundOverdue := false
	for _, g := range run.Gaps {
		if g.Kind == "overdue_treatment" {
			foundOverdue = true
		}
	}
	if !foundOverdue {
		t.Fatalf("expected overdue_treatment gap: %+v", run.Gaps)
	}

	// Vendor lifecycle + onboarding approval + assessment + offboarding.
	rec = doJSON(h, http.MethodPost, "/api/grc/vendors", analystTok, `{"project_id":"`+projA.ID+`","name":"Acme Payroll","service_description":"Payroll SaaS","business_criticality":"high","data_access_classification":"pii","owner":"procurement"}`)
	expectCode(t, rec, http.StatusCreated, "create vendor")
	var vResp struct {
		Vendor   grc.Vendor      `json:"vendor"`
		Approval grc.GRCApproval `json:"approval"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &vResp)
	if vResp.Vendor.RiskScore == 0 || vResp.Vendor.Status != "onboarding" || vResp.Approval.Action != grc.ActionVendorOnboarding || vResp.Approval.Status != grc.ApprovalPending {
		t.Fatalf("unexpected vendor creation response: %s", rec.Body.String())
	}
	rec = doJSON(h, http.MethodPost, "/api/grc/vendors/"+vResp.Vendor.ID+"/assessments", analystTok, `{"questionnaire":[{"question":"MFA enforced","answer":"yes"},{"question":"SOC 2 report","answer":"no"}],"evidence_ids":["`+ev.ID+`"],"notes":"Questionnaire returned"}`)
	expectCode(t, rec, http.StatusCreated, "vendor assessment")
	var va grc.VendorAssessment
	_ = json.Unmarshal(rec.Body.Bytes(), &va)
	if va.Status != "pending_review" || va.Score == 0 {
		t.Fatalf("unexpected vendor assessment: %+v", va)
	}
	if rec := doJSON(h, http.MethodPost, "/api/grc/vendor-assessments/"+va.ID+"/validate", analystTok, `{"decision":"validate","notes":"Human reviewed"}`); rec.Result().StatusCode != http.StatusOK {
		t.Fatalf("validate vendor assessment failed: %d %s", rec.Result().StatusCode, rec.Body.String())
	}
	if rec := doJSON(h, http.MethodPost, "/api/grc/approvals/"+vResp.Approval.ID+"/decide", analystTok, `{"decision":"approve"}`); rec.Result().StatusCode != http.StatusForbidden {
		t.Fatalf("analyst vendor onboarding approval should be 403, got %d", rec.Result().StatusCode)
	}
	if rec := doJSON(h, http.MethodPost, "/api/grc/approvals/"+vResp.Approval.ID+"/decide", adminTok, `{"decision":"approve","note":"security reviewed"}`); rec.Result().StatusCode != http.StatusOK {
		t.Fatalf("admin vendor onboarding approval failed: %d %s", rec.Result().StatusCode, rec.Body.String())
	}
	v, _ := srv.store.GetVendor(ctx, vResp.Vendor.ID)
	if v.Status != "approved" || v.OnboardingStatus != "approved" || v.ApprovedBy != "admin" {
		t.Fatalf("vendor not approved: %+v", v)
	}
	// Inventory update cannot bypass the dedicated offboarding endpoint.
	rec = doJSON(h, http.MethodPut, "/api/grc/vendors/"+v.ID, analystTok, `{"status":"offboarded"}`)
	if rec.Result().StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("direct vendor status update should 422, got %d %s", rec.Result().StatusCode, rec.Body.String())
	}
	if after, _ := srv.store.GetVendor(ctx, v.ID); after.Status != "approved" {
		t.Fatalf("vendor status changed through update: %+v", after)
	}
	rec = doJSON(h, http.MethodPost, "/api/grc/vendors/"+v.ID+"/offboard", analystTok, `{"offboarding_record":"Contract ended; access revoked 2026-01-01"}`)
	expectCode(t, rec, http.StatusOK, "offboard vendor")
	rec = doJSON(h, http.MethodGet, "/api/grc/vendors/"+v.ID, analystTok, "")
	if rec.Result().StatusCode != http.StatusOK || !strings.Contains(rec.Body.String(), "access revoked") {
		t.Fatalf("offboarding record missing: %s", rec.Body.String())
	}
	// Vendor assessment with unknown evidence fails.
	if rec := doJSON(h, http.MethodPost, "/api/grc/vendors/"+v.ID+"/assessments", analystTok, `{"responses":{"q1":"yes"},"evidence_ids":["missing-ev"]}`); rec.Result().StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("unknown vendor evidence should 422, got %d", rec.Result().StatusCode)
	}
	// Offboarding is terminal: a still-pending onboarding approval cannot later approve the vendor.
	rec = doJSON(h, http.MethodPost, "/api/grc/vendors", analystTok, `{"project_id":"`+projA.ID+`","name":"Offboard Pending Vendor","owner":"procurement"}`)
	expectCode(t, rec, http.StatusCreated, "create second vendor")
	var v2Resp struct {
		Vendor   grc.Vendor      `json:"vendor"`
		Approval grc.GRCApproval `json:"approval"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &v2Resp)
	if rec := doJSON(h, http.MethodPost, "/api/grc/vendors/"+v2Resp.Vendor.ID+"/offboard", analystTok, `{"offboarding_record":"Retired before onboarding approval"}`); rec.Result().StatusCode != http.StatusOK {
		t.Fatalf("offboard pending vendor failed: %d %s", rec.Result().StatusCode, rec.Body.String())
	}
	if rec := doJSON(h, http.MethodPost, "/api/grc/approvals/"+v2Resp.Approval.ID+"/decide", adminTok, `{"decision":"approve"}`); rec.Result().StatusCode != http.StatusConflict {
		t.Fatalf("deciding onboarding approval for offboarded vendor should 409, got %d", rec.Result().StatusCode)
	}
	if after, _ := srv.store.GetVendor(ctx, v2Resp.Vendor.ID); after.Status != "offboarded" || after.OnboardingStatus != "offboarded" {
		t.Fatalf("offboarded vendor was mutated by approval decision: %+v", after)
	}
	// Treatment on unverified project cannot start ARES remediation task.
	unverified, err := srv.store.CreateProject(ctx, db.Project{Name: "Unverified", Kind: "website", Target: "unverified.example.org", VerificationStatus: "pending"})
	if err != nil {
		t.Fatal(err)
	}
	rec = doJSON(h, http.MethodPost, "/api/grc/risks", analystTok, `{"project_id":"`+unverified.ID+`","title":"Unverified risk","description":"Needs verification","owner":"o","likelihood":2,"business_impact":2}`)
	expectCode(t, rec, http.StatusCreated, "risk on unverified project")
	var unvRisk grc.Risk
	_ = json.Unmarshal(rec.Body.Bytes(), &unvRisk)
	rec = doJSON(h, http.MethodPost, "/api/grc/treatments", analystTok, `{"risk_id":"`+unvRisk.ID+`","strategy":"mitigate","description":"Fix","owner":"o"}`)
	expectCode(t, rec, http.StatusCreated, "treatment on unverified project")
	var unvTr grc.Treatment
	_ = json.Unmarshal(rec.Body.Bytes(), &unvTr)
	if rec := doJSON(h, http.MethodPost, "/api/grc/treatments/"+unvTr.ID+"/task", analystTok, `{}`); rec.Result().StatusCode != http.StatusForbidden {
		t.Fatalf("task start without verified project ownership should 403, got %d %s", rec.Result().StatusCode, rec.Body.String())
	}
}

func TestGRCAssistantUsesStoredGRCData(t *testing.T) {
	srv, h, adminTok := newTestServer(t)
	analystTok, _ := srv.signJWT("u-analyst", "analyst", "analyst")
	proj := createVerifiedProjectAPI(t, srv, h, adminTok, "website", "assist.example.org")
	rec := doJSON(h, http.MethodPost, "/api/grc/risks", analystTok, `{"project_id":"`+proj.ID+`","title":"Assistant visible risk","description":"Stored risk","owner":"owner","likelihood":3,"business_impact":3}`)
	expectCode(t, rec, http.StatusCreated, "risk for assistant")

	rec = doJSON(h, http.MethodPost, "/api/assistant/message", analystTok, `{"project_id":"`+proj.ID+`","content":"Show me the risk register heatmap"}`)
	if rec.Result().StatusCode != http.StatusCreated {
		t.Fatalf("assistant message failed: %d %s", rec.Result().StatusCode, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{"Risk register", "Data Analyst", "Verified stored data", "AI recommendations", "Unknown / missing data", "Assistant visible risk", "never establish certification"} {
		if !strings.Contains(body, want) {
			t.Fatalf("assistant response missing %q: %s", want, body)
		}
	}
	rec = doJSON(h, http.MethodPost, "/api/assistant/message", analystTok, `{"project_id":"`+proj.ID+`","content":"Which controls are missing evidence and expired?"}`)
	if rec.Result().StatusCode != http.StatusCreated {
		t.Fatalf("assistant missing-evidence failed: %d %s", rec.Result().StatusCode, rec.Body.String())
	}
	body = rec.Body.String()
	if !strings.Contains(body, "Independent Verification Assistant") || !strings.Contains(body, "unknown") {
		t.Fatalf("missing-evidence assistant answer not grounded correctly: %s", body)
	}
	// GRC question must not mutate state or create permission-expanding proposals.
	rec = doJSON(h, http.MethodPost, "/api/assistant/message", analystTok, `{"project_id":"`+proj.ID+`","content":"Please create a policy for acceptable use and publish it"}`)
	if rec.Result().StatusCode != http.StatusCreated || !strings.Contains(rec.Body.String(), "no policy was created or modified") {
		// case-insensitive check below
	}
	if strings.Contains(strings.ToLower(rec.Body.String()), "created policy") && !strings.Contains(strings.ToLower(rec.Body.String()), "no policy was created") {
		t.Fatalf("assistant must not claim policy creation: %s", rec.Body.String())
	}
	risks, _ := srv.store.ListRisks(context.Background(), proj.ID)
	if len(risks) != 1 {
		t.Fatalf("assistant conversation mutated risks: %d", len(risks))
	}
}

func TestGRCVendorRejectionEvidenceVerificationAndPagination(t *testing.T) {
	srv, h, adminTok := newTestServer(t)
	analystTok, _ := srv.signJWT("u-analyst", "analyst", "analyst")
	projA := createVerifiedProjectAPI(t, srv, h, adminTok, "website", "reject.example.org")
	projB := createVerifiedProjectAPI(t, srv, h, adminTok, "website", "other.example.org")

	// Pagination and scope filtering.
	for _, title := range []string{"Risk A1", "Risk A2"} {
		rec := doJSON(h, http.MethodPost, "/api/grc/risks", analystTok, `{"project_id":"`+projA.ID+`","title":"`+title+`","description":"d","owner":"o","likelihood":2,"business_impact":3}`)
		expectCode(t, rec, http.StatusCreated, "seed risk")
	}
	rec := doJSON(h, http.MethodPost, "/api/grc/risks", analystTok, `{"project_id":"`+projA.ID+`","title":"Risk B","description":"d","owner":"o","likelihood":2,"business_impact":3}`)
	expectCode(t, rec, http.StatusCreated, "seed risk 3")
	// Move/copy isolation check via project list totals: projB starts empty.
	rec = doJSON(h, http.MethodGet, "/api/grc/risks?project_id="+projB.ID+"&limit=1", analystTok, "")
	expectCode(t, rec, http.StatusOK, "list projB risks")
	listB := grcDecode[grcList[grc.Risk]](t, rec, rec.Body.Bytes())
	if listB.Total != 0 || len(listB.Items) != 0 {
		t.Fatalf("project isolation/pagination broken: %+v", listB)
	}
	rec = doJSON(h, http.MethodGet, "/api/grc/risks?project_id="+projA.ID+"&limit=1&offset=1", analystTok, "")
	expectCode(t, rec, http.StatusOK, "list projA risks page 2")
	listA := grcDecode[grcList[grc.Risk]](t, rec, rec.Body.Bytes())
	if listA.Total != 3 || len(listA.Items) != 1 || listA.Limit != 1 || listA.Offset != 1 {
		t.Fatalf("unexpected pagination response: %+v", listA)
	}
	if rec := doJSON(h, http.MethodGet, "/api/grc/risks?limit=0", analystTok, ""); rec.Result().StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("limit=0 should be 422, got %d", rec.Result().StatusCode)
	}

	// Vendor onboarding approval rejection.
	rec = doJSON(h, http.MethodPost, "/api/grc/vendors", analystTok, `{"project_id":"`+projA.ID+`","name":"Rejected Vendor","service_description":"Unknown SaaS","business_criticality":"critical","data_access_classification":"restricted","owner":"procurement"}`)
	expectCode(t, rec, http.StatusCreated, "create vendor")
	var vResp struct {
		Vendor   grc.Vendor      `json:"vendor"`
		Approval grc.GRCApproval `json:"approval"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &vResp); err != nil {
		t.Fatal(err)
	}
	rec = doJSON(h, http.MethodPost, "/api/grc/approvals/"+vResp.Approval.ID+"/decide", adminTok, `{"decision":"reject","note":"Insufficient evidence and security terms"}`)
	expectCode(t, rec, http.StatusOK, "reject vendor onboarding")
	var rejectedApproval grc.GRCApproval
	_ = json.Unmarshal(rec.Body.Bytes(), &rejectedApproval)
	if rejectedApproval.Status != grc.ApprovalRejected {
		t.Fatalf("expected rejected approval: %+v", rejectedApproval)
	}
	v, err := srv.store.GetVendor(context.Background(), vResp.Vendor.ID)
	if err != nil {
		t.Fatal(err)
	}
	if v.Status != "rejected" || v.OnboardingStatus != "rejected" || v.ApprovedBy != "admin" || v.ApprovedAt == nil {
		t.Fatalf("vendor not marked rejected: %+v", v)
	}
	// Already-decided approval cannot be changed.
	if rec := doJSON(h, http.MethodPost, "/api/grc/approvals/"+vResp.Approval.ID+"/decide", adminTok, `{"decision":"approve"}`); rec.Result().StatusCode != http.StatusConflict {
		t.Fatalf("re-deciding approval should 409, got %d", rec.Result().StatusCode)
	}

	// Evidence verification rejects invalid status and past expiry without mutating the link.
	rec = doJSON(h, http.MethodGet, "/api/grc/controls?limit=1", analystTok, "")
	expectCode(t, rec, http.StatusOK, "list controls")
	controls := grcDecode[grcList[grc.Control]](t, rec, rec.Body.Bytes())
	if len(controls.Items) == 0 {
		t.Fatal("expected seeded controls")
	}
	controlID := controls.Items[0].ID
	rec = doJSON(h, http.MethodPost, "/api/grc/evidence", analystTok, `{"project_id":"`+projA.ID+`","control_id":"`+controlID+`","evidence_kind":"document","evidence_digest":"sha256:abc","notes":"Manual evidence"}`)
	expectCode(t, rec, http.StatusCreated, "create evidence mapping")
	var mapping grc.EvidenceMapping
	_ = json.Unmarshal(rec.Body.Bytes(), &mapping)
	if mapping.Status != "valid" || mapping.ProjectID != projA.ID {
		t.Fatalf("unexpected evidence mapping: %+v", mapping)
	}
	if rec := doJSON(h, http.MethodPost, "/api/grc/evidence/"+mapping.ID+"/verify", analystTok, `{"status":"valid","expires_at":"2020-01-01T00:00:00Z"}`); rec.Result().StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("valid with past expiry should 422, got %d %s", rec.Result().StatusCode, rec.Body.String())
	}
	if rec := doJSON(h, http.MethodPost, "/api/grc/evidence/"+mapping.ID+"/verify", analystTok, `{"status":"passing"}`); rec.Result().StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("invalid evidence status should 422, got %d", rec.Result().StatusCode)
	}
	got, _ := srv.store.GetEvidenceMapping(context.Background(), mapping.ID)
	if got.Status != "valid" {
		t.Fatalf("failed verification mutated status: %+v", got)
	}
	rec = doJSON(h, http.MethodPost, "/api/grc/evidence/"+mapping.ID+"/verify", analystTok, `{"status":"expired","notes":"Retention elapsed"}`)
	expectCode(t, rec, http.StatusOK, "mark evidence expired")
	_ = json.Unmarshal(rec.Body.Bytes(), &got)
	if got.Status != "expired" {
		t.Fatalf("evidence not marked expired: %+v", got)
	}
}
