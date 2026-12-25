package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/samurai-io/ares/grc"
)

func TestGRCReportBuilderScopeMetadataAndUnknowns(t *testing.T) {
	now := time.Date(2026, 2, 10, 12, 0, 0, 0, time.UTC)
	past := now.Add(-48 * time.Hour)
	data := GRCReportData{
		Frameworks: []grc.Framework{
			{ID: "fw1", Name: "Starter Framework", Version: "1.0"},
			{ID: "fw2", Name: "Starter Framework", Version: "1.0"},
		},
		Controls: []grc.Control{{ID: "c1", ControlID: "C-1", Title: "Control | one\nline", Requirement: "Requirement"}},
		Assessments: []grc.ControlAssessment{
			{ID: "a1", ControlID: "c1", Status: grc.ControlNotAssessed, ValidationStatus: "pending", ProposedStatus: grc.ControlEffective, ProposedBy: "ai"},
			{ID: "a2", ControlID: "c1", Status: grc.ControlEvidenceExpired, ValidationStatus: "validated"},
		},
		EvidenceMappings: []grc.EvidenceMapping{
			{ID: "e1", ControlID: "c1", Status: "valid", ExpiresAt: &past},
		},
		EvidenceRefs: []string{"ev-1 | kind=document | digest=abc", "ev-2 | kind=log | digest=def"},
		Risks: []grc.Risk{
			{ID: "r1", Title: "Risk | piped\nline", Owner: "Owner", Status: grc.RiskStatusOpen, AcceptanceStatus: "pending", ReviewDeadline: &past, InherentScore: 16, ResidualScore: 12},
		},
		Policies: []grc.Policy{{ID: "p1", Title: "Policy", Owner: "Owner", LifecycleState: grc.PolicyPublished, NextReviewAt: &past}},
		Vendors:  []grc.Vendor{{ID: "v1", Name: "Vendor", Owner: "Owner", Status: "onboarding"}},
		Approvals: []grc.GRCApproval{
			{ID: "ap1", Action: grc.ActionRiskAcceptance, Status: grc.ApprovalPending},
		},
		Summary: grc.AssessmentSummary{ControlsTotal: 1, Unknown: 1, PendingApprovals: 1},
		Gaps:    []grc.Gap{{Kind: "missing_evidence", Severity: "high", ResourceType: "control", ResourceID: "c1", Message: "No evidence"}},
	}

	for reportType := range ValidGRCReportTypes {
		rep := BuildGRCReport(reportType, "proj-1", "default", now, data)
		if rep.Title == "" || rep.ReportType != reportType {
			t.Fatalf("%s: missing title/type: %+v", reportType, rep)
		}
		if rep.Scope != "project proj-1" || rep.ProjectID != "proj-1" || rep.OrganizationID != "default" {
			t.Fatalf("%s: bad scope metadata: %+v", reportType, rep)
		}
		if !rep.AssessmentDate.Equal(now) || !rep.GeneratedAt.Equal(now) {
			t.Fatalf("%s: bad timestamps: %v %v", reportType, rep.AssessmentDate, rep.GeneratedAt)
		}
		if len(rep.FrameworkVersions) != 1 || rep.FrameworkVersions[0] != "Starter Framework 1.0" {
			t.Fatalf("%s: duplicate or missing framework versions: %v", reportType, rep.FrameworkVersions)
		}
		if len(rep.Limitations) == 0 || !strings.Contains(strings.Join(rep.Limitations, " "), "never establish certification") {
			t.Fatalf("%s: missing certification limitation", reportType)
		}
		if rep.Gaps == nil || rep.EvidenceRefs == nil || rep.Unknowns == nil {
			t.Fatalf("%s: nil slices must be normalized", reportType)
		}
		if !strings.Contains(strings.Join(rep.Unknowns, " "), "unvalidated AI proposal") {
			t.Fatalf("%s: pending AI proposal not reported as unknown: %v", reportType, rep.Unknowns)
		}
		if !strings.Contains(strings.Join(rep.Unknowns, " "), "is expired") {
			t.Fatalf("%s: expired evidence mapping not reported: %v", reportType, rep.Unknowns)
		}
		if !strings.Contains(rep.ExecutiveSummary, "not a certification or legal compliance opinion") {
			t.Fatalf("%s: executive summary missing caveat", reportType)
		}
	}
}

func TestRenderGRCCSVEscapesFormulaCells(t *testing.T) {
	now := time.Date(2026, 2, 10, 12, 0, 0, 0, time.UTC)
	rep := BuildGRCReport("enterprise_risk", "", "default", now, GRCReportData{
		Controls: []grc.Control{{ID: "c1", ControlID: "C-1", Title: "=1+1", DefaultOwner: " +cmd", Requirement: "R"}},
		Risks:    []grc.Risk{{ID: "r1", Title: "@SUM(A1)", Owner: "-2+3", Status: grc.RiskStatusOpen, FindingIDs: []string{"\t=evil"}}},
	})
	csvBytes, err := RenderGRCCSV(rep)
	if err != nil {
		t.Fatalf("csv render: %v", err)
	}
	rows, err := csv.NewReader(bytes.NewReader(csvBytes)).ReadAll()
	if err != nil {
		t.Fatalf("csv parse: %v", err)
	}
	joined := ""
	for _, row := range rows[1:] {
		for _, cell := range row {
			joined += cell + "\n"
			if cell == "" {
				continue
			}
			trimmed := strings.TrimLeft(cell, " \t\r\n")
			if cell[0] == '=' || cell[0] == '+' || cell[0] == '-' || cell[0] == '@' || cell[0] == '\t' || cell[0] == '\r' || cell[0] == '\n' ||
				(trimmed != "" && strings.ContainsRune("+-@=", rune(trimmed[0]))) {
				t.Fatalf("CSV cell is formula-injectable: %q", cell)
			}
		}
	}
	for _, want := range []string{"'=1+1", "' +cmd", "'@SUM(A1)", "'-2+3", "'\t=evil"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("CSV missing neutralized cell %q in:\n%s", want, joined)
		}
	}
}

func TestGRCReportSectionsAndEmptyScopeUnknowns(t *testing.T) {
	now := time.Date(2026, 2, 10, 12, 0, 0, 0, time.UTC)
	empty := BuildGRCReport("compliance_gap", "", "default", now, GRCReportData{})
	if empty.Scope != "organization-wide (default)" {
		t.Fatalf("unexpected org scope: %q", empty.Scope)
	}
	if empty.FrameworkVersions[0] != "none stored" {
		t.Fatalf("expected none stored framework marker: %v", empty.FrameworkVersions)
	}
	joined := strings.Join(empty.Unknowns, " ")
	if !strings.Contains(joined, "No controls are stored") {
		t.Fatalf("empty controls must be unknown: %v", empty.Unknowns)
	}
	// Unknown report type falls back to the executive summary type.
	fallback := BuildGRCReport("does_not_exist", "", "default", now, GRCReportData{})
	if fallback.ReportType != "executive_security_summary" {
		t.Fatalf("expected fallback report type, got %q", fallback.ReportType)
	}

	rep := BuildGRCReport("enterprise_risk", "proj-2", "default", now, GRCReportData{
		Frameworks: []grc.Framework{{Name: "FW", Version: "2"}},
		Controls:   []grc.Control{{ID: "c1", ControlID: "C-1", Title: "T|1\nline", Requirement: "R|2"}},
		Assessments: []grc.ControlAssessment{
			{ID: "a1", ControlID: "c1", Status: grc.ControlEffective, ValidationStatus: "validated", EvidenceIDs: []string{"ev-1"}},
		},
		Risks:        []grc.Risk{{ID: "r1", Title: "Risk | one\nline", Owner: "O|1", Status: grc.RiskStatusOpen, InherentScore: 9, ResidualScore: 6}},
		Treatments:   []grc.Treatment{{ID: "t1", RiskID: "r1", Strategy: grc.StrategyMitigate, Status: grc.TreatmentPlanned, Owner: "O", DueDate: &now}},
		Policies:     []grc.Policy{{ID: "p1", Title: "P|1", Owner: "O", LifecycleState: grc.PolicyPublished}},
		Vendors:      []grc.Vendor{{ID: "v1", Name: "V|1", Owner: "O", Status: "approved"}},
		EvidenceRefs: []string{"ev-1 | digest=abc"},
		Summary:      grc.AssessmentSummary{ControlsTotal: 1, ControlsAssessed: 1, Effective: 1},
	})
	md := RenderGRCMarkdown(rep)
	for _, section := range []string{
		"# Enterprise Risk Report", "**Report type:** `enterprise_risk`", "**Scope:** project proj-2",
		"**Framework versions:** FW 2", "**Assessment date:** 2026-02-10T12:00:00Z",
		"## Executive Summary", "## Enterprise Risks", "## Risk Treatments", "## Controls",
		"## Control Assessments", "## Policies", "## Vendors", "## Evidence References",
		"## Unknowns and Missing Data", "## Limitations",
	} {
		if !strings.Contains(md, section) {
			t.Fatalf("markdown missing %q\n%s", section, md)
		}
	}
	if strings.Contains(md, "Risk | one\nline") || !strings.Contains(md, "Risk \\| one line") {
		t.Fatalf("markdown table pipe/newline escaping failed: %q", md)
	}
	if strings.Contains(md, "T|1") || !strings.Contains(md, "T\\|1 line") {
		t.Fatalf("control title not escaped in markdown")
	}

	jsonBytes, err := RenderGRCJSON(rep)
	if err != nil {
		t.Fatalf("json render: %v", err)
	}
	var decoded GRCReport
	if err := json.Unmarshal(jsonBytes, &decoded); err != nil {
		t.Fatalf("json decode: %v", err)
	}
	if decoded.Scope != "project proj-2" || decoded.AssessmentDate.UTC().Format(time.RFC3339) != "2026-02-10T12:00:00Z" {
		t.Fatalf("json missing required metadata: %+v", decoded)
	}
	if len(decoded.Unknowns) == 0 || len(decoded.Limitations) == 0 {
		t.Fatalf("json missing unknowns/limitations")
	}

	csvBytes, err := RenderGRCCSV(rep)
	if err != nil {
		t.Fatalf("csv render: %v", err)
	}
	rows, err := csv.NewReader(bytes.NewReader(csvBytes)).ReadAll()
	if err != nil {
		t.Fatalf("csv parse: %v", err)
	}
	if len(rows) < 5 {
		t.Fatalf("expected header + record rows, got %d", len(rows))
	}
	expectedCols := len(rows[0])
	if expectedCols != 15 {
		t.Fatalf("expected 15 columns, got %d", expectedCols)
	}
	for i, row := range rows {
		if len(row) != expectedCols {
			t.Fatalf("row %d has %d columns, want %d", i, len(row), expectedCols)
		}
	}
	joinedRows := ""
	types := map[string]bool{}
	for _, row := range rows[1:] {
		types[row[5]] = true
		joinedRows += strings.Join(row, " ")
	}
	for _, want := range []string{"risk", "treatment", "control", "control_assessment", "policy", "vendor"} {
		if !types[want] {
			t.Fatalf("csv missing record_type %q: %v", want, types)
		}
	}
	if !strings.Contains(joinedRows, "project proj-2") || !strings.Contains(joinedRows, "FW 2") {
		t.Fatalf("csv missing scope/framework metadata")
	}

	// A completely empty report still emits a summary row with limitations.
	emptyCSV, err := RenderGRCCSV(empty)
	if err != nil {
		t.Fatalf("empty csv render: %v", err)
	}
	emptyRows, err := csv.NewReader(bytes.NewReader(emptyCSV)).ReadAll()
	if err != nil {
		t.Fatalf("empty csv parse: %v", err)
	}
	if len(emptyRows) != 2 || emptyRows[1][5] != "summary" {
		t.Fatalf("expected summary row for empty report, got %v", emptyRows)
	}
	if !strings.Contains(strings.Join(emptyRows[0], ","), "limitations") {
		t.Fatalf("csv header missing limitations column")
	}
}
