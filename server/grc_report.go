package server

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/samurai-io/ares/grc"
	"github.com/samurai-io/ares/report"
)

func (s *Server) handleGRCReports(w http.ResponseWriter, _ *http.Request) {
	types := make([]map[string]string, 0, len(report.ValidGRCReportTypes))
	keys := make([]string, 0, len(report.ValidGRCReportTypes))
	for k := range report.ValidGRCReportTypes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		types = append(types, map[string]string{"type": k, "title": report.ValidGRCReportTypes[k]})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"formats": []string{"json", "md", "markdown", "csv"},
		"reports": types,
		"notes":   "All reports state scope, framework versions, assessment date, evidence references, unknowns, and limitations. Automated checks never establish certification or legal compliance.",
	})
}

func (s *Server) buildGRCReport(r *http.Request, reportType string) (report.GRCReport, error) {
	projectID := strings.TrimSpace(r.URL.Query().Get("project_id"))
	if err := s.validateGRCProject(r.Context(), projectID); err != nil {
		return report.GRCReport{}, err
	}
	in, err := s.collectGRCEvaluation(r.Context(), projectID)
	if err != nil {
		return report.GRCReport{}, err
	}
	result := grc.Evaluate(in)
	controls, _ := s.store.ListControls(r.Context(), "")
	assessments, _ := s.store.ListControlAssessments(r.Context(), projectID, "")
	links, _ := s.store.ListEvidenceMappings(r.Context(), projectID, "", "")
	frameworks, _ := s.store.ListFrameworks(r.Context())
	policies, _ := s.store.ListPolicies(r.Context(), projectID)
	exceptions, _ := s.store.ListPolicyExceptions(r.Context(), "", projectID)
	vendors, _ := s.store.ListVendors(r.Context(), projectID)
	approvals, _ := s.store.ListGRCApprovals(r.Context(), projectID, "")
	runs, _ := s.store.ListAssessmentRuns(r.Context(), projectID)
	var vendorAssessments []grc.VendorAssessment
	for _, v := range vendors {
		vas, _ := s.store.ListVendorAssessments(r.Context(), v.ID)
		vendorAssessments = append(vendorAssessments, vas...)
	}
	pending := 0
	for _, a := range approvals {
		if a.Status == grc.ApprovalPending {
			pending++
		}
	}
	result.Summary.PendingApprovals = pending

	storedEvidence, _ := s.store.ListEvidence(r.Context(), "")
	evidenceRefs := make([]string, 0, len(storedEvidence))
	for _, ev := range storedEvidence {
		if projectID != "" && !s.evidenceInProjectScope(r, ev.TaskID, projectID) {
			continue
		}
		evidenceRefs = append(evidenceRefs, fmt.Sprintf("%s | kind=%s | digest=%s | source=%s | title=%s", ev.ID, ev.Kind, ev.Digest, ev.Source, ev.Title))
	}
	sort.Strings(evidenceRefs)

	data := report.GRCReportData{
		Frameworks: frameworks, Controls: controls, Assessments: assessments,
		EvidenceMappings: links, EvidenceRefs: evidenceRefs, Risks: in.Risks,
		Treatments: in.Treatments, Policies: policies, Exceptions: exceptions,
		Vendors: vendors, VendorAssess: vendorAssessments, Approvals: approvals,
		Runs: runs, Findings: in.Findings, Summary: result.Summary, Gaps: result.Gaps,
	}
	rep := report.BuildGRCReport(reportType, projectID, grc.DefaultOrganization, time.Now().UTC(), data)
	return rep, nil
}

func (s *Server) evidenceInProjectScope(r *http.Request, taskID, projectID string) bool {
	if taskID == "" {
		return true
	}
	t, err := s.store.GetTask(r.Context(), taskID)
	if err != nil || t.ProjectID == "" || t.ProjectID == projectID {
		return true
	}
	return false
}

func (s *Server) handleGRCReport(w http.ResponseWriter, r *http.Request) {
	reportType := strings.ToLower(strings.TrimSpace(r.PathValue("type")))
	if reportType == "" {
		reportType = "executive_security_summary"
	}
	if _, ok := report.ValidGRCReportTypes[reportType]; !ok {
		writeErr(w, http.StatusNotFound, "unknown GRC report type; use GET /api/grc/reports for available types")
		return
	}
	rep, err := s.buildGRCReport(r, reportType)
	if err != nil {
		s.failGRC(w, err)
		return
	}
	s.grcAudit(r, r.Context(), "grc_report_export", rep.ReportType, "generate GRC report", rep.Scope, "ok")
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	switch format {
	case "csv":
		data, err := report.RenderGRCCSV(rep)
		if err != nil {
			s.failGRC(w, err)
			return
		}
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		_, _ = w.Write(data)
	case "md", "markdown":
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		_, _ = w.Write([]byte(report.RenderGRCMarkdown(rep)))
	default:
		data, err := report.RenderGRCJSON(rep)
		if err != nil {
			s.failGRC(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(data)
	}
}
