package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/samurai-io/ares/db"
	"github.com/samurai-io/ares/grc"
)

type grcList[T any] struct {
	Items  []T `json:"items"`
	Total  int `json:"total"`
	Limit  int `json:"limit"`
	Offset int `json:"offset"`
}

var errGRCCrossProject = errors.New("cross-project access is not permitted")

func (s *Server) grcActor(r *http.Request) string {
	if u := currentUser(r); u != nil && strings.TrimSpace(u.Username) != "" {
		return u.Username
	}
	if r != nil {
		if u := r.Header.Get("X-ARES-Actor"); u != "" {
			return u
		}
	}
	return "system"
}

func (s *Server) grcAudit(r *http.Request, ctx context.Context, tool, target, command, result, status string) {
	actor := "system"
	if r != nil {
		actor = s.grcActor(r)
	}
	_, _ = s.store.AddAudit(ctx, db.AuditEntry{
		Actor: actor, Tool: tool, Target: target, Command: command,
		Result: result, Status: status,
	})
}

func grcErrStatus(err error) int {
	switch {
	case err == nil:
		return http.StatusOK
	case errors.Is(err, errGRCCrossProject):
		return http.StatusForbidden
	case errors.Is(err, db.ErrNotFound):
		return http.StatusNotFound
	case errors.Is(err, db.ErrConflict):
		return http.StatusConflict
	case grc.IsValidationError(err):
		return http.StatusUnprocessableEntity
	default:
		return http.StatusInternalServerError
	}
}

func (s *Server) failGRC(w http.ResponseWriter, err error) {
	status := grcErrStatus(err)
	if status == http.StatusInternalServerError {
		writeErr(w, status, "GRC operation failed")
		return
	}
	writeErr(w, status, err.Error())
}

func parseGRCPage(r *http.Request) (int, int, error) {
	limit, offset := 100, 0
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 || v > 500 {
			return 0, 0, grc.ErrValidation("limit must be an integer between 1 and 500")
		}
		limit = v
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("offset")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 0 {
			return 0, 0, grc.ErrValidation("offset must be a non-negative integer")
		}
		offset = v
	}
	return limit, offset, nil
}

func grcPage[T any](items []T, limit, offset int) grcList[T] {
	total := len(items)
	if offset > total {
		offset = total
	}
	end := offset + limit
	if end > total {
		end = total
	}
	page := items[offset:end]
	if page == nil {
		page = []T{}
	}
	return grcList[T]{Items: page, Total: total, Limit: limit, Offset: offset}
}

func (s *Server) validateGRCProject(ctx context.Context, projectID string) error {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return nil
	}
	if _, err := s.store.GetProject(ctx, projectID); err != nil {
		if errors.Is(err, db.ErrNotFound) {
			return grc.ErrValidation("project_id not found")
		}
		return err
	}
	return nil
}

func checkGRCProjectScope(resourceProject, requestedProject string) error {
	rp, qp := strings.TrimSpace(resourceProject), strings.TrimSpace(requestedProject)
	if rp != "" && qp != "" && rp != qp {
		return errGRCCrossProject
	}
	return nil
}

func (s *Server) evidenceKnownForProject(ctx context.Context, evidenceID, projectID string) (db.Evidence, bool) {
	evidenceID = strings.TrimSpace(evidenceID)
	if evidenceID == "" {
		return db.Evidence{}, false
	}
	list, err := s.store.ListEvidence(ctx, "")
	if err != nil {
		return db.Evidence{}, false
	}
	for _, ev := range list {
		if ev.ID != evidenceID {
			continue
		}
		if strings.TrimSpace(projectID) != "" && ev.TaskID != "" {
			if t, terr := s.store.GetTask(ctx, ev.TaskID); terr == nil && t.ProjectID != "" && t.ProjectID != projectID {
				return db.Evidence{}, false
			}
		}
		return ev, true
	}
	return db.Evidence{}, false
}

func (s *Server) anyKnownEvidence(ctx context.Context, ids []string, projectID string) bool {
	for _, id := range ids {
		if _, ok := s.evidenceKnownForProject(ctx, id, projectID); ok {
			return true
		}
		if m, err := s.store.GetEvidenceMapping(ctx, id); err == nil {
			if strings.TrimSpace(m.ProjectID) == "" || strings.TrimSpace(projectID) == "" || m.ProjectID == projectID {
				return true
			}
		}
	}
	return false
}

// seedGRCFrameworks installs the concise, license-aware starter framework
// library idempotently on first startup.
func (s *Server) seedGRCFrameworks(ctx context.Context) error {
	existing, err := s.store.ListFrameworks(ctx)
	if err != nil {
		return err
	}
	type key struct{ name, version string }
	have := make(map[key]bool, len(existing))
	for _, f := range existing {
		have[key{strings.ToLower(f.Name), f.Version}] = true
	}
	for _, seed := range grc.BuiltinFrameworkCatalog() {
		k := key{strings.ToLower(seed.Framework.Name), seed.Framework.Version}
		if have[k] {
			continue
		}
		f := seed.Framework
		f.Builtin = true
		saved, err := s.store.UpsertFramework(ctx, f)
		if err != nil {
			return err
		}
		for _, c := range seed.Controls {
			c.FrameworkID = saved.ID
			c.FrameworkName = saved.Name
			c.FrameworkVersion = saved.Version
			if _, err := s.store.UpsertControl(ctx, c); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Server) collectGRCEvaluation(ctx context.Context, projectID string) (grc.EvaluationInput, error) {
	in := grc.EvaluationInput{Now: time.Now().UTC(), ProjectID: projectID, OrganizationID: grc.DefaultOrganization}
	var err error
	if in.Controls, err = s.store.ListControls(ctx, ""); err != nil {
		return in, err
	}
	if in.Assessments, err = s.store.ListControlAssessments(ctx, projectID, ""); err != nil {
		return in, err
	}
	if in.Evidence, err = s.store.ListEvidenceMappings(ctx, projectID, "", ""); err != nil {
		return in, err
	}
	if in.Risks, err = s.store.ListRisks(ctx, projectID); err != nil {
		return in, err
	}
	if in.Treatments, err = s.store.ListTreatments(ctx, projectID, ""); err != nil {
		return in, err
	}
	if in.Policies, err = s.store.ListPolicies(ctx, projectID); err != nil {
		return in, err
	}
	if in.Exceptions, err = s.store.ListPolicyExceptions(ctx, "", projectID); err != nil {
		return in, err
	}
	if in.Vendors, err = s.store.ListVendors(ctx, projectID); err != nil {
		return in, err
	}
	tasks, err := s.store.ListTasks(ctx)
	if err != nil {
		return in, err
	}
	for _, t := range tasks {
		if projectID != "" && t.ProjectID != projectID {
			continue
		}
		findings, ferr := s.store.ListFindings(ctx, t.ID)
		if ferr != nil {
			return in, ferr
		}
		for _, f := range findings {
			in.Findings = append(in.Findings, grc.LinkedFinding{
				ID: f.ID, Title: f.Title, Severity: f.Severity, Status: f.Status, TaskID: f.TaskID,
			})
		}
	}
	return in, nil
}

func (s *Server) evaluateGRC(ctx context.Context, projectID, trigger, actor, notes string, persistChanges bool) (grc.AssessmentRun, grc.EvaluationResult, error) {
	in, err := s.collectGRCEvaluation(ctx, projectID)
	if err != nil {
		return grc.AssessmentRun{}, grc.EvaluationResult{}, err
	}
	started := time.Now().UTC()
	result := grc.Evaluate(in)
	if approvals, aerr := s.store.ListGRCApprovals(ctx, projectID, ""); aerr == nil {
		for _, a := range approvals {
			if a.Status == grc.ApprovalPending {
				result.Summary.PendingApprovals++
			}
		}
	}
	if persistChanges {
		orig := make(map[string]grc.ControlAssessment, len(in.Assessments))
		for _, a := range in.Assessments {
			orig[a.ID] = a
		}
		for _, updated := range result.Assessments {
			before, ok := orig[updated.ID]
			if ok && (before.Status != updated.Status || before.Notes != updated.Notes) {
				if err := s.store.UpdateControlAssessment(ctx, updated); err != nil {
					return grc.AssessmentRun{}, result, err
				}
			}
		}
	}
	completed := time.Now().UTC()
	run := grc.AssessmentRun{
		ProjectID: projectID, OrganizationID: grc.DefaultOrganization, Trigger: trigger,
		Status: "completed", StartedAt: started, CompletedAt: &completed, Summary: result.Summary,
		Gaps: result.Gaps, Notes: notes,
	}
	if run.Gaps == nil {
		run.Gaps = []grc.Gap{}
	}
	if persistChanges {
		saved, err := s.store.CreateAssessmentRun(ctx, run)
		if err != nil {
			return grc.AssessmentRun{}, result, err
		}
		run = saved
		if trigger == "scheduled" && len(run.Gaps) > 0 && s.hub != nil {
			s.hub.Broadcast(db.ActivityEvent{
				ID: "grc-run-" + run.ID, AgentID: "grc", Kind: "grc_gaps",
				Message:   fmt.Sprintf("Continuous compliance run found %d gap(s) for project %q", len(run.Gaps), projectID),
				Metadata:  map[string]any{"run_id": run.ID, "project_id": projectID, "gap_count": len(run.Gaps)},
				CreatedAt: completed,
			})
		}
	}
	return run, result, nil
}

func (s *Server) runGRCScheduleLoop(ctx context.Context) {
	interval := 15 * time.Minute
	if raw := strings.TrimSpace(os.Getenv("ARES_GRC_SCHEDULE_INTERVAL")); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d >= time.Minute {
			interval = d
		}
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			projects, err := s.store.ListProjects(ctx)
			if err != nil {
				log.Printf("grc schedule: list projects: %v", err)
				continue
			}
			for _, p := range projects {
				if _, _, err := s.evaluateGRC(ctx, p.ID, "scheduled", "scheduler", "scheduled continuous compliance assessment", true); err != nil {
					log.Printf("grc schedule: project %s: %v", p.ID, err)
				}
			}
		}
	}
}

func normalizeStatusFilter(raw string) string {
	return strings.ToLower(strings.TrimSpace(raw))
}

func filteredByQuery(items []string, q string) bool {
	q = strings.ToLower(strings.TrimSpace(q))
	if q == "" {
		return true
	}
	for _, it := range items {
		if strings.Contains(strings.ToLower(it), q) {
			return true
		}
	}
	return false
}

// -------- Overview --------

func (s *Server) handleGRCOverview(w http.ResponseWriter, r *http.Request) {
	projectID := strings.TrimSpace(r.URL.Query().Get("project_id"))
	if err := s.validateGRCProject(r.Context(), projectID); err != nil {
		s.failGRC(w, err)
		return
	}
	run, result, err := s.evaluateGRC(r.Context(), projectID, "overview", s.grcActor(r), "", false)
	if err != nil {
		s.failGRC(w, err)
		return
	}
	controls, _ := s.store.ListControls(r.Context(), "")
	frameworks, _ := s.store.ListFrameworks(r.Context())
	risks, _ := s.store.ListRisks(r.Context(), projectID)
	approvals, _ := s.store.ListGRCApprovals(r.Context(), projectID, "")
	runs, _ := s.store.ListAssessmentRuns(r.Context(), projectID)
	pendingApprovals := 0
	for _, a := range approvals {
		if a.Status == grc.ApprovalPending {
			pendingApprovals++
		}
	}
	run.Summary.PendingApprovals = pendingApprovals
	recent := []grc.AssessmentRun{}
	if len(runs) > 0 {
		recent = runs
		if len(recent) > 10 {
			recent = recent[:10]
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"project_id":          projectID,
		"organization_id":     grc.DefaultOrganization,
		"generated_at":        run.StartedAt,
		"summary":             run.Summary,
		"frameworks_total":    len(frameworks),
		"controls_total":      len(controls),
		"heatmap_inherent":    grc.HeatmapRisks(risks, false),
		"heatmap_residual":    grc.HeatmapRisks(risks, true),
		"gaps":                result.Gaps,
		"recent_runs":         recent,
		"pending_approvals":   pendingApprovals,
		"certification_note":  "Automated checks and AI suggestions never establish certification or legal compliance.",
		"unknown_is_not_pass": true,
	})
}

// -------- Frameworks & controls --------

func (s *Server) handleGRCFrameworks(w http.ResponseWriter, r *http.Request) {
	limit, offset, err := parseGRCPage(r)
	if err != nil {
		s.failGRC(w, err)
		return
	}
	items, err := s.store.ListFrameworks(r.Context())
	if err != nil {
		s.failGRC(w, err)
		return
	}
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	if q != "" {
		filtered := items[:0]
		for _, f := range items {
			if filteredByQuery([]string{f.Name, f.Version, f.Publisher, f.License, f.Description}, q) {
				filtered = append(filtered, f)
			}
		}
		items = filtered
	}
	writeJSON(w, http.StatusOK, grcPage(items, limit, offset))
}

func (s *Server) handleGRCFramework(w http.ResponseWriter, r *http.Request) {
	f, err := s.store.GetFramework(r.Context(), r.PathValue("id"))
	if err != nil {
		s.failGRC(w, err)
		return
	}
	controls, err := s.store.ListControls(r.Context(), f.ID)
	if err != nil {
		s.failGRC(w, err)
		return
	}
	if controls == nil {
		controls = []grc.Control{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"framework": f, "controls": controls})
}

func (s *Server) handleGRCImportFramework(w http.ResponseWriter, r *http.Request) {
	var req grc.FrameworkImport
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	f, controls, err := grc.ValidateFrameworkImport(req)
	if err != nil {
		s.failGRC(w, grc.ErrValidation(err.Error()))
		return
	}
	f.ImportedBy = s.grcActor(r)
	saved, err := s.store.UpsertFramework(r.Context(), f)
	if err != nil {
		s.failGRC(w, err)
		return
	}
	savedCount := 0
	for _, c := range controls {
		c.FrameworkID = saved.ID
		c.FrameworkName = saved.Name
		c.FrameworkVersion = saved.Version
		if _, err := s.store.UpsertControl(r.Context(), c); err != nil {
			s.failGRC(w, err)
			return
		}
		savedCount++
	}
	s.grcAudit(r, r.Context(), "grc_framework_import", saved.Name+" "+saved.Version, "import framework", fmt.Sprintf("%d controls imported", savedCount), "ok")
	writeJSON(w, http.StatusCreated, map[string]any{"framework": saved, "controls_imported": savedCount})
}

func (s *Server) handleGRCControls(w http.ResponseWriter, r *http.Request) {
	limit, offset, err := parseGRCPage(r)
	if err != nil {
		s.failGRC(w, err)
		return
	}
	frameworkID := strings.TrimSpace(r.URL.Query().Get("framework_id"))
	items, err := s.store.ListControls(r.Context(), frameworkID)
	if err != nil {
		s.failGRC(w, err)
		return
	}
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	category := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("category")))
	if q != "" || category != "" {
		filtered := make([]grc.Control, 0, len(items))
		for _, c := range items {
			if category != "" && strings.ToLower(c.Category) != category {
				continue
			}
			if q != "" && !filteredByQuery([]string{c.ControlID, c.Title, c.Requirement, c.Category, c.FrameworkName}, q) {
				continue
			}
			filtered = append(filtered, c)
		}
		items = filtered
	}
	writeJSON(w, http.StatusOK, grcPage(items, limit, offset))
}

func (s *Server) handleGRCControl(w http.ResponseWriter, r *http.Request) {
	c, err := s.store.GetControl(r.Context(), r.PathValue("id"))
	if err != nil {
		s.failGRC(w, err)
		return
	}
	projectID := strings.TrimSpace(r.URL.Query().Get("project_id"))
	if err := s.validateGRCProject(r.Context(), projectID); err != nil {
		s.failGRC(w, err)
		return
	}
	assessments, _ := s.store.ListControlAssessments(r.Context(), projectID, c.ID)
	evidence, _ := s.store.ListEvidenceMappings(r.Context(), projectID, c.ID, "")
	if assessments == nil {
		assessments = []grc.ControlAssessment{}
	}
	if evidence == nil {
		evidence = []grc.EvidenceMapping{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"control": c, "assessments": assessments, "evidence": evidence})
}

// -------- Control assessments --------

func (s *Server) handleGRCAssessments(w http.ResponseWriter, r *http.Request) {
	limit, offset, err := parseGRCPage(r)
	if err != nil {
		s.failGRC(w, err)
		return
	}
	projectID := strings.TrimSpace(r.URL.Query().Get("project_id"))
	controlID := strings.TrimSpace(r.URL.Query().Get("control_id"))
	if err := s.validateGRCProject(r.Context(), projectID); err != nil {
		s.failGRC(w, err)
		return
	}
	items, err := s.store.ListControlAssessments(r.Context(), projectID, controlID)
	if err != nil {
		s.failGRC(w, err)
		return
	}
	status := normalizeStatusFilter(r.URL.Query().Get("status"))
	if status != "" {
		filtered := items[:0]
		for _, a := range items {
			if strings.ToLower(a.Status) == status {
				filtered = append(filtered, a)
			}
		}
		items = filtered
	}
	writeJSON(w, http.StatusOK, grcPage(items, limit, offset))
}

func (s *Server) handleGRCCreateAssessment(w http.ResponseWriter, r *http.Request) {
	var a grc.ControlAssessment
	if err := readJSON(r, &a); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if strings.TrimSpace(a.ControlID) == "" {
		s.failGRC(w, grc.ErrValidation("control_id is required"))
		return
	}
	if _, err := s.store.GetControl(r.Context(), a.ControlID); err != nil {
		s.failGRC(w, err)
		return
	}
	if err := s.validateGRCProject(r.Context(), a.ProjectID); err != nil {
		s.failGRC(w, err)
		return
	}
	status, err := grc.NormalizeControlStatus(a.Status)
	if err != nil {
		s.failGRC(w, grc.ErrValidation(err.Error()))
		return
	}
	a.Status = status
	a.OrganizationID = grc.DefaultOrganization
	a.ID = ""
	a.AssessedBy = s.grcActor(r)
	a.CreatedAt, a.UpdatedAt = time.Time{}, time.Time{}
	proposedBy := strings.ToLower(strings.TrimSpace(a.ProposedBy))
	if proposedBy == "" {
		proposedBy = "human"
	}
	if proposedBy == "ai" {
		if strings.TrimSpace(a.ProposalRationale) == "" {
			s.failGRC(w, grc.ErrValidation("AI assessment proposals require proposal_rationale"))
			return
		}
		if a.ProposedStatus == "" {
			a.ProposedStatus = lidOrEmpty(a.Status)
		}
		a.ProposedBy = "ai"
		a.Status = grc.ControlNotAssessed
		a.ValidationStatus = "pending"
		a.AssessedAt = nil
	} else {
		a.ProposedBy = ""
		a.ValidationStatus = "validated"
		if status == grc.ControlEffective || status == grc.ControlPartial || status == grc.ControlIneffective {
			if len(a.EvidenceIDs) == 0 {
				mappings, _ := s.store.ListEvidenceMappings(r.Context(), a.ProjectID, a.ControlID, "")
				if len(mappings) == 0 {
					s.failGRC(w, grc.ErrValidation("effective/partially_effective/ineffective assessments require linked evidence"))
					return
				}
			} else if !s.anyKnownEvidence(r.Context(), a.EvidenceIDs, a.ProjectID) {
				s.failGRC(w, grc.ErrValidation("assessment evidence_ids reference no stored evidence"))
				return
			}
		}
		if a.AssessedAt == nil {
			now := time.Now().UTC()
			a.AssessedAt = &now
		}
	}
	saved, err := s.store.CreateControlAssessment(r.Context(), a)
	if err != nil {
		s.failGRC(w, err)
		return
	}
	s.grcAudit(r, r.Context(), "grc_assessment_create", saved.ID, "create control assessment", saved.Status, "ok")
	writeJSON(w, http.StatusCreated, saved)
}

func lidOrEmpty(s string) string {
	if s == grc.ControlNotAssessed {
		return ""
	}
	return s
}

func (s *Server) handleGRCValidateAssessment(w http.ResponseWriter, r *http.Request) {
	a, err := s.store.GetControlAssessment(r.Context(), r.PathValue("id"))
	if err != nil {
		s.failGRC(w, err)
		return
	}
	var body struct {
		Decision       string     `json:"decision"`
		Status         string     `json:"status"`
		Notes          string     `json:"notes"`
		ReviewDeadline *time.Time `json:"review_deadline"`
		NextReviewAt   *time.Time `json:"next_review_at"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if a.ValidationStatus != "pending" {
		s.failGRC(w, db.ErrConflict)
		return
	}
	decision := strings.ToLower(strings.TrimSpace(body.Decision))
	now := time.Now().UTC()
	a.ReviewedBy = s.grcActor(r)
	if strings.TrimSpace(body.Notes) != "" {
		a.Notes = strings.TrimSpace(body.Notes)
	}
	if body.ReviewDeadline != nil {
		a.ReviewDeadline = body.ReviewDeadline
	}
	if body.NextReviewAt != nil {
		a.NextReviewAt = body.NextReviewAt
	}
	switch decision {
	case "validate", "approve", "approved":
		target := body.Status
		if target == "" {
			target = a.ProposedStatus
		}
		if target == "" || target == grc.ControlNotAssessed {
			s.failGRC(w, grc.ErrValidation("an explicit assessed status is required to validate a proposal"))
			return
		}
		status, nerr := grc.NormalizeControlStatus(target)
		if nerr != nil {
			s.failGRC(w, grc.ErrValidation(nerr.Error()))
			return
		}
		if (status == grc.ControlEffective || status == grc.ControlPartial || status == grc.ControlIneffective) && len(a.EvidenceIDs) == 0 {
			mappings, _ := s.store.ListEvidenceMappings(r.Context(), a.ProjectID, a.ControlID, "")
			if len(mappings) == 0 {
				s.failGRC(w, grc.ErrValidation("cannot validate an effective assessment without stored evidence; status remains unknown"))
				return
			}
		}
		a.Status = status
		a.ValidationStatus = "validated"
		a.AssessedAt = &now
	case "reject", "rejected":
		a.Status = grc.ControlNotAssessed
		a.ValidationStatus = "rejected"
		a.AssessedAt = nil
	default:
		s.failGRC(w, grc.ErrValidation("decision must be validate or reject"))
		return
	}
	if err := s.store.UpdateControlAssessment(r.Context(), a); err != nil {
		s.failGRC(w, err)
		return
	}
	s.grcAudit(r, r.Context(), "grc_assessment_review", a.ID, "review AI assessment proposal", a.Status+"/"+a.ValidationStatus, "ok")
	writeJSON(w, http.StatusOK, a)
}

// -------- Evidence mappings --------

func (s *Server) handleGRCEvidence(w http.ResponseWriter, r *http.Request) {
	limit, offset, err := parseGRCPage(r)
	if err != nil {
		s.failGRC(w, err)
		return
	}
	projectID := strings.TrimSpace(r.URL.Query().Get("project_id"))
	if err := s.validateGRCProject(r.Context(), projectID); err != nil {
		s.failGRC(w, err)
		return
	}
	items, err := s.store.ListEvidenceMappings(r.Context(), projectID, strings.TrimSpace(r.URL.Query().Get("control_id")), strings.TrimSpace(r.URL.Query().Get("assessment_id")))
	if err != nil {
		s.failGRC(w, err)
		return
	}
	now := time.Now().UTC()
	for i := range items {
		items[i].Status = grc.EffectiveLinkStatus(items[i], now)
	}
	writeJSON(w, http.StatusOK, grcPage(items, limit, offset))
}

func (s *Server) handleGRCCreateEvidence(w http.ResponseWriter, r *http.Request) {
	var e grc.EvidenceMapping
	if err := readJSON(r, &e); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if strings.TrimSpace(e.ControlID) == "" {
		s.failGRC(w, grc.ErrValidation("control_id is required"))
		return
	}
	if _, err := s.store.GetControl(r.Context(), e.ControlID); err != nil {
		s.failGRC(w, err)
		return
	}
	if err := s.validateGRCProject(r.Context(), e.ProjectID); err != nil {
		s.failGRC(w, err)
		return
	}
	e.EvidenceID = strings.TrimSpace(e.EvidenceID)
	e.EvidenceDigest = strings.TrimSpace(e.EvidenceDigest)
	e.EvidenceKind = strings.TrimSpace(e.EvidenceKind)
	e.EvidenceSource = strings.TrimSpace(e.EvidenceSource)
	if e.EvidenceID == "" && e.EvidenceDigest == "" && e.EvidenceKind == "" {
		s.failGRC(w, grc.ErrValidation("evidence_id, evidence_digest, or evidence_kind is required"))
		return
	}
	if e.EvidenceID != "" {
		ev, ok := s.evidenceKnownForProject(r.Context(), e.EvidenceID, e.ProjectID)
		if !ok {
			s.failGRC(w, grc.ErrValidation("evidence_id does not reference stored evidence for this project"))
			return
		}
		if e.EvidenceDigest == "" {
			e.EvidenceDigest = ev.Digest
		}
		if e.EvidenceKind == "" {
			e.EvidenceKind = ev.Kind
		}
		if e.EvidenceSource == "" {
			e.EvidenceSource = ev.Source
		}
		if e.Notes == "" {
			e.Notes = ev.Title
		}
	}
	if e.ExpiresAt != nil && !e.ExpiresAt.After(time.Now().UTC()) {
		s.failGRC(w, grc.ErrValidation("expires_at must be in the future"))
		return
	}
	e.ID = ""
	e.OrganizationID = grc.DefaultOrganization
	e.LinkedBy = s.grcActor(r)
	e.Status = "valid"
	now := time.Now().UTC()
	e.VerifiedAt = &now
	e.CreatedAt, e.UpdatedAt = time.Time{}, time.Time{}
	saved, err := s.store.CreateEvidenceMapping(r.Context(), e)
	if err != nil {
		s.failGRC(w, err)
		return
	}
	s.grcAudit(r, r.Context(), "grc_evidence_link", saved.ID, "map evidence to control", saved.ControlID, "ok")
	writeJSON(w, http.StatusCreated, saved)
}

func (s *Server) handleGRCVerifyEvidence(w http.ResponseWriter, r *http.Request) {
	e, err := s.store.GetEvidenceMapping(r.Context(), r.PathValue("id"))
	if err != nil {
		s.failGRC(w, err)
		return
	}
	var body struct {
		ExpiresAt *time.Time `json:"expires_at"`
		Notes     string     `json:"notes"`
		Status    string     `json:"status"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	now := time.Now().UTC()
	status := strings.ToLower(strings.TrimSpace(body.Status))
	if status == "" {
		status = "valid"
	}
	if status != "valid" && status != "expired" && status != "unverified" {
		s.failGRC(w, grc.ErrValidation("status must be valid, expired, or unverified"))
		return
	}
	if body.ExpiresAt != nil {
		if status == "valid" && !body.ExpiresAt.After(now) {
			s.failGRC(w, grc.ErrValidation("expires_at must be in the future for valid evidence"))
			return
		}
		e.ExpiresAt = body.ExpiresAt
	}
	if status == "valid" && e.ExpiresAt != nil && !e.ExpiresAt.After(now) {
		s.failGRC(w, grc.ErrValidation("cannot mark evidence valid when expires_at is in the past"))
		return
	}
	if body.Notes != "" {
		e.Notes = strings.TrimSpace(body.Notes)
	}
	e.Status = status
	if status == "valid" {
		e.VerifiedAt = &now
	}
	if err := s.store.UpdateEvidenceMapping(r.Context(), e); err != nil {
		s.failGRC(w, err)
		return
	}
	s.grcAudit(r, r.Context(), "grc_evidence_verify", e.ID, "update evidence link", e.Status, "ok")
	writeJSON(w, http.StatusOK, e)
}

// -------- Risks --------

func (s *Server) handleGRCRisks(w http.ResponseWriter, r *http.Request) {
	limit, offset, err := parseGRCPage(r)
	if err != nil {
		s.failGRC(w, err)
		return
	}
	projectID := strings.TrimSpace(r.URL.Query().Get("project_id"))
	if err := s.validateGRCProject(r.Context(), projectID); err != nil {
		s.failGRC(w, err)
		return
	}
	items, err := s.store.ListRisks(r.Context(), projectID)
	if err != nil {
		s.failGRC(w, err)
		return
	}
	status := normalizeStatusFilter(r.URL.Query().Get("status"))
	band := normalizeStatusFilter(r.URL.Query().Get("band"))
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	if status != "" || band != "" || q != "" {
		filtered := make([]grc.Risk, 0, len(items))
		for _, rk := range items {
			if status != "" && strings.ToLower(rk.Status) != status {
				continue
			}
			if band != "" && grc.BandForScore(rk.ResidualScore) != band {
				continue
			}
			if q != "" && !filteredByQuery([]string{rk.ID, rk.Title, rk.Description, rk.Owner, rk.Category}, q) {
				continue
			}
			filtered = append(filtered, rk)
		}
		items = filtered
	}
	writeJSON(w, http.StatusOK, grcPage(items, limit, offset))
}

func (s *Server) validateRiskLinks(ctx context.Context, projectID string, assetIDs, findingIDs []string) error {
	if len(assetIDs) > 0 {
		assets, err := s.store.ListAssets(ctx, "")
		if err != nil {
			return err
		}
		known := make(map[string]bool, len(assets))
		for _, a := range assets {
			known[a.ID] = true
		}
		for _, id := range assetIDs {
			id = strings.TrimSpace(id)
			if id == "" {
				continue
			}
			if !known[id] {
				return grc.ErrValidation("asset_id does not reference a stored asset: " + id)
			}
		}
	}
	if len(findingIDs) > 0 {
		tasks, err := s.store.ListTasks(ctx)
		if err != nil {
			return err
		}
		type findingScope struct {
			exists      bool
			taskProject string
		}
		byID := map[string]findingScope{}
		for _, t := range tasks {
			fs, ferr := s.store.ListFindings(ctx, t.ID)
			if ferr != nil {
				return ferr
			}
			for _, f := range fs {
				byID[f.ID] = findingScope{exists: true, taskProject: t.ProjectID}
			}
		}
		for _, id := range findingIDs {
			id = strings.TrimSpace(id)
			if id == "" {
				continue
			}
			fs, ok := byID[id]
			if !ok || !fs.exists {
				return grc.ErrValidation("finding_id does not reference a stored finding: " + id)
			}
			if strings.TrimSpace(projectID) != "" && fs.taskProject != "" && fs.taskProject != strings.TrimSpace(projectID) {
				return errGRCCrossProject
			}
		}
	}
	return nil
}

func prepareRisk(rk *grc.Risk, actor string, existing *grc.Risk) error {
	rk.Title = strings.TrimSpace(rk.Title)
	rk.Description = strings.TrimSpace(rk.Description)
	rk.Owner = strings.TrimSpace(rk.Owner)
	rk.Category = strings.TrimSpace(rk.Category)
	if rk.Title == "" {
		return grc.ErrValidation("title is required")
	}
	if rk.Description == "" {
		return grc.ErrValidation("description is required")
	}
	if rk.Owner == "" {
		return grc.ErrValidation("owner is required")
	}
	cfg := grc.NormalizeScoringConfig(rk.ScoringConfig)
	if err := grc.ValidateScoringConfig(cfg); err != nil {
		return grc.ErrValidation(err.Error())
	}
	appetite, tolerance, err := grc.NormalizeThresholds(rk.AppetiteThreshold, rk.ToleranceThreshold)
	if err != nil {
		return grc.ErrValidation(err.Error())
	}
	rk.AppetiteThreshold, rk.ToleranceThreshold = appetite, tolerance
	if rk.ResidualLikelihood == 0 {
		rk.ResidualLikelihood = rk.Likelihood
	}
	if rk.ResidualImpact == 0 {
		rk.ResidualImpact = rk.BusinessImpact
	}
	inherent, err := grc.ComputeScore(rk.Likelihood, rk.BusinessImpact, cfg)
	if err != nil {
		return grc.ErrValidation(err.Error())
	}
	residual, err := grc.ComputeScore(rk.ResidualLikelihood, rk.ResidualImpact, cfg)
	if err != nil {
		return grc.ErrValidation(err.Error())
	}
	rk.ScoringConfig = cfg
	rk.ScoringMethod = cfg.Method
	rk.InherentScore, rk.ResidualScore = inherent, residual
	if rk.AssetIDs == nil {
		rk.AssetIDs = []string{}
	}
	if rk.FindingIDs == nil {
		rk.FindingIDs = []string{}
	}
	if rk.History == nil {
		rk.History = []grc.RiskHistoryEntry{}
	}
	if existing == nil {
		rk.Status = grc.RiskStatusOpen
		rk.AcceptanceStatus = "none"
		rk.AcceptanceApprovalID, rk.AcceptanceApprovedBy = "", ""
		rk.AcceptanceApprovedAt = nil
		rk.AcceptanceJustification = ""
		rk.CreatedBy = actor
		rk.CreatedAt, rk.UpdatedAt = time.Time{}, time.Time{}
		rk.History = append(rk.History, grc.RiskHistoryEntry{
			At: time.Now().UTC(), Actor: actor, Action: "created",
			Detail: "Risk registered", InherentScore: rk.InherentScore, ResidualScore: rk.ResidualScore, Status: rk.Status,
		})
	} else {
		rk.ID = existing.ID
		rk.ProjectID = existing.ProjectID
		rk.OrganizationID = existing.OrganizationID
		rk.CreatedBy = existing.CreatedBy
		rk.CreatedAt = existing.CreatedAt
		rk.Status = existing.Status
		rk.AcceptanceStatus = existing.AcceptanceStatus
		rk.AcceptanceApprovalID = existing.AcceptanceApprovalID
		rk.AcceptanceApprovedBy = existing.AcceptanceApprovedBy
		rk.AcceptanceApprovedAt = existing.AcceptanceApprovedAt
		rk.AcceptanceJustification = existing.AcceptanceJustification
		rk.History = append(existing.History, grc.RiskHistoryEntry{
			At: time.Now().UTC(), Actor: actor, Action: "updated",
			Detail: "Risk details or scoring updated", InherentScore: rk.InherentScore, ResidualScore: rk.ResidualScore, Status: rk.Status,
		})
	}
	return nil
}

func (s *Server) handleGRCCreateRisk(w http.ResponseWriter, r *http.Request) {
	var rk grc.Risk
	if err := readJSON(r, &rk); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if err := s.validateGRCProject(r.Context(), rk.ProjectID); err != nil {
		s.failGRC(w, err)
		return
	}
	rk.OrganizationID = grc.DefaultOrganization
	if err := s.validateRiskLinks(r.Context(), rk.ProjectID, rk.AssetIDs, rk.FindingIDs); err != nil {
		s.failGRC(w, err)
		return
	}
	if err := prepareRisk(&rk, s.grcActor(r), nil); err != nil {
		s.failGRC(w, err)
		return
	}
	saved, err := s.store.CreateRisk(r.Context(), rk)
	if err != nil {
		s.failGRC(w, err)
		return
	}
	s.grcAudit(r, r.Context(), "grc_risk_create", saved.ID, "create risk", saved.Title, "ok")
	writeJSON(w, http.StatusCreated, saved)
}

func (s *Server) handleGRCRisk(w http.ResponseWriter, r *http.Request) {
	rk, err := s.store.GetRisk(r.Context(), r.PathValue("id"))
	if err != nil {
		s.failGRC(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rk)
}

func (s *Server) handleGRCUpdateRisk(w http.ResponseWriter, r *http.Request) {
	existing, err := s.store.GetRisk(r.Context(), r.PathValue("id"))
	if err != nil {
		s.failGRC(w, err)
		return
	}
	var rk grc.Risk
	if err := readJSON(r, &rk); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if err := checkGRCProjectScope(existing.ProjectID, rk.ProjectID); err != nil {
		s.failGRC(w, err)
		return
	}
	if err := s.validateRiskLinks(r.Context(), existing.ProjectID, rk.AssetIDs, rk.FindingIDs); err != nil {
		s.failGRC(w, err)
		return
	}
	if err := prepareRisk(&rk, s.grcActor(r), &existing); err != nil {
		s.failGRC(w, err)
		return
	}
	if err := s.store.UpdateRisk(r.Context(), rk); err != nil {
		s.failGRC(w, err)
		return
	}
	s.grcAudit(r, r.Context(), "grc_risk_update", rk.ID, "update risk", rk.Title, "ok")
	writeJSON(w, http.StatusOK, rk)
}

func (s *Server) handleGRCDeleteRisk(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := s.store.GetRisk(r.Context(), id); err != nil {
		s.failGRC(w, err)
		return
	}
	if err := s.store.DeleteRisk(r.Context(), id); err != nil {
		s.failGRC(w, err)
		return
	}
	s.grcAudit(r, r.Context(), "grc_risk_delete", id, "delete risk", "deleted", "ok")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleGRCRiskRecommendation(w http.ResponseWriter, r *http.Request) {
	rk, err := s.store.GetRisk(r.Context(), r.PathValue("id"))
	if err != nil {
		s.failGRC(w, err)
		return
	}
	var body struct {
		Likelihood     int    `json:"likelihood"`
		BusinessImpact int    `json:"business_impact"`
		Rationale      string `json:"rationale"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if strings.TrimSpace(body.Rationale) == "" {
		s.failGRC(w, grc.ErrValidation("rationale is required for a score recommendation"))
		return
	}
	score, err := grc.ComputeScore(body.Likelihood, body.BusinessImpact, rk.ScoringConfig)
	if err != nil {
		s.failGRC(w, grc.ErrValidation(err.Error()))
		return
	}
	rk.History = append(rk.History, grc.RiskHistoryEntry{
		At: time.Now().UTC(), Actor: s.grcActor(r), Action: "ai_score_recommendation",
		Detail: fmt.Sprintf("Proposed likelihood=%d impact=%d score=%d; applies human review: %s", body.Likelihood, body.BusinessImpact, score, strings.TrimSpace(body.Rationale)),
	})
	if err := s.store.UpdateRisk(r.Context(), rk); err != nil {
		s.failGRC(w, err)
		return
	}
	s.grcAudit(r, r.Context(), "grc_risk_recommend", rk.ID, "AI score recommendation", "proposal only", "ok")
	writeJSON(w, http.StatusOK, map[string]any{
		"risk_id": rk.ID, "likelihood": body.Likelihood, "business_impact": body.BusinessImpact,
		"recommended_score": score, "band": grc.BandForScore(score),
		"rationale": strings.TrimSpace(body.Rationale), "status": "proposal_only",
		"requires_human_review": true, "applied": false,
		"note": "AI recommendations never update the risk register until an authorized human edits and saves the risk.",
	})
}

func (s *Server) handleGRCRiskAcceptance(w http.ResponseWriter, r *http.Request) {
	rk, err := s.store.GetRisk(r.Context(), r.PathValue("id"))
	if err != nil {
		s.failGRC(w, err)
		return
	}
	var body struct {
		Justification string `json:"justification"`
		Rationale     string `json:"rationale"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	just := strings.TrimSpace(body.Justification)
	if just == "" {
		just = strings.TrimSpace(body.Rationale)
	}
	if just == "" {
		s.failGRC(w, grc.ErrValidation("justification is required for risk acceptance"))
		return
	}
	if rk.AcceptanceStatus == "pending" {
		s.failGRC(w, db.ErrConflict)
		return
	}
	pending, err := s.store.ListGRCApprovals(r.Context(), rk.ProjectID, grc.ApprovalPending)
	if err != nil {
		s.failGRC(w, err)
		return
	}
	for _, a := range pending {
		if a.ResourceType == grc.ResourceRisk && a.ResourceID == rk.ID && a.Action == grc.ActionRiskAcceptance {
			s.failGRC(w, db.ErrConflict)
			return
		}
	}
	approval, err := s.store.CreateGRCApproval(r.Context(), grc.GRCApproval{
		ProjectID: rk.ProjectID, OrganizationID: rk.OrganizationID, ResourceType: grc.ResourceRisk,
		ResourceID: rk.ID, Action: grc.ActionRiskAcceptance, RequestedBy: s.grcActor(r), Rationale: just,
	})
	if err != nil {
		s.failGRC(w, err)
		return
	}
	rk.AcceptanceStatus = "pending"
	rk.AcceptanceApprovalID = approval.ID
	rk.AcceptanceJustification = just
	rk.History = append(rk.History, grc.RiskHistoryEntry{
		At: time.Now().UTC(), Actor: s.grcActor(r), Action: "acceptance_requested",
		Detail: "Risk acceptance approval requested: " + just, Status: rk.Status,
	})
	if err := s.store.UpdateRisk(r.Context(), rk); err != nil {
		s.failGRC(w, err)
		return
	}
	s.grcAudit(r, r.Context(), "grc_risk_acceptance_request", rk.ID, "request risk acceptance", just, "ok")
	writeJSON(w, http.StatusCreated, map[string]any{"risk": rk, "approval": approval})
}

// -------- Policies --------

type grcPolicyPayload struct {
	grc.Policy
	Content       string `json:"content"`
	ChangeSummary string `json:"change_summary"`
}

func (s *Server) handleGRCPolicies(w http.ResponseWriter, r *http.Request) {
	limit, offset, err := parseGRCPage(r)
	if err != nil {
		s.failGRC(w, err)
		return
	}
	projectID := strings.TrimSpace(r.URL.Query().Get("project_id"))
	if err := s.validateGRCProject(r.Context(), projectID); err != nil {
		s.failGRC(w, err)
		return
	}
	items, err := s.store.ListPolicies(r.Context(), projectID)
	if err != nil {
		s.failGRC(w, err)
		return
	}
	state := normalizeStatusFilter(r.URL.Query().Get("lifecycle_state"))
	category := normalizeStatusFilter(r.URL.Query().Get("category"))
	if state != "" || category != "" {
		filtered := make([]grc.Policy, 0, len(items))
		for _, p := range items {
			if state != "" && strings.ToLower(p.LifecycleState) != state {
				continue
			}
			if category != "" && strings.ToLower(p.Category) != category {
				continue
			}
			filtered = append(filtered, p)
		}
		items = filtered
	}
	writeJSON(w, http.StatusOK, grcPage(items, limit, offset))
}

func (s *Server) handleGRCCreatePolicy(w http.ResponseWriter, r *http.Request) {
	var body grcPolicyPayload
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	p := body.Policy
	p.Title = strings.TrimSpace(p.Title)
	p.Category = strings.ToLower(strings.TrimSpace(p.Category))
	p.Owner = strings.TrimSpace(p.Owner)
	p.Description = strings.TrimSpace(p.Description)
	if p.Title == "" || p.Category == "" || p.Owner == "" {
		s.failGRC(w, grc.ErrValidation("title, category, and owner are required"))
		return
	}
	if err := s.validateGRCProject(r.Context(), p.ProjectID); err != nil {
		s.failGRC(w, err)
		return
	}
	p.ID = ""
	p.OrganizationID = grc.DefaultOrganization
	p.LifecycleState = grc.PolicyDraft
	p.CurrentVersion = 1
	p.CreatedBy = s.grcActor(r)
	p.ApprovedBy, p.ApprovalID = "", ""
	p.PublishedAt = nil
	p.CreatedAt, p.UpdatedAt = time.Time{}, time.Time{}
	saved, err := s.store.CreatePolicy(r.Context(), p)
	if err != nil {
		s.failGRC(w, err)
		return
	}
	content := body.Content
	if strings.TrimSpace(content) == "" {
		content = p.Description
	}
	_, verr := s.store.CreatePolicyVersion(r.Context(), grc.PolicyVersion{
		PolicyID: saved.ID, Version: 1, Title: saved.Title, Content: content,
		ChangeSummary: body.ChangeSummary, Status: "draft", CreatedBy: saved.CreatedBy,
	})
	if verr != nil {
		s.failGRC(w, verr)
		return
	}
	s.grcAudit(r, r.Context(), "grc_policy_create", saved.ID, "create policy", saved.Title, "ok")
	writeJSON(w, http.StatusCreated, saved)
}

func (s *Server) handleGRCPolicy(w http.ResponseWriter, r *http.Request) {
	p, err := s.store.GetPolicy(r.Context(), r.PathValue("id"))
	if err != nil {
		s.failGRC(w, err)
		return
	}
	versions, _ := s.store.ListPolicyVersions(r.Context(), p.ID)
	exceptions, _ := s.store.ListPolicyExceptions(r.Context(), p.ID, "")
	if versions == nil {
		versions = []grc.PolicyVersion{}
	}
	if exceptions == nil {
		exceptions = []grc.PolicyException{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"policy": p, "versions": versions, "exceptions": exceptions})
}

func (s *Server) handleGRCUpdatePolicy(w http.ResponseWriter, r *http.Request) {
	existing, err := s.store.GetPolicy(r.Context(), r.PathValue("id"))
	if err != nil {
		s.failGRC(w, err)
		return
	}
	var body grcPolicyPayload
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	in := body.Policy
	if err := checkGRCProjectScope(existing.ProjectID, in.ProjectID); err != nil {
		s.failGRC(w, err)
		return
	}
	if title := strings.TrimSpace(in.Title); title != "" {
		existing.Title = title
	}
	if cat := strings.ToLower(strings.TrimSpace(in.Category)); cat != "" {
		existing.Category = cat
	}
	if owner := strings.TrimSpace(in.Owner); owner != "" {
		existing.Owner = owner
	}
	if desc := strings.TrimSpace(in.Description); desc != "" {
		existing.Description = desc
	}
	if in.ReviewDeadline != nil {
		existing.ReviewDeadline = in.ReviewDeadline
	}
	if in.NextReviewAt != nil {
		existing.NextReviewAt = in.NextReviewAt
	}
	if (in.LifecycleState != "" && !strings.EqualFold(in.LifecycleState, existing.LifecycleState)) ||
		(in.CurrentVersion != 0 && in.CurrentVersion != existing.CurrentVersion) {
		s.failGRC(w, grc.ErrValidation("use the lifecycle transition and version endpoints to change lifecycle_state or current_version"))
		return
	}
	if strings.TrimSpace(body.Content) != "" {
		if existing.LifecycleState == grc.PolicyArchived {
			s.failGRC(w, db.ErrConflict)
			return
		}
		next := existing.CurrentVersion + 1
		ver, err := s.store.CreatePolicyVersion(r.Context(), grc.PolicyVersion{
			PolicyID: existing.ID, Version: next, Title: existing.Title, Content: body.Content,
			ChangeSummary: body.ChangeSummary, Status: "draft", CreatedBy: s.grcActor(r),
		})
		if err != nil {
			s.failGRC(w, err)
			return
		}
		_ = ver
		existing.CurrentVersion = next
	}
	if err := s.store.UpdatePolicy(r.Context(), existing); err != nil {
		s.failGRC(w, err)
		return
	}
	s.grcAudit(r, r.Context(), "grc_policy_update", existing.ID, "update policy", existing.Title, "ok")
	writeJSON(w, http.StatusOK, existing)
}

func (s *Server) handleGRCPolicyVersions(w http.ResponseWriter, r *http.Request) {
	p, err := s.store.GetPolicy(r.Context(), r.PathValue("id"))
	if err != nil {
		s.failGRC(w, err)
		return
	}
	items, err := s.store.ListPolicyVersions(r.Context(), p.ID)
	if err != nil {
		s.failGRC(w, err)
		return
	}
	if items == nil {
		items = []grc.PolicyVersion{}
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handleGRCCreatePolicyVersion(w http.ResponseWriter, r *http.Request) {
	p, err := s.store.GetPolicy(r.Context(), r.PathValue("id"))
	if err != nil {
		s.failGRC(w, err)
		return
	}
	var v grc.PolicyVersion
	if err := readJSON(r, &v); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if strings.TrimSpace(v.Content) == "" || strings.TrimSpace(v.Title) == "" {
		s.failGRC(w, grc.ErrValidation("title and content are required"))
		return
	}
	if p.LifecycleState == grc.PolicyArchived {
		s.failGRC(w, db.ErrConflict)
		return
	}
	next := p.CurrentVersion + 1
	v.ID = ""
	v.PolicyID = p.ID
	v.Version = next
	v.Status = "draft"
	v.CreatedBy = s.grcActor(r)
	v.ApprovedBy, v.ApprovedAt = "", nil
	saved, err := s.store.CreatePolicyVersion(r.Context(), v)
	if err != nil {
		s.failGRC(w, err)
		return
	}
	p.CurrentVersion = next
	p.Title = saved.Title
	if err := s.store.UpdatePolicy(r.Context(), p); err != nil {
		s.failGRC(w, err)
		return
	}
	s.grcAudit(r, r.Context(), "grc_policy_version", p.ID, "create policy version", fmt.Sprintf("v%d", next), "ok")
	writeJSON(w, http.StatusCreated, saved)
}

func (s *Server) handleGRCPolicyTransition(w http.ResponseWriter, r *http.Request) {
	p, err := s.store.GetPolicy(r.Context(), r.PathValue("id"))
	if err != nil {
		s.failGRC(w, err)
		return
	}
	var body struct {
		To             string     `json:"to"`
		ApprovalID     string     `json:"approval_id"`
		EffectiveAt    *time.Time `json:"effective_at"`
		ReviewDeadline *time.Time `json:"review_deadline"`
		NextReviewAt   *time.Time `json:"next_review_at"`
		Note           string     `json:"note"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	to := strings.ToLower(strings.TrimSpace(body.To))
	if err := grc.CanTransitionPolicy(p.LifecycleState, to); err != nil {
		s.failGRC(w, grc.ErrValidation(err.Error()))
		return
	}
	now := time.Now().UTC()
	approvalID := strings.TrimSpace(body.ApprovalID)
	if approvalID == "" {
		approvalID = p.ApprovalID
	}
	if to == grc.PolicyPublished {
		var approval grc.GRCApproval
		found := false
		if approvalID != "" {
			if ap, aerr := s.store.GetGRCApproval(r.Context(), approvalID); aerr == nil {
				approval, found = ap, true
			}
		}
		if !found {
			approved, _ := s.store.ListGRCApprovals(r.Context(), p.ProjectID, grc.ApprovalApproved)
			for _, ap := range approved {
				if ap.Action == grc.ActionPolicyPublication && ap.ResourceType == grc.ResourcePolicy && ap.ResourceID == p.ID {
					approval, found = ap, true
					break
				}
			}
		}
		if !found || approval.Status != grc.ApprovalApproved || approval.Action != grc.ActionPolicyPublication || approval.ResourceID != p.ID {
			writeErr(w, http.StatusConflict, "an approved policy_publication approval by an authorized reviewer is required before publication")
			return
		}
		p.ApprovedBy = approval.DecidedBy
		p.ApprovalID = approval.ID
		p.PublishedAt = &now
		if body.EffectiveAt != nil {
			p.EffectiveAt = body.EffectiveAt
		} else if p.EffectiveAt == nil {
			p.EffectiveAt = &now
		}
		if body.NextReviewAt != nil {
			p.NextReviewAt = body.NextReviewAt
		} else if p.NextReviewAt == nil {
			next := p.EffectiveAt.AddDate(1, 0, 0)
			p.NextReviewAt = &next
		}
		if body.ReviewDeadline != nil {
			p.ReviewDeadline = body.ReviewDeadline
		}
		versions, _ := s.store.ListPolicyVersions(r.Context(), p.ID)
		if len(versions) > 0 {
			latest := versions[len(versions)-1]
			latest.Status = "published"
			latest.ApprovedBy = p.ApprovedBy
			latest.ApprovedAt = &now
			latest.EffectiveAt = p.EffectiveAt
			_ = s.store.UpdatePolicyVersion(r.Context(), latest)
		}
	}
	if body.ReviewDeadline != nil && to != grc.PolicyPublished {
		p.ReviewDeadline = body.ReviewDeadline
	}
	if body.NextReviewAt != nil && to != grc.PolicyPublished {
		p.NextReviewAt = body.NextReviewAt
	}
	from := p.LifecycleState
	p.LifecycleState = to
	if err := s.store.UpdatePolicy(r.Context(), p); err != nil {
		s.failGRC(w, err)
		return
	}
	s.grcAudit(r, r.Context(), "grc_policy_transition", p.ID, "policy transition "+from+"->"+to, strings.TrimSpace(body.Note), "ok")
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleGRCPolicyExceptions(w http.ResponseWriter, r *http.Request) {
	p, err := s.store.GetPolicy(r.Context(), r.PathValue("id"))
	if err != nil {
		s.failGRC(w, err)
		return
	}
	items, err := s.store.ListPolicyExceptions(r.Context(), p.ID, "")
	if err != nil {
		s.failGRC(w, err)
		return
	}
	now := time.Now().UTC()
	for i := range items {
		if items[i].Status == "approved" && items[i].ExpiresAt != nil && !items[i].ExpiresAt.After(now) {
			items[i].Status = "expired"
		}
	}
	if items == nil {
		items = []grc.PolicyException{}
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handleGRCCreatePolicyException(w http.ResponseWriter, r *http.Request) {
	p, err := s.store.GetPolicy(r.Context(), r.PathValue("id"))
	if err != nil {
		s.failGRC(w, err)
		return
	}
	var ex grc.PolicyException
	if err := readJSON(r, &ex); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	ex.Reason = strings.TrimSpace(ex.Reason)
	ex.Scope = strings.TrimSpace(ex.Scope)
	ex.CompensatingControls = strings.TrimSpace(ex.CompensatingControls)
	if ex.Reason == "" || ex.Scope == "" || ex.CompensatingControls == "" || ex.ExpiresAt == nil {
		s.failGRC(w, grc.ErrValidation("reason, scope, compensating_controls, and expires_at are required"))
		return
	}
	if !ex.ExpiresAt.After(time.Now().UTC()) {
		s.failGRC(w, grc.ErrValidation("expires_at must be in the future"))
		return
	}
	if err := checkGRCProjectScope(p.ProjectID, ex.ProjectID); err != nil {
		s.failGRC(w, err)
		return
	}
	if strings.TrimSpace(ex.ProjectID) == "" {
		ex.ProjectID = p.ProjectID
	}
	if err := s.validateGRCProject(r.Context(), ex.ProjectID); err != nil {
		s.failGRC(w, err)
		return
	}
	ex.ID = ""
	ex.OrganizationID = grc.DefaultOrganization
	ex.PolicyID = p.ID
	ex.Status = "pending"
	ex.RequestedBy = s.grcActor(r)
	ex.DecidedBy, ex.DecisionNote = "", ""
	ex.DecidedAt = nil
	ex.CreatedAt, ex.UpdatedAt = time.Time{}, time.Time{}
	saved, err := s.store.CreatePolicyException(r.Context(), ex)
	if err != nil {
		s.failGRC(w, err)
		return
	}
	approval, err := s.store.CreateGRCApproval(r.Context(), grc.GRCApproval{
		ProjectID: saved.ProjectID, OrganizationID: saved.OrganizationID, ResourceType: grc.ResourcePolicyException,
		ResourceID: saved.ID, Action: grc.ActionPolicyException, RequestedBy: saved.RequestedBy,
		Rationale: saved.Reason + " | scope: " + saved.Scope + " | compensating: " + saved.CompensatingControls,
	})
	if err != nil {
		s.failGRC(w, err)
		return
	}
	saved.ApprovalID = approval.ID
	if err := s.store.UpdatePolicyException(r.Context(), saved); err != nil {
		s.failGRC(w, err)
		return
	}
	s.grcAudit(r, r.Context(), "grc_policy_exception_request", saved.ID, "request policy exception", saved.Reason, "ok")
	writeJSON(w, http.StatusCreated, map[string]any{"exception": saved, "approval": approval})
}

func (s *Server) handleGRCAllPolicyExceptions(w http.ResponseWriter, r *http.Request) {
	limit, offset, err := parseGRCPage(r)
	if err != nil {
		s.failGRC(w, err)
		return
	}
	projectID := strings.TrimSpace(r.URL.Query().Get("project_id"))
	if err := s.validateGRCProject(r.Context(), projectID); err != nil {
		s.failGRC(w, err)
		return
	}
	items, err := s.store.ListPolicyExceptions(r.Context(), "", projectID)
	if err != nil {
		s.failGRC(w, err)
		return
	}
	now := time.Now().UTC()
	for i := range items {
		if items[i].Status == "approved" && items[i].ExpiresAt != nil && !items[i].ExpiresAt.After(now) {
			items[i].Status = "expired"
		}
	}
	writeJSON(w, http.StatusOK, grcPage(items, limit, offset))
}

// -------- Treatments --------

func (s *Server) handleGRCTreatments(w http.ResponseWriter, r *http.Request) {
	limit, offset, err := parseGRCPage(r)
	if err != nil {
		s.failGRC(w, err)
		return
	}
	projectID := strings.TrimSpace(r.URL.Query().Get("project_id"))
	if err := s.validateGRCProject(r.Context(), projectID); err != nil {
		s.failGRC(w, err)
		return
	}
	items, err := s.store.ListTreatments(r.Context(), projectID, strings.TrimSpace(r.URL.Query().Get("risk_id")))
	if err != nil {
		s.failGRC(w, err)
		return
	}
	status := normalizeStatusFilter(r.URL.Query().Get("status"))
	if status != "" {
		filtered := items[:0]
		for _, t := range items {
			if strings.ToLower(t.Status) == status {
				filtered = append(filtered, t)
			}
		}
		items = filtered
	}
	writeJSON(w, http.StatusOK, grcPage(items, limit, offset))
}

func (s *Server) handleGRCCreateTreatment(w http.ResponseWriter, r *http.Request) {
	var t grc.Treatment
	if err := readJSON(r, &t); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	rk, err := s.store.GetRisk(r.Context(), t.RiskID)
	if err != nil {
		s.failGRC(w, err)
		return
	}
	if strings.TrimSpace(t.ProjectID) == "" {
		t.ProjectID = rk.ProjectID
	}
	if err := checkGRCProjectScope(rk.ProjectID, t.ProjectID); err != nil {
		s.failGRC(w, err)
		return
	}
	if err := s.validateGRCProject(r.Context(), t.ProjectID); err != nil {
		s.failGRC(w, err)
		return
	}
	strategy, err := grc.NormalizeStrategy(t.Strategy)
	if err != nil {
		s.failGRC(w, grc.ErrValidation(err.Error()))
		return
	}
	t.Strategy = strategy
	t.Description = strings.TrimSpace(t.Description)
	t.Owner = strings.TrimSpace(t.Owner)
	if t.Description == "" || t.Owner == "" {
		s.failGRC(w, grc.ErrValidation("description and owner are required"))
		return
	}
	if t.ExpectedResidualScore != 0 && (t.ExpectedResidualScore < 1 || t.ExpectedResidualScore > 25) {
		s.failGRC(w, grc.ErrValidation("expected_residual_score must be between 1 and 25"))
		return
	}
	t.ID = ""
	t.OrganizationID = grc.DefaultOrganization
	t.Status = grc.TreatmentPlanned
	t.CreatedBy = s.grcActor(r)
	t.VerifiedBy = ""
	t.VerifiedAt = nil
	t.ApprovalID = ""
	t.CreatedAt, t.UpdatedAt = time.Time{}, time.Time{}
	t.History = append(t.History, grc.TreatmentHistoryEntry{
		At: time.Now().UTC(), Actor: t.CreatedBy, Action: "created", Detail: "Treatment planned using strategy " + strategy,
	})
	if t.Milestones == nil {
		t.Milestones = []grc.TreatmentMilestone{}
	}
	if t.VerificationRequirements == nil {
		t.VerificationRequirements = []string{}
	}
	if t.VerificationEvidenceIDs == nil {
		t.VerificationEvidenceIDs = []string{}
	}
	saved, err := s.store.CreateTreatment(r.Context(), t)
	if err != nil {
		s.failGRC(w, err)
		return
	}
	rk.Status = grc.RiskStatusTreatment
	rk.TreatmentStrategy = saved.Strategy
	rk.TreatmentPlan = saved.Description
	rk.History = append(rk.History, grc.RiskHistoryEntry{
		At: time.Now().UTC(), Actor: saved.CreatedBy, Action: "treatment_planned",
		Detail: "Treatment " + saved.ID + " planned (" + saved.Strategy + ")", Status: rk.Status,
		InherentScore: rk.InherentScore, ResidualScore: rk.ResidualScore,
	})
	_ = s.store.UpdateRisk(r.Context(), rk)
	s.grcAudit(r, r.Context(), "grc_treatment_create", saved.ID, "create treatment", saved.Strategy+": "+saved.Description, "ok")
	writeJSON(w, http.StatusCreated, saved)
}

func (s *Server) handleGRCTreatment(w http.ResponseWriter, r *http.Request) {
	t, err := s.store.GetTreatment(r.Context(), r.PathValue("id"))
	if err != nil {
		s.failGRC(w, err)
		return
	}
	writeJSON(w, http.StatusOK, t)
}

func (s *Server) handleGRCUpdateTreatment(w http.ResponseWriter, r *http.Request) {
	existing, err := s.store.GetTreatment(r.Context(), r.PathValue("id"))
	if err != nil {
		s.failGRC(w, err)
		return
	}
	var in grc.Treatment
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if err := checkGRCProjectScope(existing.ProjectID, in.ProjectID); err != nil {
		s.failGRC(w, err)
		return
	}
	if strings.TrimSpace(in.Strategy) != "" {
		strat, serr := grc.NormalizeStrategy(in.Strategy)
		if serr != nil {
			s.failGRC(w, grc.ErrValidation(serr.Error()))
			return
		}
		existing.Strategy = strat
	}
	if strings.TrimSpace(in.Description) != "" {
		existing.Description = strings.TrimSpace(in.Description)
	}
	if strings.TrimSpace(in.Owner) != "" {
		existing.Owner = strings.TrimSpace(in.Owner)
	}
	if in.DueDate != nil {
		existing.DueDate = in.DueDate
	}
	if in.Milestones != nil {
		existing.Milestones = in.Milestones
	}
	if strings.TrimSpace(in.RemediationTask) != "" {
		existing.RemediationTask = strings.TrimSpace(in.RemediationTask)
	}
	if in.VerificationRequirements != nil {
		existing.VerificationRequirements = in.VerificationRequirements
	}
	if in.ExpectedResidualScore != 0 {
		if in.ExpectedResidualScore < 1 || in.ExpectedResidualScore > 25 {
			s.failGRC(w, grc.ErrValidation("expected_residual_score must be between 1 and 25"))
			return
		}
		existing.ExpectedResidualScore = in.ExpectedResidualScore
	}
	target := strings.ToLower(strings.TrimSpace(in.Status))
	if target != "" && target != existing.Status {
		if target == grc.TreatmentVerified || target == grc.TreatmentClosed {
			s.failGRC(w, grc.ErrValidation("use the verification endpoint with evidence to verify or close a treatment"))
			return
		}
		if err := grc.CanTransitionTreatment(existing.Status, target); err != nil {
			s.failGRC(w, grc.ErrValidation(err.Error()))
			return
		}
		existing.History = append(existing.History, grc.TreatmentHistoryEntry{
			At: time.Now().UTC(), Actor: s.grcActor(r), Action: "status_changed",
			Detail: existing.Status + " -> " + target,
		})
		existing.Status = target
	}
	if err := s.store.UpdateTreatment(r.Context(), existing); err != nil {
		s.failGRC(w, err)
		return
	}
	s.grcAudit(r, r.Context(), "grc_treatment_update", existing.ID, "update treatment", existing.Status, "ok")
	writeJSON(w, http.StatusOK, existing)
}

func (s *Server) handleGRCVerifyTreatment(w http.ResponseWriter, r *http.Request) {
	t, err := s.store.GetTreatment(r.Context(), r.PathValue("id"))
	if err != nil {
		s.failGRC(w, err)
		return
	}
	var body struct {
		EvidenceIDs        []string `json:"verification_evidence_ids"`
		Notes              string   `json:"verification_notes"`
		Close              bool     `json:"close"`
		ResidualLikelihood int      `json:"residual_likelihood"`
		ResidualImpact     int      `json:"residual_impact"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	evidenceIDs := body.EvidenceIDs
	if len(evidenceIDs) == 0 {
		evidenceIDs = t.VerificationEvidenceIDs
	}
	if len(evidenceIDs) == 0 {
		s.failGRC(w, grc.ErrValidation("at least one verification evidence reference is required"))
		return
	}
	if !s.anyKnownEvidence(r.Context(), evidenceIDs, t.ProjectID) {
		s.failGRC(w, grc.ErrValidation("verification evidence references no stored evidence"))
		return
	}
	if t.Status == grc.TreatmentClosed || t.Status == grc.TreatmentCancelled {
		s.failGRC(w, db.ErrConflict)
		return
	}
	rk, err := s.store.GetRisk(r.Context(), t.RiskID)
	if err != nil {
		s.failGRC(w, err)
		return
	}
	residualChanged := false
	if body.ResidualLikelihood != 0 || body.ResidualImpact != 0 {
		if body.ResidualLikelihood != 0 {
			rk.ResidualLikelihood = body.ResidualLikelihood
		}
		if body.ResidualImpact != 0 {
			rk.ResidualImpact = body.ResidualImpact
		}
		score, cerr := grc.ComputeScore(rk.ResidualLikelihood, rk.ResidualImpact, rk.ScoringConfig)
		if cerr != nil {
			s.failGRC(w, grc.ErrValidation("residual_likelihood and residual_impact must be between 1 and 5"))
			return
		}
		rk.ResidualScore = score
		residualChanged = true
	}
	now := time.Now().UTC()
	t.VerificationEvidenceIDs = evidenceIDs
	if strings.TrimSpace(body.Notes) != "" {
		t.VerificationNotes = strings.TrimSpace(body.Notes)
	}
	t.VerifiedBy = s.grcActor(r)
	t.VerifiedAt = &now
	t.Status = grc.TreatmentVerified
	t.History = append(t.History, grc.TreatmentHistoryEntry{
		At: now, Actor: t.VerifiedBy, Action: "human_verified",
		Detail: "Human verification recorded with evidence: " + strings.Join(evidenceIDs, ", "),
	})
	if body.Close {
		if err := grc.CanCloseTreatment(t); err != nil {
			s.failGRC(w, grc.ErrValidation(err.Error()))
			return
		}
		t.Status = grc.TreatmentClosed
		t.History = append(t.History, grc.TreatmentHistoryEntry{
			At: now, Actor: t.VerifiedBy, Action: "closed", Detail: "Treatment closed after human verification",
		})
	}
	if err := s.store.UpdateTreatment(r.Context(), t); err != nil {
		s.failGRC(w, err)
		return
	}
	if residualChanged || body.Close {
		if body.Close {
			if rk.ResidualScore <= rk.AppetiteThreshold {
				rk.Status = grc.RiskStatusClosed
			} else {
				rk.Status = grc.RiskStatusMonitored
			}
		}
		rk.History = append(rk.History, grc.RiskHistoryEntry{
			At: now, Actor: t.VerifiedBy, Action: "treatment_verified",
			Detail:        fmt.Sprintf("Human verification for treatment %s; residual score %d", t.ID, rk.ResidualScore),
			ResidualScore: rk.ResidualScore, Status: rk.Status,
		})
		if err := s.store.UpdateRisk(r.Context(), rk); err != nil {
			s.failGRC(w, err)
			return
		}
	}
	s.grcAudit(r, r.Context(), "grc_treatment_verify", t.ID, "verify treatment with evidence", t.Status, "ok")
	writeJSON(w, http.StatusOK, t)
}

func (s *Server) handleGRCTreatmentTask(w http.ResponseWriter, r *http.Request) {
	t, err := s.store.GetTreatment(r.Context(), r.PathValue("id"))
	if err != nil {
		s.failGRC(w, err)
		return
	}
	if t.Status == grc.TreatmentClosed || t.Status == grc.TreatmentCancelled {
		s.failGRC(w, db.ErrConflict)
		return
	}
	if strings.TrimSpace(t.TaskID) != "" {
		task, terr := s.store.GetTask(r.Context(), t.TaskID)
		if terr == nil {
			writeJSON(w, http.StatusOK, map[string]any{"treatment": t, "task": task, "reused": true})
			return
		}
	}
	if strings.TrimSpace(t.ProjectID) == "" {
		s.failGRC(w, grc.ErrValidation("treatment must be linked to a project before starting an ARES task"))
		return
	}
	proj, err := s.store.GetProject(r.Context(), t.ProjectID)
	if err != nil {
		s.failGRC(w, err)
		return
	}
	if !proj.IsVerified() || !proj.HasValidPermission(time.Now().UTC()) {
		writeErr(w, http.StatusForbidden, "project requires verified ownership and active permission before an ARES remediation task can start")
		return
	}
	rk, _ := s.store.GetRisk(r.Context(), t.RiskID)
	workflow := "safe_website_check"
	scopeTarget := proj.Target
	if proj.Kind == "local_repo" {
		workflow = "safe_code_review"
		scopeTarget = "workspace://" + proj.Target
	}
	goal := fmt.Sprintf("Authorized GRC remediation task for risk %q: %s. Remediation: %s. Verification requirements: %s",
		rk.Title, rk.ID, t.Description, strings.Join(t.VerificationRequirements, "; "))
	task, err := s.engine.StartTask(r.Context(), db.Task{
		ProjectID: proj.ID, Title: "GRC remediation: " + rk.Title, Goal: goal,
		Scope: []string{scopeTarget}, Workflow: workflow, Concurrency: 2,
	})
	if err != nil {
		s.grcAudit(r, r.Context(), "grc_treatment_task", t.ID, "start remediation task", err.Error(), "denied")
		s.failGRC(w, err)
		return
	}
	t.TaskID = task.ID
	t.RemediationTask = task.Title
	t.History = append(t.History, grc.TreatmentHistoryEntry{
		At: time.Now().UTC(), Actor: s.grcActor(r), Action: "task_started",
		Detail: "Linked ARES task " + task.ID + " using workflow " + workflow,
	})
	if err := s.store.UpdateTreatment(r.Context(), t); err != nil {
		s.failGRC(w, err)
		return
	}
	s.grcAudit(r, r.Context(), "grc_treatment_task", t.ID, "start remediation task", task.ID, "ok")
	writeJSON(w, http.StatusCreated, map[string]any{"treatment": t, "task": task})
}

// -------- Vendors --------

func (s *Server) handleGRCVendors(w http.ResponseWriter, r *http.Request) {
	limit, offset, err := parseGRCPage(r)
	if err != nil {
		s.failGRC(w, err)
		return
	}
	projectID := strings.TrimSpace(r.URL.Query().Get("project_id"))
	if err := s.validateGRCProject(r.Context(), projectID); err != nil {
		s.failGRC(w, err)
		return
	}
	items, err := s.store.ListVendors(r.Context(), projectID)
	if err != nil {
		s.failGRC(w, err)
		return
	}
	status := normalizeStatusFilter(r.URL.Query().Get("status"))
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	if status != "" || q != "" {
		filtered := make([]grc.Vendor, 0, len(items))
		for _, v := range items {
			if status != "" && strings.ToLower(v.Status) != status {
				continue
			}
			if q != "" && !filteredByQuery([]string{v.ID, v.Name, v.ServiceDescription, v.Owner, v.BusinessCriticality}, q) {
				continue
			}
			filtered = append(filtered, v)
		}
		items = filtered
	}
	writeJSON(w, http.StatusOK, grcPage(items, limit, offset))
}

func (s *Server) handleGRCCreateVendor(w http.ResponseWriter, r *http.Request) {
	var v grc.Vendor
	if err := readJSON(r, &v); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	v.Name = strings.TrimSpace(v.Name)
	v.Owner = strings.TrimSpace(v.Owner)
	if v.Name == "" || v.Owner == "" {
		s.failGRC(w, grc.ErrValidation("name and owner are required"))
		return
	}
	if err := s.validateGRCProject(r.Context(), v.ProjectID); err != nil {
		s.failGRC(w, err)
		return
	}
	crit := strings.ToLower(strings.TrimSpace(v.BusinessCriticality))
	if crit == "" {
		crit = "medium"
	}
	switch crit {
	case "low", "medium", "high", "critical":
	default:
		s.failGRC(w, grc.ErrValidation("business_criticality must be low, medium, high, or critical"))
		return
	}
	v.BusinessCriticality = crit
	if strings.TrimSpace(v.DataAccessClassification) == "" {
		v.DataAccessClassification = "internal"
	}
	score, rating := grc.ComputeVendorRisk(v.BusinessCriticality, v.DataAccessClassification)
	v.RiskScore, v.RiskRating = score, rating
	if v.ReviewIntervalDays <= 0 {
		v.ReviewIntervalDays = 365
	}
	if v.ReviewIntervalDays < 7 || v.ReviewIntervalDays > 3650 {
		s.failGRC(w, grc.ErrValidation("review_interval_days must be between 7 and 3650"))
		return
	}
	if v.NextReviewAt == nil {
		next := time.Now().UTC().AddDate(0, 0, v.ReviewIntervalDays)
		v.NextReviewAt = &next
	}
	v.ID = ""
	v.OrganizationID = grc.DefaultOrganization
	v.Status = "onboarding"
	v.OnboardingStatus = "pending_approval"
	v.ApprovedBy, v.ApprovalID = "", ""
	v.ApprovedAt = nil
	v.OffboardingRecord = ""
	v.CreatedBy = s.grcActor(r)
	v.CreatedAt, v.UpdatedAt = time.Time{}, time.Time{}
	if v.ContractRefs == nil {
		v.ContractRefs = []string{}
	}
	if v.CertificationRefs == nil {
		v.CertificationRefs = []string{}
	}
	if v.AssessmentEvidenceIDs == nil {
		v.AssessmentEvidenceIDs = []string{}
	}
	saved, err := s.store.CreateVendor(r.Context(), v)
	if err != nil {
		s.failGRC(w, err)
		return
	}
	approval, aerr := s.store.CreateGRCApproval(r.Context(), grc.GRCApproval{
		ProjectID: saved.ProjectID, OrganizationID: saved.OrganizationID, ResourceType: grc.ResourceVendor,
		ResourceID: saved.ID, Action: grc.ActionVendorOnboarding, RequestedBy: saved.CreatedBy,
		Rationale: "Vendor onboarding approval required for " + saved.Name + " (criticality=" + saved.BusinessCriticality + ", data_access=" + saved.DataAccessClassification + ")",
	})
	if aerr != nil {
		s.failGRC(w, aerr)
		return
	}
	saved.ApprovalID = approval.ID
	if err := s.store.UpdateVendor(r.Context(), saved); err != nil {
		s.failGRC(w, err)
		return
	}
	s.grcAudit(r, r.Context(), "grc_vendor_create", saved.ID, "create vendor", saved.Name, "ok")
	writeJSON(w, http.StatusCreated, map[string]any{"vendor": saved, "approval": approval})
}

func (s *Server) handleGRCVendor(w http.ResponseWriter, r *http.Request) {
	v, err := s.store.GetVendor(r.Context(), r.PathValue("id"))
	if err != nil {
		s.failGRC(w, err)
		return
	}
	assessments, err := s.store.ListVendorAssessments(r.Context(), v.ID)
	if err != nil {
		s.failGRC(w, err)
		return
	}
	if assessments == nil {
		assessments = []grc.VendorAssessment{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"vendor": v, "assessments": assessments})
}

func (s *Server) handleGRCUpdateVendor(w http.ResponseWriter, r *http.Request) {
	existing, err := s.store.GetVendor(r.Context(), r.PathValue("id"))
	if err != nil {
		s.failGRC(w, err)
		return
	}
	var in grc.Vendor
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if err := checkGRCProjectScope(existing.ProjectID, in.ProjectID); err != nil {
		s.failGRC(w, err)
		return
	}
	if in.Name != "" {
		existing.Name = strings.TrimSpace(in.Name)
	}
	if in.ServiceDescription != "" {
		existing.ServiceDescription = strings.TrimSpace(in.ServiceDescription)
	}
	if in.BusinessCriticality != "" {
		crit := strings.ToLower(strings.TrimSpace(in.BusinessCriticality))
		switch crit {
		case "low", "medium", "high", "critical":
			existing.BusinessCriticality = crit
		default:
			s.failGRC(w, grc.ErrValidation("business_criticality must be low, medium, high, or critical"))
			return
		}
	}
	if in.DataAccessClassification != "" {
		existing.DataAccessClassification = strings.TrimSpace(in.DataAccessClassification)
	}
	if in.Owner != "" {
		existing.Owner = strings.TrimSpace(in.Owner)
	}
	if in.ContractRefs != nil {
		existing.ContractRefs = in.ContractRefs
	}
	if in.CertificationRefs != nil {
		existing.CertificationRefs = in.CertificationRefs
	}
	if in.AssessmentEvidenceIDs != nil {
		existing.AssessmentEvidenceIDs = in.AssessmentEvidenceIDs
	}
	if in.SupplyChainRiskNotes != "" {
		existing.SupplyChainRiskNotes = strings.TrimSpace(in.SupplyChainRiskNotes)
	}
	if in.ReviewIntervalDays > 0 {
		if in.ReviewIntervalDays < 7 || in.ReviewIntervalDays > 3650 {
			s.failGRC(w, grc.ErrValidation("review_interval_days must be between 7 and 3650"))
			return
		}
		existing.ReviewIntervalDays = in.ReviewIntervalDays
	}
	if in.NextReviewAt != nil {
		existing.NextReviewAt = in.NextReviewAt
	}
	if in.Status != "" && !strings.EqualFold(in.Status, existing.Status) {
		s.failGRC(w, grc.ErrValidation("use the approvals workflow for onboarding and the offboarding endpoint to retire a vendor"))
		return
	}
	existing.RiskScore, existing.RiskRating = grc.ComputeVendorRisk(existing.BusinessCriticality, existing.DataAccessClassification)
	if err := s.store.UpdateVendor(r.Context(), existing); err != nil {
		s.failGRC(w, err)
		return
	}
	s.grcAudit(r, r.Context(), "grc_vendor_update", existing.ID, "update vendor", existing.Name, "ok")
	writeJSON(w, http.StatusOK, existing)
}

func (s *Server) handleGRCVendorAssessments(w http.ResponseWriter, r *http.Request) {
	limit, offset, err := parseGRCPage(r)
	if err != nil {
		s.failGRC(w, err)
		return
	}
	v, err := s.store.GetVendor(r.Context(), r.PathValue("id"))
	if err != nil {
		s.failGRC(w, err)
		return
	}
	items, err := s.store.ListVendorAssessments(r.Context(), v.ID)
	if err != nil {
		s.failGRC(w, err)
		return
	}
	writeJSON(w, http.StatusOK, grcPage(items, limit, offset))
}

func (s *Server) handleGRCCreateVendorAssessment(w http.ResponseWriter, r *http.Request) {
	v, err := s.store.GetVendor(r.Context(), r.PathValue("id"))
	if err != nil {
		s.failGRC(w, err)
		return
	}
	var a grc.VendorAssessment
	if err := readJSON(r, &a); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if err := checkGRCProjectScope(v.ProjectID, a.ProjectID); err != nil {
		s.failGRC(w, err)
		return
	}
	if strings.TrimSpace(a.ProjectID) == "" {
		a.ProjectID = v.ProjectID
	}
	if err := s.validateGRCProject(r.Context(), a.ProjectID); err != nil {
		s.failGRC(w, err)
		return
	}
	if len(a.Questionnaire) == 0 && len(a.Responses) == 0 {
		s.failGRC(w, grc.ErrValidation("questionnaire or responses are required"))
		return
	}
	if len(a.EvidenceIDs) > 0 && !s.anyKnownEvidence(r.Context(), a.EvidenceIDs, a.ProjectID) {
		s.failGRC(w, grc.ErrValidation("evidence_ids reference no stored evidence"))
		return
	}
	a.ID = ""
	a.VendorID = v.ID
	a.OrganizationID = v.OrganizationID
	a.Assessor = s.grcActor(r)
	a.Status = "pending_review"
	a.AssessedAt = time.Now().UTC()
	a.Score, a.RiskRating = grc.ScoreVendorAssessment(v, a)
	if a.NextReviewAt == nil {
		next := a.AssessedAt.AddDate(0, 0, max(90, v.ReviewIntervalDays))
		a.NextReviewAt = &next
	}
	if a.Questionnaire == nil {
		a.Questionnaire = []grc.VendorAnswer{}
	}
	if a.Responses == nil {
		a.Responses = map[string]string{}
	}
	if a.EvidenceIDs == nil {
		a.EvidenceIDs = []string{}
	}
	saved, err := s.store.CreateVendorAssessment(r.Context(), a)
	if err != nil {
		s.failGRC(w, err)
		return
	}
	s.grcAudit(r, r.Context(), "grc_vendor_assessment", saved.ID, "record vendor assessment", fmt.Sprintf("%s score=%d", v.Name, saved.Score), "ok")
	writeJSON(w, http.StatusCreated, saved)
}

func (s *Server) handleGRCValidateVendorAssessment(w http.ResponseWriter, r *http.Request) {
	a, err := s.store.GetVendorAssessment(r.Context(), r.PathValue("id"))
	if err != nil {
		s.failGRC(w, err)
		return
	}
	if a.Status != "pending_review" {
		s.failGRC(w, db.ErrConflict)
		return
	}
	var body struct {
		Decision string `json:"decision"`
		Notes    string `json:"notes"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	decision := strings.ToLower(strings.TrimSpace(body.Decision))
	switch decision {
	case "validate", "approve", "approved":
		a.Status = "completed"
	case "reject", "rejected":
		a.Status = "rejected"
	default:
		s.failGRC(w, grc.ErrValidation("decision must be validate or reject"))
		return
	}
	if strings.TrimSpace(body.Notes) != "" {
		a.Notes = strings.TrimSpace(body.Notes)
	}
	if err := s.store.UpdateVendorAssessment(r.Context(), a); err != nil {
		s.failGRC(w, err)
		return
	}
	if a.Status == "completed" {
		if v, verr := s.store.GetVendor(r.Context(), a.VendorID); verr == nil {
			v.RiskScore, v.RiskRating = a.Score, a.RiskRating
			if a.NextReviewAt != nil {
				v.NextReviewAt = a.NextReviewAt
			}
			_ = s.store.UpdateVendor(r.Context(), v)
		}
	}
	s.grcAudit(r, r.Context(), "grc_vendor_assessment_review", a.ID, "review vendor assessment", a.Status, "ok")
	writeJSON(w, http.StatusOK, a)
}

func (s *Server) handleGRCVendorOffboard(w http.ResponseWriter, r *http.Request) {
	v, err := s.store.GetVendor(r.Context(), r.PathValue("id"))
	if err != nil {
		s.failGRC(w, err)
		return
	}
	var body struct {
		Record string `json:"offboarding_record"`
	}
	if err := readJSON(r, &body); err != nil || strings.TrimSpace(body.Record) == "" {
		s.failGRC(w, grc.ErrValidation("offboarding_record is required"))
		return
	}
	if v.Status == "offboarded" {
		s.failGRC(w, db.ErrConflict)
		return
	}
	v.Status = "offboarded"
	v.OnboardingStatus = "offboarded"
	v.OffboardingRecord = strings.TrimSpace(body.Record)
	if err := s.store.UpdateVendor(r.Context(), v); err != nil {
		s.failGRC(w, err)
		return
	}
	s.grcAudit(r, r.Context(), "grc_vendor_offboard", v.ID, "offboard vendor", v.OffboardingRecord, "ok")
	writeJSON(w, http.StatusOK, v)
}

// -------- Approvals --------

func (s *Server) handleGRCApprovals(w http.ResponseWriter, r *http.Request) {
	limit, offset, err := parseGRCPage(r)
	if err != nil {
		s.failGRC(w, err)
		return
	}
	projectID := strings.TrimSpace(r.URL.Query().Get("project_id"))
	if err := s.validateGRCProject(r.Context(), projectID); err != nil {
		s.failGRC(w, err)
		return
	}
	status := normalizeStatusFilter(r.URL.Query().Get("status"))
	items, err := s.store.ListGRCApprovals(r.Context(), projectID, status)
	if err != nil {
		s.failGRC(w, err)
		return
	}
	writeJSON(w, http.StatusOK, grcPage(items, limit, offset))
}

func (s *Server) handleGRCApproval(w http.ResponseWriter, r *http.Request) {
	a, err := s.store.GetGRCApproval(r.Context(), r.PathValue("id"))
	if err != nil {
		s.failGRC(w, err)
		return
	}
	writeJSON(w, http.StatusOK, a)
}

func (s *Server) handleGRCCreateApproval(w http.ResponseWriter, r *http.Request) {
	var a grc.GRCApproval
	if err := readJSON(r, &a); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	a.ResourceType = strings.ToLower(strings.TrimSpace(a.ResourceType))
	a.Action = strings.ToLower(strings.TrimSpace(a.Action))
	a.ResourceID = strings.TrimSpace(a.ResourceID)
	a.Rationale = strings.TrimSpace(a.Rationale)
	if !grc.ValidResourceTypes[a.ResourceType] || !grc.ValidApprovalActions[a.Action] {
		s.failGRC(w, grc.ErrValidation("valid resource_type and action are required"))
		return
	}
	if a.ResourceID == "" || a.Rationale == "" {
		s.failGRC(w, grc.ErrValidation("resource_id and rationale are required"))
		return
	}
	if err := s.validateGRCProject(r.Context(), a.ProjectID); err != nil {
		s.failGRC(w, err)
		return
	}
	var resourceProject string
	switch a.Action {
	case grc.ActionRiskAcceptance:
		if a.ResourceType != grc.ResourceRisk {
			s.failGRC(w, grc.ErrValidation("risk_acceptance requires resource_type=risk"))
			return
		}
		rk, err := s.store.GetRisk(r.Context(), a.ResourceID)
		if err != nil {
			s.failGRC(w, err)
			return
		}
		resourceProject = rk.ProjectID
		if a.ProjectID == "" {
			a.ProjectID = rk.ProjectID
		}
	case grc.ActionPolicyPublication:
		if a.ResourceType != grc.ResourcePolicy {
			s.failGRC(w, grc.ErrValidation("policy_publication requires resource_type=policy"))
			return
		}
		p, err := s.store.GetPolicy(r.Context(), a.ResourceID)
		if err != nil {
			s.failGRC(w, err)
			return
		}
		if p.LifecycleState != grc.PolicyApproval {
			s.failGRC(w, grc.ErrValidation("policy must be in approval lifecycle state before requesting publication approval"))
			return
		}
		resourceProject = p.ProjectID
		if a.ProjectID == "" {
			a.ProjectID = p.ProjectID
		}
	case grc.ActionPolicyException:
		if a.ResourceType != grc.ResourcePolicyException {
			s.failGRC(w, grc.ErrValidation("policy_exception requires resource_type=policy_exception"))
			return
		}
		ex, err := s.store.GetPolicyException(r.Context(), a.ResourceID)
		if err != nil {
			s.failGRC(w, err)
			return
		}
		resourceProject = ex.ProjectID
		if a.ProjectID == "" {
			a.ProjectID = ex.ProjectID
		}
	case grc.ActionVendorOnboarding:
		if a.ResourceType != grc.ResourceVendor {
			s.failGRC(w, grc.ErrValidation("vendor_onboarding requires resource_type=vendor"))
			return
		}
		v, err := s.store.GetVendor(r.Context(), a.ResourceID)
		if err != nil {
			s.failGRC(w, err)
			return
		}
		resourceProject = v.ProjectID
		if a.ProjectID == "" {
			a.ProjectID = v.ProjectID
		}
	}
	if err := checkGRCProjectScope(resourceProject, a.ProjectID); err != nil {
		s.failGRC(w, err)
		return
	}
	pending, err := s.store.ListGRCApprovals(r.Context(), a.ProjectID, grc.ApprovalPending)
	if err != nil {
		s.failGRC(w, err)
		return
	}
	for _, p := range pending {
		if p.ResourceType == a.ResourceType && p.ResourceID == a.ResourceID && p.Action == a.Action {
			s.failGRC(w, db.ErrConflict)
			return
		}
	}
	a.ID = ""
	a.OrganizationID = grc.DefaultOrganization
	a.RequestedBy = s.grcActor(r)
	a.Status = grc.ApprovalPending
	a.DecidedBy, a.DecisionNote = "", ""
	a.DecidedAt = nil
	a.CreatedAt, a.UpdatedAt = time.Time{}, time.Time{}
	saved, err := s.store.CreateGRCApproval(r.Context(), a)
	if err != nil {
		s.failGRC(w, err)
		return
	}
	switch a.Action {
	case grc.ActionRiskAcceptance:
		if rk, err := s.store.GetRisk(r.Context(), a.ResourceID); err == nil {
			rk.AcceptanceStatus = "pending"
			rk.AcceptanceApprovalID = saved.ID
			rk.AcceptanceJustification = saved.Rationale
			_ = s.store.UpdateRisk(r.Context(), rk)
		}
	case grc.ActionPolicyPublication:
		if p, err := s.store.GetPolicy(r.Context(), a.ResourceID); err == nil {
			p.ApprovalID = saved.ID
			_ = s.store.UpdatePolicy(r.Context(), p)
		}
	case grc.ActionPolicyException:
		if ex, err := s.store.GetPolicyException(r.Context(), a.ResourceID); err == nil {
			ex.ApprovalID = saved.ID
			_ = s.store.UpdatePolicyException(r.Context(), ex)
		}
	case grc.ActionVendorOnboarding:
		if v, err := s.store.GetVendor(r.Context(), a.ResourceID); err == nil {
			v.ApprovalID = saved.ID
			v.OnboardingStatus = "pending_approval"
			_ = s.store.UpdateVendor(r.Context(), v)
		}
	}
	s.grcAudit(r, r.Context(), "grc_approval_request", saved.ResourceID, "request "+saved.Action, saved.Rationale, "ok")
	writeJSON(w, http.StatusCreated, saved)
}

func (s *Server) handleGRCDecideApproval(w http.ResponseWriter, r *http.Request) {
	a, err := s.store.GetGRCApproval(r.Context(), r.PathValue("id"))
	if err != nil {
		s.failGRC(w, err)
		return
	}
	if a.Status != grc.ApprovalPending {
		s.failGRC(w, db.ErrConflict)
		return
	}
	var body struct {
		Decision string `json:"decision"`
		Note     string `json:"note"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	status, err := grc.ValidateApprovalDecision(body.Decision)
	if err != nil {
		s.failGRC(w, grc.ErrValidation(err.Error()))
		return
	}
	if a.Action == grc.ActionVendorOnboarding {
		if v, verr := s.store.GetVendor(r.Context(), a.ResourceID); verr == nil && v.Status == "offboarded" {
			s.failGRC(w, db.ErrConflict)
			return
		}
	}
	now := time.Now().UTC()
	actor := s.grcActor(r)
	a.Status = status
	a.DecidedBy = actor
	if strings.TrimSpace(body.Note) != "" {
		a.DecisionNote = strings.TrimSpace(body.Note)
	}
	a.DecidedAt = &now
	if err := s.store.UpdateGRCApproval(r.Context(), a); err != nil {
		s.failGRC(w, err)
		return
	}
	approved := status == grc.ApprovalApproved
	switch a.Action {
	case grc.ActionRiskAcceptance:
		rk, rerr := s.store.GetRisk(r.Context(), a.ResourceID)
		if rerr == nil {
			if approved {
				rk.AcceptanceStatus = grc.ApprovalApproved
				rk.AcceptanceApprovedBy = actor
				rk.AcceptanceApprovedAt = &now
				rk.AcceptanceJustification = a.Rationale
				rk.Status = grc.RiskStatusAccepted
			} else {
				rk.AcceptanceStatus = grc.ApprovalRejected
				rk.AcceptanceApprovedBy = actor
				rk.AcceptanceApprovedAt = &now
			}
			rk.History = append(rk.History, grc.RiskHistoryEntry{
				At: now, Actor: actor, Action: "acceptance_" + status,
				Detail: a.Rationale + " | " + a.DecisionNote, Status: rk.Status,
				InherentScore: rk.InherentScore, ResidualScore: rk.ResidualScore,
			})
			_ = s.store.UpdateRisk(r.Context(), rk)
		}
	case grc.ActionPolicyPublication:
		p, perr := s.store.GetPolicy(r.Context(), a.ResourceID)
		if perr == nil {
			if approved {
				p.ApprovedBy = actor
				p.ApprovalID = a.ID
			} else if p.LifecycleState == grc.PolicyApproval {
				p.LifecycleState = grc.PolicyReview
			}
			_ = s.store.UpdatePolicy(r.Context(), p)
		}
	case grc.ActionPolicyException:
		ex, eerr := s.store.GetPolicyException(r.Context(), a.ResourceID)
		if eerr == nil {
			if approved {
				ex.Status = "approved"
			} else {
				ex.Status = "rejected"
			}
			ex.DecidedBy = actor
			ex.DecidedAt = &now
			ex.DecisionNote = a.DecisionNote
			ex.ApprovalID = a.ID
			_ = s.store.UpdatePolicyException(r.Context(), ex)
		}
	case grc.ActionVendorOnboarding:
		v, verr := s.store.GetVendor(r.Context(), a.ResourceID)
		if verr == nil {
			if approved {
				v.Status = "approved"
				v.OnboardingStatus = "approved"
				v.ApprovedBy = actor
				v.ApprovedAt = &now
			} else {
				v.Status = "rejected"
				v.OnboardingStatus = "rejected"
				v.ApprovedBy = actor
				v.ApprovedAt = &now
			}
			v.ApprovalID = a.ID
			_ = s.store.UpdateVendor(r.Context(), v)
		}
	}
	s.grcAudit(r, r.Context(), "grc_approval_decide", a.ResourceID, "decide "+a.Action, status+" by "+actor, "ok")
	writeJSON(w, http.StatusOK, a)
}

// -------- Continuous assessment runs --------

func (s *Server) handleGRCRuns(w http.ResponseWriter, r *http.Request) {
	limit, offset, err := parseGRCPage(r)
	if err != nil {
		s.failGRC(w, err)
		return
	}
	projectID := strings.TrimSpace(r.URL.Query().Get("project_id"))
	if err := s.validateGRCProject(r.Context(), projectID); err != nil {
		s.failGRC(w, err)
		return
	}
	items, err := s.store.ListAssessmentRuns(r.Context(), projectID)
	if err != nil {
		s.failGRC(w, err)
		return
	}
	writeJSON(w, http.StatusOK, grcPage(items, limit, offset))
}

func (s *Server) handleGRCCreateRun(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ProjectID string `json:"project_id"`
		Notes     string `json:"notes"`
	}
	if r.Body != nil {
		_ = readJSON(r, &body)
	}
	if err := s.validateGRCProject(r.Context(), body.ProjectID); err != nil {
		s.failGRC(w, err)
		return
	}
	run, _, err := s.evaluateGRC(r.Context(), body.ProjectID, "manual", s.grcActor(r), strings.TrimSpace(body.Notes), true)
	if err != nil {
		s.failGRC(w, err)
		return
	}
	s.grcAudit(r, r.Context(), "grc_run", run.ID, "run continuous compliance assessment", fmt.Sprintf("gaps=%d", run.Summary.GapCount), "ok")
	writeJSON(w, http.StatusCreated, run)
}
