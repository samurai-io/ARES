package server

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/samurai-io/ares/agent"
	"github.com/samurai-io/ares/db"
	"github.com/samurai-io/ares/llmpool"
)

func (s *Server) llmStatusLabel() (bool, string) {
	if s.pool == nil || !s.pool.HasReadyProfile() {
		return false, "Offline (built-in safe assistant)"
	}
	for _, h := range s.pool.Health() {
		if h.Ready {
			return true, fmt.Sprintf("Ready (%s · %s)", h.Profile.Name, h.Profile.Model)
		}
	}
	return true, "Ready"
}

func (s *Server) handleListProjects(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListProjects(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if list == nil {
		list = []db.Project{}
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleGetProject(w http.ResponseWriter, r *http.Request) {
	p, err := s.store.GetProject(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusNotFound, "project not found")
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleCreateProject(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name               string   `json:"name"`
		Kind               string   `json:"kind"`
		Target             string   `json:"target"`
		ExcludedPaths      []string `json:"excluded_paths"`
		OwnerName          string   `json:"owner_name"`
		PermissionNote     string   `json:"permission_note"`
		PermissionAttested bool     `json:"permission_attested"`
		PermissionDays     int      `json:"permission_days"`
		VerificationMethod string   `json:"verification_method"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	name := strings.TrimSpace(body.Name)
	kind := strings.ToLower(strings.TrimSpace(body.Kind))
	if kind == "" {
		kind = "website"
	}
	target, err := agent.NormalizeProjectTarget(kind, body.Target)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if name == "" {
		name = target
	}
	method := strings.ToLower(strings.TrimSpace(body.VerificationMethod))
	if method == "" {
		if kind == "local_repo" {
			method = "local_repo"
		} else {
			method = "dns_txt"
		}
	}
	if kind == "local_repo" && method != "local_repo" {
		writeErr(w, http.StatusBadRequest, "local repo projects must use local_repo verification")
		return
	}
	if kind == "website" && method != "dns_txt" && method != "file_upload" {
		writeErr(w, http.StatusBadRequest, "website projects must use dns_txt or file_upload verification")
		return
	}
	excl := make([]string, 0, len(body.ExcludedPaths))
	for _, x := range body.ExcludedPaths {
		if t := strings.TrimSpace(x); t != "" {
			excl = append(excl, t)
		}
	}
	p := db.Project{
		Name:               name,
		Kind:               kind,
		Target:             target,
		ExcludedPaths:      excl,
		OwnerName:          strings.TrimSpace(body.OwnerName),
		PermissionNote:     strings.TrimSpace(body.PermissionNote),
		VerificationMethod: method,
		VerificationToken:  agent.GenerateVerificationToken(),
		VerificationStatus: "pending",
	}
	if body.PermissionAttested && p.OwnerName != "" {
		now := time.Now().UTC()
		p.PermissionRecordedBy = currentUser(r).Username
		p.PermissionRecordedAt = &now
		if body.PermissionDays > 0 {
			exp := now.Add(time.Duration(body.PermissionDays) * 24 * time.Hour)
			p.PermissionExpiresAt = &exp
		}
	}
	saved, err := s.store.CreateProject(r.Context(), p)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_, _ = s.store.AddAudit(r.Context(), db.AuditEntry{
		Actor: currentUser(r).Username, Tool: "project_create", Target: saved.Target,
		Command: "create_project " + saved.Kind + ":" + saved.VerificationMethod,
		Result:  "project created (pending verification)", Status: "ok",
	})
	writeJSON(w, http.StatusCreated, saved)
}

func (s *Server) handleVerifyProject(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p, err := s.store.GetProject(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "project not found")
		return
	}
	var body struct {
		VerificationMethod string `json:"verification_method"`
	}
	_ = readJSON(r, &body)
	if m := strings.ToLower(strings.TrimSpace(body.VerificationMethod)); m != "" {
		if (p.Kind == "website" && (m == "dns_txt" || m == "file_upload")) || (p.Kind == "local_repo" && m == "local_repo") {
			p.VerificationMethod = m
		}
	}
	verr := agent.VerifyProjectOwnership(r.Context(), s.gov, s.policy.WorkspaceRoot, p, s.verifier)
	if verr != nil {
		p.VerificationStatus = "failed"
		p.VerificationError = verr.Error()
		p.VerifiedAt = nil
		_ = s.store.UpdateProject(r.Context(), p)
		_, _ = s.store.AddAudit(r.Context(), db.AuditEntry{
			Actor: currentUser(r).Username, Tool: "project_verify", Target: p.Target,
			Command: "verify " + p.VerificationMethod, Status: "denied", Error: verr.Error(),
		})
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"project": p, "error": verr.Error()})
		return
	}
	now := time.Now().UTC()
	p.VerificationStatus = "verified"
	p.VerificationError = ""
	p.VerifiedAt = &now
	if err := s.store.UpdateProject(r.Context(), p); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_, _ = s.store.AddAudit(r.Context(), db.AuditEntry{
		Actor: currentUser(r).Username, Tool: "project_verify", Target: p.Target,
		Command: "verify " + p.VerificationMethod, Result: "ownership verified", Status: "ok",
	})
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleRecordProjectPermission(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p, err := s.store.GetProject(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "project not found")
		return
	}
	var body struct {
		OwnerName          string `json:"owner_name"`
		PermissionNote     string `json:"permission_note"`
		PermissionAttested bool   `json:"permission_attested"`
		PermissionDays     int    `json:"permission_days"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if !body.PermissionAttested || strings.TrimSpace(body.OwnerName) == "" {
		writeErr(w, http.StatusBadRequest, "owner_name and explicit permission confirmation are required")
		return
	}
	now := time.Now().UTC()
	p.OwnerName = strings.TrimSpace(body.OwnerName)
	p.PermissionNote = strings.TrimSpace(body.PermissionNote)
	p.PermissionRecordedBy = currentUser(r).Username
	p.PermissionRecordedAt = &now
	if body.PermissionDays > 0 {
		exp := now.Add(time.Duration(body.PermissionDays) * 24 * time.Hour)
		p.PermissionExpiresAt = &exp
	} else {
		p.PermissionExpiresAt = nil
	}
	if err := s.store.UpdateProject(r.Context(), p); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_, _ = s.store.AddAudit(r.Context(), db.AuditEntry{
		Actor: currentUser(r).Username, Tool: "project_permission", Target: p.Target,
		Command: "record_permission", Arguments: p.OwnerName + " | " + p.PermissionNote,
		Result: "permission recorded", Status: "ok",
	})
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleRevokeProject(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p, err := s.store.GetProject(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "project not found")
		return
	}
	p.VerificationStatus = "revoked"
	p.VerifiedAt = nil
	p.PermissionRecordedAt = nil
	p.PermissionRecordedBy = ""
	if err := s.store.UpdateProject(r.Context(), p); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_, _ = s.store.AddAudit(r.Context(), db.AuditEntry{
		Actor: currentUser(r).Username, Tool: "project_revoke", Target: p.Target,
		Command: "revoke_verification", Result: "verification and permission revoked", Status: "ok",
	})
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleDeleteProject(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p, err := s.store.GetProject(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "project not found")
		return
	}
	if err := s.store.DeleteProject(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_, _ = s.store.AddAudit(r.Context(), db.AuditEntry{
		Actor: currentUser(r).Username, Tool: "project_delete", Target: p.Target,
		Command: "delete_project", Result: "deleted", Status: "ok",
	})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) ensureAssistantConversation(r *http.Request) (db.Conversation, error) {
	convs, err := s.store.ListConversations(r.Context())
	if err == nil {
		for _, c := range convs {
			if c.Mode == "assistant" {
				return c, nil
			}
		}
	}
	return s.store.CreateConversation(r.Context(), db.Conversation{
		Title:    "ARES Assistant",
		Mode:     "assistant",
		AgentIDs: []string{"personal_assistant"},
	})
}

func (s *Server) handleGetAssistantConversation(w http.ResponseWriter, r *http.Request) {
	conv, err := s.ensureAssistantConversation(r)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	msgs, err := s.store.ListMessages(r.Context(), conv.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if msgs == nil {
		msgs = []db.Message{}
	}
	props, err := s.store.ListProposals(r.Context(), conv.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if props == nil {
		props = []db.AssistantProposal{}
	}
	ready, label := s.llmStatusLabel()
	writeJSON(w, http.StatusOK, map[string]any{
		"conversation":       conv,
		"messages":           msgs,
		"proposals":          props,
		"llm_ready":          ready,
		"llm_provider_label": label,
		"beginner_mode":      agent.BeginnerModeEnabled(r.Context(), s.store),
	})
}

func (s *Server) handleSendAssistantMessage(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ConversationID string `json:"conversation_id"`
		ProjectID      string `json:"project_id"`
		FindingID      string `json:"finding_id"`
		Content        string `json:"content"`
	}
	if err := readJSON(r, &body); err != nil || strings.TrimSpace(body.Content) == "" {
		writeErr(w, http.StatusBadRequest, "message content is required")
		return
	}
	convID := strings.TrimSpace(body.ConversationID)
	if convID == "" {
		conv, err := s.ensureAssistantConversation(r)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		convID = conv.ID
	}
	msgs, props, err := s.engine.SendAssistantMessage(r.Context(), convID, body.ProjectID, body.FindingID, body.Content)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	if props == nil {
		props = []db.AssistantProposal{}
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"conversation_id": convID,
		"messages":        msgs,
		"proposals":       props,
	})
}

func (s *Server) handleListProposals(w http.ResponseWriter, r *http.Request) {
	props, err := s.store.ListProposals(r.Context(), r.URL.Query().Get("conversation_id"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if props == nil {
		props = []db.AssistantProposal{}
	}
	writeJSON(w, http.StatusOK, props)
}

func (s *Server) handleApproveProposal(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ap, err := s.store.GetProposal(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "proposal not found")
		return
	}
	if ap.Status != "pending" {
		writeErr(w, http.StatusConflict, "proposal is already "+ap.Status)
		return
	}
	taskReq := db.Task{
		ProjectID:   ap.ProjectID,
		Title:       ap.Title,
		Goal:        ap.Goal,
		Scope:       ap.Scope,
		Workflow:    ap.ActionKind,
		Concurrency: 2,
	}
	t, terr := s.engine.StartTask(r.Context(), taskReq)
	if terr != nil {
		_, _ = s.store.AddAudit(r.Context(), db.AuditEntry{
			Actor: currentUser(r).Username, Tool: "proposal_approve", Target: strings.Join(ap.Scope, ","),
			Command: ap.ActionKind, Status: "denied", Error: terr.Error(),
		})
		writeErr(w, http.StatusForbidden, terr.Error())
		return
	}
	now := time.Now().UTC()
	ap.Status = "executed"
	ap.DecidedBy = currentUser(r).Username
	ap.DecidedAt = &now
	ap.TaskID = t.ID
	_ = s.store.UpdateProposal(r.Context(), ap)
	_, _ = s.store.AddAudit(r.Context(), db.AuditEntry{
		Actor: currentUser(r).Username, TaskID: t.ID, Tool: "proposal_approve",
		Target: strings.Join(ap.Scope, ","), Command: ap.ActionKind,
		Result: "approved and started safe check", Status: "ok",
	})
	writeJSON(w, http.StatusCreated, map[string]any{"proposal": ap, "task": t})
}

func (s *Server) handleCancelProposal(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ap, err := s.store.GetProposal(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "proposal not found")
		return
	}
	if ap.Status != "pending" {
		writeErr(w, http.StatusConflict, "proposal is already "+ap.Status)
		return
	}
	now := time.Now().UTC()
	ap.Status = "cancelled"
	ap.DecidedBy = currentUser(r).Username
	ap.DecidedAt = &now
	if err := s.store.UpdateProposal(r.Context(), ap); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_, _ = s.store.AddAudit(r.Context(), db.AuditEntry{
		Actor: currentUser(r).Username, Tool: "proposal_cancel", Target: strings.Join(ap.Scope, ","),
		Command: ap.ActionKind, Result: "cancelled by user", Status: "ok",
	})
	writeJSON(w, http.StatusOK, ap)
}

func (s *Server) handleStopActive(w http.ResponseWriter, r *http.Request) {
	stopped := s.engine.EmergencyKill(r.Context())
	capsStopped := 0
	if s.netcapMgr != nil {
		capsStopped = s.netcapMgr.StopAll()
	}
	_, _ = s.store.AddAudit(r.Context(), db.AuditEntry{
		Actor: currentUser(r).Username, Tool: "stop_all", Command: "stop active checks and captures",
		Result: fmt.Sprintf("stopped %d active check(s), %d capture(s)", stopped, capsStopped), Status: "ok",
	})
	writeJSON(w, http.StatusOK, map[string]int{"stopped": stopped, "captures_stopped": capsStopped})
}

func (s *Server) handleTestLLMProfile(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ProfileID string `json:"profile_id"`
		Provider  string `json:"provider"`
		BaseURL   string `json:"base_url"`
		Model     string `json:"model"`
		APIKey    string `json:"api_key"`
		AWSRegion string `json:"aws_region"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	var prof llmpool.Profile
	if pid := strings.TrimSpace(body.ProfileID); pid != "" {
		list, err := s.store.ListLLMProfiles(r.Context(), true)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		found := false
		for _, item := range list {
			if item.ID == pid {
				prof = item
				found = true
				break
			}
		}
		if !found {
			writeErr(w, http.StatusNotFound, "LLM profile not found")
			return
		}
	} else {
		prof = llmpool.Profile{
			Name:      "Connection test",
			Provider:  strings.ToLower(strings.TrimSpace(body.Provider)),
			BaseURL:   strings.TrimSpace(body.BaseURL),
			Model:     strings.TrimSpace(body.Model),
			APIKey:    body.APIKey,
			AWSRegion: strings.TrimSpace(body.AWSRegion),
		}
		if prof.Provider == "" {
			prof.Provider = llmpool.ProviderOllama
		}
		if prof.BaseURL == "" {
			writeErr(w, http.StatusBadRequest, "base_url is required")
			return
		}
	}
	start := time.Now()
	_, err := s.pool.TestProfile(r.Context(), prof)
	dur := time.Since(start).Milliseconds()
	if err != nil {
		_, _ = s.store.AddAudit(r.Context(), db.AuditEntry{
			Actor: currentUser(r).Username, Tool: "llm_test", Target: prof.Provider + ":" + prof.Model,
			Command: "test_connection", Status: "error", Error: err.Error(), DurationMs: dur,
		})
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"ok":          false,
			"provider":    prof.Provider,
			"model":       prof.Model,
			"duration_ms": dur,
			"error":       err.Error(),
		})
		return
	}
	_, _ = s.store.AddAudit(r.Context(), db.AuditEntry{
		Actor: currentUser(r).Username, Tool: "llm_test", Target: prof.Provider + ":" + prof.Model,
		Command: "test_connection", Result: "connection ok", Status: "ok", DurationMs: dur,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"provider":    prof.Provider,
		"model":       prof.Model,
		"duration_ms": dur,
	})
}
