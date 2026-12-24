package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/samurai-io/ares/db"
	"github.com/samurai-io/ares/netcap"
	"github.com/samurai-io/ares/siem"
)

func (s *Server) seedDefaultDetectionRules(ctx context.Context) error {
	existing, err := s.store.ListDetectionRules(ctx)
	if err != nil {
		return err
	}
	if len(existing) > 0 {
		return nil
	}
	for _, r := range siem.DefaultRules() {
		if _, err := s.store.UpsertDetectionRule(ctx, r); err != nil {
			return err
		}
	}
	return nil
}

// ingestSIEMEvents stores normalized events and runs deterministic Sigma-like rules (never AI).
func (s *Server) ingestSIEMEvents(ctx context.Context, events []siem.Event, actor string) ([]siem.Event, []siem.Alert, error) {
	if len(events) == 0 {
		return nil, nil, nil
	}
	saved, err := s.store.AddSIEMEvents(ctx, events)
	if err != nil {
		return nil, nil, err
	}
	rules, err := s.store.ListDetectionRules(ctx)
	if err != nil {
		return saved, nil, err
	}
	recent, _ := s.store.ListSIEMEvents(ctx, 1000)
	existingAlerts, _ := s.store.ListSOCAlerts(ctx, 200)
	var newAlerts []siem.Alert

	for _, ev := range saved {
		for _, r := range rules {
			if !r.Enabled {
				continue
			}
			matched, ids, merr := siem.EvaluateCorrelation(r, ev, recent)
			if merr != nil || !matched {
				continue
			}
			// Deduplicate alerts for the same rule + source IP while still open/new within 2 minutes.
			dup := false
			for _, ex := range existingAlerts {
				if ex.RuleID == r.ID && ex.SrcIP == ev.SrcIP && (ex.Status == "new" || ex.Status == "investigating") && time.Since(ex.CreatedAt) < 2*time.Minute {
					dup = true
					break
				}
			}
			if dup {
				continue
			}
			title := r.Name
			if ev.SrcIP != "" {
				title = fmt.Sprintf("%s (%s)", r.Name, ev.SrcIP)
			}
			alert := siem.Alert{
				ID:             uuid.NewString(),
				RuleID:         r.ID,
				RuleName:       r.Name,
				Severity:       r.Severity,
				Status:         "new",
				MitreTactic:    r.MitreTactic,
				MitreTechnique: r.MitreTechnique,
				Title:          title,
				Summary:        ev.Message,
				SrcIP:          ev.SrcIP,
				DstIP:          ev.DstIP,
				Host:           ev.Host,
				Username:       ev.Username,
				EventCount:     len(ids),
				EventIDs:       ids,
			}
			created, aerr := s.store.CreateSOCAlert(ctx, alert)
			if aerr == nil {
				newAlerts = append(newAlerts, created)
				existingAlerts = append([]siem.Alert{created}, existingAlerts...)
				evNotice := db.ActivityEvent{
					ID:        "alert-" + created.ID,
					AgentID:   "soc",
					Kind:      "soc_alert",
					Message:   fmt.Sprintf("[%s] %s", strings.ToUpper(created.Severity), created.Title),
					Metadata:  map[string]any{"alert_id": created.ID, "severity": created.Severity, "mitre": created.MitreTechnique},
					CreatedAt: time.Now().UTC(),
				}
				_, _ = s.store.AppendActivity(ctx, evNotice)
				s.hub.Broadcast(evNotice)
			}
		}
	}
	if len(newAlerts) > 0 {
		_, _ = s.store.AddAudit(ctx, db.AuditEntry{
			Actor: actor, Tool: "siem_correlate", Command: fmt.Sprintf("ingested %d event(s)", len(saved)),
			Result: fmt.Sprintf("emitted %d SOC alert(s)", len(newAlerts)), Status: "ok",
		})
		if url := strings.TrimSpace(os.Getenv("ARES_SOC_WEBHOOK_URL")); url != "" {
			for _, al := range newAlerts {
				if al.Severity == "high" || al.Severity == "critical" {
					go s.dispatchSOCWebhook(url, al)
				}
			}
		}
	}
	return saved, newAlerts, nil
}

func (s *Server) dispatchSOCWebhook(targetURL string, payload any) error {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	body, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, strings.NewReader(string(body)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if sec := os.Getenv("ARES_SOC_WEBHOOK_SECRET"); sec != "" {
		mac := hmac.New(sha256.New, []byte(sec))
		mac.Write(body)
		req.Header.Set("X-ARES-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	client := s.gov.NewClient(false)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func (s *Server) handleTestSOCWebhook(w http.ResponseWriter, r *http.Request) {
	var body struct {
		URL string `json:"url"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	target := strings.TrimSpace(body.URL)
	if target == "" {
		target = strings.TrimSpace(os.Getenv("ARES_SOC_WEBHOOK_URL"))
	}
	if target == "" {
		writeErr(w, http.StatusBadRequest, "webhook URL is required")
		return
	}
	err := s.dispatchSOCWebhook(target, map[string]any{
		"event": "ares.soc.webhook_test", "sent_by": currentUser(r).Username, "timestamp": time.Now().UTC(),
	})
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

/* ─────────────────────────── SOC HANDLERS ─────────────────────────── */

func (s *Server) handleSOCSummary(w http.ResponseWriter, r *http.Request) {
	events, _ := s.store.ListSIEMEvents(r.Context(), 2000)
	alerts, _ := s.store.ListSOCAlerts(r.Context(), 1000)
	incidents, _ := s.store.ListSOCIncidents(r.Context())
	rules, _ := s.store.ListDetectionRules(r.Context())
	sum := siem.Summary{
		TotalEvents:      len(events),
		EventsBySeverity: map[string]int{},
		AlertsByStatus:   map[string]int{},
		MitreCounts:      map[string]int{},
	}
	for _, ev := range events {
		sum.EventsBySeverity[ev.Severity]++
	}
	for _, a := range alerts {
		sum.AlertsByStatus[a.Status]++
		if a.Status == "new" || a.Status == "investigating" {
			sum.OpenAlerts++
			if a.Severity == "critical" || a.Severity == "high" {
				sum.CriticalAlerts++
			}
		}
		if a.MitreTechnique != "" {
			sum.MitreCounts[a.MitreTechnique]++
		}
	}
	for _, inc := range incidents {
		if inc.Status != "closed" {
			sum.ActiveIncidents++
		}
	}
	for _, rule := range rules {
		if rule.Enabled {
			sum.EnabledRules++
		}
	}
	writeJSON(w, http.StatusOK, sum)
}

func (s *Server) handleListSOCAlerts(w http.ResponseWriter, r *http.Request) {
	limit := 200
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 {
		limit = v
	}
	alerts, err := s.store.ListSOCAlerts(r.Context(), limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	stFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("status")))
	sevFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("severity")))
	out := make([]siem.Alert, 0, len(alerts))
	for _, a := range alerts {
		if stFilter != "" && strings.ToLower(a.Status) != stFilter {
			continue
		}
		if sevFilter != "" && strings.ToLower(a.Severity) != sevFilter {
			continue
		}
		out = append(out, a)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleUpdateSOCAlert(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	a, err := s.store.GetSOCAlert(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "alert not found")
		return
	}
	var body struct {
		Status   string `json:"status"`
		Assignee string `json:"assignee"`
		Notes    string `json:"notes"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if st := strings.ToLower(strings.TrimSpace(body.Status)); st != "" {
		switch st {
		case "new", "investigating", "contained", "resolved", "false_positive":
			a.Status = st
		default:
			writeErr(w, http.StatusBadRequest, "invalid alert status")
			return
		}
	}
	if body.Assignee != "" {
		a.Assignee = strings.TrimSpace(body.Assignee)
	}
	if body.Notes != "" {
		a.Notes = siem.Redact(body.Notes)
	}
	if err := s.store.UpdateSOCAlert(r.Context(), a); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_, _ = s.store.AddAudit(r.Context(), db.AuditEntry{
		Actor: currentUser(r).Username, Tool: "soc_alert_update", Target: a.ID, Command: "status=" + a.Status, Status: "ok",
	})
	writeJSON(w, http.StatusOK, a)
}

func (s *Server) handleEscalateSOCAlert(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	a, err := s.store.GetSOCAlert(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "alert not found")
		return
	}
	actor := currentUser(r).Username
	var assets []string
	if a.Host != "" {
		assets = append(assets, a.Host)
	}
	if a.DstIP != "" {
		assets = append(assets, a.DstIP)
	}
	var tactics []string
	if a.MitreTactic != "" {
		tactics = append(tactics, a.MitreTactic)
	}
	inc, err := s.store.CreateSOCIncident(r.Context(), siem.Incident{
		Title:               "Incident: " + a.Title,
		Severity:            a.Severity,
		Status:              "investigating",
		Owner:               actor,
		Summary:             a.Summary,
		MitreTactics:        tactics,
		AlertIDs:            []string{a.ID},
		AffectedAssets:      assets,
		Timeline:            []siem.TimelineEntry{{At: time.Now().UTC(), Actor: actor, Note: "Escalated from alert " + a.ID}},
		ContainmentProposal: "Review alert evidence and propose containment via Approvals queue before blocking hosts or revoking sessions.",
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	a.IncidentID = inc.ID
	a.Status = "investigating"
	a.Assignee = actor
	_ = s.store.UpdateSOCAlert(r.Context(), a)
	_, _ = s.store.AddAudit(r.Context(), db.AuditEntry{
		Actor: actor, Tool: "soc_escalate", Target: a.ID, Command: "incident=" + inc.ID, Status: "ok",
	})
	writeJSON(w, http.StatusCreated, inc)
}

// handleProposeContainment NEVER executes containment directly — it queues a human approval request!
func (s *Server) handleProposeContainment(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	a, err := s.store.GetSOCAlert(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "alert not found")
		return
	}
	var body struct {
		Action string `json:"action"`
		Reason string `json:"reason"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	action := strings.TrimSpace(body.Action)
	if action == "" {
		action = fmt.Sprintf("block_source_ip:%s", a.SrcIP)
		if a.SrcIP == "" {
			action = "contain_alert:" + a.ID
		}
	}
	reason := strings.TrimSpace(body.Reason)
	if reason == "" {
		reason = fmt.Sprintf("Proposed containment for SOC alert %q (%s / %s). Requires human approval before execution.", a.Title, a.Severity, a.MitreTechnique)
	}
	ap, err := s.store.CreateApproval(r.Context(), db.Approval{
		AgentID: "soc",
		Action:  action,
		Payload: siem.Redact(fmt.Sprintf("alert_id=%s src_ip=%s dst_ip=%s host=%s", a.ID, a.SrcIP, a.DstIP, a.Host)),
		Reason:  siem.Redact(reason),
		Status:  "pending",
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	a.ApprovalID = ap.ID
	_ = s.store.UpdateSOCAlert(r.Context(), a)
	_, _ = s.store.AddAudit(r.Context(), db.AuditEntry{
		Actor: currentUser(r).Username, Tool: "soc_propose_containment", Target: a.ID, Command: action, Status: "pending_approval",
	})
	writeJSON(w, http.StatusCreated, ap)
}

func (s *Server) handleListSOCIncidents(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListSOCIncidents(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if list == nil {
		list = []siem.Incident{}
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleCreateSOCIncident(w http.ResponseWriter, r *http.Request) {
	var body siem.Incident
	if err := readJSON(r, &body); err != nil || strings.TrimSpace(body.Title) == "" {
		writeErr(w, http.StatusBadRequest, "incident title is required")
		return
	}
	actor := currentUser(r).Username
	body.Owner = actor
	body.Title = siem.Redact(body.Title)
	body.Summary = siem.Redact(body.Summary)
	body.Timeline = append(body.Timeline, siem.TimelineEntry{At: time.Now().UTC(), Actor: actor, Note: "Incident created"})
	inc, err := s.store.CreateSOCIncident(r.Context(), body)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, inc)
}

func (s *Server) handleUpdateSOCIncident(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	inc, err := s.store.GetSOCIncident(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "incident not found")
		return
	}
	var body struct {
		Status string `json:"status"`
		Note   string `json:"note"`
		Owner  string `json:"owner"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if st := strings.ToLower(strings.TrimSpace(body.Status)); st != "" {
		switch st {
		case "open", "investigating", "contained", "closed":
			inc.Status = st
		default:
			writeErr(w, http.StatusBadRequest, "invalid incident status")
			return
		}
	}
	if body.Owner != "" {
		inc.Owner = strings.TrimSpace(body.Owner)
	}
	actor := currentUser(r).Username
	if strings.TrimSpace(body.Note) != "" {
		inc.Timeline = append(inc.Timeline, siem.TimelineEntry{At: time.Now().UTC(), Actor: actor, Note: siem.Redact(body.Note)})
	}
	if err := s.store.UpdateSOCIncident(r.Context(), inc); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, inc)
}

/* ─────────────────────────── SIEM HANDLERS ─────────────────────────── */

func (s *Server) handleListSIEMEvents(w http.ResponseWriter, r *http.Request) {
	limit := 200
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 {
		limit = v
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	cat := strings.TrimSpace(r.URL.Query().Get("category"))
	sev := strings.TrimSpace(r.URL.Query().Get("severity"))
	src := strings.TrimSpace(r.URL.Query().Get("source"))
	events, err := s.store.QuerySIEMEvents(r.Context(), q, cat, sev, src, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if events == nil {
		events = []siem.Event{}
	}
	writeJSON(w, http.StatusOK, events)
}

func (s *Server) handleIngestSIEM(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, siem.MaxIngestBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeErr(w, http.StatusRequestEntityTooLarge, "ingest payload exceeds 2 MiB limit")
		return
	}
	format := r.URL.Query().Get("format")
	source := r.URL.Query().Get("source")
	payload := raw
	if strings.Contains(r.Header.Get("Content-Type"), "application/json") && format == "" {
		var envelope struct {
			Format  string `json:"format"`
			Source  string `json:"source"`
			Payload string `json:"payload"`
		}
		if json.Unmarshal(raw, &envelope) == nil && envelope.Payload != "" {
			format = envelope.Format
			source = envelope.Source
			payload = []byte(envelope.Payload)
		}
	}
	events, err := siem.ParseIngest(format, source, payload)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	saved, alerts, err := s.ingestSIEMEvents(r.Context(), events, currentUser(r).Username)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"ingested":       len(saved),
		"alerts_emitted": len(alerts),
		"alerts":         alerts,
	})
}

func (s *Server) handleSyncAuditToSIEM(w http.ResponseWriter, r *http.Request) {
	audits, err := s.store.ListAudit(r.Context(), 200)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	existing, _ := s.store.ListSIEMEvents(r.Context(), 2000)
	seen := map[string]bool{}
	for _, ev := range existing {
		seen[ev.ID] = true
	}
	var toAdd []siem.Event
	for _, a := range audits {
		id := "audit-" + a.ID
		if seen[id] {
			continue
		}
		outcome := "success"
		sev := "info"
		if a.Status == "denied" || a.Status == "error" {
			outcome = "blocked"
			sev = "medium"
		} else if a.Status == "pending_approval" {
			outcome = "unknown"
			sev = "low"
		}
		toAdd = append(toAdd, siem.Event{
			ID:        id,
			Timestamp: a.CreatedAt,
			Source:    "ares_audit",
			Category:  "ares",
			Action:    a.Tool,
			Outcome:   outcome,
			Severity:  sev,
			Username:  a.Actor,
			Message:   siem.Redact(fmt.Sprintf("%s %s (%s) -> %s", a.Tool, a.Command, a.Target, a.Status)),
			Raw:       siem.Redact(a.Error),
		})
	}
	saved, alerts, err := s.ingestSIEMEvents(r.Context(), toAdd, currentUser(r).Username)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"synced": len(saved), "alerts_emitted": len(alerts)})
}

func (s *Server) handleListDetectionRules(w http.ResponseWriter, r *http.Request) {
	rules, err := s.store.ListDetectionRules(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rules == nil {
		rules = []siem.DetectionRule{}
	}
	writeJSON(w, http.StatusOK, rules)
}

func (s *Server) handleUpsertDetectionRule(w http.ResponseWriter, r *http.Request) {
	var body siem.DetectionRule
	if err := readJSON(r, &body); err != nil || strings.TrimSpace(body.Name) == "" {
		writeErr(w, http.StatusBadRequest, "rule name is required")
		return
	}
	if strings.EqualFold(body.MatchOp, "regex") && body.MatchValue != "" {
		if _, err := regexp.Compile(body.MatchValue); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid regex pattern: "+err.Error())
			return
		}
	}
	saved, err := s.store.UpsertDetectionRule(r.Context(), body)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_, _ = s.store.AddAudit(r.Context(), db.AuditEntry{
		Actor: currentUser(r).Username, Tool: "siem_rule_save", Target: saved.ID, Command: saved.Name, Status: "ok",
	})
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) handleDeleteDetectionRule(w http.ResponseWriter, r *http.Request) {
	if err := s.store.DeleteDetectionRule(r.Context(), r.PathValue("id")); err != nil {
		writeErr(w, http.StatusNotFound, "rule not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleTestDetectionRule(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Rule  siem.DetectionRule `json:"rule"`
		Lines []string           `json:"lines"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	res := siem.TestRule(body.Rule, body.Lines)
	if res.Error != "" {
		writeErr(w, http.StatusBadRequest, res.Error)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleImportSigmaRule(w http.ResponseWriter, r *http.Request) {
	var body struct {
		YAML string `json:"yaml"`
	}
	if err := readJSON(r, &body); err != nil || strings.TrimSpace(body.YAML) == "" {
		writeErr(w, http.StatusBadRequest, "sigma YAML content is required")
		return
	}
	rule, err := siem.ParseSigmaYAML(body.YAML)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	saved, err := s.store.UpsertDetectionRule(r.Context(), rule)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_, _ = s.store.AddAudit(r.Context(), db.AuditEntry{
		Actor: currentUser(r).Username, Tool: "sigma_import", Target: saved.ID, Command: saved.Name, Status: "ok",
	})
	writeJSON(w, http.StatusCreated, saved)
}

/* ─────────────────────────── PACKET ANALYZER HANDLERS ─────────────────────────── */

func (s *Server) handlePacketsStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.netcapMgr.LiveStatus())
}

func (s *Server) handleListInterfaces(w http.ResponseWriter, _ *http.Request) {
	list, err := s.netcapMgr.ListInterfaces()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleListPacketCaptures(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListPacketCaptures(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if list == nil {
		list = []netcap.Capture{}
	}
	for i := range list {
		if liveCap, _, ok := s.netcapMgr.GetLiveCapture(list[i].ID); ok {
			list[i] = liveCap
		}
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) saveParsedCapture(ctx context.Context, name, source, actor string, data []byte, feedSIEM bool) (netcap.Capture, int, error) {
	id := uuid.NewString()
	pkts, err := netcap.ParseCapture(id, data)
	if err != nil {
		return netcap.Capture{}, 0, err
	}
	protos := map[string]int{}
	var totalBytes int64
	for _, p := range pkts {
		protos[p.Protocol]++
		totalBytes += int64(p.Length)
	}
	now := time.Now().UTC()
	capRec := netcap.Capture{
		ID:          id,
		Name:        name,
		Source:      source,
		Status:      "completed",
		PacketCount: len(pkts),
		ByteCount:   totalBytes,
		Protocols:   protos,
		CreatedBy:   actor,
		CreatedAt:   now,
		StoppedAt:   &now,
	}
	saved, err := s.store.SavePacketCapture(ctx, capRec, pkts)
	if err != nil {
		return netcap.Capture{}, 0, err
	}
	alertsCount := 0
	if feedSIEM && len(pkts) > 0 {
		evs := siem.EventsFromPackets(saved.ID, pkts)
		_, alerts, _ := s.ingestSIEMEvents(ctx, evs, actor)
		alertsCount = len(alerts)
	}
	return saved, alertsCount, nil
}

func (s *Server) handleCreateSampleCapture(w http.ResponseWriter, r *http.Request) {
	raw := netcap.GenerateSamplePCAP()
	capRec, alerts, err := s.saveParsedCapture(r.Context(), "Lab Sample PCAP", "sample", currentUser(r).Username, raw, true)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"capture": capRec, "alerts_emitted": alerts})
}

func (s *Server) handleUploadCapture(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, netcap.MaxUploadBytes+1024*1024)
	ct := r.Header.Get("Content-Type")
	var name string
	var data []byte
	feedSIEM := r.URL.Query().Get("feed_siem") != "false"
	if strings.Contains(ct, "application/json") {
		var body struct {
			Name     string `json:"name"`
			DataB64  string `json:"data_b64"`
			FeedSIEM *bool  `json:"feed_siem"`
		}
		if err := readJSON(r, &body); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid JSON upload")
			return
		}
		raw, err := base64.StdEncoding.DecodeString(body.DataB64)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid base64 capture data")
			return
		}
		name = strings.TrimSpace(body.Name)
		data = raw
		if body.FeedSIEM != nil {
			feedSIEM = *body.FeedSIEM
		}
	} else {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			writeErr(w, http.StatusRequestEntityTooLarge, "capture exceeds 16 MiB limit")
			return
		}
		name = strings.TrimSpace(r.URL.Query().Get("name"))
		data = raw
	}
	if name == "" {
		name = "Uploaded PCAP"
	}
	capRec, alerts, err := s.saveParsedCapture(r.Context(), name, "upload", currentUser(r).Username, data, feedSIEM)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	_, _ = s.store.AddAudit(r.Context(), db.AuditEntry{
		Actor: currentUser(r).Username, Tool: "pcap_upload", Target: capRec.Name,
		Result: fmt.Sprintf("parsed %d packet(s), %d alert(s)", capRec.PacketCount, alerts), Status: "ok",
	})
	writeJSON(w, http.StatusCreated, map[string]any{"capture": capRec, "alerts_emitted": alerts})
}

func (s *Server) handleStartLiveCapture(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Interface         string `json:"interface"`
		Filter            string `json:"filter"`
		DurationSec       int    `json:"duration_sec"`
		MaxPackets        int    `json:"max_packets"`
		ConfirmAuthorized bool   `json:"confirm_authorized"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if !body.ConfirmAuthorized {
		writeErr(w, http.StatusForbidden, "explicit authorization confirmation is required before live capture")
		return
	}
	capRec, err := s.netcapMgr.StartLive(r.Context(), body.Interface, body.Filter, currentUser(r).Username, body.DurationSec, body.MaxPackets)
	if err != nil {
		writeErr(w, http.StatusForbidden, err.Error())
		return
	}
	_, _ = s.store.SavePacketCapture(r.Context(), capRec, nil)
	_, _ = s.store.AddAudit(r.Context(), db.AuditEntry{
		Actor: currentUser(r).Username, Tool: "netcap_live", Target: body.Interface, Command: body.Filter,
		Result: "started live capture " + capRec.ID, Status: "ok",
	})
	writeJSON(w, http.StatusAccepted, capRec)
}

func (s *Server) handleStopCapture(w http.ResponseWriter, r *http.Request) {
	stopped := s.netcapMgr.Stop(r.PathValue("id"))
	writeJSON(w, http.StatusOK, map[string]bool{"stopped": stopped})
}

func (s *Server) handleAnalyzeCaptureSIEM(w http.ResponseWriter, r *http.Request) {
	capRec, pkts, err := s.store.GetPacketCapture(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusNotFound, "capture not found")
		return
	}
	evs := siem.EventsFromPackets(capRec.ID, pkts)
	saved, alerts, err := s.ingestSIEMEvents(r.Context(), evs, currentUser(r).Username)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events_added": len(saved), "alerts_emitted": len(alerts), "alerts": alerts})
}

func (s *Server) handleGetPacketCapture(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var capRec netcap.Capture
	var pkts []netcap.Packet
	if liveCap, livePkts, ok := s.netcapMgr.GetLiveCapture(id); ok {
		capRec, pkts = liveCap, livePkts
	} else {
		var err error
		capRec, pkts, err = s.store.GetPacketCapture(r.Context(), id)
		if err != nil {
			writeErr(w, http.StatusNotFound, "capture not found")
			return
		}
	}
	filterExpr := strings.TrimSpace(r.URL.Query().Get("filter"))
	if filterExpr != "" {
		if err := netcap.ValidateFilter(filterExpr); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid display filter: "+err.Error())
			return
		}
	}
	filtered := make([]netcap.Packet, 0, len(pkts))
	for _, p := range pkts {
		if ok, err := netcap.MatchesFilter(p, filterExpr); err == nil && ok {
			filtered = append(filtered, p)
		}
	}
	limit := 500
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 && v <= 2000 {
		limit = v
	}
	offset := 0
	if v, err := strconv.Atoi(r.URL.Query().Get("offset")); err == nil && v >= 0 {
		offset = v
	}
	totalMatched := len(filtered)
	if offset > len(filtered) {
		filtered = []netcap.Packet{}
	} else {
		end := offset + limit
		if end > len(filtered) {
			end = len(filtered)
		}
		filtered = filtered[offset:end]
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"capture":       capRec,
		"total_matched": totalMatched,
		"packets":       filtered,
		"stats":         netcap.ComputeStats(pkts),
	})
}

func (s *Server) handleGetPacketStream(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var pkts []netcap.Packet
	if _, livePkts, ok := s.netcapMgr.GetLiveCapture(id); ok {
		pkts = livePkts
	} else {
		var err error
		_, pkts, err = s.store.GetPacketCapture(r.Context(), id)
		if err != nil {
			writeErr(w, http.StatusNotFound, "capture not found")
			return
		}
	}
	key := r.URL.Query().Get("key")
	if key == "" {
		writeErr(w, http.StatusBadRequest, "stream key is required")
		return
	}
	writeJSON(w, http.StatusOK, netcap.BuildStream(pkts, key))
}

func (s *Server) handleDeletePacketCapture(w http.ResponseWriter, r *http.Request) {
	s.netcapMgr.Stop(r.PathValue("id"))
	if err := s.store.DeletePacketCapture(r.Context(), r.PathValue("id")); err != nil {
		writeErr(w, http.StatusNotFound, "capture not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleExportPacketCapture(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var pkts []netcap.Packet
	if _, livePkts, ok := s.netcapMgr.GetLiveCapture(id); ok {
		pkts = livePkts
	} else {
		var err error
		_, pkts, err = s.store.GetPacketCapture(r.Context(), id)
		if err != nil {
			writeErr(w, http.StatusNotFound, "capture not found")
			return
		}
	}
	raw := netcap.ExportSummaryPCAP(pkts)
	w.Header().Set("Content-Type", "application/vnd.tcpdump.pcap")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="ares-capture-%s.pcap"`, id))
	_, _ = w.Write(raw)
}
