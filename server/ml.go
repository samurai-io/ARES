package server

import (
	"net/http"
	"strings"

	"github.com/samurai-io/ares/db"
	"github.com/samurai-io/ares/ml"
	"github.com/samurai-io/ares/netcap"
	"github.com/samurai-io/ares/siem"
)

func (s *Server) handleListMLModels(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"models": s.mlSuite.Status(),
		"note":   "Supplemental deep learning scores only — deterministic scope gates, SIEM rules, and human approvals always remain authoritative.",
	})
}

func (s *Server) handleRetrainMLModels(w http.ResponseWriter, r *http.Request) {
	var body struct {
		CaptureID    string `json:"capture_id"`
		FeedbackLogs []struct {
			Message  string `json:"message"`
			Category string `json:"category"`
			Outcome  string `json:"outcome"`
			Severity string `json:"severity"`
			Label    string `json:"label"`
		} `json:"feedback_logs"`
	}
	_ = readJSON(r, &body)
	var extra [][]float64
	if id := strings.TrimSpace(body.CaptureID); id != "" {
		var pkts []netcap.Packet
		if _, livePkts, ok := s.netcapMgr.GetLiveCapture(id); ok {
			pkts = livePkts
		} else if _, savedPkts, err := s.store.GetPacketCapture(r.Context(), id); err == nil {
			pkts = savedPkts
		}
		for _, f := range ml.ExtractFlows(pkts) {
			extra = append(extra, f.Features)
		}
	}
	var feedback []ml.LabeledLog
	for _, fl := range body.FeedbackLogs {
		if strings.TrimSpace(fl.Message) == "" || strings.TrimSpace(fl.Label) == "" {
			continue
		}
		feedback = append(feedback, ml.LabeledLog{
			Event: siem.Event{Message: siem.Redact(fl.Message), Category: fl.Category, Outcome: fl.Outcome, Severity: fl.Severity},
			Label: strings.TrimSpace(fl.Label),
		})
	}
	info := s.mlSuite.RetrainWithFeedback(extra, feedback, 0)
	_, _ = s.store.AddAudit(r.Context(), db.AuditEntry{
		Actor: currentUser(r).Username, Tool: "ml_retrain", Target: body.CaptureID,
		Result: "retrained 3 pure-Go neural networks", Status: "ok",
	})
	writeJSON(w, http.StatusOK, map[string]any{"models": info, "extra_benign_flows": len(extra), "feedback_logs": len(feedback)})
}

func (s *Server) handleRollbackMLModels(w http.ResponseWriter, r *http.Request) {
	info, err := s.mlSuite.Rollback()
	if err != nil {
		writeErr(w, http.StatusConflict, "no previous model snapshot available to roll back")
		return
	}
	_, _ = s.store.AddAudit(r.Context(), db.AuditEntry{
		Actor: currentUser(r).Username, Tool: "ml_rollback", Result: "restored previous model snapshot", Status: "ok",
	})
	writeJSON(w, http.StatusOK, map[string]any{"models": info})
}

func (s *Server) handleScoreCaptureML(w http.ResponseWriter, r *http.Request) {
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
	preds := s.mlSuite.ScoreFlows(pkts)
	anomalies := 0
	for _, p := range preds {
		if p.IsAnomaly || p.Predicted != "normal" {
			anomalies++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"capture_id":   id,
		"total_flows":  len(preds),
		"flagged_flows": anomalies,
		"predictions":  preds,
	})
}

func (s *Server) handleScoreLogsML(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Lines []string `json:"lines"`
	}
	_ = readJSON(r, &body)
	var events []siem.Event
	if len(body.Lines) > 0 {
		for _, ln := range body.Lines {
			ln = strings.TrimSpace(ln)
			if ln == "" {
				continue
			}
			parsed, err := siem.ParseIngest("syslog", "ml-check", []byte(ln))
			if err != nil || len(parsed) == 0 {
				events = append(events, siem.Event{Message: siem.Redact(ln), Category: "network", Severity: "info"})
			} else {
				events = append(events, parsed[0])
			}
		}
	} else {
		events, _ = s.store.ListSIEMEvents(r.Context(), 100)
	}
	preds := s.mlSuite.ScoreEvents(events)
	threats := 0
	for _, p := range preds {
		if p.IsThreat {
			threats++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"total_events": len(preds),
		"threats":      threats,
		"predictions":  preds,
	})
}

func (s *Server) handleOllamaPresets(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, []map[string]any{
		{"name": "Local Ollama Qwen 3.5 (4B)", "provider": "ollama", "base_url": "http://127.0.0.1:11434/v1", "model": "qwen3.5:4b", "note": "Recommended local reasoning model (3.3 GB)"},
		{"name": "Local Ollama Qwen 3 (0.6B)", "provider": "ollama", "base_url": "http://127.0.0.1:11434/v1", "model": "qwen3:0.6b", "note": "Fast lightweight model (396 MB)"},
		{"name": "Local ARES Cyber Worker", "provider": "ollama", "base_url": "http://127.0.0.1:11434/v1", "model": "ares-cyber-worker:latest", "note": "Pre-installed local worker model"},
		{"name": "Local ARES Cyber Planner", "provider": "ollama", "base_url": "http://127.0.0.1:11434/v1", "model": "ares-cyber-planner:latest", "note": "Pre-installed local planner model"},
		{"name": "Local ARES Cyber Fast", "provider": "ollama", "base_url": "http://127.0.0.1:11434/v1", "model": "ares-cyber-context-fast:latest", "note": "Pre-installed fast local context model"},
	})
}
