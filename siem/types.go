package siem

import "time"

// Event is a normalized, redacted SIEM log/telemetry event.
type Event struct {
	ID          string    `json:"id"`
	Timestamp   time.Time `json:"timestamp"`
	Source      string    `json:"source"`   // syslog, eve, cef, json, jsonl, packet, ares_audit, n8n
	Host        string    `json:"host,omitempty"`
	Category    string    `json:"category"` // auth, network, web, process, dns, ares, alert
	Action      string    `json:"action,omitempty"`
	Outcome     string    `json:"outcome,omitempty"` // success, failure, blocked, unknown
	Severity    string    `json:"severity"`          // info, low, medium, high, critical
	SrcIP       string    `json:"src_ip,omitempty"`
	SrcPort     int       `json:"src_port,omitempty"`
	DstIP       string    `json:"dst_ip,omitempty"`
	DstPort     int       `json:"dst_port,omitempty"`
	Protocol    string    `json:"protocol,omitempty"`
	Username    string    `json:"username,omitempty"`
	Message     string    `json:"message"`
	Raw         string    `json:"raw,omitempty"`
	Tags        []string  `json:"tags,omitempty"`
	MitreID     string    `json:"mitre_id,omitempty"`
	CaptureID   string    `json:"capture_id,omitempty"`
	PacketIndex int       `json:"packet_index,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

// DetectionRule is a deterministic Sigma-style SIEM rule (never decided by an AI model).
type DetectionRule struct {
	ID                 string    `json:"id"`
	Name               string    `json:"name"`
	Description        string    `json:"description"`
	Enabled            bool      `json:"enabled"`
	Severity           string    `json:"severity"` // low, medium, high, critical
	MitreTactic        string    `json:"mitre_tactic,omitempty"`
	MitreTechnique     string    `json:"mitre_technique,omitempty"`
	SourceFilter       string    `json:"source_filter,omitempty"`
	CategoryFilter     string    `json:"category_filter,omitempty"`
	MatchField         string    `json:"match_field,omitempty"` // message, raw, action, outcome, protocol, src_ip, username
	MatchOp            string    `json:"match_op,omitempty"`    // contains, equals, regex
	MatchValue         string    `json:"match_value,omitempty"`
	Keywords           []string  `json:"keywords,omitempty"`
	KeywordsAll        bool      `json:"keywords_all,omitempty"`
	ThresholdCount     int       `json:"threshold_count,omitempty"`
	ThresholdWindowSec int       `json:"threshold_window_sec,omitempty"`
	GroupBy            string    `json:"group_by,omitempty"`       // src_ip, dst_ip, host, username
	DistinctField      string    `json:"distinct_field,omitempty"` // dst_port, username, message
	ResponseSteps      []string  `json:"response_steps,omitempty"`
	FalsePositives     []string  `json:"false_positives,omitempty"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
}

// Alert represents a SOC alert emitted deterministically when a DetectionRule fires.
type Alert struct {
	ID             string    `json:"id"`
	RuleID         string    `json:"rule_id"`
	RuleName       string    `json:"rule_name"`
	Severity       string    `json:"severity"`
	Status         string    `json:"status"` // new, investigating, contained, resolved, false_positive
	MitreTactic    string    `json:"mitre_tactic,omitempty"`
	MitreTechnique string    `json:"mitre_technique,omitempty"`
	Title          string    `json:"title"`
	Summary        string    `json:"summary"`
	SrcIP          string    `json:"src_ip,omitempty"`
	DstIP          string    `json:"dst_ip,omitempty"`
	Host           string    `json:"host,omitempty"`
	Username       string    `json:"username,omitempty"`
	EventCount     int       `json:"event_count"`
	EventIDs       []string  `json:"event_ids"`
	Assignee       string    `json:"assignee,omitempty"`
	Notes          string    `json:"notes,omitempty"`
	IncidentID     string    `json:"incident_id,omitempty"`
	ApprovalID     string    `json:"approval_id,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// TimelineEntry captures a dated fact or human action inside a SOC incident.
type TimelineEntry struct {
	At    time.Time `json:"at"`
	Actor string    `json:"actor"`
	Note  string    `json:"note"`
}

// Incident is a SOC investigation case grouping one or more alerts and human-approved containment.
type Incident struct {
	ID                  string          `json:"id"`
	Title               string          `json:"title"`
	Severity            string          `json:"severity"`
	Status              string          `json:"status"` // open, investigating, contained, closed
	Owner               string          `json:"owner,omitempty"`
	Summary             string          `json:"summary"`
	MitreTactics        []string        `json:"mitre_tactics,omitempty"`
	AlertIDs            []string        `json:"alert_ids"`
	AffectedAssets      []string        `json:"affected_assets,omitempty"`
	Timeline            []TimelineEntry `json:"timeline"`
	ContainmentProposal string          `json:"containment_proposal,omitempty"`
	ApprovalID          string          `json:"approval_id,omitempty"`
	CreatedAt           time.Time       `json:"created_at"`
	UpdatedAt           time.Time       `json:"updated_at"`
}

// RuleTestResult reports synthetic rule verification results (malicious & benign samples).
type RuleTestResult struct {
	Matched        bool   `json:"matched"`
	MatchedCount   int    `json:"matched_count"`
	MatchedIndexes []int  `json:"matched_indexes"`
	Error          string `json:"error,omitempty"`
}

// Summary aggregates real-time SOC & SIEM posture counts.
type Summary struct {
	TotalEvents      int            `json:"total_events"`
	OpenAlerts       int            `json:"open_alerts"`
	CriticalAlerts   int            `json:"critical_alerts"`
	ActiveIncidents  int            `json:"active_incidents"`
	EnabledRules     int            `json:"enabled_rules"`
	EventsBySeverity map[string]int `json:"events_by_severity"`
	AlertsByStatus   map[string]int `json:"alerts_by_status"`
	MitreCounts      map[string]int `json:"mitre_counts"`
}
