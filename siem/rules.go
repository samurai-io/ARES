package siem

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// DefaultRules returns built-in deterministic Sigma-style detection rules mapped to MITRE ATT&CK.
func DefaultRules() []DetectionRule {
	now := time.Now().UTC()
	return []DetectionRule{
		{
			ID: "rule-brute-force-auth", Name: "Repeated Authentication Failures",
			Description:        "Detects 5 or more failed logins/auth errors from the same source IP within 120 seconds.",
			Enabled:            true,
			Severity:           "high",
			MitreTactic:        "Credential Access",
			MitreTechnique:     "T1110",
			CategoryFilter:     "auth",
			MatchField:         "outcome",
			MatchOp:            "equals",
			MatchValue:         "failure",
			ThresholdCount:     5,
			ThresholdWindowSec: 120,
			GroupBy:            "src_ip",
			ResponseSteps:      []string{"Review source IP reputation and user account activity", "Consider temporary IP block (requires approval)", "Verify MFA and account lockout thresholds"},
			FalsePositives:     []string{"User mistyping password repeatedly", "Automated monitoring with expired credentials"},
			CreatedAt:          now, UpdatedAt: now,
		},
		{
			ID: "rule-port-scan-syn", Name: "Multi-Port SYN Scan Detected",
			Description:        "Detects a single source IP sending TCP SYN packets to 8 or more distinct destination ports within 60 seconds.",
			Enabled:            true,
			Severity:           "medium",
			MitreTactic:        "Discovery",
			MitreTechnique:     "T1046",
			CategoryFilter:     "network",
			MatchField:         "action",
			MatchOp:            "contains",
			MatchValue:         "SYN",
			ThresholdCount:     8,
			ThresholdWindowSec: 60,
			GroupBy:            "src_ip",
			DistinctField:      "dst_port",
			ResponseSteps:      []string{"Check whether source IP is an authorized scanner in SCOPE.md", "Inspect target firewall rules and exposed services"},
			FalsePositives:     []string{"Authorized vulnerability scans", "Health-check probes across many service ports"},
			CreatedAt:          now, UpdatedAt: now,
		},
		{
			ID: "rule-web-sqli-xss", Name: "Suspicious Web Injection / Traversal Payload",
			Description:    "Matches common SQLi, XSS, or path-traversal strings in web requests or logs.",
			Enabled:        true,
			Severity:       "high",
			MitreTactic:    "Initial Access",
			MitreTechnique: "T1190",
			Keywords:       []string{"union select", "' or 1=1", "<script", "../etc/passwd", "%2e%2e%2f", "sleep("},
			ResponseSteps:  []string{"Inspect full HTTP receipt and backend application logs", "Confirm parameterized queries and output encoding"},
			FalsePositives: []string{"Authorized security tests", "Blog/wiki text containing example payloads"},
			CreatedAt:      now, UpdatedAt: now,
		},
		{
			ID: "rule-suspicious-shell", Name: "Suspicious Shell / LOLBin Execution",
			Description:    "Detects reverse-shell, piped download-execute, or encoded command patterns in process/log events.",
			Enabled:        true,
			Severity:       "high",
			MitreTactic:    "Execution",
			MitreTechnique: "T1059",
			Keywords:       []string{"curl | sh", "wget -qO- ", "nc -e", "/dev/tcp/", "powershell -enc", "base64 -d"},
			ResponseSteps:  []string{"Verify parent process and executing user", "Preserve logs before any containment (requires approval)"},
			FalsePositives: []string{"Admin bootstrap scripts run intentionally inside lab containers"},
			CreatedAt:      now, UpdatedAt: now,
		},
		{
			ID: "rule-dns-tunnel-suspect", Name: "Long DNS Query (Possible Tunneling)",
			Description:    "Flags DNS queries containing an unusually long encoded-looking label (40+ chars).",
			Enabled:        true,
			Severity:       "medium",
			MitreTactic:    "Command and Control",
			MitreTechnique: "T1071.004",
			CategoryFilter: "dns",
			MatchField:     "message",
			MatchOp:        "regex",
			MatchValue:     `[a-zA-Z0-9_-]{40,}\.`,
			ResponseSteps:  []string{"Check query frequency and parent domain ownership", "Inspect DNS resolver logs for TXT/NULL spikes"},
			FalsePositives: []string{"CDN cache keys, DKIM selectors, or cloud verification records"},
			CreatedAt:      now, UpdatedAt: now,
		},
		{
			ID: "rule-suricata-alert", Name: "External IDS / Suricata Alert",
			Description:    "Promotes incoming Suricata EVE alert records directly into the SOC triage queue.",
			Enabled:        true,
			Severity:       "high",
			MitreTactic:    "Collection",
			MitreTechnique: "T1040",
			SourceFilter:   "eve",
			CategoryFilter: "alert",
			MatchField:     "category",
			MatchOp:        "equals",
			MatchValue:     "alert",
			ResponseSteps:  []string{"Correlate source/dest IP with Packet Analyzer and recent SIEM logs", "Validate whether signature is true positive or noise"},
			FalsePositives: []string{"Chatty IDS signatures requiring suppression tuning"},
			CreatedAt:      now, UpdatedAt: now,
		},
		{
			ID: "rule-ares-denied-action", Name: "ARES Scope or Policy Denial",
			Description:    "Tracks denied tool executions, out-of-scope requests, or blocked replays inside ARES audit logs.",
			Enabled:        true,
			Severity:       "medium",
			MitreTactic:    "Defense Evasion",
			MitreTechnique: "T1078",
			SourceFilter:   "ares_audit",
			MatchField:     "outcome",
			MatchOp:        "equals",
			MatchValue:     "blocked",
			ResponseSteps:  []string{"Verify operator intent and SCOPE.md coverage", "Check whether prompt injection attempted an unauthorized tool call"},
			FalsePositives: []string{"Expected guardrails firing during testing"},
			CreatedAt:      now, UpdatedAt: now,
		},
		{
			ID: "rule-arp-anomaly", Name: "High ARP Activity Spike",
			Description:        "Detects 10 or more ARP packets from the same sender IP within 60 seconds.",
			Enabled:            true,
			Severity:           "low",
			MitreTactic:        "Credential Access",
			MitreTechnique:     "T1557.002",
			CategoryFilter:     "network",
			MatchField:         "protocol",
			MatchOp:            "equals",
			MatchValue:         "ARP",
			ThresholdCount:     10,
			ThresholdWindowSec: 60,
			GroupBy:            "src_ip",
			ResponseSteps:      []string{"Compare sender MAC to known gateway MAC", "Inspect switch port security / DAI status"},
			FalsePositives:     []string{"Subnet discovery or high-churn lab VMs"},
			CreatedAt:          now, UpdatedAt: now,
		},
	}
}

func fieldValue(ev Event, field string) string {
	switch strings.ToLower(strings.TrimSpace(field)) {
	case "source":
		return ev.Source
	case "host":
		return ev.Host
	case "category":
		return ev.Category
	case "action":
		return ev.Action
	case "outcome":
		return ev.Outcome
	case "severity":
		return ev.Severity
	case "src_ip":
		return ev.SrcIP
	case "dst_ip":
		return ev.DstIP
	case "dst_port":
		if ev.DstPort == 0 {
			return ""
		}
		return strconv.Itoa(ev.DstPort)
	case "protocol":
		return ev.Protocol
	case "username":
		return ev.Username
	case "raw":
		return ev.Raw
	default:
		return ev.Message
	}
}

// MatchSingle evaluates whether a single Event matches a rule's non-window predicates.
func MatchSingle(rule DetectionRule, ev Event) (bool, error) {
	if !rule.Enabled {
		return false, nil
	}
	if rule.SourceFilter != "" && !strings.EqualFold(ev.Source, rule.SourceFilter) {
		return false, nil
	}
	if rule.CategoryFilter != "" && !strings.EqualFold(ev.Category, rule.CategoryFilter) {
		return false, nil
	}
	if len(rule.Keywords) > 0 {
		hay := strings.ToLower(ev.Message + " " + ev.Raw + " " + ev.Action)
		if rule.KeywordsAll {
			for _, kw := range rule.Keywords {
				if kw != "" && !strings.Contains(hay, strings.ToLower(kw)) {
					return false, nil
				}
			}
		} else {
			found := false
			for _, kw := range rule.Keywords {
				if kw != "" && strings.Contains(hay, strings.ToLower(kw)) {
					found = true
					break
				}
			}
			if !found {
				return false, nil
			}
		}
	}
	if rule.MatchValue != "" {
		val := fieldValue(ev, rule.MatchField)
		switch strings.ToLower(defaultStr(rule.MatchOp, "contains")) {
		case "equals":
			if !strings.EqualFold(val, rule.MatchValue) {
				return false, nil
			}
		case "regex":
			re, err := regexp.Compile(rule.MatchValue)
			if err != nil {
				return false, fmt.Errorf("invalid regex in rule %s: %w", rule.ID, err)
			}
			if !re.MatchString(val) {
				return false, nil
			}
		default: // contains
			if !strings.Contains(strings.ToLower(val), strings.ToLower(rule.MatchValue)) {
				return false, nil
			}
		}
	}
	return true, nil
}

// EvaluateCorrelation evaluates a newly ingested event against a rule using recent window events.
// Returns matched=true and the contributing event IDs when single or threshold criteria fire.
func EvaluateCorrelation(rule DetectionRule, ev Event, recent []Event) (bool, []string, error) {
	ok, err := MatchSingle(rule, ev)
	if err != nil || !ok {
		return false, nil, err
	}
	if rule.ThresholdCount <= 1 {
		return true, []string{ev.ID}, nil
	}
	window := time.Duration(rule.ThresholdWindowSec) * time.Second
	if window <= 0 {
		window = 60 * time.Second
	}
	cutoff := ev.Timestamp.Add(-window)
	groupVal := fieldValue(ev, rule.GroupBy)
	if rule.GroupBy != "" && groupVal == "" {
		return false, nil, nil
	}
	seenIDs := map[string]bool{ev.ID: true}
	matchedIDs := []string{ev.ID}
	distinct := map[string]bool{}
	if rule.DistinctField != "" {
		if dv := fieldValue(ev, rule.DistinctField); dv != "" {
			distinct[dv] = true
		}
	}
	for _, r := range recent {
		if seenIDs[r.ID] {
			continue
		}
		if r.Timestamp.Before(cutoff) || r.Timestamp.After(ev.Timestamp.Add(5*time.Second)) {
			continue
		}
		if rule.GroupBy != "" && !strings.EqualFold(fieldValue(r, rule.GroupBy), groupVal) {
			continue
		}
		rok, rerr := MatchSingle(rule, r)
		if rerr != nil || !rok {
			continue
		}
		seenIDs[r.ID] = true
		matchedIDs = append(matchedIDs, r.ID)
		if rule.DistinctField != "" {
			if dv := fieldValue(r, rule.DistinctField); dv != "" {
				distinct[dv] = true
			}
		}
	}
	if rule.DistinctField != "" {
		if len(distinct) >= rule.ThresholdCount {
			return true, matchedIDs, nil
		}
		return false, nil, nil
	}
	if len(matchedIDs) >= rule.ThresholdCount {
		return true, matchedIDs, nil
	}
	return false, nil, nil
}

// TestRule runs a rule against synthetic log lines (malicious and benign) without persisting alerts.
func TestRule(rule DetectionRule, lines []string) RuleTestResult {
	rule.Enabled = true
	res := RuleTestResult{MatchedIndexes: []int{}}
	events := make([]Event, 0, len(lines))
	base := time.Now().UTC()
	for i, ln := range lines {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		// Parse JSON/EVE/syslog flexibly for rule testing.
		parsed, err := ParseIngest("json", "synthetic", []byte(ln))
		if err != nil {
			parsed, err = ParseIngest("syslog", "synthetic", []byte(ln))
		}
		if err != nil || len(parsed) == 0 {
			continue
		}
		ev := parsed[0]
		ev.ID = fmt.Sprintf("syn-%d", i)
		ev.Timestamp = base.Add(time.Duration(i) * time.Second)
		if rule.CategoryFilter != "" && ev.Category == "network" {
			ev.Category = rule.CategoryFilter
		}
		ok, _, merr := EvaluateCorrelation(rule, ev, events)
		events = append(events, ev)
		if merr != nil {
			res.Error = merr.Error()
			return res
		}
		if ok {
			res.MatchedIndexes = append(res.MatchedIndexes, i)
		}
	}
	res.MatchedCount = len(res.MatchedIndexes)
	res.Matched = res.MatchedCount > 0
	return res
}
