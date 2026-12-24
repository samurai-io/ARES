package siem

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/samurai-io/ares/netcap"
)

const (
	MaxIngestBytes  = 2 * 1024 * 1024 // 2 MiB
	MaxIngestEvents = 2000
	MaxRawBytes     = 4096
)

var (
	secretKVRe      = regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|authorization|cookie|set-cookie)\s*([=:])\s*(?:bearer\s+)?[^\s,;'"&]+`)
	bearerRe        = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._\-+/=]{8,}`)
	ipRe            = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	userRe          = regexp.MustCompile(`(?i)(?:user(?:name)?|for invalid user|for)\s+[=:]?\s*([A-Za-z0-9._\-]{1,40})`)
	syslogPriRe     = regexp.MustCompile(`^<(\d{1,3})>(.*)$`)
	rfc3164Re       = regexp.MustCompile(`^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^:\s]+)(?:\[\d+\])?:\s*(.*)$`)
	rfc5424Re       = regexp.MustCompile(`^1\s+(\S+)\s+(\S+)\s+(\S+)\s+\S+\s+\S+\s+(?:\[[^\]]*\]\s*|-?\s*)(.*)$`)
)

// Redact strips credentials, cookies, bearer tokens, and secret KV pairs from untrusted logs.
func Redact(s string) string {
	s = secretKVRe.ReplaceAllString(s, `${1}${2}[REDACTED]`)
	s = bearerRe.ReplaceAllString(s, `Bearer [REDACTED]`)
	return s
}

func clamp(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) > max {
		return s[:max]
	}
	return s
}

func normSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "crit", "emerg", "emergency", "alert", "1":
		return "critical"
	case "high", "err", "error", "severe", "2":
		return "high"
	case "medium", "med", "warn", "warning", "3":
		return "medium"
	case "low", "notice", "4":
		return "low"
	default:
		return "info"
	}
}

// ParseIngest parses json, jsonl, eve (Suricata EVE), syslog, or cef payloads into normalized Events.
func ParseIngest(format, source string, body []byte) ([]Event, error) {
	if len(body) == 0 {
		return nil, errors.New("empty ingest payload")
	}
	if len(body) > MaxIngestBytes {
		return nil, fmt.Errorf("payload exceeds %d MiB limit", MaxIngestBytes/(1024*1024))
	}
	fmtLow := strings.ToLower(strings.TrimSpace(format))
	if fmtLow == "" {
		fmtLow = "json"
	}
	if strings.TrimSpace(source) == "" {
		source = fmtLow
	}
	var out []Event
	var err error
	switch fmtLow {
	case "json":
		out, err = parseJSON(source, body)
	case "jsonl":
		out, err = parseJSONL(source, body)
	case "eve":
		out, err = parseEVE(source, body)
	case "syslog":
		out, err = parseSyslog(source, body)
	case "cef":
		out, err = parseCEF(source, body)
	default:
		return nil, fmt.Errorf("unsupported format %q (expected json, jsonl, eve, syslog, or cef)", format)
	}
	if err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, errors.New("no valid events found in payload")
	}
	if len(out) > MaxIngestEvents {
		out = out[:MaxIngestEvents]
	}
	now := time.Now().UTC()
	for i := range out {
		if out[i].ID == "" {
			out[i].ID = uuid.NewString()
		}
		if out[i].Timestamp.IsZero() {
			out[i].Timestamp = now
		}
		if out[i].CreatedAt.IsZero() {
			out[i].CreatedAt = now
		}
		if out[i].Category == "" {
			out[i].Category = inferCategory(out[i])
		}
		out[i].Severity = normSeverity(out[i].Severity)
		out[i].Message = clamp(Redact(out[i].Message), 1000)
		out[i].Raw = clamp(Redact(out[i].Raw), MaxRawBytes)
	}
	return out, nil
}

func parseJSON(source string, body []byte) ([]Event, error) {
	trimmed := strings.TrimSpace(string(body))
	if strings.HasPrefix(trimmed, "[") {
		var rows []map[string]any
		if err := json.Unmarshal(body, &rows); err != nil {
			return nil, fmt.Errorf("invalid JSON array: %w", err)
		}
		out := make([]Event, 0, len(rows))
		for _, r := range rows {
			out = append(out, eventFromMap(source, r))
		}
		return out, nil
	}
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil {
		return nil, fmt.Errorf("invalid JSON object: %w", err)
	}
	if nested, ok := obj["events"].([]any); ok {
		out := make([]Event, 0, len(nested))
		for _, item := range nested {
			if m, ok := item.(map[string]any); ok {
				out = append(out, eventFromMap(source, m))
			}
		}
		return out, nil
	}
	return []Event{eventFromMap(source, obj)}, nil
}

func parseJSONL(source string, body []byte) ([]Event, error) {
	var out []Event
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			return nil, fmt.Errorf("invalid JSONL line: %w", err)
		}
		out = append(out, eventFromMap(source, m))
		if len(out) >= MaxIngestEvents {
			break
		}
	}
	return out, nil
}

func eventFromMap(source string, m map[string]any) Event {
	str := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := m[k]; ok && v != nil {
				if s := fmt.Sprint(v); s != "" {
					return s
				}
			}
		}
		return ""
	}
	num := func(keys ...string) int {
		for _, k := range keys {
			if v, ok := m[k]; ok && v != nil {
				if n, err := strconv.Atoi(strings.TrimSpace(fmt.Sprint(v))); err == nil {
					return n
				}
			}
		}
		return 0
	}
	rawBytes, _ := json.Marshal(m)
	ev := Event{
		Source:   defaultStr(str("source"), source),
		Host:     str("host", "hostname"),
		Category: strings.ToLower(str("category", "event_type")),
		Action:   str("action", "event", "event_name"),
		Outcome:  strings.ToLower(str("outcome", "status", "result")),
		Severity: str("severity", "level"),
		SrcIP:    str("src_ip", "source_ip", "ip"),
		SrcPort:  num("src_port", "source_port"),
		DstIP:    str("dst_ip", "dest_ip", "destination_ip"),
		DstPort:  num("dst_port", "dest_port", "destination_port"),
		Protocol: strings.ToUpper(str("protocol", "proto")),
		Username: str("username", "user", "actor"),
		Message:  str("message", "msg", "summary", "title"),
		MitreID:  str("mitre_id", "technique"),
		Raw:      string(rawBytes),
	}
	if ts := str("timestamp", "time", "created_at", "@timestamp"); ts != "" {
		if parsed, err := time.Parse(time.RFC3339Nano, ts); err == nil {
			ev.Timestamp = parsed.UTC()
		} else if parsed, err := time.Parse(time.RFC3339, ts); err == nil {
			ev.Timestamp = parsed.UTC()
		}
	}
	if ev.Message == "" {
		ev.Message = defaultStr(ev.Action, string(rawBytes))
	}
	if ev.Outcome == "" {
		low := strings.ToLower(ev.Message)
		switch {
		case strings.Contains(low, "failed") || strings.Contains(low, "invalid password") || strings.Contains(low, "unauthorized"):
			ev.Outcome = "failure"
		case strings.Contains(low, "denied") || strings.Contains(low, "blocked"):
			ev.Outcome = "blocked"
		}
	}
	return ev
}

func parseEVE(source string, body []byte) ([]Event, error) {
	var out []Event
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			return nil, fmt.Errorf("invalid EVE JSONL line: %w", err)
		}
		ev := eventFromMap(defaultStr(source, "eve"), m)
		et := strings.ToLower(fmt.Sprint(m["event_type"]))
		switch et {
		case "alert":
			ev.Category = "alert"
			if al, ok := m["alert"].(map[string]any); ok {
				ev.Message = fmt.Sprint(al["signature"])
				ev.Action = fmt.Sprint(al["category"])
				if sevFloat, ok := al["severity"].(float64); ok {
					switch int(sevFloat) {
					case 1:
						ev.Severity = "high"
					case 2:
						ev.Severity = "medium"
					case 3:
						ev.Severity = "low"
					}
				}
			}
		case "dns":
			ev.Category = "dns"
			ev.Protocol = "DNS"
			if dns, ok := m["dns"].(map[string]any); ok {
				ev.Message = fmt.Sprintf("DNS %s %s", fmt.Sprint(dns["type"]), fmt.Sprint(dns["rrname"]))
			}
		case "http":
			ev.Category = "web"
			ev.Protocol = "HTTP"
			if h, ok := m["http"].(map[string]any); ok {
				ev.Message = fmt.Sprintf("HTTP %s %s%s", fmt.Sprint(h["http_method"]), fmt.Sprint(h["hostname"]), fmt.Sprint(h["url"]))
			}
		case "tls":
			ev.Category = "network"
			ev.Protocol = "TLS"
			if t, ok := m["tls"].(map[string]any); ok {
				ev.Message = fmt.Sprintf("TLS SNI=%s", fmt.Sprint(t["sni"]))
			}
		}
		ev.Source = "eve"
		out = append(out, ev)
		if len(out) >= MaxIngestEvents {
			break
		}
	}
	return out, nil
}

func parseSyslog(source string, body []byte) ([]Event, error) {
	var out []Event
	now := time.Now().UTC()
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		sev := "info"
		rest := line
		if pm := syslogPriRe.FindStringSubmatch(line); pm != nil {
			if pri, err := strconv.Atoi(pm[1]); err == nil {
				switch pri % 8 {
				case 0, 1, 2:
					sev = "critical"
				case 3:
					sev = "high"
				case 4:
					sev = "medium"
				case 5:
					sev = "low"
				default:
					sev = "info"
				}
			}
			rest = pm[2]
		}
		ev := Event{Source: defaultStr(source, "syslog"), Severity: sev, Timestamp: now, Raw: line}
		if m := rfc5424Re.FindStringSubmatch(rest); m != nil {
			if ts, err := time.Parse(time.RFC3339Nano, m[1]); err == nil {
				ev.Timestamp = ts.UTC()
			}
			ev.Host = m[2]
			ev.Action = m[3]
			ev.Message = m[4]
		} else if m := rfc3164Re.FindStringSubmatch(rest); m != nil {
			if ts, err := time.Parse("Jan _2 15:04:05", m[1]); err == nil {
				ev.Timestamp = time.Date(now.Year(), ts.Month(), ts.Day(), ts.Hour(), ts.Minute(), ts.Second(), 0, time.UTC)
			}
			ev.Host = m[2]
			ev.Action = m[3]
			ev.Message = m[4]
		} else {
			ev.Message = rest
		}
		if ips := ipRe.FindAllString(ev.Message, 2); len(ips) > 0 {
			ev.SrcIP = ips[0]
			if len(ips) > 1 {
				ev.DstIP = ips[1]
			}
		}
		if um := userRe.FindStringSubmatch(ev.Message); um != nil {
			ev.Username = um[1]
		}
		low := strings.ToLower(ev.Message)
		switch {
		case strings.Contains(low, "failed password") || strings.Contains(low, "authentication failure") || strings.Contains(low, "invalid user") || strings.Contains(low, "failed login"):
			ev.Category = "auth"
			ev.Outcome = "failure"
			if ev.Severity == "info" {
				ev.Severity = "medium"
			}
		case strings.Contains(low, "accepted password") || strings.Contains(low, "accepted publickey"):
			ev.Category = "auth"
			ev.Outcome = "success"
		case strings.Contains(low, "denied") || strings.Contains(low, "blocked"):
			ev.Outcome = "blocked"
		}
		out = append(out, ev)
		if len(out) >= MaxIngestEvents {
			break
		}
	}
	return out, nil
}

func parseCEF(source string, body []byte) ([]Event, error) {
	var out []Event
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, "CEF:") {
			return nil, errors.New("expected CEF: prefix")
		}
		parts := strings.SplitN(line, "|", 8)
		if len(parts) < 8 {
			return nil, errors.New("malformed CEF record")
		}
		sev := normSeverity(parts[6])
		if n, err := strconv.Atoi(strings.TrimSpace(parts[6])); err == nil {
			switch {
			case n >= 9:
				sev = "critical"
			case n >= 7:
				sev = "high"
			case n >= 4:
				sev = "medium"
			case n >= 1:
				sev = "low"
			default:
				sev = "info"
			}
		}
		ev := Event{
			Source:   defaultStr(source, "cef"),
			Host:     parts[2],
			Action:   parts[4],
			Message:  parts[5],
			Severity: sev,
			Raw:      line,
		}
		for _, tok := range strings.Fields(parts[7]) {
			k, v, ok := strings.Cut(tok, "=")
			if !ok {
				continue
			}
			switch k {
			case "src":
				ev.SrcIP = v
			case "dst":
				ev.DstIP = v
			case "spt":
				ev.SrcPort, _ = strconv.Atoi(v)
			case "dpt":
				ev.DstPort, _ = strconv.Atoi(v)
			case "suser", "duser":
				ev.Username = v
			case "proto":
				ev.Protocol = strings.ToUpper(v)
			}
		}
		out = append(out, ev)
		if len(out) >= MaxIngestEvents {
			break
		}
	}
	return out, nil
}

// EventsFromPackets converts decoded netcap packets into normalized SIEM events.
func EventsFromPackets(captureID string, pkts []netcap.Packet) []Event {
	now := time.Now().UTC()
	out := make([]Event, 0, len(pkts))
	for _, p := range pkts {
		cat := "network"
		switch p.Protocol {
		case "DNS":
			cat = "dns"
		case "HTTP":
			cat = "web"
		}
		action := p.Protocol
		if p.Flags != "" {
			action = p.Protocol + ":" + p.Flags
		}
		out = append(out, Event{
			ID:          uuid.NewString(),
			Timestamp:   p.Timestamp,
			Source:      "packet",
			Category:    cat,
			Action:      action,
			Outcome:     "unknown",
			Severity:    "info",
			SrcIP:       p.SrcIP,
			SrcPort:     int(p.SrcPort),
			DstIP:       p.DstIP,
			DstPort:     int(p.DstPort),
			Protocol:    p.Protocol,
			Message:     clamp(Redact(p.Info), 500),
			Raw:         clamp(Redact(p.PayloadPreview), 1024),
			CaptureID:   captureID,
			PacketIndex: p.Index,
			CreatedAt:   now,
		})
	}
	return out
}

func inferCategory(ev Event) string {
	low := strings.ToLower(ev.Action + " " + ev.Message)
	switch {
	case strings.Contains(low, "login") || strings.Contains(low, "password") || strings.Contains(low, "auth") || strings.Contains(low, "ssh"):
		return "auth"
	case ev.Protocol == "DNS":
		return "dns"
	case ev.Protocol == "HTTP" || strings.Contains(low, "http") || strings.Contains(low, "/api/"):
		return "web"
	case strings.Contains(low, "shell") || strings.Contains(low, "exec") || strings.Contains(low, "powershell") || strings.Contains(low, "bash"):
		return "process"
	default:
		return "network"
	}
}

func defaultStr(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}
