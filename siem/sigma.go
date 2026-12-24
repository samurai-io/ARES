package siem

import (
	"errors"
	"strings"
	"time"
)

// ParseSigmaYAML converts a standard Sigma YAML rule subset into a deterministic DetectionRule
// without external YAML dependencies (immune to YAML anchor bombs).
func ParseSigmaYAML(src string) (DetectionRule, error) {
	if len(src) > 64*1024 {
		return DetectionRule{}, errors.New("sigma rule exceeds 64 KiB limit")
	}
	r := DetectionRule{
		Enabled:   true,
		Severity:  "medium",
		MatchOp:   "contains",
		CreatedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(),
	}
	lines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	section := ""
	subSection := ""
	var kw []string
	var fps []string
	var tags []string
	for _, raw := range lines {
		trim := strings.TrimSpace(raw)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		indent := len(raw) - len(strings.TrimLeft(raw, " \t"))
		if indent == 0 && strings.Contains(trim, ":") {
			k, v, _ := strings.Cut(trim, ":")
			k = strings.ToLower(strings.TrimSpace(k))
			v = unquote(v)
			subSection = ""
			switch k {
			case "id":
				r.ID = v
			case "title":
				r.Name = v
			case "description":
				r.Description = v
			case "level":
				r.Severity = normSeverity(v)
			case "tags", "falsepositives", "logsource", "detection":
				section = k
			default:
				section = ""
			}
			continue
		}
		switch section {
		case "tags":
			if strings.HasPrefix(trim, "- ") {
				tags = append(tags, unquote(strings.TrimPrefix(trim, "- ")))
			}
		case "falsepositives":
			if strings.HasPrefix(trim, "- ") {
				fps = append(fps, unquote(strings.TrimPrefix(trim, "- ")))
			}
		case "logsource":
			if k, v, ok := strings.Cut(trim, ":"); ok {
				k = strings.ToLower(strings.TrimSpace(k))
				v = strings.ToLower(unquote(v))
				if k == "category" && v != "" {
					switch {
					case strings.Contains(v, "web") || strings.Contains(v, "proxy"):
						r.CategoryFilter = "web"
					case strings.Contains(v, "dns"):
						r.CategoryFilter = "dns"
					case strings.Contains(v, "auth") || strings.Contains(v, "login"):
						r.CategoryFilter = "auth"
					case strings.Contains(v, "process") || strings.Contains(v, "shell"):
						r.CategoryFilter = "process"
					default:
						r.CategoryFilter = v
					}
				}
			}
		case "detection":
			if strings.HasPrefix(trim, "- ") {
				item := unquote(strings.TrimPrefix(trim, "- "))
				if item != "" {
					kw = append(kw, item)
				}
				continue
			}
			if k, v, ok := strings.Cut(trim, ":"); ok {
				k = strings.TrimSpace(k)
				v = unquote(v)
				if v == "" {
					subSection = strings.ToLower(k)
					continue
				}
				kl := strings.ToLower(k)
				if kl == "condition" {
					if strings.Contains(strings.ToLower(v), "all of") || strings.Contains(strings.ToLower(v), " and ") {
						r.KeywordsAll = true
					}
					continue
				}
				if strings.Contains(kl, "|re") {
					r.MatchField = mapSigmaField(strings.Split(kl, "|")[0])
					r.MatchOp = "regex"
					r.MatchValue = v
				} else if subSection == "selection" || subSection == "keywords" || strings.HasPrefix(subSection, "sel") {
					kw = append(kw, v)
					if r.MatchField == "" {
						r.MatchField = mapSigmaField(strings.Split(kl, "|")[0])
					}
				}
			}
		}
	}
	if strings.TrimSpace(r.Name) == "" {
		return DetectionRule{}, errors.New("sigma rule requires a title")
	}
	for _, t := range tags {
		tl := strings.ToLower(t)
		if strings.HasPrefix(tl, "attack.t") {
			r.MitreTechnique = strings.ToUpper(strings.TrimPrefix(tl, "attack."))
		} else if strings.HasPrefix(tl, "attack.") && r.MitreTactic == "" {
			r.MitreTactic = strings.ReplaceAll(strings.TrimPrefix(tl, "attack."), "_", " ")
		}
	}
	if len(kw) > 0 {
		r.Keywords = kw
	}
	if len(fps) > 0 {
		r.FalsePositives = fps
	}
	if r.MatchValue == "" && len(r.Keywords) == 0 {
		return DetectionRule{}, errors.New("sigma detection section produced no keywords or match value")
	}
	r.ResponseSteps = []string{"Validate alert against raw SIEM event and packet context", "Escalate to SOC incident if confirmed true positive"}
	return r, nil
}

func mapSigmaField(f string) string {
	switch f {
	case "src", "source_ip", "src_ip", "client_ip":
		return "src_ip"
	case "dst", "dest_ip", "dst_ip":
		return "dst_ip"
	case "user", "username", "account":
		return "username"
	case "action", "event", "commandline", "command":
		return "action"
	case "proto", "protocol":
		return "protocol"
	default:
		return "message"
	}
}

func unquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && ((s[0] == '\'' && s[len(s)-1] == '\'') || (s[0] == '"' && s[len(s)-1] == '"')) {
		return s[1 : len(s)-1]
	}
	return s
}
