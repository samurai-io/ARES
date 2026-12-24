package intercept

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Approval/control-gate modes.
const (
	GateModeManual      = "manual"
	GateModeAutoApprove = "auto_approve"
)

// Control-rule match kinds.
const (
	MatchContains   = "contains"
	MatchRegex      = "regex"
	MatchArgvPrefix = "argv_prefix"
)

// Control-rule actions. Deny always wins, including in auto_approve mode.
const (
	ControlAllow    = "allow"
	ControlDeny     = "deny"
	ControlApproval = "approval"
)

// ControlRule is an operator-defined approval/control gate rule.
//
// Match semantics:
//   - contains: case-insensitive substring of the command text (or joined argv).
//   - regex: Go RE2 regular expression matched against the command text.
//   - argv_prefix: the invocation tokens (or shell command fields) must begin
//     with the exact ordered prefix in Argv.
//
// Action semantics: any matching deny rule blocks; otherwise allow/approval
// rules decide whether operator approval is required. In auto_approve mode,
// approval requirements are satisfied automatically, but deny rules and the
// command gate's hard-denied patterns are still enforced.
type ControlRule struct {
	ID      string   `json:"id,omitempty"`
	Kind    string   `json:"kind"`
	Pattern string   `json:"pattern,omitempty"`
	Argv    []string `json:"argv,omitempty"`
	Action  string   `json:"action"`
	Note    string   `json:"note,omitempty"`
}

// ControlGateConfig is the persisted/env gate configuration.
type ControlGateConfig struct {
	Mode  string        `json:"mode"`
	Rules []ControlRule `json:"rules"`
}

// ParseGateMode normalizes and validates manual|auto_approve.
func ParseGateMode(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", GateModeManual:
		return GateModeManual, nil
	case GateModeAutoApprove, "auto", "auto-approve":
		return GateModeAutoApprove, nil
	default:
		return "", fmt.Errorf("gate mode %q is invalid (allowed: manual, auto_approve)", raw)
	}
}

// Validate checks a single rule and normalizes fields.
func (r *ControlRule) Validate() error {
	if r == nil {
		return errors.New("gate rule is nil")
	}
	r.Kind = strings.ToLower(strings.TrimSpace(r.Kind))
	r.Action = strings.ToLower(strings.TrimSpace(r.Action))
	r.Pattern = strings.TrimSpace(r.Pattern)
	switch r.Kind {
	case MatchContains:
		if r.Pattern == "" {
			return errors.New("contains rule requires pattern")
		}
	case MatchRegex:
		if r.Pattern == "" {
			return errors.New("regex rule requires pattern")
		}
		if _, err := regexp.Compile(r.Pattern); err != nil {
			return fmt.Errorf("invalid regex %q: %w", r.Pattern, err)
		}
	case MatchArgvPrefix:
		if len(r.Argv) == 0 {
			return errors.New("argv_prefix rule requires argv")
		}
		for i, a := range r.Argv {
			r.Argv[i] = strings.TrimSpace(a)
			if r.Argv[i] == "" {
				return errors.New("argv_prefix rule contains empty token")
			}
		}
	default:
		return fmt.Errorf("unsupported rule kind %q (allowed: contains, regex, argv_prefix)", r.Kind)
	}
	switch r.Action {
	case ControlAllow, ControlDeny, ControlApproval:
	default:
		return fmt.Errorf("unsupported rule action %q (allowed: allow, deny, approval)", r.Action)
	}
	return nil
}

// ParseGateRules parses and validates a JSON array of rules.
func ParseGateRules(raw string) ([]ControlRule, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	var rules []ControlRule
	if err := json.Unmarshal([]byte(raw), &rules); err != nil {
		return nil, fmt.Errorf("invalid gate rules JSON: %w", err)
	}
	for i := range rules {
		if err := rules[i].Validate(); err != nil {
			return nil, fmt.Errorf("gate rule %d: %w", i+1, err)
		}
	}
	return rules, nil
}

// ParseGateConfig parses the persisted/env JSON configuration.
func ParseGateConfig(modeRaw, rulesRaw string) (ControlGateConfig, error) {
	mode, err := ParseGateMode(modeRaw)
	if err != nil {
		return ControlGateConfig{}, err
	}
	rules, err := ParseGateRules(rulesRaw)
	if err != nil {
		return ControlGateConfig{}, err
	}
	if rules == nil {
		rules = []ControlRule{}
	}
	return ControlGateConfig{Mode: mode, Rules: rules}, nil
}

// GateDecision is the result of evaluating a command/argv against rules.
type GateDecision struct {
	Action      string `json:"action"` // allow, deny, approval, default, none
	RuleID      string `json:"rule_id,omitempty"`
	Description string `json:"description,omitempty"`
	Denied      bool   `json:"denied"`
	NeedsHuman  bool   `json:"needs_human"`
}

// EvaluateRules evaluates rules against command text and invocation argv.
// Precedence: hard deny patterns and deny rules always win. An explicit allow
// rule matches unless a deny rule matches. Otherwise an approval rule (or the
// caller's base approval requirement) is evaluated according to mode.
func EvaluateRules(cfg ControlGateConfig, command string, argv []string) (GateDecision, error) {
	mode, err := ParseGateMode(cfg.Mode)
	if err != nil {
		return GateDecision{}, err
	}
	if command == "" && len(argv) > 0 {
		command = strings.Join(argv, " ")
	}
	lowerCmd := strings.ToLower(command)
	for _, pat := range hardDeniedPatterns {
		if strings.Contains(lowerCmd, strings.ToLower(pat)) {
			return GateDecision{
				Action:      ControlDeny,
				Description: fmt.Sprintf("hard-denied pattern %q", pat),
				Denied:      true,
			}, nil
		}
	}
	matchedAction := ""
	matchedRule := ControlRule{}
	matched := false
	// Deny always has highest precedence; scan all rules for deny first.
	for _, r := range cfg.Rules {
		ok, err := ruleMatches(r, command, argv)
		if err != nil {
			return GateDecision{}, err
		}
		if !ok {
			continue
		}
		if r.Action == ControlDeny {
			return GateDecision{Action: ControlDeny, RuleID: r.ID, Description: describeRule(r), Denied: true}, nil
		}
		if !matched {
			matched = true
			matchedRule = r
			matchedAction = r.Action
		} else if matchedAction == ControlApproval && r.Action == ControlAllow {
			matchedRule = r
			matchedAction = ControlAllow
		}
	}
	if matched {
		switch matchedAction {
		case ControlAllow:
			return GateDecision{Action: ControlAllow, RuleID: matchedRule.ID, Description: describeRule(matchedRule)}, nil
		case ControlApproval:
			if mode == GateModeAutoApprove {
				return GateDecision{Action: ControlAllow, RuleID: matchedRule.ID, Description: "auto_approve mode satisfied approval rule: " + describeRule(matchedRule)}, nil
			}
			return GateDecision{Action: ControlApproval, RuleID: matchedRule.ID, Description: describeRule(matchedRule), NeedsHuman: true}, nil
		}
	}
	if mode == GateModeAutoApprove {
		return GateDecision{Action: ControlAllow, Description: "auto_approve mode (deny rules and hard-denied patterns still enforced)"}, nil
	}
	return GateDecision{Action: "default"}, nil
}

// ResolveApproval combines the gate rules with a base approval requirement
// (for example ARES_REQUIRE_SHELL_APPROVAL or a tool's approval_required flag).
func ResolveApproval(cfg ControlGateConfig, command string, argv []string, baseRequiresApproval bool) (GateDecision, error) {
	cfg.Mode, _ = ParseGateMode(cfg.Mode)
	decision, err := EvaluateRules(cfg, command, argv)
	if err != nil {
		return GateDecision{}, err
	}
	if decision.Denied || decision.Action == ControlAllow || decision.Action == ControlApproval {
		return decision, nil
	}
	if baseRequiresApproval {
		if cfg.Mode == GateModeAutoApprove {
			return decision, nil
		}
		decision.Action = ControlApproval
		decision.NeedsHuman = true
		decision.Description = "base approval requirement"
	}
	return decision, nil
}

func describeRule(r ControlRule) string {
	pat := r.Pattern
	if r.Kind == MatchArgvPrefix {
		pat = strings.Join(r.Argv, " ")
	}
	if r.Note != "" {
		return fmt.Sprintf("%s %q (%s): %s", r.Kind, pat, r.Action, r.Note)
	}
	return fmt.Sprintf("%s %q (%s)", r.Kind, pat, r.Action)
}

func ruleMatches(r ControlRule, command string, argv []string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(r.Kind)) {
	case MatchContains:
		needle := strings.ToLower(strings.TrimSpace(r.Pattern))
		return needle != "" && strings.Contains(strings.ToLower(command), needle), nil
	case MatchRegex:
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			return false, err
		}
		return re.MatchString(command) || re.MatchString(strings.Join(argv, " ")), nil
	case MatchArgvPrefix:
		tokens := argv
		if len(tokens) == 0 {
			tokens = strings.Fields(command)
		}
		if len(tokens) < len(r.Argv) {
			return false, nil
		}
		for i, want := range r.Argv {
			if tokens[i] != want {
				return false, nil
			}
		}
		return true, nil
	default:
		return false, fmt.Errorf("unsupported rule kind %q", r.Kind)
	}
}
