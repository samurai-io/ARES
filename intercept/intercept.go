// Package intercept implements ARES X's target scope gatekeeper and
// command-interception/approval layer. It sits in front of every shell-capable
// and security tool: targets must always be within the task scope and global
// allow/block rules; risky commands can additionally require operator approval.
package intercept

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
)

var (
	ErrTargetDenied   = errors.New("intercept: target is outside authorized scope or blocked")
	ErrCommandDenied  = errors.New("intercept: command violates security policy")
	ErrApprovalNeeded = errors.New("intercept: human operator approval is required")
)

type RuleAction string

const (
	ActionAllow RuleAction = "allow"
	ActionBlock RuleAction = "block"
)

type TargetRule struct {
	ID      string     `json:"id"`
	Pattern string     `json:"pattern"`
	Action  RuleAction `json:"action"`
	Note    string     `json:"note,omitempty"`
}

// TargetGate evaluates hosts against global allow/block rules and a task's
// explicit scope allow-list.
type TargetGate struct {
	rules        []TargetRule
	requireAllow bool
}

func NewTargetGate(rules []TargetRule, requireAllow bool) *TargetGate {
	cp := make([]TargetRule, len(rules))
	copy(cp, rules)
	return &TargetGate{rules: cp, requireAllow: requireAllow}
}

// HasAllowRules reports whether any global allow rule is configured.
func (g *TargetGate) HasAllowRules() bool {
	for _, r := range g.rules {
		if r.Action == ActionAllow {
			return true
		}
	}
	return false
}

func (g *TargetGate) Check(target string, taskScope []string) error {
	host := NormalizeTarget(target)
	if host == "" {
		return fmt.Errorf("%w: empty target", ErrTargetDenied)
	}
	for _, r := range g.rules {
		if r.Action == ActionBlock && MatchPattern(r.Pattern, host) {
			return fmt.Errorf("%w: %q matched block rule %q", ErrTargetDenied, host, r.Pattern)
		}
	}
	if len(taskScope) > 0 {
		matchedScope := false
		for _, s := range taskScope {
			if MatchPattern(s, host) {
				matchedScope = true
				break
			}
		}
		if !matchedScope {
			return fmt.Errorf("%w: %q is outside task scope", ErrTargetDenied, host)
		}
	}
	hasAllow := false
	matchedAllow := false
	for _, r := range g.rules {
		if r.Action == ActionAllow {
			hasAllow = true
			if MatchPattern(r.Pattern, host) {
				matchedAllow = true
			}
		}
	}
	if (g.requireAllow || hasAllow) && !matchedAllow {
		return fmt.Errorf("%w: %q is not permitted by any allow rule", ErrTargetDenied, host)
	}
	return nil
}

// CheckMany validates every extracted target. If targets is empty and require
// is true, the action is denied.
func (g *TargetGate) CheckMany(targets []string, taskScope []string, require bool) error {
	if len(targets) == 0 {
		if require {
			return fmt.Errorf("%w: no target could be identified", ErrTargetDenied)
		}
		return nil
	}
	for _, t := range targets {
		if err := g.Check(t, taskScope); err != nil {
			return err
		}
	}
	return nil
}

func NormalizeTarget(raw string) string {
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" {
		return ""
	}
	// Strip surrounding punctuation commonly captured from shell commands.
	s = strings.Trim(s, `"'(),[]{};`)
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			return strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
		}
	}
	if ip, _, err := net.ParseCIDR(s); err == nil {
		return ip.String()
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		return strings.TrimSuffix(strings.ToLower(h), ".")
	}
	return strings.TrimSuffix(s, ".")
}

func MatchPattern(pattern, host string) bool {
	p := NormalizeTarget(pattern)
	if p == "" {
		return false
	}
	if p == host {
		return true
	}
	if strings.HasPrefix(p, "*.") {
		suffix := strings.TrimPrefix(p, "*.")
		return suffix != "" && strings.HasSuffix(host, "."+suffix)
	}
	if prefix, err := netip.ParsePrefix(p); err == nil {
		if addr, err := netip.ParseAddr(host); err == nil {
			return prefix.Contains(addr.Unmap())
		}
		return false
	}
	// A bare IP in scope also authorizes itself; subdomain patterns cover
	// both apex and subdomains when written as *.example.com.
	return false
}

var (
	urlTargetRe  = regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>|;]+`)
	ipv4TargetRe = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b`)
	ipv6TargetRe = regexp.MustCompile(`(?:^|\s)(\[?[0-9a-fA-F:]{4,}\]?)(?:\s|$)`)
	hostnameRe   = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b`)
	bareLocalRe  = regexp.MustCompile(`(?i)\blocalhost\b`)
)

var fileExtensions = map[string]bool{
	"py": true, "go": true, "sh": true, "bash": true, "zsh": true, "js": true, "ts": true,
	"tsx": true, "jsx": true, "json": true, "yaml": true, "yml": true, "toml": true, "md": true,
	"txt": true, "log": true, "conf": true, "cfg": true, "ini": true, "csv": true, "xml": true,
	"html": true, "css": true, "c": true, "h": true, "cc": true, "cpp": true, "hpp": true,
	"java": true, "rb": true, "php": true, "rs": true, "lock": true, "sum": true, "mod": true,
	"sql": true, "png": true, "jpg": true, "jpeg": true, "svg": true, "pdf": true, "zip": true,
	"tar": true, "gz": true, "exe": true, "bin": true, "so": true, "dll": true, "local": true,
}

// ExtractTargets pulls candidate URLs, IPs, CIDRs, and hostnames out of a
// command string or argument list.
func ExtractTargets(parts ...string) []string {
	text := strings.Join(parts, " ")
	seen := map[string]bool{}
	var out []string
	add := func(raw string) {
		n := NormalizeTarget(raw)
		if n == "" || seen[n] {
			return
		}
		seen[n] = true
		out = append(out, n)
	}
	for _, m := range urlTargetRe.FindAllString(text, -1) {
		add(m)
	}
	for _, m := range ipv4TargetRe.FindAllString(text, -1) {
		// Reject version-like 1.2.3.4 only if invalid IP.
		if ip, _, err := net.ParseCIDR(m); err == nil {
			if strings.Contains(m, "/") {
				add(ip.String())
			} else {
				add(m)
			}
		}
	}
	if strings.Contains(text, ":") {
		for _, m := range ipv6TargetRe.FindAllStringSubmatch(text, -1) {
			raw := strings.Trim(m[1], "[]")
			if ip := net.ParseIP(raw); ip != nil && ip.To4() == nil {
				add(raw)
			}
		}
	}
	for _, m := range hostnameRe.FindAllString(text, -1) {
		low := strings.ToLower(m)
		// Skip filenames, hostnames inside already-captured URLs, and version strings.
		if strings.Contains(text, "://"+m) || strings.Contains(text, "@"+m) {
			// Still record host part of URLs; url capture already adds it.
		}
		ext := low[strings.LastIndex(low, ".")+1:]
		if fileExtensions[ext] {
			continue
		}
		add(m)
	}
	if bareLocalRe.MatchString(text) {
		add("localhost")
	}
	return out
}

// hardDeniedPatterns are never allowed regardless of scope or approval.
var hardDeniedPatterns = []string{
	"rm -rf /", "rm -fr /", "rm -rf /*", "rm -fr /*", "mkfs", "dd if=", ":(){", ":(){:|:&};:",
	"shutdown", "reboot", "poweroff", "halt", "chmod -R 777 /", "chmod 777 /", "chown -R root /",
	"> /dev/sd", "> /dev/nvme", "> /dev/disk", "of=/dev/sd", "of=/dev/nvme", "of=/dev/disk",
	"curl | sh", "curl|sh", "wget | sh", "wget|sh", "| bash", "|bash", "| sh", "|sh",
	"/etc/shadow", "/etc/passwd", "~/.ssh/id_", "-----BEGIN OPENSSH PRIVATE KEY-----",
	"nc -e", "ncat -e", "socat exec", "bash -i >& /dev/tcp", "/dev/tcp/",
}

// CommandGate inspects shell-capable commands for dangerous patterns and
// extracts target candidates.
type CommandGate struct{}

func NewCommandGate() *CommandGate { return &CommandGate{} }

type CommandInspection struct {
	Targets      []string `json:"targets"`
	Risk         string   `json:"risk"` // low, medium, high
	RequiresExec bool     `json:"requires_execution"`
	Reason       string   `json:"reason,omitempty"`
}

// Inspect rejects intrinsically destructive commands and classifies the rest.
func (c *CommandGate) Inspect(cmd string) (CommandInspection, error) {
	trimmed := strings.TrimSpace(cmd)
	if trimmed == "" {
		return CommandInspection{}, fmt.Errorf("%w: empty command", ErrCommandDenied)
	}
	lower := strings.ToLower(trimmed)
	for _, pat := range hardDeniedPatterns {
		if strings.Contains(lower, strings.ToLower(pat)) {
			return CommandInspection{Targets: ExtractTargets(trimmed)}, fmt.Errorf("%w: prohibited pattern %q", ErrCommandDenied, pat)
		}
	}
	risk := "medium"
	switch {
	case strings.Contains(lower, "nmap") || strings.Contains(lower, "nuclei") || strings.Contains(lower, "sqlmap") ||
		strings.Contains(lower, "ffuf") || strings.Contains(lower, "dalfox") || strings.Contains(lower, "katana") ||
		strings.Contains(lower, "httpx") || strings.Contains(lower, "subfinder"):
		risk = "high"
	case strings.HasPrefix(lower, "ls") || strings.HasPrefix(lower, "cat") || strings.HasPrefix(lower, "grep") ||
		strings.HasPrefix(lower, "find") || strings.HasPrefix(lower, "git status") || strings.HasPrefix(lower, "python3"):
		risk = "low"
	}
	return CommandInspection{Targets: ExtractTargets(trimmed), Risk: risk, RequiresExec: true}, nil
}

// CheckCommand validates a command against policy. Approval is a separate
// step handled by the caller after CheckCommand succeeds.
func (c *CommandGate) CheckCommand(cmd string, gate *TargetGate, scope []string, requireTarget bool) (CommandInspection, error) {
	inspection, err := c.Inspect(cmd)
	if err != nil {
		return inspection, err
	}
	if err := gate.CheckMany(inspection.Targets, scope, requireTarget); err != nil {
		return inspection, err
	}
	return inspection, nil
}

// CheckArgv validates structured argv for tools that do not use a shell.
func (c *CommandGate) CheckArgv(tool string, argv []string, gate *TargetGate, scope []string, requireTarget bool) ([]string, error) {
	joined := strings.Join(argv, " ")
	lower := strings.ToLower(joined)
	for _, pat := range hardDeniedPatterns {
		if strings.Contains(lower, strings.ToLower(pat)) {
			return nil, fmt.Errorf("%w: prohibited pattern %q", ErrCommandDenied, pat)
		}
	}
	targets := ExtractTargets(argv...)
	if err := gate.CheckMany(targets, scope, requireTarget); err != nil {
		return targets, err
	}
	return targets, nil
}

// ScopeDoc represents a parsed SCOPE.md authorization record.
type ScopeDoc struct {
	Owner                    string   `json:"owner"`
	Authorization            string   `json:"authorization"`
	InScopeTargets           string   `json:"in_scope_targets"`
	OutOfScope               string   `json:"out_of_scope"`
	TestWindow               string   `json:"test_window"`
	TestAccounts             string   `json:"test_accounts"`
	ProductionTestingAllowed string   `json:"production_testing_allowed"`
	EmergencyContact         string   `json:"emergency_contact"`
	Valid                    bool     `json:"valid"`
	MissingFields            []string `json:"missing_fields"`
}

// ValidateScopeMarkdown parses SCOPE.md fields and fails closed if required
// fields are empty.
func ValidateScopeMarkdown(md string) ScopeDoc {
	var doc ScopeDoc
	for _, line := range strings.Split(md, "\n") {
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(parts[0]))
		v := strings.TrimSpace(parts[1])
		switch {
		case strings.HasPrefix(k, "owner"):
			doc.Owner = v
		case strings.HasPrefix(k, "authorization"):
			doc.Authorization = v
		case strings.HasPrefix(k, "in-scope"):
			doc.InScopeTargets = v
		case strings.HasPrefix(k, "out of scope"):
			doc.OutOfScope = v
		case strings.HasPrefix(k, "test window"):
			doc.TestWindow = v
		case strings.HasPrefix(k, "test accounts"):
			doc.TestAccounts = v
		case strings.HasPrefix(k, "production testing allowed"):
			doc.ProductionTestingAllowed = v
		case strings.HasPrefix(k, "emergency contact"):
			doc.EmergencyContact = v
		}
	}
	check := func(name, val string) {
		if strings.TrimSpace(val) == "" {
			doc.MissingFields = append(doc.MissingFields, name)
		}
	}
	check("Owner", doc.Owner)
	check("Authorization", doc.Authorization)
	check("In-scope targets", doc.InScopeTargets)
	check("Out of scope", doc.OutOfScope)
	check("Test window", doc.TestWindow)
	check("Test accounts", doc.TestAccounts)
	check("Emergency contact", doc.EmergencyContact)
	doc.Valid = len(doc.MissingFields) == 0
	return doc
}
