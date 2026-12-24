package agent

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/samurai-io/ares/db"
	"github.com/samurai-io/ares/egress"
	"github.com/samurai-io/ares/intercept"
)

const (
	SettingBeginnerMode         = "safety.beginner_mode"
	BeginnerDisableConfirmToken = "I_UNDERSTAND_DISABLE_BEGINNER_MODE"
	VerificationFileName        = ".ares-verify"
	VerificationWellKnownPath   = "/.well-known/ares-verify.txt"
	VerificationDNSPrefix       = "_ares-verify."
)

var (
	ErrOwnershipRequired  = errors.New("verified project ownership is required before running any check")
	ErrPermissionRequired = errors.New("recorded written permission is required before running any check")
	ErrScopeMismatch      = errors.New("requested scope must stay inside the verified project target")
	ErrBeginnerModeBlocked = errors.New("action is blocked while Beginner Mode is enabled (code review and non-destructive checks only)")
)

// BeginnerAllowedTools is the strict allow-list enforced in Beginner Mode.
// Exploitation, active injection, fuzzing, brute-force, arbitrary shell/python,
// reverse engineering, MCP invocation, and deferred tool unlocks are excluded.
var BeginnerAllowedTools = map[string]bool{
	"asset_lookup":    true,
	"asset_upsert":    true,
	"graph_query":     true,
	"fact_record":     true,
	"finding_propose": true,
	"evidence_attach": true,
	"traffic_lookup":  true,
	"trace_search":    true,
	"workspace_read":  true,
	"cross_task_list": true,
	"skill_search":    true,
	"tool_search":     true,
	"git":             true, // read-only subcommands only; config blocked in beginner mode
	"httpx":           true,
	"subfinder":       true,
	"katana":          true,
	"nuclei":          true, // intrusive/dos/exploit/brute-force tags rejected
	"web_search":      true,
	"web_fetch":       true,
}

var BeginnerAllowedWorkflows = map[string]bool{
	"safe_website_check": true,
	"safe_code_review":   true,
	"safe_retest":        true,
}

var beginnerForbiddenPatterns = []string{
	// Credential attacks / brute force
	"hydra", "medusa", "ncrack", "patator", "hashcat", "john ", "john\t",
	"crackmapexec", "secretsdump", "mimikatz", "evil-winrm", "kerbrute",
	"brute-force", "bruteforce", "brute_force", "password-spray",
	// Denial of service / load testing
	"hping3", "slowloris", "goldeneye", "wrk ", "hey ", "siege", "ab -n",
	"ddos", "flood", "stress-test", "dos-attack", "-tags dos",
	// Exploitation frameworks and destructive scanners
	"msfconsole", "msfvenom", "metasploit", "exploit_poc", "sqlmap",
	"dalfox", "ffuf", "gobuster", "dirb ", "nikto",
	"exploit", "rce", "intrusive", "--os-shell", "--os-pwn", "--dump",
	"--file-write", "--sql-shell",
	// Aggressive nuclei flags / tags
	"-severity critical", "-rl 1000", "-c 200",
}

var beginnerBlockedNucleiTags = []string{
	"dos", "exploit", "brute", "intrusive", "fuzz", "rce", "sqli", "xss", "lfi", "rfi", "ssrf", "ssti", "cred",
}

// BeginnerModeEnabled returns whether Beginner Mode is active. Defaults to true
// (fail-closed) when unset or unrecognized.
func BeginnerModeEnabled(ctx context.Context, store db.Store) bool {
	if store == nil {
		return true
	}
	raw, ok, err := store.GetSetting(ctx, SettingBeginnerMode)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "false", "0", "off", "no":
		return false
	default:
		return true
	}
}

// IsBeginnerWorkflow reports whether workflowID is allowed in Beginner Mode.
func IsBeginnerWorkflow(id string) bool {
	return BeginnerAllowedWorkflows[strings.TrimSpace(id)]
}

// CheckBeginnerTool enforces the Beginner Mode tool allow-list and blocks
// exploitation, credential-attack, and DoS patterns even if called directly.
func CheckBeginnerTool(toolName, command string, argv []string) error {
	if !BeginnerAllowedTools[toolName] {
		return fmt.Errorf("%w: tool %q is disabled in Beginner Mode", ErrBeginnerModeBlocked, toolName)
	}
	combined := strings.ToLower(strings.TrimSpace(command + " " + strings.Join(argv, " ")))
	if toolName == "git" && (strings.HasPrefix(combined, "git config") || containsToken(argv, "config")) {
		return fmt.Errorf("%w: git config is disabled in Beginner Mode", ErrBeginnerModeBlocked)
	}
	if toolName == "nuclei" {
		for i, a := range argv {
			low := strings.ToLower(a)
			if low == "-tags" || low == "-t" || low == "-tag" || strings.HasPrefix(low, "-tags=") || strings.HasPrefix(low, "-tag=") {
				val := low
				if (low == "-tags" || low == "-t" || low == "-tag") && i+1 < len(argv) {
					val = strings.ToLower(argv[i+1])
				}
				for _, bad := range beginnerBlockedNucleiTags {
					if strings.Contains(val, bad) {
						return fmt.Errorf("%w: nuclei template/tag %q is disabled in Beginner Mode", ErrBeginnerModeBlocked, bad)
					}
				}
			}
		}
	}
	for _, pat := range beginnerForbiddenPatterns {
		if strings.Contains(combined, pat) {
			return fmt.Errorf("%w: pattern %q is not permitted in Beginner Mode", ErrBeginnerModeBlocked, strings.TrimSpace(pat))
		}
	}
	return nil
}

func containsToken(list []string, want string) bool {
	for _, v := range list {
		if strings.EqualFold(strings.TrimSpace(v), want) {
			return true
		}
	}
	return false
}

// GenerateVerificationToken returns a fresh 32-char CSPRNG hex token.
func GenerateVerificationToken() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// NormalizeProjectTarget normalizes and validates a project target according to kind.
func NormalizeProjectTarget(kind, raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("target is required")
	}
	if strings.ContainsAny(raw, "\r\n\t\x00") {
		return "", errors.New("target contains invalid control characters")
	}
	switch kind {
	case "website":
		candidate := raw
		if strings.Contains(candidate, "://") {
			u, err := url.Parse(candidate)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
				return "", errors.New("enter a valid website domain or http/https URL")
			}
			candidate = u.Hostname()
		} else {
			candidate = strings.SplitN(candidate, "/", 2)[0]
			if h, _, err := net.SplitHostPort(candidate); err == nil {
				candidate = h
			}
		}
		host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(candidate)), ".")
		if host == "" || strings.Contains(host, "*") || strings.Contains(host, " ") || strings.Contains(host, "..") {
			return "", errors.New("wildcard or malformed website hosts are not allowed")
		}
		return host, nil
	case "local_repo":
		clean := strings.TrimPrefix(raw, "workspace://")
		clean = strings.TrimSpace(clean)
		if clean == "" || filepath.IsAbs(clean) || strings.HasPrefix(clean, "/") || strings.HasPrefix(clean, "\\") {
			return "", errors.New("local repo path must be relative to the allowed workspace root")
		}
		clean = filepath.ToSlash(filepath.Clean(clean))
		if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/../") {
			return "", errors.New("local repo path must stay inside the allowed workspace root")
		}
		return clean, nil
	default:
		return "", errors.New("project kind must be website or local_repo")
	}
}

// ValidateProjectAuthorization enforces ownership proof, recorded permission,
// and exact scope containment for every task, replay, and scheduled check.
func ValidateProjectAuthorization(ctx context.Context, store db.Store, projectID string, scope []string) (db.Project, error) {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return db.Project{}, fmt.Errorf("%w: attach a verified project_id", ErrOwnershipRequired)
	}
	proj, err := store.GetProject(ctx, projectID)
	if err != nil {
		return db.Project{}, fmt.Errorf("%w: project %q not found", ErrOwnershipRequired, projectID)
	}
	if !proj.IsVerified() {
		return db.Project{}, fmt.Errorf("%w: project %q has not passed ownership verification", ErrOwnershipRequired, proj.Name)
	}
	if !proj.HasValidPermission(time.Now().UTC()) {
		return db.Project{}, fmt.Errorf("%w: project %q has no active recorded permission", ErrPermissionRequired, proj.Name)
	}
	if len(scope) == 0 {
		return db.Project{}, fmt.Errorf("%w: at least one explicit target inside %q is required", ErrScopeMismatch, proj.Target)
	}
	for _, s := range scope {
		if !targetMatchesProject(proj, s) {
			return db.Project{}, fmt.Errorf("%w: %q does not match verified project target %q", ErrScopeMismatch, s, proj.Target)
		}
	}
	return proj, nil
}

func targetMatchesProject(proj db.Project, raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" || strings.Contains(s, "*") {
		return false
	}
	if proj.Kind == "local_repo" {
		rel := strings.TrimPrefix(s, "workspace://")
		clean := filepath.ToSlash(filepath.Clean(rel))
		return clean == proj.Target || strings.HasPrefix(clean, proj.Target+"/")
	}
	host := intercept.NormalizeTarget(s)
	return host != "" && strings.EqualFold(host, proj.Target)
}

// OwnershipVerifier performs bounded, read-only ownership checks for websites
// (DNS TXT or .well-known file upload) and local repos (.ares-verify token file).
type OwnershipVerifier struct {
	LookupTXT  func(ctx context.Context, name string) ([]string, error)
	HTTPClient *http.Client
	AllowLocal bool // test-only hook; production uses egress.Governor
}

func defaultVerifier(gov *egress.Governor) OwnershipVerifier {
	if gov == nil {
		gov = egress.NewGovernor(egress.Config{})
	}
	client := gov.NewClient(false)
	client.Timeout = 10 * time.Second
	baseRedirect := client.CheckRedirect
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 2 {
			return errors.New("too many redirects while verifying file")
		}
		if len(via) > 0 && !strings.EqualFold(req.URL.Hostname(), via[0].URL.Hostname()) {
			return errors.New("cross-host redirects are blocked during ownership verification")
		}
		if baseRedirect != nil {
			return baseRedirect(req, via)
		}
		return nil
	}
	return OwnershipVerifier{
		LookupTXT:  net.DefaultResolver.LookupTXT,
		HTTPClient: client,
	}
}

// VerifyProjectOwnership checks live ownership proof for p using v (or safe defaults).
func VerifyProjectOwnership(ctx context.Context, gov *egress.Governor, workspaceRoot string, p db.Project, custom *OwnershipVerifier) error {
	v := defaultVerifier(gov)
	if custom != nil {
		if custom.LookupTXT != nil {
			v.LookupTXT = custom.LookupTXT
		}
		if custom.HTTPClient != nil {
			v.HTTPClient = custom.HTTPClient
		}
		v.AllowLocal = custom.AllowLocal
	}
	token := strings.TrimSpace(p.VerificationToken)
	if token == "" {
		return errors.New("project has no verification token")
	}
	expectedKV := "ares-verify=" + token
	switch p.VerificationMethod {
	case "dns_txt":
		if p.Kind != "website" {
			return errors.New("DNS verification is only supported for website projects")
		}
		if _, err := netip.ParseAddr(p.Target); err == nil {
			return errors.New("DNS TXT verification requires a domain name, not an IP address")
		}
		dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		for _, host := range []string{VerificationDNSPrefix + p.Target, p.Target} {
			recs, err := v.LookupTXT(dctx, host)
			if err != nil {
				continue
			}
			for _, rec := range recs {
				if constantMatchToken(rec, token, expectedKV) {
					return nil
				}
			}
		}
		return fmt.Errorf("DNS TXT record %q with value %q was not found yet", VerificationDNSPrefix+p.Target, expectedKV)

	case "file_upload":
		if p.Kind != "website" {
			return errors.New("file upload verification is only supported for website projects")
		}
		if gov == nil {
			gov = egress.NewGovernor(egress.Config{})
		}
		probeURL := "https://" + p.Target + VerificationWellKnownPath
		if v.AllowLocal && (strings.HasPrefix(p.Target, "127.0.0.1") || p.Target == "localhost") {
			probeURL = "http://" + p.Target + VerificationWellKnownPath
		}
		if !v.AllowLocal {
			if _, err := gov.ValidateURL(ctx, probeURL, false); err != nil {
				return fmt.Errorf("verification URL blocked by safety policy: %w", err)
			}
		}
		fctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(fctx, http.MethodGet, probeURL, nil)
		if err != nil {
			return err
		}
		req.Header.Set("User-Agent", "ARES-Verifier/1.0")
		resp, err := v.HTTPClient.Do(req)
		if err != nil {
			return fmt.Errorf("could not fetch %s: %w", probeURL, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("expected HTTP 200 at %s, got %d", probeURL, resp.StatusCode)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if err != nil {
			return err
		}
		if constantMatchToken(string(body), token, expectedKV) {
			return nil
		}
		return fmt.Errorf("verification file at %s did not contain the expected token", probeURL)

	case "local_repo":
		if p.Kind != "local_repo" {
			return errors.New("local repo verification is only supported for local_repo projects")
		}
		if strings.TrimSpace(workspaceRoot) == "" {
			return errors.New("ARES_WORKSPACE_ROOT is not configured for local repo verification")
		}
		absRoot, err := filepath.EvalSymlinks(workspaceRoot)
		if err != nil {
			return fmt.Errorf("workspace root unavailable: %w", err)
		}
		candidate := filepath.Join(absRoot, filepath.FromSlash(p.Target))
		absRepo, err := filepath.EvalSymlinks(candidate)
		if err != nil {
			return fmt.Errorf("local repo %q was not found inside the workspace", p.Target)
		}
		rel, err := filepath.Rel(absRoot, absRepo)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return errors.New("local repo path escapes the allowed workspace root")
		}
		info, err := os.Stat(absRepo)
		if err != nil || !info.IsDir() {
			return fmt.Errorf("local repo %q is not a directory", p.Target)
		}
		markerPath := filepath.Join(absRepo, VerificationFileName)
		linfo, err := os.Lstat(markerPath)
		if err != nil {
			return fmt.Errorf("create %s inside %q containing your verification token", VerificationFileName, p.Target)
		}
		if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
			return errors.New("verification marker file must be a regular file, not a symlink")
		}
		f, err := os.Open(markerPath)
		if err != nil {
			return err
		}
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, 65536))
		if err != nil {
			return err
		}
		if constantMatchToken(string(data), token, expectedKV) {
			return nil
		}
		return fmt.Errorf("file %s in %q did not contain the expected token", VerificationFileName, p.Target)

	default:
		return fmt.Errorf("unsupported verification method %q", p.VerificationMethod)
	}
}

func constantMatchToken(raw, token, kv string) bool {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) == len(token) && subtle.ConstantTimeCompare([]byte(trimmed), []byte(token)) == 1 {
		return true
	}
	if len(trimmed) == len(kv) && subtle.ConstantTimeCompare([]byte(trimmed), []byte(kv)) == 1 {
		return true
	}
	for _, line := range strings.Split(trimmed, "\n") {
		l := strings.TrimSpace(line)
		if (len(l) == len(token) && subtle.ConstantTimeCompare([]byte(l), []byte(token)) == 1) ||
			(len(l) == len(kv) && subtle.ConstantTimeCompare([]byte(l), []byte(kv)) == 1) {
			return true
		}
	}
	return false
}
