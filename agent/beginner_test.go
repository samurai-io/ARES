package agent

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/samurai-io/ares/db"
	"github.com/samurai-io/ares/intercept"
	"github.com/samurai-io/ares/sandbox"
)

func seedVerifiedProject(t *testing.T, store db.Store, kind, target string) db.Project {
	t.Helper()
	now := time.Now().UTC()
	p, err := store.CreateProject(context.Background(), db.Project{
		Name:                 "Test " + target,
		Kind:                 kind,
		Target:               target,
		OwnerName:            "Test Owner",
		PermissionNote:       "Unit test written authorization",
		PermissionRecordedBy: "tester",
		PermissionRecordedAt: &now,
		VerificationMethod:   map[string]string{"website": "dns_txt", "local_repo": "local_repo"}[kind],
		VerificationToken:    "tok-test-123456",
		VerificationStatus:   "verified",
		VerifiedAt:           &now,
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestBeginnerModeDefaultsOnAndBlocksUnsafeTools(t *testing.T) {
	ctx := context.Background()
	c, _ := db.NewCipher("k")
	store := db.NewMemoryStore(c)
	_ = SeedDefaults(ctx, store)
	if !BeginnerModeEnabled(ctx, store) {
		t.Fatal("expected Beginner Mode enabled by default")
	}
	pol, _ := sandbox.LoadPolicyFromEnv(func(string) string { return "" })
	proj := seedVerifiedProject(t, store, "website", "example.org")
	task, err := store.CreateTask(ctx, db.Task{
		ProjectID: proj.ID, Title: "Safe", Goal: "Check headers", Scope: []string{"example.org"},
		Workflow: "safe_website_check", BeginnerMode: true, Status: "running",
	})
	if err != nil {
		t.Fatal(err)
	}
	ec := ToolExecContext{TaskID: task.ID, AgentID: "worker", Store: store, Policy: pol, WorkspaceRoot: t.TempDir()}

	for _, blocked := range []string{"exploit_poc", "sqlmap", "dalfox", "ffuf", "nmap", "shell", "python", "ghidra", "mcp_invoke", "tool_unlock"} {
		if _, err := ExecuteTool(ctx, ec, blocked, map[string]any{"target": "https://example.org", "command": "echo x", "tool": "sqlmap"}); err == nil {
			t.Fatalf("expected tool %q blocked in Beginner Mode", blocked)
		}
	}
	// Blocked aggressive flags on otherwise allowed tools.
	for _, bad := range []struct {
		tool string
		argv []string
	}{
		{"nuclei", []string{"nuclei", "-tags", "dos", "https://example.org"}},
		{"nuclei", []string{"nuclei", "-tags=exploit,rce", "https://example.org"}},
		{"git", []string{"git", "config", "--list"}},
		{"httpx", []string{"httpx", "hydra", "https://example.org"}},
		{"httpx", []string{"httpx", "slowloris", "https://example.org"}},
	} {
		if err := CheckBeginnerTool(bad.tool, "", bad.argv); !errors.Is(err, ErrBeginnerModeBlocked) {
			t.Fatalf("expected %s %v blocked in Beginner Mode, got %v", bad.tool, bad.argv, err)
		}
	}
	// Safe tools allowed.
	for _, ok := range []struct {
		tool string
		argv []string
	}{
		{"httpx", []string{"httpx", "-silent", "https://example.org"}},
		{"git", []string{"git", "status"}},
		{"nuclei", []string{"nuclei", "-tags", "headers,misconfig", "https://example.org"}},
	} {
		if err := CheckBeginnerTool(ok.tool, "", ok.argv); err != nil {
			t.Fatalf("expected safe call %s %v allowed, got %v", ok.tool, ok.argv, err)
		}
	}
	// Even if global Beginner Mode is later disabled, a task started in Beginner Mode stays locked.
	_ = store.SetSetting(ctx, SettingBeginnerMode, "false", false)
	if _, err := ExecuteTool(ctx, ec, "exploit_poc", map[string]any{"target": "https://example.org", "command": "echo x"}); err == nil {
		t.Fatal("task created in Beginner Mode must stay locked to Beginner Mode")
	}
}

func TestProjectAuthorizationGateFailClosed(t *testing.T) {
	ctx := context.Background()
	c, _ := db.NewCipher("k")
	store := db.NewMemoryStore(c)
	_ = SeedDefaults(ctx, store)
	pol, _ := sandbox.LoadPolicyFromEnv(func(string) string { return "" })
	eng := NewEngine(store, nil, nil, pol, nil)

	// Missing project_id rejected.
	if _, err := eng.StartTask(ctx, db.Task{Goal: "Check site", Scope: []string{"example.org"}}); !errors.Is(err, ErrOwnershipRequired) {
		t.Fatalf("expected ErrOwnershipRequired, got %v", err)
	}
	// Pending verification rejected.
	pending, _ := store.CreateProject(ctx, db.Project{
		Name: "Unverified", Kind: "website", Target: "example.org",
		VerificationMethod: "dns_txt", VerificationToken: "tok", VerificationStatus: "pending",
	})
	if _, err := eng.StartTask(ctx, db.Task{ProjectID: pending.ID, Goal: "Check site", Scope: []string{"example.org"}}); !errors.Is(err, ErrOwnershipRequired) {
		t.Fatalf("expected ErrOwnershipRequired for pending project, got %v", err)
	}
	// Verified but no recorded permission rejected.
	now := time.Now().UTC()
	noPerm, _ := store.CreateProject(ctx, db.Project{
		Name: "NoPerm", Kind: "website", Target: "example.org",
		VerificationMethod: "dns_txt", VerificationToken: "tok", VerificationStatus: "verified", VerifiedAt: &now,
	})
	if _, err := eng.StartTask(ctx, db.Task{ProjectID: noPerm.ID, Goal: "Check site", Scope: []string{"example.org"}}); !errors.Is(err, ErrPermissionRequired) {
		t.Fatalf("expected ErrPermissionRequired, got %v", err)
	}
	// Expired permission rejected.
	past := now.Add(-time.Hour)
	expired, _ := store.CreateProject(ctx, db.Project{
		Name: "Expired", Kind: "website", Target: "example.org",
		OwnerName: "Owner", PermissionRecordedBy: "admin", PermissionRecordedAt: &past, PermissionExpiresAt: &past,
		VerificationMethod: "dns_txt", VerificationToken: "tok", VerificationStatus: "verified", VerifiedAt: &now,
	})
	if _, err := eng.StartTask(ctx, db.Task{ProjectID: expired.ID, Goal: "Check site", Scope: []string{"example.org"}}); !errors.Is(err, ErrPermissionRequired) {
		t.Fatalf("expected ErrPermissionRequired for expired permission, got %v", err)
	}
	// Mismatched scope or wildcard rejected.
	verified := seedVerifiedProject(t, store, "website", "example.org")
	if _, err := eng.StartTask(ctx, db.Task{ProjectID: verified.ID, Goal: "Check", Scope: []string{"other.org"}}); !errors.Is(err, ErrScopeMismatch) {
		t.Fatalf("expected ErrScopeMismatch for wrong target, got %v", err)
	}
	if _, err := eng.StartTask(ctx, db.Task{ProjectID: verified.ID, Goal: "Check", Scope: []string{"*.example.org"}}); !errors.Is(err, ErrScopeMismatch) {
		t.Fatalf("expected ErrScopeMismatch for wildcard, got %v", err)
	}
	// Non-beginner workflow rejected in Beginner Mode.
	if _, err := eng.StartTask(ctx, db.Task{ProjectID: verified.ID, Goal: "Attack", Scope: []string{"example.org"}, Workflow: "exploitation", Authorized: true}); !errors.Is(err, ErrBeginnerModeBlocked) {
		t.Fatalf("expected ErrBeginnerModeBlocked for exploitation workflow, got %v", err)
	}
	// Block rules still apply even on verified projects.
	_, _ = store.AddTargetRule(ctx, intercept.TargetRule{Pattern: "example.org", Action: intercept.ActionBlock})
	if _, err := eng.StartTask(ctx, db.Task{ProjectID: verified.ID, Goal: "Check", Scope: []string{"example.org"}}); !errors.Is(err, intercept.ErrTargetDenied) {
		t.Fatalf("expected block rule to override verified project, got %v", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestOwnershipVerifiers(t *testing.T) {
	ctx := context.Background()
	tok := "0123456789abcdef0123456789abcdef"

	// DNS TXT happy and fail paths.
	dnsProj := db.Project{Kind: "website", Target: "mysite.example", VerificationMethod: "dns_txt", VerificationToken: tok}
	vOK := &OwnershipVerifier{LookupTXT: func(_ context.Context, name string) ([]string, error) {
		if name == "_ares-verify.mysite.example" {
			return []string{"ares-verify=" + tok}, nil
		}
		return nil, nil
	}}
	if err := VerifyProjectOwnership(ctx, nil, "", dnsProj, vOK); err != nil {
		t.Fatalf("DNS verify should succeed: %v", err)
	}
	vBad := &OwnershipVerifier{LookupTXT: func(_ context.Context, _ string) ([]string, error) {
		return []string{"ares-verify=wrong"}, nil
	}}
	if err := VerifyProjectOwnership(ctx, nil, "", dnsProj, vBad); err == nil {
		t.Fatal("DNS verify should reject wrong token")
	}

	// File upload happy and fail paths.
	fileProj := db.Project{Kind: "website", Target: "127.0.0.1", VerificationMethod: "file_upload", VerificationToken: tok}
	vFileOK := &OwnershipVerifier{
		AllowLocal: true,
		HTTPClient: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("ares-verify=" + tok + "\n")), Header: make(http.Header)}, nil
		})},
	}
	if err := VerifyProjectOwnership(ctx, nil, "", fileProj, vFileOK); err != nil {
		t.Fatalf("file verify should succeed: %v", err)
	}
	vFileBad := &OwnershipVerifier{
		AllowLocal: true,
		HTTPClient: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("nope")), Header: make(http.Header)}, nil
		})},
	}
	if err := VerifyProjectOwnership(ctx, nil, "", fileProj, vFileBad); err == nil {
		t.Fatal("file verify should reject wrong token")
	}

	// Local repo happy, wrong token, traversal, and symlink escape.
	ws := t.TempDir()
	repo := filepath.Join(ws, "demo-app")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "secret.txt")
	_ = os.WriteFile(outsideFile, []byte(tok), 0o600)

	repoProj := db.Project{Kind: "local_repo", Target: "demo-app", VerificationMethod: "local_repo", VerificationToken: tok}
	// Missing file fails.
	if err := VerifyProjectOwnership(ctx, nil, ws, repoProj, nil); err == nil {
		t.Fatal("local repo verify should fail without .ares-verify")
	}
	// Symlink marker fails.
	marker := filepath.Join(repo, VerificationFileName)
	_ = os.Symlink(outsideFile, marker)
	if err := VerifyProjectOwnership(ctx, nil, ws, repoProj, nil); err == nil {
		t.Fatal("local repo verify must reject symlink marker")
	}
	_ = os.Remove(marker)
	// Valid marker succeeds.
	if err := os.WriteFile(marker, []byte(tok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyProjectOwnership(ctx, nil, ws, repoProj, nil); err != nil {
		t.Fatalf("local repo verify should succeed: %v", err)
	}
	// Traversal rejected during normalization.
	if _, err := NormalizeProjectTarget("local_repo", "../etc"); err == nil {
		t.Fatal("traversal path must be rejected")
	}
}
