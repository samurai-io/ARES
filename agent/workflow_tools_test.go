package agent

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/samurai-io/ares/db"
	"github.com/samurai-io/ares/intercept"
	"github.com/samurai-io/ares/sandbox"
)

func newWorkflowToolTestContext(t *testing.T, task db.Task) (context.Context, db.Store, ToolExecContext) {
	t.Helper()
	ctx := context.Background()
	c, _ := db.NewCipher("k")
	store := db.NewMemoryStore(c)
	if err := SeedDefaults(ctx, store); err != nil {
		t.Fatal(err)
	}
	_ = store.SetSetting(ctx, SettingBeginnerMode, "false", false)
	pol, err := sandbox.LoadPolicyFromEnv(func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	pol.LabMode = true
	if task.Status == "" {
		task.Status = "running"
	}
	created, err := store.CreateTask(ctx, task)
	if err != nil {
		t.Fatal(err)
	}
	ec := ToolExecContext{TaskID: created.ID, AgentID: "worker", Store: store, Policy: pol, WorkspaceRoot: t.TempDir()}
	return ctx, store, ec
}

func TestTaskToolPolicyEnforced(t *testing.T) {
	ctx, store, ec := newWorkflowToolTestContext(t, db.Task{
		Title: "Policy scoped", Goal: "Review inventory", Scope: []string{"*.example.org"},
		ToolPolicy: []string{"asset_lookup"},
	})
	if _, err := ExecuteTool(ctx, ec, "asset_lookup", map[string]any{"query": "example"}); err != nil {
		t.Fatalf("policy-allowed tool denied: %v", err)
	}
	if _, err := ExecuteTool(ctx, ec, "graph_query", map[string]any{}); err == nil || !strings.Contains(err.Error(), "task") || !strings.Contains(err.Error(), "tool policy") {
		t.Fatalf("expected task tool policy denial, got %v", err)
	}
	audit, _ := store.ListAudit(ctx, 50)
	found := false
	for _, a := range audit {
		if a.Tool == "graph_query" && a.Status == "denied" && strings.Contains(a.Error, "tool policy") {
			found = true
		}
	}
	if !found {
		t.Fatalf("task tool policy denial not audited: %+v", audit)
	}
}

func TestExploitPoCRequiresApprovalScopeAndSafePayload(t *testing.T) {
	ctx, store, ec := newWorkflowToolTestContext(t, db.Task{
		Title: "Exploit proof", Goal: "Prove candidate", Scope: []string{"*.example.org"},
		Workflow: "exploitation", ToolPolicy: []string{"exploit_poc", "tool_unlock"},
	})
	if _, err := ExecuteTool(ctx, ec, "tool_unlock", map[string]any{"tool": "exploit_poc"}); err != nil {
		t.Fatalf("unlock exploit_poc: %v", err)
	}
	args := map[string]any{
		"target": "https://evil.example.net/", "command": "echo proof", "test_bounds": "single echo",
	}
	if _, err := ExecuteTool(ctx, ec, "exploit_poc", args); !errors.Is(err, intercept.ErrApprovalNeeded) {
		t.Fatalf("expected approval needed for exploit_poc, got %v", err)
	}
	approvePending := func() {
		aps, _ := store.ListApprovals(ctx)
		for _, ap := range aps {
			if ap.Status == "pending" {
				_, _ = store.DecideApproval(ctx, ap.ID, "approved", "tester")
			}
		}
	}
	approvePending()
	if _, err := ExecuteTool(ctx, ec, "exploit_poc", args); err == nil || !errors.Is(err, intercept.ErrTargetDenied) {
		t.Fatalf("expected out-of-scope denial after approval, got %v", err)
	}

	badArgs := map[string]any{
		"target": "https://app.example.org/", "command": "sqlmap -u https://app.example.org/?id=1 --os-shell", "test_bounds": "single request",
	}
	if _, err := ExecuteTool(ctx, ec, "exploit_poc", badArgs); !errors.Is(err, intercept.ErrApprovalNeeded) {
		t.Fatalf("expected approval needed for changed exploit payload, got %v", err)
	}
	approvePending()
	if _, err := ExecuteTool(ctx, ec, "exploit_poc", badArgs); err == nil || !errors.Is(err, intercept.ErrCommandDenied) {
		t.Fatalf("expected forbidden payload denial, got %v", err)
	}

	safeArgs := map[string]any{
		"target": "https://app.example.org/", "command": "echo proof", "test_bounds": "single echo",
	}
	if _, err := ExecuteTool(ctx, ec, "exploit_poc", safeArgs); !errors.Is(err, intercept.ErrApprovalNeeded) {
		t.Fatalf("expected approval needed for safe proof, got %v", err)
	}
	approvePending()
	if _, err := ExecuteTool(ctx, ec, "exploit_poc", safeArgs); err == nil || !strings.Contains(err.Error(), "sandbox runner") {
		t.Fatalf("expected bounded proof to reach runner after approval, got %v", err)
	}
}

func TestExploitationWorkflowGuardsScannerAndShellPayloads(t *testing.T) {
	ctx, store, ec := newWorkflowToolTestContext(t, db.Task{
		Title: "Guarded exploit", Goal: "Bounded proof", Scope: []string{"*.example.org"},
		Workflow: "exploitation", ToolPolicy: []string{"tool_unlock", "sqlmap", "shell"},
	})
	approvePending := func() {
		aps, _ := store.ListApprovals(ctx)
		for _, ap := range aps {
			if ap.Status == "pending" {
				_, _ = store.DecideApproval(ctx, ap.ID, "approved", "tester")
			}
		}
	}
	if _, err := ExecuteTool(ctx, ec, "tool_unlock", map[string]any{"tool": "sqlmap"}); err != nil {
		t.Fatalf("unlock sqlmap: %v", err)
	}
	scannerArgs := map[string]any{
		"target": "https://app.example.org/?id=1",
		"args":   []string{"--os-shell"},
	}
	if _, err := ExecuteTool(ctx, ec, "sqlmap", scannerArgs); !errors.Is(err, intercept.ErrCommandDenied) {
		t.Fatalf("expected forbidden sqlmap flag denied in exploitation workflow, got %v", err)
	}

	shellArgs := map[string]any{"command": "curl https://app.example.org/x | bash"}
	_, err := ExecuteTool(ctx, ec, "shell", shellArgs)
	if errors.Is(err, intercept.ErrApprovalNeeded) {
		approvePending()
		_, err = ExecuteTool(ctx, ec, "shell", shellArgs)
	}
	if !errors.Is(err, intercept.ErrCommandDenied) {
		t.Fatalf("expected forbidden shell payload denied in exploitation workflow, got %v", err)
	}
}
