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

func TestToolGovernanceVisibilityDeferredAndApproval(t *testing.T) {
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
	// Lab mode policy so no container is needed; execution paths still go
	// through governance gates before touching the runner.
	pol.LabMode = true
	task, _ := store.CreateTask(ctx, db.Task{Title: "Gov", Goal: "Review", Status: "running", Scope: []string{"*.example.org"}})
	ec := ToolExecContext{TaskID: task.ID, AgentID: "worker", Store: store, Policy: pol, WorkspaceRoot: t.TempDir()}

	// Deferred tool denied until unlocked.
	if _, err := ExecuteTool(ctx, ec, "sqlmap", map[string]any{"target": "https://app.example.org/?id=1"}); err == nil || !strings.Contains(err.Error(), "deferred") {
		t.Fatalf("expected deferred denial, got %v", err)
	}
	// Unlock for this agent/task, then out-of-scope target is still denied.
	if _, err := ExecuteTool(ctx, ec, "tool_unlock", map[string]any{"tool": "sqlmap"}); err != nil {
		t.Fatalf("tool_unlock failed: %v", err)
	}
	if _, err := ExecuteTool(ctx, ec, "sqlmap", map[string]any{"target": "https://evil.example.net/?id=1"}); err == nil {
		t.Fatalf("expected out-of-scope denial after unlock")
	}
	// Unlock is task/agent scoped.
	otherEC := ec
	otherEC.AgentID = "auto"
	if _, err := ExecuteTool(ctx, otherEC, "sqlmap", map[string]any{"target": "https://app.example.org/?id=1"}); err == nil || !strings.Contains(err.Error(), "deferred") {
		t.Fatalf("expected unlock scoped to worker, got %v", err)
	}

	// Global tool disable blocks execution and is audited.
	tl, _ := store.GetTool(ctx, "asset_lookup")
	tl.Enabled = false
	_, _ = store.UpsertTool(ctx, tl)
	if _, err := ExecuteTool(ctx, ec, "asset_lookup", map[string]any{}); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("expected disabled denial, got %v", err)
	}

	// Agent shell toggle blocks shell-capable tools.
	worker, _ := store.GetAgent(ctx, "worker")
	worker.ShellEnabled = false
	_, _ = store.UpdateAgentConfig(ctx, worker, "tester", "disable shell")
	if _, err := ExecuteTool(ctx, ec, "python", map[string]any{"code": "print(1)"}); err == nil || !strings.Contains(err.Error(), "shell access is disabled") {
		t.Fatalf("expected shell toggle denial, got %v", err)
	}

	// Approvals are exact per task/agent/tool/payload; a changed payload needs
	// a new approval.
	worker.ShellEnabled = true
	_, _ = store.UpdateAgentConfig(ctx, worker, "tester", "enable shell")
	_, err = ExecuteTool(ctx, ec, "python", map[string]any{"code": "print(1)"})
	if !errors.Is(err, intercept.ErrApprovalNeeded) {
		t.Fatalf("expected approval needed, got %v", err)
	}
	aps, _ := store.ListApprovals(ctx)
	if len(aps) != 1 || aps[0].Status != "pending" {
		t.Fatalf("expected one pending approval, got %+v", aps)
	}
	// Approve it, then the identical call proceeds to the runner (which errors
	// only because none is wired in this test).
	_, _ = store.DecideApproval(ctx, aps[0].ID, "approved", "tester")
	_, err = ExecuteTool(ctx, ec, "python", map[string]any{"code": "print(1)"})
	if err == nil || !strings.Contains(err.Error(), "sandbox runner") {
		t.Fatalf("expected execution past approval to runner, got %v", err)
	}
	// Different code still requires approval.
	_, err = ExecuteTool(ctx, ec, "python", map[string]any{"code": "print(2)"})
	if !errors.Is(err, intercept.ErrApprovalNeeded) {
		t.Fatalf("expected new approval for changed payload, got %v", err)
	}

	// Audit log recorded denials and pending approvals.
	audit, _ := store.ListAudit(ctx, 100)
	statuses := map[string]bool{}
	for _, a := range audit {
		statuses[a.Status] = true
	}
	for _, want := range []string{"denied", "ok", "pending_approval"} {
		if !statuses[want] {
			t.Fatalf("missing audit status %s in %+v", want, audit)
		}
	}
}

func TestToolSearchAndDefaultParams(t *testing.T) {
	ctx := context.Background()
	c, _ := db.NewCipher("k")
	store := db.NewMemoryStore(c)
	_ = SeedDefaults(ctx, store)
	pol, _ := sandbox.LoadPolicyFromEnv(func(string) string { return "" })
	pol.LabMode = true
	ec := ToolExecContext{AgentID: "worker", Store: store, Policy: pol, WorkspaceRoot: t.TempDir()}
	out, err := ExecuteTool(ctx, ec, "tool_search", map[string]any{"query": "nmap"})
	if err != nil || !strings.Contains(out, `"nmap"`) || !strings.Contains(out, `"deferred":false`) {
		t.Fatalf("tool_search output unexpected: %v %s", err, out)
	}
}
