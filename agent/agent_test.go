package agent

import (
	"context"
	"testing"
	"time"

	"github.com/samurai-io/ares/db"
	"github.com/samurai-io/ares/sandbox"
)

func TestSeedDefaultsHas20Agents(t *testing.T) {
	ctx := context.Background()
	c, _ := db.NewCipher("k")
	store := db.NewMemoryStore(c)
	if err := SeedDefaults(ctx, store); err != nil {
		t.Fatalf("SeedDefaults: %v", err)
	}
	agents, _ := store.ListAgents(ctx)
	var core, spec int
	for _, a := range agents {
		if a.Category == "core" {
			core++
		} else if a.Category == "specialized" {
			spec++
		}
	}
	if len(agents) != 20 || core != 8 || spec != 12 {
		t.Fatalf("expected 20 agents (8 core + 12 specialized), got total=%d core=%d specialized=%d", len(agents), core, spec)
	}
}

func TestEngineRunsTaskDeterministicallyAndExtractsShadowLesson(t *testing.T) {
	ctx := context.Background()
	c, _ := db.NewCipher("k")
	store := db.NewMemoryStore(c)
	_ = SeedDefaults(ctx, store)
	pol, err := sandbox.LoadPolicyFromEnv(func(string) string { return "" })
	if err != nil {
		t.Fatalf("LoadPolicyFromEnv: %v", err)
	}
	proj := seedVerifiedProject(t, store, "website", "example.org")
	eng := NewEngine(store, nil, nil, pol, nil)
	task, err := eng.StartTask(ctx, db.Task{
		ProjectID: proj.ID,
		Title:     "Log review",
		Goal:      "Review defensive authentication logs and inventory coverage",
		Scope:     []string{"example.org"},
	})
	if err != nil {
		t.Fatalf("StartTask: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		cur, _ := store.GetTask(ctx, task.ID)
		if cur.Status == "completed" {
			lessons, _ := store.ListLessons(ctx)
			if len(lessons) != 1 || lessons[0].Status != "shadow" {
				t.Fatalf("expected 1 shadow lesson, got %+v", lessons)
			}
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("task did not complete in time")
}

func TestSandboxRejectsInsecureOverrides(t *testing.T) {
	badCases := []map[string]string{
		{"ARES_SANDBOX": "off"},
		{"ARES_SANDBOX": "required", "ARES_ALLOW_UNISOLATED_DEV": "1"},
		{"ARES_UNTRUSTED_BOUNDARY": "0"},
		{"EGRESS_MODE": "off"},
		{"ARES_NOISE_PROFILE": "off"},
	}
	for _, env := range badCases {
		if _, err := sandbox.LoadPolicyFromEnv(func(k string) string { return env[k] }); err == nil {
			t.Fatalf("expected LoadPolicyFromEnv to reject %+v", env)
		}
	}
	// Explicit lab mode with confirmation starts and permits the toggles.
	labEnv := map[string]string{
		"ARES_SANDBOX":              "off",
		"ARES_ALLOW_UNISOLATED_DEV": "1",
		"ARES_LAB_MODE_CONFIRM":     sandbox.LabConfirmToken,
		"ARES_UNTRUSTED_BOUNDARY":   "0",
		"EGRESS_MODE":               "off",
		"ARES_NOISE_PROFILE":        "off",
		"ARES_TASK_BUDGET_TOKENS":   "0",
		"ARES_INTENT_BUDGET_TURNS":  "0",
	}
	pol, err := sandbox.LoadPolicyFromEnv(func(k string) string { return labEnv[k] })
	if err != nil {
		t.Fatalf("expected explicit lab mode accepted: %v", err)
	}
	if !pol.LabMode || pol.UntrustedBoundary || pol.TaskBudgetTokens != 0 {
		t.Fatalf("unexpected lab policy: %+v", pol)
	}
	// Zero budgets mean unlimited even in required mode.
	pol2, err := sandbox.LoadPolicyFromEnv(func(k string) string {
		if k == "ARES_TASK_BUDGET_TOKENS" {
			return "0"
		}
		return ""
	})
	if err != nil || pol2.TaskBudgetTokens != 0 {
		t.Fatalf("expected zero budget accepted as unlimited, got %+v err=%v", pol2, err)
	}
}
