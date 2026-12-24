package agent

import (
	"context"
	"testing"
	"time"

	"github.com/samurai-io/ares/db"
	"github.com/samurai-io/ares/intercept"
	"github.com/samurai-io/ares/sandbox"
)

func waitForStatus(t *testing.T, store db.Store, id string, want ...string) db.Task {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		cur, err := store.GetTask(context.Background(), id)
		if err == nil {
			for _, w := range want {
				if cur.Status == w {
					return cur
				}
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	cur, _ := store.GetTask(context.Background(), id)
	t.Fatalf("task %s did not reach %v (status=%s summary=%s)", id, want, cur.Status, cur.Summary)
	return cur
}

func TestRecoverResetsStaleIntentsAndRestartsQueuedTasks(t *testing.T) {
	ctx := context.Background()
	c, _ := db.NewCipher("k")
	store := db.NewMemoryStore(c)
	_ = SeedDefaults(ctx, store)
	pol, _ := sandbox.LoadPolicyFromEnv(func(string) string { return "" })

	// Persisted task left "running" with a stale running intent from a crash.
	task, err := store.CreateTask(ctx, db.Task{
		Title: "Crash recovery", Goal: "Review defensive authentication logs and inventory coverage",
		Scope: []string{"example.org"}, Status: "running", Phase: "execute", Concurrency: 2, MaxRounds: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	goal, _ := store.CreateGoal(ctx, db.Goal{TaskID: task.ID, Title: "Log review", Description: "Review logs", ProofCriteria: "facts and evidence recorded"})
	stale, _ := store.CreateIntent(ctx, db.Intent{TaskID: task.ID, GoalID: goal.ID, AgentID: "worker", Title: "Interrupted work", Status: "running"})

	// Completed task must not be restarted.
	done, _ := store.CreateTask(ctx, db.Task{Title: "Done", Goal: "Already done", Status: "completed", Phase: "done"})
	doneGoal, _ := store.CreateGoal(ctx, db.Goal{TaskID: done.ID, Title: "g", Status: "satisfied"})
	doneIntent, _ := store.CreateIntent(ctx, db.Intent{TaskID: done.ID, GoalID: doneGoal.ID, AgentID: "worker", Title: "finished", Status: "completed"})

	eng := NewEngine(store, nil, nil, pol, nil)
	eng.Recover(ctx)

	got := waitForStatus(t, store, task.ID, "completed", "incomplete", "failed")
	if got.Status != "completed" {
		t.Fatalf("recovered task should complete, got %s: %s", got.Status, got.Summary)
	}
	intents, _ := store.ListIntents(ctx, task.ID)
	foundStale := false
	for _, in := range intents {
		if in.ID == stale.ID {
			foundStale = true
			if in.Status == "running" {
				t.Fatal("stale running intent was not reset/re-executed")
			}
		}
	}
	if !foundStale {
		t.Fatal("stale intent missing after recovery")
	}
	// Completed task remains complete and its intent untouched.
	stillDone, _ := store.GetTask(ctx, done.ID)
	if stillDone.Status != "completed" {
		t.Fatalf("completed task modified: %+v", stillDone)
	}
	did, _ := store.ListIntents(ctx, done.ID)
	for _, in := range did {
		if in.ID == doneIntent.ID && in.Status != "completed" {
			t.Fatalf("completed intent modified: %+v", in)
		}
	}
}

func TestPauseResumeCancelAndZeroBudgets(t *testing.T) {
	ctx := context.Background()
	c, _ := db.NewCipher("k")
	store := db.NewMemoryStore(c)
	_ = SeedDefaults(ctx, store)
	pol, _ := sandbox.LoadPolicyFromEnv(func(string) string { return "" })
	pol.TaskBudgetTokens = 0
	pol.TaskBudgetTurns = 0
	proj := seedVerifiedProject(t, store, "website", "example.org")
	eng := NewEngine(store, nil, nil, pol, nil)

	// Zero budgets mean unlimited and are preserved on the task.
	task, err := eng.StartTask(ctx, db.Task{
		ProjectID: proj.ID, Title: "Unlimited", Goal: "Review defensive authentication logs",
		Scope: []string{"example.org"}, TokenBudget: 0, TurnBudget: 0, Concurrency: 1, MaxRounds: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if task.TokenBudget != 0 || task.TurnBudget != 0 {
		t.Fatalf("zero budgets were replaced: %+v", task)
	}
	if got := waitForStatus(t, store, task.ID, "completed", "incomplete", "failed"); got.Status != "completed" {
		t.Fatalf("unlimited task did not complete: %+v", got)
	}

	// Pause blocks phase transitions and persists paused state; Resume finishes.
	// Use a task with an explicit steer note and pause immediately.
	task2, err := eng.StartTask(ctx, db.Task{
		ProjectID: proj.ID, Title: "Pausable", Goal: "Review logs", Scope: []string{"example.org"}, Concurrency: 1, MaxRounds: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Task may finish fast with no LLM; either pause succeeds or task finished.
	if err := eng.Pause(ctx, task2.ID); err == nil {
		cur, _ := store.GetTask(ctx, task2.ID)
		if cur.Status != "paused" {
			// It may have completed between StartTask and Pause persistence.
			if cur.Status != "completed" && cur.Status != "incomplete" && cur.Status != "failed" {
				t.Fatalf("pause did not persist status: %+v", cur)
			}
		} else {
			if err := eng.Resume(ctx, task2.ID); err != nil {
				t.Fatalf("resume: %v", err)
			}
			got := waitForStatus(t, store, task2.ID, "completed", "incomplete", "failed")
			if got.Status == "paused" {
				t.Fatalf("resume did not unblock: %+v", got)
			}
		}
	}

	// Steer appends a persisted note.
	steered, err := eng.Steer(ctx, task.ID, "focus on auth logs")
	if err != nil || len(steered.SteerNotes) != 1 || steered.SteerNotes[0] != "focus on auth logs" {
		t.Fatalf("steer failed: %+v %v", steered, err)
	}

	// Cancel on a non-terminal task persists cancelled state.
	cancelTask, _ := store.CreateTask(ctx, db.Task{Title: "Cancel me", Goal: "g", Scope: []string{"example.org"}, Status: "running"})
	if err := eng.Cancel(ctx, cancelTask.ID); err != nil {
		t.Fatal(err)
	}
	gotCancel, _ := store.GetTask(ctx, cancelTask.ID)
	if gotCancel.Status != "cancelled" {
		t.Fatalf("cancel status = %s", gotCancel.Status)
	}
	// Emergency kill cancels active tasks without error.
	cancelTask2, _ := store.CreateTask(ctx, db.Task{Title: "Active", Goal: "g", Scope: []string{"example.org"}, Status: "queued"})
	stopped := eng.EmergencyKill(ctx)
	if stopped < 1 {
		t.Fatalf("expected emergency kill to stop active tasks, got %d", stopped)
	}
	gotKill, _ := store.GetTask(ctx, cancelTask2.ID)
	if gotKill.Status != "cancelled" {
		t.Fatalf("emergency kill left task status=%s", gotKill.Status)
	}
}

func TestStartTaskValidation(t *testing.T) {
	ctx := context.Background()
	c, _ := db.NewCipher("k")
	store := db.NewMemoryStore(c)
	_ = SeedDefaults(ctx, store)
	pol, _ := sandbox.LoadPolicyFromEnv(func(string) string { return "" })
	eng := NewEngine(store, nil, nil, pol, nil)
	// Empty goal rejected.
	if _, err := eng.StartTask(ctx, db.Task{Title: "x", Scope: []string{"example.org"}}); err == nil {
		t.Fatal("expected empty goal rejected")
	}
	// Block rule overrides scope.
	_, _ = store.AddTargetRule(ctx, intercept.TargetRule{Pattern: "blocked.example.org", Action: intercept.ActionBlock, Note: "test"})
	if _, err := eng.StartTask(ctx, db.Task{Title: "x", Goal: "g", Scope: []string{"blocked.example.org"}}); err == nil {
		t.Fatal("expected block rule to reject scope")
	}
}
