package sandbox

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func envMap(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestPolicyDefaultsAndRejections(t *testing.T) {
	root := t.TempDir()
	pol, err := LoadPolicyFromEnv(envMap(map[string]string{"ARES_WORKSPACE_ROOT": root}))
	if err != nil {
		t.Fatalf("default hardened policy failed: %v", err)
	}
	if pol.SandboxMode != "required" || pol.LabMode || !pol.UntrustedBoundary || pol.EgressMode != "enforced" || pol.NoiseProfile != "balanced" {
		t.Fatalf("unexpected hardened defaults: %+v", pol)
	}
	if pol.TaskBudgetTokens != DefaultTaskBudgetTokens || pol.TaskBudgetTurns != DefaultTaskBudgetTurns ||
		pol.IntentBudgetTokens != DefaultIntentBudgetTokens || pol.IntentBudgetTurns != DefaultIntentBudgetTurns {
		t.Fatalf("unexpected default budgets: %+v", pol)
	}
	if !pol.RequireShellApproval {
		t.Fatal("shell approval must default on")
	}

	// Widening knobs are rejected outside explicit lab mode.
	bad := []map[string]string{
		{"ARES_SANDBOX": "off"},
		{"ARES_SANDBOX": "off", "ARES_ALLOW_UNISOLATED_DEV": "1"},
		{"ARES_SANDBOX": "off", "ARES_LAB_MODE_CONFIRM": LabConfirmToken},
		{"ARES_SANDBOX": "off", "ARES_ALLOW_UNISOLATED_DEV": "1", "ARES_LAB_MODE_CONFIRM": "yes"},
		{"ARES_SANDBOX": "required", "ARES_ALLOW_UNISOLATED_DEV": "1"},
		{"ARES_SANDBOX": "nonsense"},
		{"ARES_UNTRUSTED_BOUNDARY": "0"},
		{"EGRESS_MODE": "off"},
		{"ARES_NOISE_PROFILE": "off"},
		{"ARES_NOISE_PROFILE": "loud"},
		{"ARES_TASK_BUDGET_TOKENS": "-1"},
		{"ARES_INTENT_BUDGET_TURNS": "abc"},
	}
	for _, m := range bad {
		m["ARES_WORKSPACE_ROOT"] = root
		if _, err := LoadPolicyFromEnv(envMap(m)); err == nil || !errors.Is(err, ErrInsecureConfig) {
			t.Errorf("expected insecure rejection for %v, got %v", m, err)
		}
	}

	// Explicit lab mode with all three flags succeeds, defaults budgets to
	// unlimited, and permits the relaxed toggles.
	labEnv := map[string]string{
		"ARES_WORKSPACE_ROOT":       root,
		"ARES_SANDBOX":              "off",
		"ARES_ALLOW_UNISOLATED_DEV": "1",
		"ARES_LAB_MODE_CONFIRM":     LabConfirmToken,
		"ARES_UNTRUSTED_BOUNDARY":   "0",
		"EGRESS_MODE":               "off",
		"ARES_NOISE_PROFILE":        "off",
	}
	lab, err := LoadPolicyFromEnv(envMap(labEnv))
	if err != nil {
		t.Fatalf("lab policy failed: %v", err)
	}
	if !lab.LabMode || lab.UntrustedBoundary || lab.EgressMode != "off" || lab.NoiseProfile != "off" {
		t.Fatalf("unexpected lab policy: %+v", lab)
	}
	if lab.TaskBudgetTokens != 0 || lab.TaskBudgetTurns != 0 || lab.IntentBudgetTokens != 0 || lab.IntentBudgetTurns != 0 {
		t.Fatalf("lab defaults should be unlimited, got %+v", lab)
	}

	// Explicit 0 budgets are accepted in hardened mode (unlimited by contract).
	z, err := LoadPolicyFromEnv(envMap(map[string]string{
		"ARES_WORKSPACE_ROOT": root, "ARES_TASK_BUDGET_TOKENS": "0", "ARES_TASK_BUDGET_TURNS": "0",
		"ARES_INTENT_BUDGET_TOKENS": "0", "ARES_INTENT_BUDGET_TURNS": "0",
	}))
	if err != nil || z.TaskBudgetTokens != 0 || z.IntentBudgetTurns != 0 {
		t.Fatalf("zero budgets rejected: %+v %v", z, err)
	}
}

func TestBudgetTracker(t *testing.T) {
	b := NewBudgetTracker(100, 2)
	if err := b.Check(0); err != nil {
		t.Fatal(err)
	}
	if err := b.Consume(30); err != nil { // turn 1
		t.Fatal(err)
	}
	if err := b.AddTokens(40); err != nil { // tokens 70, no turn
		t.Fatal(err)
	}
	if err := b.Consume(50); !errors.Is(err, ErrBudgetExceeded) { // 120 > 100
		t.Fatalf("expected token budget error, got %v", err)
	}
	if err := b.Consume(10); err != nil { // turn 2, tokens 80
		t.Fatal(err)
	}
	if err := b.Consume(0); !errors.Is(err, ErrBudgetExceeded) { // turn 3 > 2
		t.Fatalf("expected turn budget error, got %v", err)
	}
	tok, turns := b.Usage()
	if tok != 80 || turns != 2 {
		t.Fatalf("usage = %d/%d", tok, turns)
	}
	unlimited := NewBudgetTracker(0, 0)
	for i := 0; i < 100; i++ {
		if err := unlimited.Consume(1_000_000); err != nil {
			t.Fatalf("unlimited rejected: %v", err)
		}
	}
}

func TestFrameUntrustedIsRandomized(t *testing.T) {
	a := FrameUntrusted("web", "hello")
	b := FrameUntrusted("web", "hello")
	if !strings.Contains(a, "hello") || !strings.Contains(a, `source="web"`) {
		t.Fatalf("frame missing content/source: %q", a)
	}
	if a == b {
		t.Fatal("frames must use a fresh random nonce")
	}
	off := Policy{UntrustedBoundary: false}
	if got := off.Frame("web", "raw"); got != "raw" {
		t.Fatalf("disabled boundary should pass through, got %q", got)
	}
	on := Policy{UntrustedBoundary: true}
	if got := on.Frame("x", "y"); !strings.Contains(got, "<untrusted_") {
		t.Fatalf("enabled boundary did not fence: %q", got)
	}
}

func TestReadWorkspaceFileSafety(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "notes.txt"), []byte("safe"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".env"), []byte("SECRET=1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, ".env"), filepath.Join(root, "sub", "leak.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(root, "etc-passwd")); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadWorkspaceFile(root, "notes.txt"); err != nil || got != "safe" {
		t.Fatalf("safe read failed: %q %v", got, err)
	}
	denied := []string{"", "../outside", "/etc/passwd", ".env", "sub/leak.txt", "etc-passwd", ".git/config", "id_rsa"}
	for _, p := range denied {
		if _, err := ReadWorkspaceFile(root, p); err == nil || !errors.Is(err, ErrPathDenied) {
			t.Errorf("expected path denial for %q, got %v", p, err)
		}
	}
	// Large files are truncated with a marker.
	big := strings.Repeat("a", MaxReadBytes+100)
	if err := os.WriteFile(filepath.Join(root, "big.txt"), []byte(big), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadWorkspaceFile(root, "big.txt")
	if err != nil || len(got) > MaxReadBytes+32 || !strings.HasSuffix(got, "[truncated]") {
		t.Fatalf("expected truncated read, len=%d err=%v", len(got), err)
	}
}

func TestContainerArgsHardeningAndSharedBrowser(t *testing.T) {
	r := NewRunner(Policy{
		WorkerImage: "ares-worker:test", WorkspaceRoot: "/var/lib/ares/workspace",
		ContainerMemory: "512m", ContainerCPUs: "1", ContainerPidsLimit: 256,
		EgressMode: "enforced", EgressNetwork: "ares-worker-egress", EgressProxy: "http://egress-proxy:8080",
	})
	args := r.containerArgs("task-abc")
	join := strings.Join(args, " ")
	for _, want := range []string{
		"--cap-drop ALL", "--security-opt no-new-privileges:true", "--pids-limit 256",
		"--memory 512m", "--cpus 1", "-v /var/lib/ares/workspace:/workspace:rw",
		"--network ares-worker-egress", "HTTP_PROXY=http://egress-proxy:8080",
		"HTTPS_PROXY=http://egress-proxy:8080", "ares-worker:test sleep infinity",
	} {
		if !strings.Contains(join, want) {
			t.Errorf("container args missing %q: %s", want, join)
		}
	}
	if strings.Contains(join, "ares-browser-profile") {
		t.Fatal("shared browser volume must be off by default")
	}
	// Egress off/empty network must default to --network none.
	r.policy.EgressMode = "off"
	r.policy.EgressNetwork = ""
	r.policy.SharedBrowser = true
	args2 := r.containerArgs("task-abc")
	join2 := strings.Join(args2, " ")
	if !strings.Contains(join2, "--network none") {
		t.Fatalf("expected network none, got %s", join2)
	}
	if !strings.Contains(join2, "-v ares-browser-profile:/home/worker/.cache") {
		t.Fatalf("shared browser volume missing: %s", join2)
	}
}
