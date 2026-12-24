package db

import (
	"context"
	"testing"

	"github.com/samurai-io/ares/intercept"
	"github.com/samurai-io/ares/llmpool"
	"github.com/samurai-io/ares/traffic"
)

func TestCipherRoundTrip(t *testing.T) {
	c, err := NewCipher("unit-test-master-key")
	if err != nil {
		t.Fatal(err)
	}
	enc, err := c.Encrypt("secret-api-token-123")
	if err != nil || enc == "secret-api-token-123" {
		t.Fatalf("Encrypt failed: %q %v", enc, err)
	}
	dec, err := c.Decrypt(enc)
	if err != nil || dec != "secret-api-token-123" {
		t.Fatalf("Decrypt failed: %q %v", dec, err)
	}
}

func TestTargetGateRulesPersistence(t *testing.T) {
	ctx := context.Background()
	c, _ := NewCipher("k")
	store := NewMemoryStore(c)
	_, _ = store.AddTargetRule(ctx, intercept.TargetRule{Pattern: "*.example.org", Action: intercept.ActionAllow})
	_, _ = store.AddTargetRule(ctx, intercept.TargetRule{Pattern: "prod.example.org", Action: intercept.ActionBlock})
	rules, _ := store.ListTargetRules(ctx)
	gate := intercept.NewTargetGate(rules, true)
	if err := gate.Check("https://staging.example.org/api", []string{"*.example.org"}); err != nil {
		t.Fatalf("expected staging allowed, got %v", err)
	}
	if err := gate.Check("prod.example.org", []string{"*.example.org"}); err == nil {
		t.Fatalf("expected prod blocked")
	}
}

func TestTaskRotationAndTrafficChain(t *testing.T) {
	ctx := context.Background()
	c, _ := NewCipher("k")
	store := NewMemoryStore(c)
	p1, _ := store.UpsertLLMProfile(ctx, llmpool.Profile{Name: "A", Provider: "ollama", BaseURL: "http://host.docker.internal:11434/v1", Model: "qwen3.5:4b", Enabled: true, Priority: 1})
	p2, _ := store.UpsertLLMProfile(ctx, llmpool.Profile{Name: "B", Provider: "openai", BaseURL: "https://api.example.com/v1", Model: "m2", Enabled: true, Priority: 2})
	pool := llmpool.NewPool(nil, nil, func(b llmpool.BreakerState) { _ = store.SaveBreakerState(ctx, b) })
	safe, _ := store.ListLLMProfiles(ctx, false)
	pool.UpdateSnapshots(safe, map[string]string{"planner": p1.ID}, nil)
	c1 := pool.ResolveChain(llmpool.Request{TaskID: "t1", Chain: []string{p1.ID, p2.ID}, Rotate: true})
	c2 := pool.ResolveChain(llmpool.Request{TaskID: "t1", Chain: []string{p1.ID, p2.ID}, Rotate: true})
	if len(c1) < 2 || len(c2) < 2 || c1[0].ID == c2[0].ID {
		t.Fatalf("expected task rotation to swap head provider")
	}
	_, _ = store.AppendTraffic(ctx, traffic.Receipt{Protocol: "https", Method: "GET", Target: "https://app.example.org/health", StatusCode: 200, Headers: map[string]string{"Authorization": "Bearer secret"}})
	list, _ := store.ListTraffic(ctx, "")
	if list[0].Headers["Authorization"] != "[REDACTED]" {
		t.Fatalf("expected header redaction")
	}
	if ok, _, err := traffic.VerifyChain(list); !ok || err != nil {
		t.Fatalf("VerifyChain failed: %v", err)
	}
}
