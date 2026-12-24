package llmpool

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/samurai-io/ares/egress"
)

func TestFailoverAndCircuitBreaker(t *testing.T) {
	callsA := 0
	srvA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		callsA++
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srvA.Close()
	srvB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"hello from fallback"}}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`))
	}))
	defer srvB.Close()

	uA, _ := url.Parse(srvA.URL)
	uB, _ := url.Parse(srvB.URL)
	gov := egress.NewGovernor(egress.Config{
		NoiseProfile:     egress.NoiseAggressive,
		PrivateEndpoints: []string{uA.Host, uB.Host},
	})
	var persisted []BreakerState
	pool := NewPool(gov, nil, func(b BreakerState) { persisted = append(persisted, b) })
	pool.UpdateSnapshots([]Profile{
		{ID: "a", Name: "Primary", Provider: ProviderOpenAI, BaseURL: srvA.URL + "/v1", Model: "m-a", Enabled: true, Priority: 1, BreakerThresh: 1, CooldownSec: 30},
		{ID: "b", Name: "Backup", Provider: ProviderOpenAI, BaseURL: srvB.URL + "/v1", Model: "m-b", Enabled: true, Priority: 2, BreakerThresh: 3, CooldownSec: 30},
	}, map[string]string{"planner": "a"}, nil)

	resp, err := pool.Complete(context.Background(), Request{
		RoleBinding: "planner",
		Messages:    []Message{{Role: "user", Content: "ping"}},
	})
	if err != nil {
		t.Fatalf("expected failover success, got %v", err)
	}
	if resp.ProfileID != "b" || !strings.Contains(resp.Content, "fallback") {
		t.Fatalf("unexpected failover response: %+v", resp)
	}
	// Next call skips open breaker on "a".
	_, err = pool.Complete(context.Background(), Request{
		RoleBinding: "planner",
		Messages:    []Message{{Role: "user", Content: "ping2"}},
	})
	if err != nil {
		t.Fatalf("second call failed: %v", err)
	}
	if callsA != 1 {
		t.Fatalf("expected open circuit breaker to short-circuit primary, callsA=%d", callsA)
	}
	if len(persisted) == 0 || persisted[0].State != BreakerOpen {
		t.Fatalf("expected persisted open breaker state, got %+v", persisted)
	}
	if err := pool.ResetBreaker("a"); err != nil {
		t.Fatalf("ResetBreaker: %v", err)
	}
	_ = time.Second
}

func TestBedrockAdapterExtraHeadersAndPerIntentRotation(t *testing.T) {
	var gotAuth, gotHeader, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotHeader = r.Header.Get("X-Team")
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"output":{"message":{"content":[{"text":"bedrock-ok"}]}},"usage":{"inputTokens":7,"outputTokens":3,"totalTokens":10}}`))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	gov := egress.NewGovernor(egress.Config{NoiseProfile: egress.NoiseAggressive, PrivateEndpoints: []string{u.Host}})
	pool := NewPool(gov, nil, nil)
	prof := Profile{ID: "br", Name: "Bedrock", Provider: ProviderBedrock, BaseURL: srv.URL, Model: "anthropic.claude", APIKey: "AKID:SECRET", AWSRegion: "eu-west-1", ExtraHeaders: map[string]string{"X-Team": "sec"}, Enabled: true, Priority: 1}
	pool.UpdateSnapshots([]Profile{prof}, nil, nil)
	resp, err := pool.Complete(context.Background(), Request{Messages: []Message{{Role: "user", Content: "hello"}}, MaxTokens: 64})
	if err != nil {
		t.Fatalf("Bedrock call failed: %v", err)
	}
	if resp.Content != "bedrock-ok" || resp.TotalTokens != 10 {
		t.Fatalf("unexpected bedrock response: %+v", resp)
	}
	if !strings.HasPrefix(gotAuth, "AWS4-HMAC-SHA256") || !strings.Contains(gotAuth, "/eu-west-1/bedrock/aws4_request") {
		t.Fatalf("expected SigV4 signed request, got %q", gotAuth)
	}
	if gotHeader != "sec" || !strings.Contains(gotPath, "/model/anthropic.claude/converse") {
		t.Fatalf("extra header/path wrong: %q %q", gotHeader, gotPath)
	}

	// Per-intent rotation keys on taskID:intentID so different intents start on
	// different providers in the chain.
	p2 := Profile{ID: "br2", Name: "Bedrock2", Provider: ProviderBedrock, BaseURL: srv.URL, Model: "m", APIKey: "Bearer tok", Enabled: true, Priority: 2}
	pool.UpdateSnapshots([]Profile{prof, p2}, nil, nil)
	c1 := pool.ResolveChain(Request{TaskID: "t1", IntentID: "i1", Chain: []string{"br", "br2"}, Rotate: true})
	c2 := pool.ResolveChain(Request{TaskID: "t1", IntentID: "i2", Chain: []string{"br", "br2"}, Rotate: true})
	if len(c1) != 2 || len(c2) != 2 || c1[0].ID == c2[0].ID {
		t.Fatalf("expected per-intent rotation, got %v and %v", c1, c2)
	}
}
