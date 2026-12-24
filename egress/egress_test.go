package egress

import (
	"context"
	"testing"
)

func TestParseNoiseProfileIncludesOff(t *testing.T) {
	for _, valid := range []string{"", "off", "quiet", "balanced", "aggressive"} {
		if _, err := ParseNoiseProfile(valid); err != nil {
			t.Fatalf("unexpected error for %q: %v", valid, err)
		}
	}
	if _, err := ParseNoiseProfile("loud"); err == nil {
		t.Fatalf("expected unsupported noise profile rejected")
	}
}

func TestValidateURLBlocksPrivateAndMetadata(t *testing.T) {
	gov := NewGovernor(Config{PrivateEndpoints: []string{"host.docker.internal:11434"}})
	ctx := context.Background()
	if _, err := gov.ValidateURL(ctx, "http://169.254.169.254/latest/meta-data/", true); err == nil {
		t.Fatalf("expected cloud metadata IP blocked")
	}
	if _, err := gov.ValidateURL(ctx, "http://127.0.0.1:8080/admin", false); err == nil {
		t.Fatalf("expected loopback blocked when not allowlisted")
	}
	if _, err := gov.ValidateURL(ctx, "http://host.docker.internal:11434/v1", true); err != nil {
		t.Fatalf("expected allowlisted private LLM endpoint permitted, got %v", err)
	}
	if _, err := gov.ValidateURL(ctx, "http://host.docker.internal:11434/v1", false); err == nil {
		t.Fatalf("expected non-LLM client to reject private endpoint")
	}
	if _, err := gov.ValidateURL(ctx, "file:///etc/passwd", true); err == nil {
		t.Fatalf("expected file:// scheme blocked")
	}
}
