package db

import (
	"time"

	"github.com/samurai-io/ares/llmpool"
)

func mapProfileForTest() llmpool.Profile {
	return llmpool.Profile{
		Name: "Test", Provider: llmpool.ProviderOpenAI, BaseURL: "https://api.example.com/v1", Model: "m",
		APIKey: "sk-test", Enabled: true, Priority: 1, ContextWindow: 8192, MaxRetries: 2,
		BreakerThresh: 3, CooldownSec: 60, ExtraHeaders: map[string]string{"X-Team": "sec"}, AWSRegion: "us-east-1",
	}
}

func llmpoolBreaker(id string, now time.Time) llmpool.BreakerState {
	return llmpool.BreakerState{ProfileID: id, State: llmpool.BreakerClosed, UpdatedAt: now}
}
