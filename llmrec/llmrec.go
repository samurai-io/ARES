package llmrec

import (
	"regexp"
	"strings"
	"sync"
	"time"
)

type Record struct {
	ID               string    `json:"id"`
	TaskID           string    `json:"task_id,omitempty"`
	IntentID         string    `json:"intent_id,omitempty"`
	AgentID          string    `json:"agent_id,omitempty"`
	ProfileID        string    `json:"profile_id"`
	ProfileName      string    `json:"profile_name"`
	Provider         string    `json:"provider"`
	Model            string    `json:"model"`
	PromptTokens     int       `json:"prompt_tokens"`
	CompletionTokens int       `json:"completion_tokens"`
	TotalTokens      int       `json:"total_tokens"`
	DurationMs       int64     `json:"duration_ms"`
	Status           string    `json:"status"`
	Error            string    `json:"error,omitempty"`
	PromptExcerpt    string    `json:"prompt_excerpt,omitempty"`
	ResponseExcerpt  string    `json:"response_excerpt,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
}

type Summary struct {
	TotalCalls      int64            `json:"total_calls"`
	TotalErrors     int64            `json:"total_errors"`
	TotalTokens     int64            `json:"total_tokens"`
	ByProfileTokens map[string]int64 `json:"by_profile_tokens"`
	ByProfileCalls  map[string]int64 `json:"by_profile_calls"`
	ByProfileErrors map[string]int64 `json:"by_profile_errors"`
}

var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(bearer\s+)[a-z0-9\-._~+/]+=*`),
	regexp.MustCompile(`(?i)(sk-[a-z0-9\-_]{12,})`),
	regexp.MustCompile(`(?i)(AIza[0-9A-Za-z\-_]{20,})`),
	regexp.MustCompile(`(?i)(api[_\-]?key["']?\s*[:=]\s*["']?)[^\s"',]+`),
}

func Redact(s string, maxLen int) string {
	out := s
	for _, re := range secretPatterns {
		out = re.ReplaceAllStringFunc(out, func(match string) string {
			if strings.HasPrefix(strings.ToLower(match), "bearer ") {
				return "Bearer [REDACTED]"
			}
			if idx := strings.IndexAny(match, ":="); idx >= 0 {
				return match[:idx+1] + "[REDACTED]"
			}
			return "[REDACTED]"
		})
	}
	if maxLen > 0 && len(out) > maxLen {
		return out[:maxLen] + "…"
	}
	return out
}

type Sink func(Record)

type Recorder struct {
	mu      sync.Mutex
	sink    Sink
	summary Summary
}

func NewRecorder(sink Sink) *Recorder {
	return &Recorder{
		sink: sink,
		summary: Summary{
			ByProfileTokens: make(map[string]int64),
			ByProfileCalls:  make(map[string]int64),
			ByProfileErrors: make(map[string]int64),
		},
	}
}

func (r *Recorder) Record(rec Record) {
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	if rec.TotalTokens == 0 {
		rec.TotalTokens = rec.PromptTokens + rec.CompletionTokens
	}
	rec.PromptExcerpt = Redact(rec.PromptExcerpt, 400)
	rec.ResponseExcerpt = Redact(rec.ResponseExcerpt, 400)
	rec.Error = Redact(rec.Error, 300)

	r.mu.Lock()
	r.summary.TotalCalls++
	r.summary.TotalTokens += int64(rec.TotalTokens)
	r.summary.ByProfileCalls[rec.ProfileID]++
	r.summary.ByProfileTokens[rec.ProfileID] += int64(rec.TotalTokens)
	if rec.Status == "error" || rec.Status == "circuit_open" {
		r.summary.TotalErrors++
		r.summary.ByProfileErrors[rec.ProfileID]++
	}
	sink := r.sink
	r.mu.Unlock()
	if sink != nil {
		sink(rec)
	}
}

func (r *Recorder) Summary() Summary {
	r.mu.Lock()
	defer r.mu.Unlock()
	cp := Summary{
		TotalCalls:      r.summary.TotalCalls,
		TotalErrors:     r.summary.TotalErrors,
		TotalTokens:     r.summary.TotalTokens,
		ByProfileTokens: make(map[string]int64, len(r.summary.ByProfileTokens)),
		ByProfileCalls:  make(map[string]int64, len(r.summary.ByProfileCalls)),
		ByProfileErrors: make(map[string]int64, len(r.summary.ByProfileErrors)),
	}
	for k, v := range r.summary.ByProfileTokens {
		cp.ByProfileTokens[k] = v
	}
	for k, v := range r.summary.ByProfileCalls {
		cp.ByProfileCalls[k] = v
	}
	for k, v := range r.summary.ByProfileErrors {
		cp.ByProfileErrors[k] = v
	}
	return cp
}
