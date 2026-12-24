// Package llmpool implements ARES's hybrid LLM gateway: named local (Ollama)
// and cloud (OpenAI-compatible, Anthropic, Gemini, Bedrock Gateway) profiles,
// ordered provider chains, per-intent worker rotation, automatic failover,
// persisted circuit breakers with cooling periods, and live hot-reloading.
package llmpool

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/samurai-io/ares/egress"
	"github.com/samurai-io/ares/llmrec"
)

const (
	ProviderOllama    = "ollama"
	ProviderOpenAI    = "openai"
	ProviderAnthropic = "anthropic"
	ProviderGemini    = "gemini"
	ProviderBedrock   = "bedrock"
)

const (
	BreakerClosed   = "closed"
	BreakerOpen     = "open"
	BreakerHalfOpen = "half_open"
)

var (
	ErrNoProviders   = errors.New("llmpool: no enabled LLM profiles available")
	ErrAllFailed     = errors.New("llmpool: all provider profiles in chain failed")
	ErrQuotaExceeded = errors.New("llmpool: provider quota exhausted")
)

// Profile configures a named model endpoint.
type Profile struct {
	ID            string            `json:"id"`
	Name          string            `json:"name"`
	Provider      string            `json:"provider"` // ollama, openai, anthropic, gemini, bedrock
	BaseURL       string            `json:"base_url"`
	Model         string            `json:"model"`
	APIKey        string            `json:"-"` // never serialized in API responses
	HasAPIKey     bool              `json:"has_api_key"`
	Enabled       bool              `json:"enabled"`
	Priority      int               `json:"priority"`
	ContextWindow int               `json:"context_window"`
	MaxRetries    int               `json:"max_retries"`
	BreakerThresh int               `json:"breaker_threshold"`
	CooldownSec   int               `json:"cooldown_seconds"`
	AWSRegion     string            `json:"aws_region,omitempty"`
	ExtraHeaders  map[string]string `json:"extra_headers,omitempty"`
	UpdatedAt     time.Time         `json:"updated_at"`
}

// BreakerState persists process-wide circuit-breaker health.
type BreakerState struct {
	ProfileID           string     `json:"profile_id"`
	State               string     `json:"state"` // closed, open, half_open
	ConsecutiveFailures int        `json:"consecutive_failures"`
	LastFailure         string     `json:"last_failure,omitempty"`
	OpenedAt            *time.Time `json:"opened_at,omitempty"`
	CooldownUntil       *time.Time `json:"cooldown_until,omitempty"`
	UpdatedAt           time.Time  `json:"updated_at"`
}

// HealthView reports ordered readiness and breaker state for a profile.
type HealthView struct {
	Profile Profile      `json:"profile"`
	Breaker BreakerState `json:"breaker"`
	Ready   bool         `json:"ready"`
}

// Message is a provider-agnostic chat message.
type Message struct {
	Role    string `json:"role"` // system, user, assistant
	Content string `json:"content"`
}

// Request specifies an LLM completion call and optional task chain context.
type Request struct {
	TaskID      string    `json:"task_id,omitempty"`
	IntentID    string    `json:"intent_id,omitempty"`
	AgentID     string    `json:"agent_id,omitempty"`
	RoleBinding string    `json:"role_binding,omitempty"` // planner, worker, main, goals, chat
	Chain       []string  `json:"chain,omitempty"`        // ordered profile IDs
	Rotate      bool      `json:"rotate,omitempty"`       // per-intent rotation across chain
	Messages    []Message `json:"messages"`
	Temperature float64   `json:"temperature,omitempty"`
	MaxTokens   int       `json:"max_tokens,omitempty"`
}

// Response is the normalized completion result.
type Response struct {
	ProfileID        string `json:"profile_id"`
	ProfileName      string `json:"profile_name"`
	Provider         string `json:"provider"`
	Model            string `json:"model"`
	Content          string `json:"content"`
	PromptTokens     int    `json:"prompt_tokens"`
	CompletionTokens int    `json:"completion_tokens"`
	TotalTokens      int    `json:"total_tokens"`
	DurationMs       int64  `json:"duration_ms"`
}

// BreakerPersistFn persists breaker transitions to PostgreSQL/store.
type BreakerPersistFn func(BreakerState)

// Pool manages profiles, bindings, task rotation cursors, and circuit breakers.
type Pool struct {
	client          *http.Client
	recorder        *llmrec.Recorder
	persistBreaker  BreakerPersistFn
	fallbackEnabled bool

	mu            sync.RWMutex
	profiles      map[string]Profile
	ordered       []string
	bindings      map[string]string
	breakers      map[string]*BreakerState
	cursors       map[string]*atomic.Uint64
	intentOffsets map[string]int
	now           func() time.Time
}

// NewPool creates a Pool whose outbound HTTP requests pass through gov.
func NewPool(gov *egress.Governor, recorder *llmrec.Recorder, persist BreakerPersistFn) *Pool {
	if gov == nil {
		gov = egress.NewGovernor(egress.Config{})
	}
	if recorder == nil {
		recorder = llmrec.NewRecorder(nil)
	}
	return &Pool{
		client:          gov.NewClient(true), // permits ARES_LLM_PRIVATE_ENDPOINTS only
		recorder:        recorder,
		persistBreaker:  persist,
		fallbackEnabled: true,
		profiles:        make(map[string]Profile),
		bindings:        make(map[string]string),
		breakers:        make(map[string]*BreakerState),
		cursors:         make(map[string]*atomic.Uint64),
		intentOffsets:   make(map[string]int),
		now:             func() time.Time { return time.Now().UTC() },
	}
}

// UpdateSnapshots hot-reloads profiles, role bindings, and persisted breakers
// without interrupting in-flight HTTP calls.
func (p *Pool) UpdateSnapshots(profiles []Profile, bindings map[string]string, breakers []BreakerState) {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.profiles = make(map[string]Profile, len(profiles))
	ordered := make([]Profile, len(profiles))
	copy(ordered, profiles)
	// Stable priority sort.
	for i := 0; i < len(ordered); i++ {
		for j := i + 1; j < len(ordered); j++ {
			if ordered[j].Priority < ordered[i].Priority || (ordered[j].Priority == ordered[i].Priority && ordered[j].Name < ordered[i].Name) {
				ordered[i], ordered[j] = ordered[j], ordered[i]
			}
		}
	}
	p.ordered = make([]string, 0, len(ordered))
	for _, prof := range ordered {
		if prof.BreakerThresh <= 0 {
			prof.BreakerThresh = 3
		}
		if prof.CooldownSec <= 0 {
			prof.CooldownSec = 60
		}
		prof.HasAPIKey = prof.APIKey != "" || prof.HasAPIKey
		p.profiles[prof.ID] = prof
		p.ordered = append(p.ordered, prof.ID)
		if _, ok := p.breakers[prof.ID]; !ok {
			p.breakers[prof.ID] = &BreakerState{ProfileID: prof.ID, State: BreakerClosed, UpdatedAt: p.now()}
		}
	}
	if bindings != nil {
		p.bindings = make(map[string]string, len(bindings))
		for k, v := range bindings {
			p.bindings[strings.ToLower(k)] = v
		}
	}
	for _, b := range breakers {
		cp := b
		if cp.State == "" {
			cp.State = BreakerClosed
		}
		p.breakers[cp.ProfileID] = &cp
	}
}

// SetFallbackEnabled controls bound-profile fallback through the global pool.
func (p *Pool) SetFallbackEnabled(enabled bool) {
	p.mu.Lock()
	p.fallbackEnabled = enabled
	p.mu.Unlock()
}

// ResetBreaker manually closes a profile's circuit breaker.
func (p *Pool) ResetBreaker(profileID string) error {
	p.mu.Lock()
	b, ok := p.breakers[profileID]
	if !ok {
		p.mu.Unlock()
		return fmt.Errorf("llmpool: unknown profile %q", profileID)
	}
	now := p.now()
	b.State = BreakerClosed
	b.ConsecutiveFailures = 0
	b.LastFailure = ""
	b.OpenedAt = nil
	b.CooldownUntil = nil
	b.UpdatedAt = now
	snapshot := *b
	persist := p.persistBreaker
	p.mu.Unlock()
	if persist != nil {
		persist(snapshot)
	}
	return nil
}

// Health returns ordered provider readiness and breaker states.
func (p *Pool) Health() []HealthView {
	p.mu.RLock()
	defer p.mu.RUnlock()
	now := p.now()
	out := make([]HealthView, 0, len(p.ordered))
	for _, id := range p.ordered {
		prof := p.profiles[id]
		br := BreakerState{ProfileID: id, State: BreakerClosed, UpdatedAt: now}
		if cur, ok := p.breakers[id]; ok {
			br = *cur
		}
		ready := prof.Enabled && (br.State != BreakerOpen || (br.CooldownUntil != nil && !now.Before(*br.CooldownUntil)))
		out = append(out, HealthView{Profile: prof, Breaker: br, Ready: ready})
	}
	return out
}

// ResolveChain computes the ordered candidate profile list for a request,
// applying role bindings, per-intent task rotation, and global fallback.
func (p *Pool) ResolveChain(req Request) []Profile {
	p.mu.Lock()
	defer p.mu.Unlock()

	var ids []string
	if len(req.Chain) > 0 {
		ids = append(ids, req.Chain...)
		if req.Rotate && len(ids) > 1 {
			var offset int
			if req.IntentID != "" {
				// Per-intent worker rotation: assign each distinct intent a
				// stable starting provider from the task's round-robin cursor, so
				// parallel intents spread across providers while retries/turns of
				// the same intent keep the same head provider.
				intentKey := req.TaskID + ":" + req.IntentID
				assigned, ok := p.intentOffsets[intentKey]
				if !ok {
					taskKey := req.TaskID
					if taskKey == "" {
						taskKey = "_global"
					}
					cursor, exists := p.cursors[taskKey]
					if !exists {
						cursor = &atomic.Uint64{}
						p.cursors[taskKey] = cursor
					}
					assigned = int(cursor.Add(1) - 1)
					p.intentOffsets[intentKey] = assigned
				}
				offset = assigned % len(ids)
			} else {
				key := req.TaskID
				if key == "" {
					key = "_global"
				}
				cursor, ok := p.cursors[key]
				if !ok {
					cursor = &atomic.Uint64{}
					p.cursors[key] = cursor
				}
				offset = int(cursor.Add(1)-1) % len(ids)
			}
			rotated := make([]string, len(ids))
			for i := range ids {
				rotated[i] = ids[(i+offset)%len(ids)]
			}
			ids = rotated
		}
	} else if req.RoleBinding != "" {
		if boundID := p.bindings[strings.ToLower(req.RoleBinding)]; boundID != "" {
			ids = append(ids, boundID)
		}
	}
	if p.fallbackEnabled || len(ids) == 0 {
		ids = append(ids, p.ordered...)
	}

	seen := make(map[string]struct{}, len(ids))
	out := make([]Profile, 0, len(ids))
	for _, id := range ids {
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		prof, ok := p.profiles[id]
		if !ok || !prof.Enabled {
			continue
		}
		out = append(out, prof)
	}
	return out
}

// HasReadyProfile reports whether at least one enabled provider profile exists.
func (p *Pool) HasReadyProfile() bool {
	for _, h := range p.Health() {
		if h.Ready {
			return true
		}
	}
	return false
}

// Complete invokes the resolved provider chain with automatic failover and
// circuit-breaker accounting.
func (p *Pool) Complete(ctx context.Context, req Request) (Response, error) {
	candidates := p.ResolveChain(req)
	if len(candidates) == 0 {
		return Response{}, ErrNoProviders
	}
	var lastPrompt string
	if len(req.Messages) > 0 {
		lastPrompt = req.Messages[len(req.Messages)-1].Content
	}
	var errs []string
	for _, prof := range candidates {
		if !p.allowAttempt(prof.ID) {
			p.recorder.Record(llmrec.Record{
				ID:            uuid.NewString(),
				TaskID:        req.TaskID,
				IntentID:      req.IntentID,
				AgentID:       req.AgentID,
				ProfileID:     prof.ID,
				ProfileName:   prof.Name,
				Provider:      prof.Provider,
				Model:         prof.Model,
				Status:        "circuit_open",
				Error:         "circuit breaker open during cooling period",
				PromptExcerpt: lastPrompt,
			})
			errs = append(errs, fmt.Sprintf("%s: circuit open", prof.Name))
			continue
		}

		start := time.Now()
		resp, err := p.callProvider(ctx, prof, req)
		dur := time.Since(start).Milliseconds()
		if err == nil {
			resp.DurationMs = dur
			p.recordSuccess(prof.ID)
			p.recorder.Record(llmrec.Record{
				ID:               uuid.NewString(),
				TaskID:           req.TaskID,
				IntentID:         req.IntentID,
				AgentID:          req.AgentID,
				ProfileID:        prof.ID,
				ProfileName:      prof.Name,
				Provider:         prof.Provider,
				Model:            prof.Model,
				PromptTokens:     resp.PromptTokens,
				CompletionTokens: resp.CompletionTokens,
				TotalTokens:      resp.TotalTokens,
				DurationMs:       dur,
				Status:           "ok",
				PromptExcerpt:    lastPrompt,
				ResponseExcerpt:  resp.Content,
			})
			return resp, nil
		}

		p.recordFailure(prof, err)
		p.recorder.Record(llmrec.Record{
			ID:            uuid.NewString(),
			TaskID:        req.TaskID,
			IntentID:      req.IntentID,
			AgentID:       req.AgentID,
			ProfileID:     prof.ID,
			ProfileName:   prof.Name,
			Provider:      prof.Provider,
			Model:         prof.Model,
			DurationMs:    dur,
			Status:        "error",
			Error:         err.Error(),
			PromptExcerpt: lastPrompt,
		})
		errs = append(errs, fmt.Sprintf("%s: %v", prof.Name, err))
		if ctx.Err() != nil {
			break
		}
	}
	return Response{}, fmt.Errorf("%w: %s", ErrAllFailed, strings.Join(errs, "; "))
}

func (p *Pool) allowAttempt(profileID string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	b, ok := p.breakers[profileID]
	if !ok {
		return true
	}
	now := p.now()
	switch b.State {
	case BreakerOpen:
		if b.CooldownUntil != nil && !now.Before(*b.CooldownUntil) {
			b.State = BreakerHalfOpen
			b.UpdatedAt = now
			return true
		}
		return false
	default:
		return true
	}
}

func (p *Pool) recordSuccess(profileID string) {
	p.mu.Lock()
	b, ok := p.breakers[profileID]
	if !ok {
		p.mu.Unlock()
		return
	}
	changed := b.State != BreakerClosed || b.ConsecutiveFailures != 0
	b.State = BreakerClosed
	b.ConsecutiveFailures = 0
	b.LastFailure = ""
	b.OpenedAt = nil
	b.CooldownUntil = nil
	b.UpdatedAt = p.now()
	snap := *b
	persist := p.persistBreaker
	p.mu.Unlock()
	if changed && persist != nil {
		persist(snap)
	}
}

func (p *Pool) recordFailure(prof Profile, callErr error) {
	p.mu.Lock()
	b, ok := p.breakers[prof.ID]
	if !ok {
		b = &BreakerState{ProfileID: prof.ID, State: BreakerClosed}
		p.breakers[prof.ID] = b
	}
	now := p.now()
	b.ConsecutiveFailures++
	b.LastFailure = llmrec.Redact(callErr.Error(), 240)
	b.UpdatedAt = now
	thresh := prof.BreakerThresh
	if thresh <= 0 {
		thresh = 3
	}
	// Quota errors trip the breaker immediately to fail over cleanly.
	if errors.Is(callErr, ErrQuotaExceeded) || b.State == BreakerHalfOpen || b.ConsecutiveFailures >= thresh {
		cd := time.Duration(prof.CooldownSec) * time.Second
		if cd <= 0 {
			cd = 60 * time.Second
		}
		opened := now
		until := now.Add(cd)
		b.State = BreakerOpen
		b.OpenedAt = &opened
		b.CooldownUntil = &until
	}
	snap := *b
	persist := p.persistBreaker
	p.mu.Unlock()
	if persist != nil {
		persist(snap)
	}
}

// TestProfile performs a short, bounded connectivity check against prof through
// the governed egress client without mutating circuit-breaker state or storing
// usage records. Callers must never echo prof.APIKey back to clients.
func (p *Pool) TestProfile(ctx context.Context, prof Profile) (Response, error) {
	if strings.TrimSpace(prof.BaseURL) == "" {
		return Response{}, errors.New("base_url is required")
	}
	tctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	req := Request{
		Messages:  []Message{{Role: "user", Content: "Reply with OK."}},
		MaxTokens: 16,
	}
	resp, err := p.callProvider(tctx, prof, req)
	if err != nil {
		return Response{}, errors.New(llmrec.Redact(err.Error(), 320))
	}
	return resp, nil
}

func (p *Pool) callProvider(ctx context.Context, prof Profile, req Request) (Response, error) {
	switch strings.ToLower(prof.Provider) {
	case ProviderAnthropic:
		return p.callAnthropic(ctx, prof, req)
	case ProviderGemini:
		return p.callGemini(ctx, prof, req)
	case ProviderBedrock:
		return p.callBedrock(ctx, prof, req)
	default:
		// Ollama (/v1/chat/completions), OpenAI-compatible, and Bedrock Gateway.
		return p.callOpenAICompat(ctx, prof, req)
	}
}

func (p *Pool) callOpenAICompat(ctx context.Context, prof Profile, req Request) (Response, error) {
	endpoint := strings.TrimRight(prof.BaseURL, "/")
	if !strings.HasSuffix(endpoint, "/chat/completions") {
		if strings.HasSuffix(endpoint, "/v1") {
			endpoint += "/chat/completions"
		} else {
			endpoint += "/v1/chat/completions"
		}
	}
	payload := map[string]any{
		"model":    prof.Model,
		"messages": req.Messages,
	}
	if req.Temperature > 0 {
		payload["temperature"] = req.Temperature
	}
	if req.MaxTokens > 0 {
		payload["max_tokens"] = req.MaxTokens
	}
	raw, _ := json.Marshal(payload)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return Response{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	for k, v := range prof.ExtraHeaders {
		httpReq.Header.Set(k, v)
	}
	if prof.APIKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+prof.APIKey)
	}
	res, err := p.client.Do(httpReq)
	if err != nil {
		return Response{}, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return Response{}, err
	}
	if res.StatusCode == http.StatusTooManyRequests {
		return Response{}, fmt.Errorf("%w: HTTP 429", ErrQuotaExceeded)
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return Response{}, fmt.Errorf("HTTP %d: %s", res.StatusCode, llmrec.Redact(string(body), 200))
	}
	var parsed struct {
		Choices []struct {
			Message Message `json:"message"`
		} `json:"choices"`
		Usage struct {
			PromptTokens     int `json:"prompt_tokens"`
			CompletionTokens int `json:"completion_tokens"`
			TotalTokens      int `json:"total_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return Response{}, fmt.Errorf("decode response: %w", err)
	}
	if len(parsed.Choices) == 0 {
		return Response{}, errors.New("empty choices from provider")
	}
	total := parsed.Usage.TotalTokens
	if total == 0 {
		total = parsed.Usage.PromptTokens + parsed.Usage.CompletionTokens
	}
	return Response{
		ProfileID:        prof.ID,
		ProfileName:      prof.Name,
		Provider:         prof.Provider,
		Model:            prof.Model,
		Content:          parsed.Choices[0].Message.Content,
		PromptTokens:     parsed.Usage.PromptTokens,
		CompletionTokens: parsed.Usage.CompletionTokens,
		TotalTokens:      total,
	}, nil
}

func (p *Pool) callAnthropic(ctx context.Context, prof Profile, req Request) (Response, error) {
	endpoint := strings.TrimRight(prof.BaseURL, "/")
	if !strings.HasSuffix(endpoint, "/messages") {
		if strings.HasSuffix(endpoint, "/v1") {
			endpoint += "/messages"
		} else {
			endpoint += "/v1/messages"
		}
	}
	var systemParts []string
	var msgs []Message
	for _, m := range req.Messages {
		if m.Role == "system" {
			systemParts = append(systemParts, m.Content)
		} else {
			msgs = append(msgs, m)
		}
	}
	maxTok := req.MaxTokens
	if maxTok <= 0 {
		maxTok = 1024
	}
	payload := map[string]any{
		"model":      prof.Model,
		"max_tokens": maxTok,
		"messages":   msgs,
	}
	if len(systemParts) > 0 {
		payload["system"] = strings.Join(systemParts, "\n\n")
	}
	raw, _ := json.Marshal(payload)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return Response{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	for k, v := range prof.ExtraHeaders {
		httpReq.Header.Set(k, v)
	}
	httpReq.Header.Set("anthropic-version", "2023-06-01")
	if prof.APIKey != "" {
		httpReq.Header.Set("x-api-key", prof.APIKey)
	}
	res, err := p.client.Do(httpReq)
	if err != nil {
		return Response{}, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return Response{}, err
	}
	if res.StatusCode == http.StatusTooManyRequests {
		return Response{}, fmt.Errorf("%w: HTTP 429", ErrQuotaExceeded)
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return Response{}, fmt.Errorf("HTTP %d: %s", res.StatusCode, llmrec.Redact(string(body), 200))
	}
	var parsed struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		Usage struct {
			InputTokens  int `json:"input_tokens"`
			OutputTokens int `json:"output_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return Response{}, fmt.Errorf("decode anthropic response: %w", err)
	}
	var text strings.Builder
	for _, c := range parsed.Content {
		if c.Type == "text" {
			text.WriteString(c.Text)
		}
	}
	return Response{
		ProfileID:        prof.ID,
		ProfileName:      prof.Name,
		Provider:         prof.Provider,
		Model:            prof.Model,
		Content:          text.String(),
		PromptTokens:     parsed.Usage.InputTokens,
		CompletionTokens: parsed.Usage.OutputTokens,
		TotalTokens:      parsed.Usage.InputTokens + parsed.Usage.OutputTokens,
	}, nil
}

func (p *Pool) callGemini(ctx context.Context, prof Profile, req Request) (Response, error) {
	// Support Gemini's OpenAI-compatible endpoint cleanly when configured.
	if strings.Contains(prof.BaseURL, "/openai") {
		return p.callOpenAICompat(ctx, prof, req)
	}
	endpoint := strings.TrimRight(prof.BaseURL, "/") + "/v1beta/models/" + prof.Model + ":generateContent"
	var contents []map[string]any
	var systemText []string
	for _, m := range req.Messages {
		if m.Role == "system" {
			systemText = append(systemText, m.Content)
			continue
		}
		role := "user"
		if m.Role == "assistant" {
			role = "model"
		}
		contents = append(contents, map[string]any{
			"role":  role,
			"parts": []map[string]string{{"text": m.Content}},
		})
	}
	payload := map[string]any{"contents": contents}
	if len(systemText) > 0 {
		payload["systemInstruction"] = map[string]any{
			"parts": []map[string]string{{"text": strings.Join(systemText, "\n\n")}},
		}
	}
	raw, _ := json.Marshal(payload)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return Response{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	for k, v := range prof.ExtraHeaders {
		httpReq.Header.Set(k, v)
	}
	if prof.APIKey != "" {
		httpReq.Header.Set("x-goog-api-key", prof.APIKey)
	}
	res, err := p.client.Do(httpReq)
	if err != nil {
		return Response{}, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return Response{}, err
	}
	if res.StatusCode == http.StatusTooManyRequests {
		return Response{}, fmt.Errorf("%w: HTTP 429", ErrQuotaExceeded)
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return Response{}, fmt.Errorf("HTTP %d: %s", res.StatusCode, llmrec.Redact(string(body), 200))
	}
	var parsed struct {
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
		UsageMetadata struct {
			PromptTokenCount     int `json:"promptTokenCount"`
			CandidatesTokenCount int `json:"candidatesTokenCount"`
			TotalTokenCount      int `json:"totalTokenCount"`
		} `json:"usageMetadata"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return Response{}, fmt.Errorf("decode gemini response: %w", err)
	}
	if len(parsed.Candidates) == 0 || len(parsed.Candidates[0].Content.Parts) == 0 {
		return Response{}, errors.New("empty candidates from gemini")
	}
	return Response{
		ProfileID:        prof.ID,
		ProfileName:      prof.Name,
		Provider:         prof.Provider,
		Model:            prof.Model,
		Content:          parsed.Candidates[0].Content.Parts[0].Text,
		PromptTokens:     parsed.UsageMetadata.PromptTokenCount,
		CompletionTokens: parsed.UsageMetadata.CandidatesTokenCount,
		TotalTokens:      parsed.UsageMetadata.TotalTokenCount,
	}, nil
}

// callBedrock invokes the AWS Bedrock Converse API using a Bedrock-compatible
// endpoint. If APIKey is formatted as "ACCESS_KEY:SECRET_KEY" the request is
// signed with AWS SigV4; otherwise it is sent as a Bearer token to a
// Bedrock-compatible gateway. AWSRegion falls back to us-east-1.
func (p *Pool) callBedrock(ctx context.Context, prof Profile, req Request) (Response, error) {
	region := strings.TrimSpace(prof.AWSRegion)
	if region == "" {
		region = "us-east-1"
	}
	modelID := prof.Model
	endpoint := strings.TrimRight(prof.BaseURL, "/")
	if endpoint == "" {
		endpoint = "https://bedrock-runtime." + region + ".amazonaws.com/model/" + url.PathEscape(modelID) + "/converse"
	} else if !strings.Contains(endpoint, "/converse") {
		endpoint = endpoint + "/model/" + url.PathEscape(modelID) + "/converse"
	}
	var systemParts []string
	var msgs []map[string]any
	for _, m := range req.Messages {
		if m.Role == "system" {
			systemParts = append(systemParts, m.Content)
			continue
		}
		role := "user"
		if m.Role == "assistant" {
			role = "assistant"
		}
		msgs = append(msgs, map[string]any{
			"role":    role,
			"content": []map[string]any{{"text": m.Content}},
		})
	}
	payload := map[string]any{"messages": msgs}
	if len(systemParts) > 0 {
		sys := make([]map[string]any, 0, len(systemParts))
		for _, sp := range systemParts {
			sys = append(sys, map[string]any{"text": sp})
		}
		payload["system"] = sys
	}
	if req.MaxTokens > 0 || req.Temperature > 0 {
		ic := map[string]any{}
		if req.MaxTokens > 0 {
			ic["maxTokens"] = req.MaxTokens
		}
		if req.Temperature > 0 {
			ic["temperature"] = req.Temperature
		}
		payload["inferenceConfig"] = ic
	}
	raw, _ := json.Marshal(payload)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return Response{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	for k, v := range prof.ExtraHeaders {
		httpReq.Header.Set(k, v)
	}
	key := strings.TrimSpace(prof.APIKey)
	if strings.Count(key, ":") == 1 && !strings.HasPrefix(key, "Bearer") {
		parts := strings.SplitN(key, ":", 2)
		signAWSV4(httpReq, raw, parts[0], parts[1], "bedrock", region, time.Now().UTC())
	} else if strings.HasPrefix(key, "Bearer ") {
		httpReq.Header.Set("Authorization", key)
	} else if key != "" {
		httpReq.Header.Set("Authorization", "Bearer "+key)
	} else {
		// Allow instance-role style credential injection via environment.
		if ak, sk := strings.TrimSpace(getenvOrEmpty("AWS_ACCESS_KEY_ID")), strings.TrimSpace(getenvOrEmpty("AWS_SECRET_ACCESS_KEY")); ak != "" && sk != "" {
			signAWSV4(httpReq, raw, ak, sk, "bedrock", region, time.Now().UTC())
		}
	}
	res, err := p.client.Do(httpReq)
	if err != nil {
		return Response{}, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return Response{}, err
	}
	if res.StatusCode == http.StatusTooManyRequests || res.StatusCode == http.StatusServiceUnavailable && strings.Contains(string(body), "ThrottlingException") {
		return Response{}, fmt.Errorf("%w: HTTP %d", ErrQuotaExceeded, res.StatusCode)
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return Response{}, fmt.Errorf("HTTP %d: %s", res.StatusCode, llmrec.Redact(string(body), 200))
	}
	var parsed struct {
		Output struct {
			Message struct {
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
			} `json:"message"`
		} `json:"output"`
		Usage struct {
			InputTokens  int `json:"inputTokens"`
			OutputTokens int `json:"outputTokens"`
			TotalTokens  int `json:"totalTokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return Response{}, fmt.Errorf("decode bedrock response: %w", err)
	}
	var sb strings.Builder
	for _, c := range parsed.Output.Message.Content {
		sb.WriteString(c.Text)
	}
	total := parsed.Usage.TotalTokens
	if total == 0 {
		total = parsed.Usage.InputTokens + parsed.Usage.OutputTokens
	}
	return Response{
		ProfileID: prof.ID, ProfileName: prof.Name, Provider: prof.Provider, Model: prof.Model,
		Content: sb.String(), PromptTokens: parsed.Usage.InputTokens, CompletionTokens: parsed.Usage.OutputTokens, TotalTokens: total,
	}, nil
}

func getenvOrEmpty(k string) string {
	// Isolated for tests; reads process environment.
	return envLookup(k)
}

// envLookup is overridable in tests.
var envLookup = os.Getenv

func signAWSV4(req *http.Request, payload []byte, accessKey, secretKey, service, region string, now time.Time) {
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	payloadHash := sha256Hex(payload)
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	host := req.URL.Host
	canonHeaders := "content-type:" + strings.TrimSpace(req.Header.Get("Content-Type")) + "\n" +
		"host:" + host + "\n" +
		"x-amz-content-sha256:" + payloadHash + "\n" +
		"x-amz-date:" + amzDate + "\n"
	signedHeaders := "content-type;host;x-amz-content-sha256;x-amz-date"
	canonQuery := canonicalQuery(req.URL.Query())
	canonicalRequest := strings.Join([]string{req.Method, req.URL.EscapedPath(), canonQuery, canonHeaders, signedHeaders, payloadHash}, "\n")
	scope := dateStamp + "/" + region + "/" + service + "/aws4_request"
	stringToSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + sha256Hex([]byte(canonicalRequest))
	kDate := hmacSHA256([]byte("AWS4"+secretKey), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, service)
	kSigning := hmacSHA256(kService, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+accessKey+"/"+scope+", SignedHeaders="+signedHeaders+", Signature="+signature)
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}

func canonicalQuery(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		vals := append([]string(nil), q[k]...)
		sort.Strings(vals)
		for _, v := range vals {
			parts = append(parts, url.QueryEscape(k)+"="+url.QueryEscape(v))
		}
	}
	return strings.Join(parts, "&")
}
