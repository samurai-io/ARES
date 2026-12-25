package db

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/samurai-io/ares/grc"
	"github.com/samurai-io/ares/intercept"
	"github.com/samurai-io/ares/llmpool"
	"github.com/samurai-io/ares/llmrec"
	"github.com/samurai-io/ares/mcphttp"
	"github.com/samurai-io/ares/netcap"
	"github.com/samurai-io/ares/report"
	"github.com/samurai-io/ares/siem"
	"github.com/samurai-io/ares/traffic"
)

// MemoryStore is a concurrency-safe in-memory Store used for unit tests and
// local standalone verification without requiring a PostgreSQL server.
type MemoryStore struct {
	mu     sync.RWMutex
	cipher *Cipher
	actSeq int64

	users          map[string]User
	settings       map[string]string
	targetRules    map[string]intercept.TargetRule
	projects       map[string]Project
	proposals      map[string]AssistantProposal
	companies      map[string]Company
	assets         map[string]Asset
	assetEdges     []AssetEdge
	observations   []Observation
	tasks          map[string]Task
	goals          map[string]Goal
	intents        map[string]Intent
	facts          []Fact
	evidence       []Evidence
	traffic        []traffic.Receipt
	findings       map[string]report.Finding
	activity       []ActivityEvent
	llmProfiles    map[string]llmpool.Profile
	llmSecrets     map[string]string // encrypted
	llmBindings    map[string]string
	llmBreakers    map[string]llmpool.BreakerState
	llmUsage       []llmrec.Record
	agents         map[string]AgentRecord
	promptVersions map[string][]PromptVersion
	mcpServers     map[string]mcphttp.ServerConfig
	tools          map[string]ToolRecord
	skillUsage     []SkillUsage
	gaps           []CapabilityGap
	conversations  map[string]Conversation
	messages       map[string][]Message
	lessons        map[string]Lesson
	approvals      map[string]Approval
	triggers       map[string]Trigger
	schedules      map[string]Schedule
	audit          []AuditEntry
	verifications  map[string]Verification
	toolUnlocks    map[string]ToolUnlock

	siemEvents     []siem.Event
	detectionRules map[string]siem.DetectionRule
	socAlerts      map[string]siem.Alert
	socIncidents   map[string]siem.Incident
	packetCaptures map[string]netcap.Capture
	packetFrames   map[string][]netcap.Packet

	grcFrameworks     map[string]grc.Framework
	grcControls       map[string]grc.Control
	grcAssessments    map[string]grc.ControlAssessment
	grcEvidence       map[string]grc.EvidenceMapping
	grcRisks          map[string]grc.Risk
	grcPolicies       map[string]grc.Policy
	grcPolicyVersions map[string][]grc.PolicyVersion
	grcExceptions     map[string]grc.PolicyException
	grcTreatments     map[string]grc.Treatment
	grcVendors        map[string]grc.Vendor
	grcVendorAssess   map[string]grc.VendorAssessment
	grcApprovals      map[string]grc.GRCApproval
	grcRuns           []grc.AssessmentRun
}

// NewMemoryStore creates an initialized MemoryStore.
func NewMemoryStore(cipher *Cipher) *MemoryStore {
	return &MemoryStore{
		cipher:            cipher,
		users:             make(map[string]User),
		settings:          make(map[string]string),
		targetRules:       make(map[string]intercept.TargetRule),
		projects:          make(map[string]Project),
		proposals:         make(map[string]AssistantProposal),
		companies:         make(map[string]Company),
		assets:            make(map[string]Asset),
		tasks:             make(map[string]Task),
		goals:             make(map[string]Goal),
		intents:           make(map[string]Intent),
		findings:          make(map[string]report.Finding),
		llmProfiles:       make(map[string]llmpool.Profile),
		llmSecrets:        make(map[string]string),
		llmBindings:       make(map[string]string),
		llmBreakers:       make(map[string]llmpool.BreakerState),
		agents:            make(map[string]AgentRecord),
		promptVersions:    make(map[string][]PromptVersion),
		mcpServers:        make(map[string]mcphttp.ServerConfig),
		tools:             make(map[string]ToolRecord),
		conversations:     make(map[string]Conversation),
		messages:          make(map[string][]Message),
		lessons:           make(map[string]Lesson),
		approvals:         make(map[string]Approval),
		triggers:          make(map[string]Trigger),
		schedules:         make(map[string]Schedule),
		verifications:     make(map[string]Verification),
		toolUnlocks:       make(map[string]ToolUnlock),
		detectionRules:    make(map[string]siem.DetectionRule),
		socAlerts:         make(map[string]siem.Alert),
		socIncidents:      make(map[string]siem.Incident),
		packetCaptures:    make(map[string]netcap.Capture),
		packetFrames:      make(map[string][]netcap.Packet),
		grcFrameworks:     make(map[string]grc.Framework),
		grcControls:       make(map[string]grc.Control),
		grcAssessments:    make(map[string]grc.ControlAssessment),
		grcEvidence:       make(map[string]grc.EvidenceMapping),
		grcRisks:          make(map[string]grc.Risk),
		grcPolicies:       make(map[string]grc.Policy),
		grcPolicyVersions: make(map[string][]grc.PolicyVersion),
		grcExceptions:     make(map[string]grc.PolicyException),
		grcTreatments:     make(map[string]grc.Treatment),
		grcVendors:        make(map[string]grc.Vendor),
		grcVendorAssess:   make(map[string]grc.VendorAssessment),
		grcApprovals:      make(map[string]grc.GRCApproval),
	}
}

func (m *MemoryStore) Close() {}

func ensureID(id string) string {
	if id == "" {
		return uuid.NewString()
	}
	return id
}

func (m *MemoryStore) UserCount(context.Context) (int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.users), nil
}

func (m *MemoryStore) CreateUser(_ context.Context, u User) (User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.users[strings.ToLower(u.Username)]; exists {
		return User{}, ErrConflict
	}
	u.ID = ensureID(u.ID)
	if u.Role == "" {
		u.Role = "admin"
	}
	if u.CreatedAt.IsZero() {
		u.CreatedAt = time.Now().UTC()
	}
	m.users[strings.ToLower(u.Username)] = u
	return u, nil
}

func (m *MemoryStore) GetUserByUsername(_ context.Context, username string) (User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	u, ok := m.users[strings.ToLower(username)]
	if !ok {
		return User{}, ErrNotFound
	}
	return u, nil
}

func (m *MemoryStore) GetSetting(_ context.Context, key string) (string, bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v, ok := m.settings[key]
	if !ok {
		return "", false, nil
	}
	if strings.HasPrefix(v, encPrefix) && m.cipher != nil {
		pt, err := m.cipher.Decrypt(v)
		return pt, true, err
	}
	return v, true, nil
}

func (m *MemoryStore) SetSetting(_ context.Context, key, value string, encrypted bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if encrypted && m.cipher != nil {
		enc, err := m.cipher.Encrypt(value)
		if err != nil {
			return err
		}
		m.settings[key] = enc
		return nil
	}
	m.settings[key] = value
	return nil
}

func (m *MemoryStore) ListSettings(context.Context) (map[string]string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make(map[string]string, len(m.settings))
	for k, v := range m.settings {
		if strings.HasPrefix(v, encPrefix) {
			out[k] = "[ENCRYPTED]"
		} else {
			out[k] = v
		}
	}
	return out, nil
}

func (m *MemoryStore) ListTargetRules(context.Context) ([]intercept.TargetRule, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]intercept.TargetRule, 0, len(m.targetRules))
	for _, r := range m.targetRules {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Pattern < out[j].Pattern })
	return out, nil
}

func (m *MemoryStore) AddTargetRule(_ context.Context, r intercept.TargetRule) (intercept.TargetRule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r.ID = ensureID(r.ID)
	m.targetRules[r.ID] = r
	return r, nil
}

func (m *MemoryStore) DeleteTargetRule(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.targetRules[id]; !ok {
		return ErrNotFound
	}
	delete(m.targetRules, id)
	return nil
}

func (m *MemoryStore) CreateProject(_ context.Context, p Project) (Project, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	p.ID = ensureID(p.ID)
	if p.ExcludedPaths == nil {
		p.ExcludedPaths = []string{}
	}
	if p.VerificationStatus == "" {
		p.VerificationStatus = "pending"
	}
	p.CreatedAt = now
	p.UpdatedAt = now
	m.projects[p.ID] = p
	return p, nil
}

func (m *MemoryStore) GetProject(_ context.Context, id string) (Project, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	p, ok := m.projects[id]
	if !ok {
		return Project{}, ErrNotFound
	}
	return p, nil
}

func (m *MemoryStore) ListProjects(context.Context) ([]Project, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Project, 0, len(m.projects))
	for _, p := range m.projects {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *MemoryStore) UpdateProject(_ context.Context, p Project) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.projects[p.ID]; !ok {
		return ErrNotFound
	}
	if p.ExcludedPaths == nil {
		p.ExcludedPaths = []string{}
	}
	p.UpdatedAt = time.Now().UTC()
	m.projects[p.ID] = p
	return nil
}

func (m *MemoryStore) DeleteProject(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.projects[id]; !ok {
		return ErrNotFound
	}
	delete(m.projects, id)
	return nil
}

func (m *MemoryStore) CreateProposal(_ context.Context, ap AssistantProposal) (AssistantProposal, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ap.ID = ensureID(ap.ID)
	if ap.Status == "" {
		ap.Status = "pending"
	}
	if ap.Glossary == nil {
		ap.Glossary = []GlossaryTerm{}
	}
	if ap.Scope == nil {
		ap.Scope = []string{}
	}
	if ap.CreatedAt.IsZero() {
		ap.CreatedAt = time.Now().UTC()
	}
	m.proposals[ap.ID] = ap
	return ap, nil
}

func (m *MemoryStore) GetProposal(_ context.Context, id string) (AssistantProposal, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	ap, ok := m.proposals[id]
	if !ok {
		return AssistantProposal{}, ErrNotFound
	}
	return ap, nil
}

func (m *MemoryStore) ListProposals(_ context.Context, conversationID string) ([]AssistantProposal, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]AssistantProposal, 0, len(m.proposals))
	for _, ap := range m.proposals {
		if conversationID == "" || ap.ConversationID == conversationID {
			out = append(out, ap)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (m *MemoryStore) UpdateProposal(_ context.Context, ap AssistantProposal) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.proposals[ap.ID]; !ok {
		return ErrNotFound
	}
	m.proposals[ap.ID] = ap
	return nil
}

func (m *MemoryStore) CreateCompany(_ context.Context, c Company) (Company, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c.ID = ensureID(c.ID)
	if c.CreatedAt.IsZero() {
		c.CreatedAt = time.Now().UTC()
	}
	m.companies[c.ID] = c
	return c, nil
}

func (m *MemoryStore) ListCompanies(context.Context) ([]Company, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Company, 0, len(m.companies))
	for _, c := range m.companies {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (m *MemoryStore) UpsertAsset(_ context.Context, a Asset) (Asset, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, existing := range m.assets {
		if strings.EqualFold(existing.Kind, a.Kind) && strings.EqualFold(existing.Value, a.Value) {
			a.ID = id
			a.CreatedAt = existing.CreatedAt
			m.assets[id] = a
			return a, nil
		}
	}
	a.ID = ensureID(a.ID)
	if a.CreatedAt.IsZero() {
		a.CreatedAt = time.Now().UTC()
	}
	if a.Labels == nil {
		a.Labels = []string{}
	}
	if a.Metadata == nil {
		a.Metadata = map[string]string{}
	}
	m.assets[a.ID] = a
	return a, nil
}

func (m *MemoryStore) ListAssets(_ context.Context, query string) ([]Asset, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	q := strings.ToLower(strings.TrimSpace(query))
	out := make([]Asset, 0, len(m.assets))
	for _, a := range m.assets {
		if q == "" || strings.Contains(strings.ToLower(a.Value), q) || strings.Contains(strings.ToLower(a.Kind), q) || strings.Contains(strings.ToLower(a.Owner), q) {
			out = append(out, a)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (m *MemoryStore) AddAssetEdge(_ context.Context, e AssetEdge) (AssetEdge, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e.ID = ensureID(e.ID)
	if e.CreatedAt.IsZero() {
		e.CreatedAt = time.Now().UTC()
	}
	m.assetEdges = append(m.assetEdges, e)
	return e, nil
}

func (m *MemoryStore) ListAssetEdges(context.Context) ([]AssetEdge, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cp := make([]AssetEdge, len(m.assetEdges))
	copy(cp, m.assetEdges)
	return cp, nil
}

func (m *MemoryStore) AddObservation(_ context.Context, o Observation) (Observation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	o.ID = ensureID(o.ID)
	if o.CreatedAt.IsZero() {
		o.CreatedAt = time.Now().UTC()
	}
	m.observations = append(m.observations, o)
	return o, nil
}

func (m *MemoryStore) GetAssetGraph(ctx context.Context) (AssetGraph, error) {
	companies, _ := m.ListCompanies(ctx)
	assets, _ := m.ListAssets(ctx, "")
	edges, _ := m.ListAssetEdges(ctx)
	return AssetGraph{Companies: companies, Assets: assets, Edges: edges}, nil
}

func (m *MemoryStore) CreateTask(_ context.Context, t Task) (Task, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	t.ID = ensureID(t.ID)
	if t.Status == "" {
		t.Status = "queued"
	}
	if t.Concurrency <= 0 {
		t.Concurrency = 2
	}
	if t.Scope == nil {
		t.Scope = []string{}
	}
	if t.ToolPolicy == nil {
		t.ToolPolicy = []string{}
	}
	if t.ProviderChain == nil {
		t.ProviderChain = []string{}
	}
	if t.SteerNotes == nil {
		t.SteerNotes = []string{}
	}
	t.CreatedAt = now
	t.UpdatedAt = now
	if _, exists := m.tasks[t.ID]; exists {
		return Task{}, ErrConflict
	}
	m.tasks[t.ID] = t
	return t, nil
}

func (m *MemoryStore) GetTask(_ context.Context, id string) (Task, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	t, ok := m.tasks[id]
	if !ok {
		return Task{}, ErrNotFound
	}
	return t, nil
}

func (m *MemoryStore) ListTasks(context.Context) ([]Task, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Task, 0, len(m.tasks))
	for _, t := range m.tasks {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *MemoryStore) UpdateTask(_ context.Context, t Task) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.tasks[t.ID]; !ok {
		return ErrNotFound
	}
	t.UpdatedAt = time.Now().UTC()
	m.tasks[t.ID] = t
	return nil
}

func (m *MemoryStore) FinishReview(_ context.Context, result Task) error {
	goalStatus, intentStatus, err := result.closingStates()
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tasks[result.ID]
	if !ok {
		return ErrNotFound
	}
	if !t.Active() {
		return ErrConflict
	}
	now := time.Now().UTC()
	t.Status, t.Summary, t.TokensUsed, t.TurnsUsed, t.UpdatedAt = result.Status, result.Summary, result.TokensUsed, result.TurnsUsed, now
	if result.Phase != "" {
		t.Phase = result.Phase
	}
	m.tasks[t.ID] = t
	for id, g := range m.goals {
		if g.TaskID == t.ID && g.Status == "open" {
			g.Status, g.UpdatedAt = goalStatus, now
			m.goals[id] = g
		}
	}
	for id, in := range m.intents {
		if intentStatus != "" && in.TaskID == t.ID && (in.Status == "pending" || in.Status == "running") {
			in.Status, in.Result, in.UpdatedAt = intentStatus, t.Summary, now
			m.intents[id] = in
		}
	}
	return nil
}

func (m *MemoryStore) CreateGoal(_ context.Context, g Goal) (Goal, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	g.ID = ensureID(g.ID)
	if g.Status == "" {
		g.Status = "open"
	}
	g.CreatedAt = now
	g.UpdatedAt = now
	m.goals[g.ID] = g
	return g, nil
}

func (m *MemoryStore) ListGoals(_ context.Context, taskID string) ([]Goal, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []Goal
	for _, g := range m.goals {
		if taskID == "" || g.TaskID == taskID {
			out = append(out, g)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (m *MemoryStore) UpdateGoal(_ context.Context, g Goal) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.goals[g.ID]; !ok {
		return ErrNotFound
	}
	g.UpdatedAt = time.Now().UTC()
	m.goals[g.ID] = g
	return nil
}

func (m *MemoryStore) CreateIntent(_ context.Context, in Intent) (Intent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	in.ID = ensureID(in.ID)
	if in.Status == "" {
		in.Status = "pending"
	}
	in.CreatedAt = now
	in.UpdatedAt = now
	m.intents[in.ID] = in
	return in, nil
}

func (m *MemoryStore) ClaimIntent(_ context.Context, id string) (Intent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	in, ok := m.intents[id]
	if !ok {
		return Intent{}, ErrNotFound
	}
	if in.Status != "pending" {
		return in, ErrConflict
	}
	in.Status = "running"
	in.Attempts++
	in.UpdatedAt = time.Now().UTC()
	m.intents[id] = in
	return in, nil
}

func (m *MemoryStore) ListIntents(_ context.Context, taskID string) ([]Intent, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []Intent
	for _, in := range m.intents {
		if taskID == "" || in.TaskID == taskID {
			out = append(out, in)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (m *MemoryStore) UpdateIntent(_ context.Context, in Intent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.intents[in.ID]; !ok {
		return ErrNotFound
	}
	in.UpdatedAt = time.Now().UTC()
	m.intents[in.ID] = in
	return nil
}

func (m *MemoryStore) AddFact(_ context.Context, f Fact) (Fact, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f.ID = ensureID(f.ID)
	if f.CreatedAt.IsZero() {
		f.CreatedAt = time.Now().UTC()
	}
	m.facts = append(m.facts, f)
	return f, nil
}

func (m *MemoryStore) ListFacts(_ context.Context, taskID string) ([]Fact, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []Fact
	for _, f := range m.facts {
		if taskID == "" || f.TaskID == taskID {
			out = append(out, f)
		}
	}
	return out, nil
}

func (m *MemoryStore) GetExplorationGraph(ctx context.Context, taskID string) (ExplorationGraph, error) {
	t, err := m.GetTask(ctx, taskID)
	if err != nil {
		return ExplorationGraph{}, err
	}
	goals, _ := m.ListGoals(ctx, taskID)
	intents, _ := m.ListIntents(ctx, taskID)
	facts, _ := m.ListFacts(ctx, taskID)
	rFindings, _ := m.ListFindings(ctx, taskID)
	findings := make([]Finding, 0, len(rFindings))
	for _, f := range rFindings {
		findings = append(findings, fromReportFinding(f))
	}
	act, _ := m.ListActivity(ctx, taskID, 200)
	return ExplorationGraph{Task: t, Goals: goals, Intents: intents, Facts: facts, Findings: findings, Activity: act}, nil
}

func (m *MemoryStore) AddEvidence(_ context.Context, e Evidence) (Evidence, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e.ID = ensureID(e.ID)
	if e.Digest == "" {
		sum := sha256.Sum256([]byte(e.Content))
		e.Digest = hex.EncodeToString(sum[:])
	}
	if e.CreatedAt.IsZero() {
		e.CreatedAt = time.Now().UTC()
	}
	m.evidence = append(m.evidence, e)
	return e, nil
}

func (m *MemoryStore) ListEvidence(_ context.Context, taskID string) ([]Evidence, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []Evidence
	for _, e := range m.evidence {
		if taskID == "" || e.TaskID == taskID {
			out = append(out, e)
		}
	}
	return out, nil
}

func (m *MemoryStore) AppendTraffic(_ context.Context, r traffic.Receipt) (traffic.Receipt, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r.ID = ensureID(r.ID)
	prev := ""
	if n := len(m.traffic); n > 0 {
		prev = m.traffic[n-1].ChainHash
	}
	sealed := traffic.Seal(r, prev)
	m.traffic = append(m.traffic, sealed)
	return sealed, nil
}

func (m *MemoryStore) ListTraffic(_ context.Context, taskID string) ([]traffic.Receipt, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []traffic.Receipt
	for _, r := range m.traffic {
		if taskID == "" || r.TaskID == taskID {
			out = append(out, r)
		}
	}
	return out, nil
}

func (m *MemoryStore) CreateFinding(_ context.Context, f report.Finding) (report.Finding, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	f.ID = ensureID(f.ID)
	if f.Status == "" {
		f.Status = "candidate"
	}
	if f.EvidenceIDs == nil {
		f.EvidenceIDs = []string{}
	}
	if f.TrafficIDs == nil {
		f.TrafficIDs = []string{}
	}
	if f.AssetIDs == nil {
		f.AssetIDs = []string{}
	}
	f.VerificationTier = report.NormalizeVerificationTier(f.VerificationTier)
	f.CreatedAt = now
	f.UpdatedAt = now
	m.findings[f.ID] = f
	return f, nil
}

func (m *MemoryStore) GetFinding(_ context.Context, id string) (report.Finding, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	f, ok := m.findings[id]
	if !ok {
		return report.Finding{}, ErrNotFound
	}
	return f, nil
}

func (m *MemoryStore) ListFindings(_ context.Context, taskID string) ([]report.Finding, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []report.Finding
	for _, f := range m.findings {
		if taskID == "" || f.TaskID == taskID {
			out = append(out, f)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *MemoryStore) UpdateFinding(_ context.Context, f report.Finding) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.findings[f.ID]; !ok {
		return ErrNotFound
	}
	f.VerificationTier = report.NormalizeVerificationTier(f.VerificationTier)
	f.UpdatedAt = time.Now().UTC()
	m.findings[f.ID] = f
	return nil
}

func (m *MemoryStore) AppendActivity(_ context.Context, ev ActivityEvent) (ActivityEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.actSeq++
	ev.Seq = m.actSeq
	ev.ID = ensureID(ev.ID)
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = time.Now().UTC()
	}
	m.activity = append(m.activity, ev)
	if len(m.activity) > 5000 {
		m.activity = m.activity[len(m.activity)-5000:]
	}
	return ev, nil
}

func (m *MemoryStore) ListActivity(_ context.Context, taskID string, limit int) ([]ActivityEvent, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if limit <= 0 {
		limit = 200
	}
	var out []ActivityEvent
	for i := len(m.activity) - 1; i >= 0 && len(out) < limit; i-- {
		ev := m.activity[i]
		if taskID == "" || ev.TaskID == taskID {
			out = append(out, ev)
		}
	}
	// Chronological order ascending.
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

func (m *MemoryStore) UpsertLLMProfile(_ context.Context, p llmpool.Profile) (llmpool.Profile, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p.ID = ensureID(p.ID)
	p.UpdatedAt = time.Now().UTC()
	if p.APIKey != "" {
		if m.cipher != nil {
			enc, err := m.cipher.Encrypt(p.APIKey)
			if err != nil {
				return llmpool.Profile{}, err
			}
			m.llmSecrets[p.ID] = enc
		} else {
			m.llmSecrets[p.ID] = p.APIKey
		}
		p.HasAPIKey = true
	} else if existing, ok := m.llmProfiles[p.ID]; ok {
		p.HasAPIKey = existing.HasAPIKey
	}
	stored := p
	stored.APIKey = ""
	m.llmProfiles[p.ID] = stored
	return stored, nil
}

func (m *MemoryStore) ListLLMProfiles(_ context.Context, includeSecrets bool) ([]llmpool.Profile, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]llmpool.Profile, 0, len(m.llmProfiles))
	for id, p := range m.llmProfiles {
		cp := p
		if includeSecrets {
			if enc, ok := m.llmSecrets[id]; ok && enc != "" {
				if strings.HasPrefix(enc, encPrefix) && m.cipher != nil {
					if pt, err := m.cipher.Decrypt(enc); err == nil {
						cp.APIKey = pt
					}
				} else {
					cp.APIKey = enc
				}
			}
		} else {
			cp.APIKey = ""
		}
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority < out[j].Priority
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func (m *MemoryStore) DeleteLLMProfile(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.llmProfiles[id]; !ok {
		return ErrNotFound
	}
	delete(m.llmProfiles, id)
	delete(m.llmSecrets, id)
	delete(m.llmBreakers, id)
	return nil
}

func (m *MemoryStore) SetLLMBinding(_ context.Context, roleName, profileID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.llmBindings[strings.ToLower(roleName)] = profileID
	return nil
}

func (m *MemoryStore) GetLLMBindings(context.Context) (map[string]string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make(map[string]string, len(m.llmBindings))
	for k, v := range m.llmBindings {
		out[k] = v
	}
	return out, nil
}

func (m *MemoryStore) SaveBreakerState(_ context.Context, b llmpool.BreakerState) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.llmBreakers[b.ProfileID] = b
	return nil
}

func (m *MemoryStore) ListBreakerStates(context.Context) ([]llmpool.BreakerState, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]llmpool.BreakerState, 0, len(m.llmBreakers))
	for _, b := range m.llmBreakers {
		out = append(out, b)
	}
	return out, nil
}

func (m *MemoryStore) AddLLMUsage(_ context.Context, rec llmrec.Record) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec.ID = ensureID(rec.ID)
	m.llmUsage = append(m.llmUsage, rec)
	if len(m.llmUsage) > 2000 {
		m.llmUsage = m.llmUsage[len(m.llmUsage)-2000:]
	}
	return nil
}

func (m *MemoryStore) ListLLMUsage(_ context.Context, limit int) ([]llmrec.Record, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if limit <= 0 {
		limit = 100
	}
	var out []llmrec.Record
	for i := len(m.llmUsage) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, m.llmUsage[i])
	}
	return out, nil
}

func (m *MemoryStore) UpsertAgent(_ context.Context, a AgentRecord) (AgentRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a.UpdatedAt = time.Now().UTC()
	if a.AllowedTools == nil {
		a.AllowedTools = []string{}
	}
	if a.AllowedMCP == nil {
		a.AllowedMCP = []string{}
	}
	if existing, ok := m.agents[a.ID]; ok {
		if a.PromptVersion == 0 {
			a.PromptVersion = existing.PromptVersion
		}
		if a.PromptVersion == existing.PromptVersion && a.SystemPrompt == existing.SystemPrompt {
			a.PromptVersion = existing.PromptVersion
		}
	} else {
		if a.PromptVersion == 0 {
			a.PromptVersion = 1
		}
		if a.SystemPrompt != "" {
			m.promptVersions[a.ID] = append(m.promptVersions[a.ID], PromptVersion{
				ID: uuid.NewString(), AgentID: a.ID, Version: a.PromptVersion, Prompt: a.SystemPrompt,
				Author: "system", Note: "Initial prompt", CreatedAt: a.UpdatedAt,
			})
		}
	}
	m.agents[a.ID] = a
	return a, nil
}

func (m *MemoryStore) UpdateAgentConfig(_ context.Context, a AgentRecord, author, note string) (AgentRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	existing, ok := m.agents[a.ID]
	if !ok {
		return AgentRecord{}, ErrNotFound
	}
	now := time.Now().UTC()
	promptChanged := strings.TrimSpace(a.SystemPrompt) != "" && a.SystemPrompt != existing.SystemPrompt
	if strings.TrimSpace(a.SystemPrompt) == "" {
		a.SystemPrompt = existing.SystemPrompt
	}
	if a.PromptVersion == 0 {
		a.PromptVersion = existing.PromptVersion
	}
	if promptChanged {
		a.PromptVersion++
		pv := PromptVersion{ID: uuid.NewString(), AgentID: a.ID, Version: a.PromptVersion, Prompt: a.SystemPrompt, Author: author, Note: note, CreatedAt: now}
		m.promptVersions[a.ID] = append(m.promptVersions[a.ID], pv)
	}
	a.UpdatedAt = now
	m.agents[a.ID] = a
	return a, nil
}

func (m *MemoryStore) UnlockTool(_ context.Context, u ToolUnlock) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if u.CreatedAt.IsZero() {
		u.CreatedAt = time.Now().UTC()
	}
	key := u.AgentID + "|" + u.ToolName + "|" + u.TaskID
	m.toolUnlocks[key] = u
	return nil
}

func (m *MemoryStore) ListUnlockedTools(_ context.Context, agentID, taskID string) ([]ToolUnlock, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []ToolUnlock
	for _, u := range m.toolUnlocks {
		if (agentID == "" || u.AgentID == agentID) && (taskID == "" || u.TaskID == "" || u.TaskID == taskID) {
			out = append(out, u)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (m *MemoryStore) AddAudit(_ context.Context, a AuditEntry) (AuditEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a.ID = ensureID(a.ID)
	if a.CreatedAt.IsZero() {
		a.CreatedAt = time.Now().UTC()
	}
	m.audit = append(m.audit, a)
	return a, nil
}

func (m *MemoryStore) ListAudit(_ context.Context, limit int) ([]AuditEntry, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if limit <= 0 {
		limit = 200
	}
	out := make([]AuditEntry, 0, limit)
	for i := len(m.audit) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, m.audit[i])
	}
	return out, nil
}

func (m *MemoryStore) AddVerification(_ context.Context, v Verification) (Verification, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v.ID = ensureID(v.ID)
	v.Tier = report.NormalizeVerificationTier(v.Tier)
	if v.CreatedAt.IsZero() {
		v.CreatedAt = time.Now().UTC()
	}
	m.verifications[v.ID] = v
	return v, nil
}

func (m *MemoryStore) GetVerification(_ context.Context, id string) (Verification, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v, ok := m.verifications[id]
	if !ok {
		return Verification{}, ErrNotFound
	}
	return v, nil
}

func (m *MemoryStore) ListVerifications(_ context.Context, findingID string) ([]Verification, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []Verification
	for _, v := range m.verifications {
		if findingID == "" || v.FindingID == findingID {
			out = append(out, v)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *MemoryStore) ListAgents(context.Context) ([]AgentRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]AgentRecord, 0, len(m.agents))
	for _, a := range m.agents {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Category != out[j].Category {
			return out[i].Category < out[j].Category
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func (m *MemoryStore) GetAgent(_ context.Context, id string) (AgentRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	a, ok := m.agents[id]
	if !ok {
		return AgentRecord{}, ErrNotFound
	}
	return a, nil
}

func (m *MemoryStore) UpdateAgentPrompt(_ context.Context, agentID, prompt, author, note string) (AgentRecord, PromptVersion, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.agents[agentID]
	if !ok {
		return AgentRecord{}, PromptVersion{}, ErrNotFound
	}
	a.PromptVersion++
	a.SystemPrompt = prompt
	a.UpdatedAt = time.Now().UTC()
	m.agents[agentID] = a
	pv := PromptVersion{
		ID:        uuid.NewString(),
		AgentID:   agentID,
		Version:   a.PromptVersion,
		Prompt:    prompt,
		Author:    author,
		Note:      note,
		CreatedAt: a.UpdatedAt,
	}
	m.promptVersions[agentID] = append(m.promptVersions[agentID], pv)
	return a, pv, nil
}

func (m *MemoryStore) ListPromptVersions(_ context.Context, agentID string) ([]PromptVersion, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cp := make([]PromptVersion, len(m.promptVersions[agentID]))
	copy(cp, m.promptVersions[agentID])
	return cp, nil
}

func (m *MemoryStore) UpsertMCPServer(_ context.Context, s mcphttp.ServerConfig) (mcphttp.ServerConfig, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s.ID = ensureID(s.ID)
	if s.CreatedAt.IsZero() {
		s.CreatedAt = time.Now().UTC()
	}
	m.mcpServers[s.ID] = s
	return s, nil
}

func (m *MemoryStore) ListMCPServers(context.Context) ([]mcphttp.ServerConfig, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]mcphttp.ServerConfig, 0, len(m.mcpServers))
	for _, s := range m.mcpServers {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (m *MemoryStore) DeleteMCPServer(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.mcpServers[id]; !ok {
		return ErrNotFound
	}
	delete(m.mcpServers, id)
	return nil
}

func (m *MemoryStore) UpsertTool(_ context.Context, t ToolRecord) (ToolRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if t.ID == "" {
		t.ID = t.Name
	}
	t.UpdatedAt = time.Now().UTC()
	if existing, ok := m.tools[t.ID]; ok && t.UsageCount == 0 {
		t.UsageCount = existing.UsageCount
	}
	m.tools[t.ID] = t
	return t, nil
}

func (m *MemoryStore) ListTools(context.Context) ([]ToolRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]ToolRecord, 0, len(m.tools))
	for _, t := range m.tools {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (m *MemoryStore) GetTool(_ context.Context, nameOrID string) (ToolRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, t := range m.tools {
		if t.ID == nameOrID || t.Name == nameOrID {
			return t, nil
		}
	}
	return ToolRecord{}, ErrNotFound
}

func (m *MemoryStore) IncrementToolUsage(_ context.Context, toolID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tools[toolID]
	if !ok {
		return nil
	}
	t.UsageCount++
	m.tools[toolID] = t
	return nil
}

func (m *MemoryStore) AddSkillUsage(_ context.Context, s SkillUsage) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s.ID = ensureID(s.ID)
	s.CreatedAt = time.Now().UTC()
	m.skillUsage = append(m.skillUsage, s)
	return nil
}

func (m *MemoryStore) AddCapabilityGap(_ context.Context, g CapabilityGap) (CapabilityGap, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	g.ID = ensureID(g.ID)
	if g.Status == "" {
		g.Status = "open"
	}
	g.CreatedAt = time.Now().UTC()
	m.gaps = append(m.gaps, g)
	return g, nil
}

func (m *MemoryStore) ListCapabilityGaps(context.Context) ([]CapabilityGap, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cp := make([]CapabilityGap, len(m.gaps))
	copy(cp, m.gaps)
	return cp, nil
}

func (m *MemoryStore) CreateConversation(_ context.Context, c Conversation) (Conversation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	c.ID = ensureID(c.ID)
	if c.Mode == "" {
		c.Mode = "individual"
	}
	c.CreatedAt = now
	c.UpdatedAt = now
	m.conversations[c.ID] = c
	return c, nil
}

func (m *MemoryStore) GetConversation(_ context.Context, id string) (Conversation, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	c, ok := m.conversations[id]
	if !ok {
		return Conversation{}, ErrNotFound
	}
	return c, nil
}

func (m *MemoryStore) ListConversations(context.Context) ([]Conversation, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Conversation, 0, len(m.conversations))
	for _, c := range m.conversations {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UpdatedAt.After(out[j].UpdatedAt) })
	return out, nil
}

func (m *MemoryStore) AddMessage(_ context.Context, msg Message) (Message, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	msg.ID = ensureID(msg.ID)
	if msg.CreatedAt.IsZero() {
		msg.CreatedAt = time.Now().UTC()
	}
	m.messages[msg.ConversationID] = append(m.messages[msg.ConversationID], msg)
	if c, ok := m.conversations[msg.ConversationID]; ok {
		c.UpdatedAt = msg.CreatedAt
		m.conversations[msg.ConversationID] = c
	}
	return msg, nil
}

func (m *MemoryStore) ListMessages(_ context.Context, conversationID string) ([]Message, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cp := make([]Message, len(m.messages[conversationID]))
	copy(cp, m.messages[conversationID])
	return cp, nil
}

func (m *MemoryStore) AddLesson(_ context.Context, l Lesson) (Lesson, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	l.ID = ensureID(l.ID)
	if l.Status == "" {
		l.Status = "shadow"
	}
	if l.Kind == "" {
		l.Kind = "lesson"
	}
	l.CreatedAt = now
	l.UpdatedAt = now
	m.lessons[l.ID] = l
	return l, nil
}

func (m *MemoryStore) ListLessons(context.Context) ([]Lesson, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Lesson, 0, len(m.lessons))
	for _, l := range m.lessons {
		out = append(out, l)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *MemoryStore) DecideLesson(_ context.Context, id, status, reviewer string) (Lesson, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	l, ok := m.lessons[id]
	if !ok {
		return Lesson{}, ErrNotFound
	}
	l.Status = status
	l.ReviewedBy = reviewer
	l.UpdatedAt = time.Now().UTC()
	m.lessons[id] = l
	return l, nil
}

func (m *MemoryStore) CreateApproval(_ context.Context, a Approval) (Approval, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a.ID = ensureID(a.ID)
	if a.Status == "" {
		a.Status = "pending"
	}
	a.CreatedAt = time.Now().UTC()
	m.approvals[a.ID] = a
	return a, nil
}

func (m *MemoryStore) GetApproval(_ context.Context, id string) (Approval, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	a, ok := m.approvals[id]
	if !ok {
		return Approval{}, ErrNotFound
	}
	return a, nil
}

func (m *MemoryStore) ListApprovals(context.Context) ([]Approval, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Approval, 0, len(m.approvals))
	for _, a := range m.approvals {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *MemoryStore) DecideApproval(_ context.Context, id, status, reviewer string) (Approval, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.approvals[id]
	if !ok {
		return Approval{}, ErrNotFound
	}
	now := time.Now().UTC()
	a.Status = status
	a.DecidedBy = reviewer
	a.DecidedAt = &now
	m.approvals[id] = a
	return a, nil
}

func (m *MemoryStore) UpsertTrigger(_ context.Context, t Trigger) (Trigger, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t.ID = ensureID(t.ID)
	if t.ExecutionMode == "" {
		t.ExecutionMode = "serial"
	}
	if t.CreatedAt.IsZero() {
		t.CreatedAt = time.Now().UTC()
	}
	m.triggers[t.ID] = t
	return t, nil
}

func (m *MemoryStore) ListTriggers(context.Context) ([]Trigger, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Trigger, 0, len(m.triggers))
	for _, t := range m.triggers {
		out = append(out, t)
	}
	return out, nil
}

func (m *MemoryStore) UpsertSchedule(_ context.Context, s Schedule) (Schedule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s.ID = ensureID(s.ID)
	if s.IntervalSeconds <= 0 {
		s.IntervalSeconds = 86400
	}
	if s.CreatedAt.IsZero() {
		s.CreatedAt = time.Now().UTC()
	}
	m.schedules[s.ID] = s
	return s, nil
}

func (m *MemoryStore) ListSchedules(context.Context) ([]Schedule, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Schedule, 0, len(m.schedules))
	for _, s := range m.schedules {
		out = append(out, s)
	}
	return out, nil
}
