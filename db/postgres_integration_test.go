package db

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/samurai-io/ares/intercept"
	"github.com/samurai-io/ares/llmrec"
	"github.com/samurai-io/ares/mcphttp"
	"github.com/samurai-io/ares/netcap"
	"github.com/samurai-io/ares/report"
	"github.com/samurai-io/ares/siem"
	"github.com/samurai-io/ares/traffic"
)

// TestPostgresStoreAllMethods runs only when ARES_TEST_DATABASE_URL is set
// (intended for a disposable PostgreSQL 16 database).
func TestPostgresStoreAllMethods(t *testing.T) {
	dsn := os.Getenv("ARES_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("ARES_TEST_DATABASE_URL not set; skipping PostgreSQL integration test")
	}
	ctx := context.Background()
	c, err := NewCipher("integration-secret")
	if err != nil {
		t.Fatal(err)
	}
	p, err := OpenPostgres(ctx, dsn, c)
	if err != nil {
		t.Fatalf("OpenPostgres: %v", err)
	}
	defer p.Close()

	// auth/settings
	if _, err := p.CreateUser(ctx, User{Username: "Admin", PasswordHash: "hash", Role: "admin"}); err != nil {
		t.Fatal(err)
	}
	if n, _ := p.UserCount(ctx); n < 1 {
		t.Fatal("user count")
	}
	if u, err := p.GetUserByUsername(ctx, "admin"); err != nil || u.Username != "admin" {
		t.Fatalf("get user: %+v %v", u, err)
	}
	if err := p.SetSetting(ctx, "enc.key", "secret-val", true); err != nil {
		t.Fatal(err)
	}
	if v, enc, err := p.GetSetting(ctx, "enc.key"); err != nil || v != "secret-val" || !enc {
		t.Fatalf("get setting: %q %v %v", v, enc, err)
	}
	if all, err := p.ListSettings(ctx); err != nil || all["enc.key"] != "[ENCRYPTED]" {
		t.Fatalf("list settings: %+v %v", all, err)
	}

	// target rules
	rule, err := p.AddTargetRule(ctx, intercept.TargetRule{Pattern: "*.example.org", Action: intercept.ActionAllow, Note: "n"})
	if err != nil {
		t.Fatal(err)
	}
	if rules, _ := p.ListTargetRules(ctx); len(rules) != 1 {
		t.Fatalf("rules: %+v", rules)
	}
	if err := p.DeleteTargetRule(ctx, rule.ID); err != nil {
		t.Fatal(err)
	}

	// asset graph
	co, err := p.CreateCompany(ctx, Company{Name: "Acme"})
	if err != nil {
		t.Fatal(err)
	}
	if list, _ := p.ListCompanies(ctx); len(list) == 0 || list[0].ID != co.ID {
		t.Fatalf("companies: %+v", list)
	}
	a1, err := p.UpsertAsset(ctx, Asset{CompanyID: co.ID, Kind: "domain", Value: "app.example.org", Owner: "o", Labels: []string{"scope"}, Metadata: map[string]string{"k": "v"}})
	if err != nil {
		t.Fatal(err)
	}
	a2, err := p.UpsertAsset(ctx, Asset{CompanyID: co.ID, Kind: "ip", Value: "203.0.113.10"})
	if err != nil {
		t.Fatal(err)
	}
	if list, _ := p.ListAssets(ctx, "example"); len(list) != 1 {
		t.Fatalf("assets query: %+v", list)
	}
	if _, err := p.AddAssetEdge(ctx, AssetEdge{FromAssetID: a1.ID, ToAssetID: a2.ID, Relation: "resolves"}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.ListAssetEdges(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := p.AddObservation(ctx, Observation{AssetID: a1.ID, Source: "test", Summary: "obs", Data: map[string]any{"k": "v"}}); err != nil {
		t.Fatal(err)
	}
	if g, err := p.GetAssetGraph(ctx); err != nil || len(g.Assets) < 2 {
		t.Fatalf("asset graph: %+v %v", g, err)
	}

	// tasks/exploration graph
	task, err := p.CreateTask(ctx, Task{Title: "T", Goal: "G", Scope: []string{"example.org"}, ProviderChain: []string{"p1"}, RotateProviders: true, Concurrency: 2, TokenBudget: 100, TurnBudget: 10})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.GetTask(ctx, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := p.ListTasks(ctx); err != nil {
		t.Fatal(err)
	}
	task.Summary = "updated"
	if err := p.UpdateTask(ctx, task); err != nil {
		t.Fatal(err)
	}
	goal, err := p.CreateGoal(ctx, Goal{TaskID: task.ID, Title: "Proof", Description: "d", ProofCriteria: "c"})
	if err != nil {
		t.Fatal(err)
	}
	goal.Status = "satisfied"
	goal.ProofSummary = "proven"
	if err := p.UpdateGoal(ctx, goal); err != nil {
		t.Fatal(err)
	}
	in, err := p.CreateIntent(ctx, Intent{TaskID: task.ID, GoalID: goal.ID, AgentID: "worker", Title: "Do", Status: "pending"})
	if err != nil {
		t.Fatal(err)
	}
	if claimed, err := p.ClaimIntent(ctx, in.ID); err != nil || claimed.Status != "running" {
		t.Fatalf("claim: %+v %v", claimed, err)
	}
	in.Result = "done"
	if err := p.UpdateIntent(ctx, in); err != nil {
		t.Fatal(err)
	}
	if _, err := p.ListGoals(ctx, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := p.ListIntents(ctx, task.ID); err != nil {
		t.Fatal(err)
	}
	fact, err := p.AddFact(ctx, Fact{TaskID: task.ID, GoalID: goal.ID, IntentID: in.ID, Statement: "fact", Source: "worker"})
	if err != nil {
		t.Fatal(err)
	}
	facts, err := p.ListFacts(ctx, task.ID)
	if err != nil || len(facts) != 1 || facts[0].ID != fact.ID {
		t.Fatalf("facts: %+v %v", facts, err)
	}

	// evidence/traffic/findings/verification/activity/audit
	ev, err := p.AddEvidence(ctx, Evidence{TaskID: task.ID, Title: "ev", Kind: "http", Content: "proof", Source: "worker"})
	if err != nil {
		t.Fatal(err)
	}
	if list, _ := p.ListEvidence(ctx, task.ID); len(list) != 1 {
		t.Fatalf("evidence list: %+v", list)
	}
	tr, err := p.AppendTraffic(ctx, traffic.Receipt{TaskID: task.ID, Protocol: "https", Method: "GET", Target: "https://app.example.org/", StatusCode: 200, Headers: map[string]string{"Authorization": "Bearer x"}})
	if err != nil {
		t.Fatal(err)
	}
	tlist, err := p.ListTraffic(ctx, task.ID)
	if err != nil || len(tlist) != 1 || tlist[0].ID != tr.ID || tlist[0].Headers["Authorization"] != "[REDACTED]" {
		t.Fatalf("traffic: %+v %v", tlist, err)
	}
	f, err := p.CreateFinding(ctx, report.Finding{TaskID: task.ID, Title: "F", Severity: "low", Status: "candidate", TestedRoute: "/", Preconditions: "p", Outcome: "o", MeasuredImpact: "m", Counterevidence: "c", ConfidenceRationale: "r", TestBounds: "b", EvidenceIDs: []string{ev.ID}, TrafficIDs: []string{tr.ID}})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := p.GetFinding(ctx, f.ID); err != nil || got.Title != "F" {
		t.Fatalf("get finding: %+v %v", got, err)
	}
	if list, _ := p.ListFindings(ctx, task.ID); len(list) != 1 {
		t.Fatalf("findings list: %+v", list)
	}
	f.Status = "verified"
	if err := p.UpdateFinding(ctx, f); err != nil {
		t.Fatal(err)
	}
	v, err := p.AddVerification(ctx, Verification{FindingID: f.ID, TaskID: task.ID, Verifier: "admin", Method: "review", Result: "confirmed", EvidenceIDs: []string{ev.ID}, TrafficIDs: []string{tr.ID}, Notes: "ok", Counterevidence: "none"})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := p.GetVerification(ctx, v.ID); err != nil || got.Result != "confirmed" {
		t.Fatalf("get verification: %+v %v", got, err)
	}
	if list, _ := p.ListVerifications(ctx, f.ID); len(list) != 1 {
		t.Fatalf("verifications: %+v", list)
	}
	if _, err := p.AppendActivity(ctx, ActivityEvent{TaskID: task.ID, AgentID: "worker", Kind: "k", Message: "m", Metadata: map[string]any{"a": 1}}); err != nil {
		t.Fatal(err)
	}
	if list, _ := p.ListActivity(ctx, task.ID, 10); len(list) != 1 {
		t.Fatalf("activity: %+v", list)
	}
	if _, err := p.AddAudit(ctx, AuditEntry{Actor: "worker", TaskID: task.ID, Tool: "shell", Target: "t", Command: "ls", Result: "ok", Status: "ok"}); err != nil {
		t.Fatal(err)
	}
	if list, _ := p.ListAudit(ctx, 10); len(list) != 1 || list[0].Tool != "shell" {
		t.Fatalf("audit: %+v", list)
	}
	graph, err := p.GetExplorationGraph(ctx, task.ID)
	if err != nil || len(graph.Goals) != 1 || len(graph.Intents) != 1 || len(graph.Findings) != 1 {
		t.Fatalf("exploration graph: %+v %v", graph, err)
	}
	if err := p.FinishReview(ctx, Task{ID: task.ID, Status: "completed", Phase: "done", Summary: "finished", UpdatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	if done, _ := p.GetTask(ctx, task.ID); done.Status != "completed" {
		t.Fatalf("finish review: %+v", done)
	}

	// LLM profiles/usage/bindings/breakers
	prof, err := p.UpsertLLMProfile(ctx, mapProfileForTest())
	if err != nil {
		t.Fatal(err)
	}
	if prof.ID == "" || !prof.HasAPIKey {
		t.Fatalf("profile: %+v", prof)
	}
	// Updating without API key preserves the existing encrypted key.
	prof.Name = "Renamed"
	saved, err := p.UpsertLLMProfile(ctx, prof)
	if err != nil || !saved.HasAPIKey {
		t.Fatalf("profile update: %+v %v", saved, err)
	}
	profs, err := p.ListLLMProfiles(ctx, true)
	if err != nil || len(profs) != 1 || profs[0].APIKey != "sk-test" || profs[0].ExtraHeaders["X-Team"] != "sec" || profs[0].AWSRegion != "us-east-1" {
		t.Fatalf("list profiles: %+v %v", profs, err)
	}
	if err := p.SetLLMBinding(ctx, "planner", prof.ID); err != nil {
		t.Fatal(err)
	}
	if binds, _ := p.GetLLMBindings(ctx); binds["planner"] != prof.ID {
		t.Fatalf("bindings: %+v", binds)
	}
	now := time.Now().UTC()
	if err := p.SaveBreakerState(ctx, llmpoolBreaker(prof.ID, now)); err != nil {
		t.Fatal(err)
	}
	if bs, _ := p.ListBreakerStates(ctx); len(bs) != 1 {
		t.Fatalf("breakers: %+v", bs)
	}
	if err := p.AddLLMUsage(ctx, llmrec.Record{ProfileID: prof.ID, ProfileName: prof.Name, Provider: "openai", Model: "m", TaskID: task.ID, AgentID: "planner", Status: "ok", PromptTokens: 1, CompletionTokens: 2, TotalTokens: 3, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if recs, _ := p.ListLLMUsage(ctx, 10); len(recs) != 1 {
		t.Fatalf("usage: %+v", recs)
	}
	if err := p.DeleteLLMProfile(ctx, prof.ID); err != nil {
		t.Fatal(err)
	}

	// agents/prompts/tools/mcp
	agentRec, err := p.UpsertAgent(ctx, AgentRecord{ID: "worker", Name: "Worker", Category: "core", RoleSummary: "r", SystemPrompt: "p", BoundProfileRole: "worker", AllowedTools: []string{"shell"}, AllowedMCP: []string{"*"}, ShellEnabled: true, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if a, _ := p.GetAgent(ctx, "worker"); a.ID != "worker" {
		t.Fatalf("get agent: %+v", a)
	}
	if _, _ = p.ListAgents(ctx); false {
		t.Fatal()
	}
	if _, _, err := p.UpdateAgentPrompt(ctx, "worker", "p2", "admin", "note"); err != nil {
		t.Fatal(err)
	}
	agentRec.AllowedTools = []string{"shell", "python"}
	if _, err := p.UpdateAgentConfig(ctx, agentRec, "admin", "expand"); err != nil {
		t.Fatal(err)
	}
	if pv, err := p.ListPromptVersions(ctx, "worker"); err != nil || len(pv) < 2 {
		t.Fatalf("prompt versions: %+v %v", pv, err)
	}
	srv, err := p.UpsertMCPServer(ctx, mcphttp.ServerConfig{Name: "mcp", Transport: "stdio", Command: "echo", Args: []string{"hi"}, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if list, _ := p.ListMCPServers(ctx); len(list) != 1 {
		t.Fatalf("mcp list: %+v", list)
	}
	if err := p.DeleteMCPServer(ctx, srv.ID); err != nil {
		t.Fatal(err)
	}
	tool, err := p.UpsertTool(ctx, ToolRecord{ID: "shell", Name: "shell", Description: "d", Category: "shell", Builtin: true, Enabled: true, Deferred: true, Defaults: map[string]string{"a": "b"}, AllowedAgents: []string{"worker"}})
	if err != nil {
		t.Fatal(err)
	}
	if list, _ := p.ListTools(ctx); len(list) != 1 {
		t.Fatalf("tools: %+v", list)
	}
	if got, _ := p.GetTool(ctx, "shell"); got.Name != "shell" {
		t.Fatalf("get tool: %+v", got)
	}
	if err := p.IncrementToolUsage(ctx, tool.ID); err != nil {
		t.Fatal(err)
	}
	if err := p.UnlockTool(ctx, ToolUnlock{AgentID: "worker", ToolName: "shell", TaskID: task.ID}); err != nil {
		t.Fatal(err)
	}
	if list, err := p.ListUnlockedTools(ctx, "worker", task.ID); err != nil || len(list) != 1 {
		t.Fatalf("unlocks: %+v %v", list, err)
	}
	if err := p.AddSkillUsage(ctx, SkillUsage{SkillName: "s", AgentID: "worker", TaskID: task.ID, Outcome: "used"}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.AddCapabilityGap(ctx, CapabilityGap{Title: "gap", Description: "d"}); err != nil {
		t.Fatal(err)
	}
	if list, _ := p.ListCapabilityGaps(ctx); len(list) != 1 {
		t.Fatalf("gaps: %+v", list)
	}

	// conversations/lessons/approvals/triggers/schedules
	conv, err := p.CreateConversation(ctx, Conversation{Title: "Chat", Mode: "individual", AgentIDs: []string{"worker"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.GetConversation(ctx, conv.ID); err != nil {
		t.Fatal(err)
	}
	if _, _ = p.ListConversations(ctx); false {
		t.Fatal()
	}
	if _, err := p.AddMessage(ctx, Message{ConversationID: conv.ID, Role: "user", Content: "hello"}); err != nil {
		t.Fatal(err)
	}
	if msgs, _ := p.ListMessages(ctx, conv.ID); len(msgs) != 1 {
		t.Fatalf("messages: %+v", msgs)
	}
	lesson, err := p.AddLesson(ctx, Lesson{Summary: "lesson", EvidenceRef: ev.ID, Kind: "lesson", TargetAgentID: "worker", ProposedChange: "pc", BenchmarkEvidence: "bench", Status: "shadow"})
	if err != nil {
		t.Fatal(err)
	}
	if list, _ := p.ListLessons(ctx); len(list) != 1 {
		t.Fatalf("lessons: %+v", list)
	}
	if decided, err := p.DecideLesson(ctx, lesson.ID, "approved", "admin"); err != nil || decided.Status != "approved" {
		t.Fatalf("decide lesson: %+v %v", decided, err)
	}
	ap, err := p.CreateApproval(ctx, Approval{TaskID: task.ID, AgentID: "worker", Action: "shell", Payload: "ls", Reason: "r", Status: "pending"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.GetApproval(ctx, ap.ID); err != nil {
		t.Fatal(err)
	}
	if list, _ := p.ListApprovals(ctx); len(list) != 1 {
		t.Fatalf("approvals: %+v", list)
	}
	if decided, err := p.DecideApproval(ctx, ap.ID, "approved", "admin"); err != nil || decided.Status != "approved" {
		t.Fatalf("decide approval: %+v %v", decided, err)
	}
	if _, err := p.UpsertTrigger(ctx, Trigger{Name: "tr", EventKind: "manual", AgentIDs: []string{"worker"}, ExecutionMode: "parallel", PromptTemplate: "x", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if list, _ := p.ListTriggers(ctx); len(list) != 1 {
		t.Fatalf("triggers: %+v", list)
	}
	next := time.Now().UTC().Add(time.Hour)
	if _, err := p.UpsertSchedule(ctx, Schedule{Name: "sch", Goal: "g", Scope: []string{"example.org"}, IntervalSeconds: 3600, Enabled: true, NextRunAt: &next}); err != nil {
		t.Fatal(err)
	}
	if list, _ := p.ListSchedules(ctx); len(list) != 1 {
		t.Fatalf("schedules: %+v", list)
	}

	// SOC, SIEM & Packet Analyzer integration checks
	oldTS := time.Now().UTC().Add(-40 * 24 * time.Hour)
	newTS := time.Now().UTC()
	if _, err := p.AddSIEMEvents(ctx, []siem.Event{
		{ID: "ev-old", Timestamp: oldTS, Source: "syslog", Category: "auth", Outcome: "failure", Severity: "medium", SrcIP: "203.0.113.1", Message: "Old failed login"},
		{ID: "ev-new", Timestamp: newTS, Source: "syslog", Category: "auth", Outcome: "failure", Severity: "high", SrcIP: "203.0.113.9", Message: "Recent SSH failure"},
	}); err != nil {
		t.Fatalf("AddSIEMEvents: %v", err)
	}
	if qres, err := p.QuerySIEMEvents(ctx, "Recent SSH", "auth", "high", "syslog", 20); err != nil || len(qres) != 1 {
		t.Fatalf("QuerySIEMEvents: %+v %v", qres, err)
	}
	if pruned, err := p.PruneSIEMEvents(ctx, time.Now().UTC().Add(-30*24*time.Hour).Unix()); err != nil || pruned != 1 {
		t.Fatalf("PruneSIEMEvents: pruned=%d err=%v", pruned, err)
	}
	dr, err := p.UpsertDetectionRule(ctx, siem.DetectionRule{
		ID: "pg-rule-1", Name: "PG Test Rule", Enabled: true, Severity: "high",
		MitreTactic: "Initial Access", MitreTechnique: "T1190", MatchField: "message", MatchOp: "contains", MatchValue: "union select",
		Keywords: []string{"union select"}, ResponseSteps: []string{"Inspect receipt"}, FalsePositives: []string{"Docs"},
	})
	if err != nil {
		t.Fatalf("UpsertDetectionRule: %v", err)
	}
	if _, err := p.GetDetectionRule(ctx, dr.ID); err != nil {
		t.Fatalf("GetDetectionRule: %v", err)
	}
	if err := p.DeleteDetectionRule(ctx, dr.ID); err != nil {
		t.Fatalf("DeleteDetectionRule: %v", err)
	}
	al, err := p.CreateSOCAlert(ctx, siem.Alert{
		RuleID: "r1", RuleName: "Test", Severity: "high", Status: "new", Title: "PG Alert", EventCount: 1, EventIDs: []string{"ev-new"},
	})
	if err != nil {
		t.Fatalf("CreateSOCAlert: %v", err)
	}
	al.Status = "investigating"
	al.Notes = "checked"
	if err := p.UpdateSOCAlert(ctx, al); err != nil {
		t.Fatalf("UpdateSOCAlert: %v", err)
	}
	if list, err := p.ListSOCAlerts(ctx, 10); err != nil || len(list) != 1 || list[0].Status != "investigating" {
		t.Fatalf("ListSOCAlerts: %+v %v", list, err)
	}
	inc, err := p.CreateSOCIncident(ctx, siem.Incident{
		Title: "PG Incident", Severity: "high", Status: "open", AlertIDs: []string{al.ID},
		Timeline: []siem.TimelineEntry{{At: newTS, Actor: "admin", Note: "opened"}},
	})
	if err != nil {
		t.Fatalf("CreateSOCIncident: %v", err)
	}
	inc.Status = "contained"
	if err := p.UpdateSOCIncident(ctx, inc); err != nil {
		t.Fatalf("UpdateSOCIncident: %v", err)
	}
	if list, err := p.ListSOCIncidents(ctx); err != nil || len(list) != 1 || list[0].Status != "contained" {
		t.Fatalf("ListSOCIncidents: %+v %v", list, err)
	}
	pkts, _ := netcap.ParseCapture("pg-cap-1", netcap.GenerateSamplePCAP())
	c1, err := p.SavePacketCapture(ctx, netcap.Capture{ID: "pg-cap-1", Name: "cap1", Source: "sample", Status: "completed", PacketCount: len(pkts), Protocols: map[string]int{"TCP": 12}, CreatedAt: oldTS}, pkts)
	if err != nil {
		t.Fatalf("SavePacketCapture 1: %v", err)
	}
	if _, err := p.SavePacketCapture(ctx, netcap.Capture{ID: "pg-cap-2", Name: "cap2", Source: "sample", Status: "completed", PacketCount: len(pkts), Protocols: map[string]int{"TCP": 12}, CreatedAt: newTS}, pkts); err != nil {
		t.Fatalf("SavePacketCapture 2: %v", err)
	}
	if _, gotPkts, err := p.GetPacketCapture(ctx, c1.ID); err != nil || len(gotPkts) != len(pkts) {
		t.Fatalf("GetPacketCapture: %d %v", len(gotPkts), err)
	}
	if prunedCaps, err := p.PrunePacketCaptures(ctx, 1); err != nil || prunedCaps != 1 {
		t.Fatalf("PrunePacketCaptures: pruned=%d err=%v", prunedCaps, err)
	}
	if err := p.DeletePacketCapture(ctx, "pg-cap-2"); err != nil {
		t.Fatalf("DeletePacketCapture: %v", err)
	}
}
