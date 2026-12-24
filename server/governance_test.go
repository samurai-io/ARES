package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/samurai-io/ares/db"
)

func TestAgentConfigUpdateAndAudit(t *testing.T) {
	_, h, tok := newTestServer(t)
	rec := doJSON(h, http.MethodPost, "/api/agents/main", tok, `{"allowed_tools":["graph_query","tool_search"],"allowed_mcp":["mcp-a"],"web_search_enabled":true,"shell_enabled":false,"bound_profile_role":"worker","note":"tighten main"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("update agent failed: %d %s", rec.Code, rec.Body.String())
	}
	var agent db.AgentRecord
	if err := json.Unmarshal(rec.Body.Bytes(), &agent); err != nil {
		t.Fatal(err)
	}
	if len(agent.AllowedTools) != 2 || agent.ShellEnabled || !agent.WebSearchEnabled || agent.BoundProfileRole != "worker" {
		t.Fatalf("unexpected agent config: %+v", agent)
	}
	if len(agent.AllowedMCP) != 1 || agent.AllowedMCP[0] != "mcp-a" {
		t.Fatalf("unexpected mcp visibility: %+v", agent.AllowedMCP)
	}
	auditRec := doJSON(h, http.MethodGet, "/api/audit?limit=20", tok, "")
	if auditRec.Code != http.StatusOK || !strings.Contains(auditRec.Body.String(), `"tool":"agent_config"`) || !strings.Contains(auditRec.Body.String(), `"note"`) && !strings.Contains(auditRec.Body.String(), `"tighten main"`) {
		t.Fatalf("expected agent_config audit entry, got %d %s", auditRec.Code, auditRec.Body.String())
	}
}

func TestDeferredToolUnlockEndpoint(t *testing.T) {
	_, h, tok := newTestServer(t)
	_ = doJSON(h, http.MethodPost, "/api/settings", tok, `{"key":"safety.beginner_mode","value":"false","confirm":"I_UNDERSTAND_DISABLE_BEGINNER_MODE"}`)
	rec := doJSON(h, http.MethodPost, "/api/tools/sqlmap/unlock", tok, `{"agent_id":"worker","task_id":"task-1","note":"authorized"} `)
	if rec.Code != http.StatusOK {
		t.Fatalf("unlock failed: %d %s", rec.Code, rec.Body.String())
	}
	list := doJSON(h, http.MethodGet, "/api/tools/unlocks?agent_id=worker&task_id=task-1", tok, "")
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), `"tool_name":"sqlmap"`) {
		t.Fatalf("unlock not listed: %d %s", list.Code, list.Body.String())
	}
	audit := doJSON(h, http.MethodGet, "/api/audit", tok, "")
	if !strings.Contains(audit.Body.String(), `"tool":"sqlmap"`) || !strings.Contains(audit.Body.String(), `"tool_unlock sqlmap"`) {
		t.Fatalf("unlock not audited: %s", audit.Body.String())
	}
}

func TestFindingRequiresProofAndCreatesVerification(t *testing.T) {
	srv, h, tok := newTestServer(t)
	proj := createVerifiedProjectAPI(t, srv, h, tok, "website", "example.org")
	taskRec := doJSON(h, http.MethodPost, "/api/tasks", tok, `{"project_id":"`+proj.ID+`","title":"Proof task","goal":"Review supplied evidence for the service","scope":["example.org"]}`)
	if taskRec.Code != http.StatusCreated {
		t.Fatalf("create task: %d %s", taskRec.Code, taskRec.Body.String())
	}
	var task db.Task
	_ = json.Unmarshal(taskRec.Body.Bytes(), &task)

	// Missing proof fields rejected.
	if rec := doJSON(h, http.MethodPost, "/api/findings", tok, `{"task_id":"`+task.ID+`","title":"Weak finding"}`); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for incomplete finding, got %d %s", rec.Code, rec.Body.String())
	}

	evRec := doJSON(h, http.MethodPost, "/api/evidence", tok, `{"task_id":"`+task.ID+`","title":"HTTP response","kind":"http","content":"HTTP/1.1 200 OK\nX-Test: proof"}`)
	if evRec.Code != http.StatusCreated {
		t.Fatalf("add evidence: %d %s", evRec.Code, evRec.Body.String())
	}
	var ev db.Evidence
	_ = json.Unmarshal(evRec.Body.Bytes(), &ev)

	// Evidence reference must belong to the task.
	bad := `{"task_id":"` + task.ID + `","title":"Forged","tested_route":"/x","preconditions":"none","outcome":"o","measured_impact":"m","counterevidence":"c","confidence_rationale":"r","test_bounds":"b","evidence_ids":["does-not-exist"]}`
	if rec := doJSON(h, http.MethodPost, "/api/findings", tok, bad); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for unknown evidence ref, got %d %s", rec.Code, rec.Body.String())
	}

	good := `{"task_id":"` + task.ID + `","title":"Header exposure","severity":"low","tested_route":"GET /health","preconditions":"reachable","outcome":"header present","measured_impact":"minor info","counterevidence":"no auth bypass","confidence_rationale":"reproduced twice","test_bounds":"single host","evidence_ids":["` + ev.ID + `"]}`
	fRec := doJSON(h, http.MethodPost, "/api/findings", tok, good)
	if fRec.Code != http.StatusCreated {
		t.Fatalf("create finding: %d %s", fRec.Code, fRec.Body.String())
	}
	var f map[string]any
	_ = json.Unmarshal(fRec.Body.Bytes(), &f)
	fid := f["id"].(string)
	verRec := doJSON(h, http.MethodPost, "/api/findings/"+fid+"/verify", tok, `{"status":"verified","retest_status":"verified"}`)
	if verRec.Code != http.StatusOK {
		t.Fatalf("verify finding: %d %s", verRec.Code, verRec.Body.String())
	}
	var verified map[string]any
	_ = json.Unmarshal(verRec.Body.Bytes(), &verified)
	if verified["status"] != "verified" || verified["verification_id"] == "" {
		t.Fatalf("verification not linked: %+v", verified)
	}
	listRec := doJSON(h, http.MethodGet, "/api/verifications?finding_id="+fid, tok, "")
	if listRec.Code != http.StatusOK || !strings.Contains(listRec.Body.String(), `"result":"confirmed"`) {
		t.Fatalf("verification list: %d %s", listRec.Code, listRec.Body.String())
	}
}

func TestMCPStdioValidationAndLLMProfileFields(t *testing.T) {
	_, h, tok := newTestServer(t)
	if rec := doJSON(h, http.MethodPost, "/api/mcp/servers", tok, `{"name":"bad-stdio","transport":"stdio"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected stdio without command rejected: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doJSON(h, http.MethodPost, "/api/mcp/servers", tok, `{"name":"bad-http","transport":"http"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected http without endpoint rejected: %d %s", rec.Code, rec.Body.String())
	}
	rec := doJSON(h, http.MethodPost, "/api/mcp/servers", tok, `{"name":"local-stdio","transport":"stdio","command":"npx","args":["-y","demo-mcp"],"env":{"FOO":"bar"},"timeout_seconds":20}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("valid stdio rejected: %d %s", rec.Code, rec.Body.String())
	}
	pRec := doJSON(h, http.MethodPost, "/api/llm/profiles", tok, `{"name":"Bedrock","provider":"bedrock","base_url":"https://bedrock.example.com","model":"anthropic.claude","aws_region":"us-east-1","extra_headers":{"X-Team":"sec"},"enabled":true}`)
	if pRec.Code != http.StatusCreated {
		t.Fatalf("profile create failed: %d %s", pRec.Code, pRec.Body.String())
	}
	list := doJSON(h, http.MethodGet, "/api/llm/profiles", tok, "")
	if !strings.Contains(list.Body.String(), `"aws_region":"us-east-1"`) || !strings.Contains(list.Body.String(), `"X-Team":"sec"`) {
		t.Fatalf("profile extra fields missing: %s", list.Body.String())
	}
}

func TestTrafficReplayScopeGateAndSchedules(t *testing.T) {
	srv, h, tok := newTestServer(t)
	proj := createVerifiedProjectAPI(t, srv, h, tok, "website", "example.org")
	taskRec := doJSON(h, http.MethodPost, "/api/tasks", tok, `{"project_id":"`+proj.ID+`","title":"Replay scope","goal":"Review logs","scope":["example.org"]}`)
	var task db.Task
	_ = json.Unmarshal(taskRec.Body.Bytes(), &task)
	replay := doJSON(h, http.MethodPost, "/api/traffic/replay", tok, `{"task_id":"`+task.ID+`","target":"https://evil.invalid/","method":"GET"}`)
	if replay.Code != http.StatusForbidden {
		t.Fatalf("expected out-of-scope replay denied, got %d %s", replay.Code, replay.Body.String())
	}
	audit := doJSON(h, http.MethodGet, "/api/audit", tok, "")
	if !strings.Contains(audit.Body.String(), `"tool":"traffic_replay"`) || !strings.Contains(audit.Body.String(), `"status":"denied"`) {
		t.Fatalf("replay denial not audited: %s", audit.Body.String())
	}
	// Replay without task fails.
	if rec := doJSON(h, http.MethodPost, "/api/traffic/replay", tok, `{"target":"https://example.org/"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected task_id required, got %d", rec.Code)
	}

	sch := doJSON(h, http.MethodPost, "/api/schedules", tok, `{"name":"Nightly","goal":"Review logs","scope":["example.org"],"interval_seconds":3600,"enabled":true}`)
	if sch.Code != http.StatusCreated {
		t.Fatalf("schedule create: %d %s", sch.Code, sch.Body.String())
	}
	tr := doJSON(h, http.MethodPost, "/api/triggers", tok, `{"name":"Manual","event_kind":"manual","agent_ids":["orchestrator"],"execution_mode":"parallel","prompt_template":"Review given evidence","enabled":true}`)
	if tr.Code != http.StatusCreated {
		t.Fatalf("trigger create: %d %s", tr.Code, tr.Body.String())
	}
	settings := doJSON(h, http.MethodPost, "/api/settings", tok, `{"key":"ui.theme","value":"dark"}`)
	if settings.Code != http.StatusOK {
		t.Fatalf("settings set: %d %s", settings.Code, settings.Body.String())
	}
	get := doJSON(h, http.MethodGet, "/api/settings", tok, "")
	if !strings.Contains(get.Body.String(), `"ui.theme"`) {
		t.Fatalf("settings missing: %s", get.Body.String())
	}
}

func TestTranscriptAgentFilter(t *testing.T) {
	srv, h, tok := newTestServer(t)
	proj := createVerifiedProjectAPI(t, srv, h, tok, "website", "example.org")
	taskRec := doJSON(h, http.MethodPost, "/api/tasks", tok, `{"project_id":"`+proj.ID+`","title":"Transcript","goal":"Review defensive logs and inventory coverage","scope":["example.org"]}`)
	if taskRec.Code != http.StatusCreated {
		t.Fatalf("create task: %d %s", taskRec.Code, taskRec.Body.String())
	}
	var task db.Task
	_ = json.Unmarshal(taskRec.Body.Bytes(), &task)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		cur := doJSON(h, http.MethodGet, "/api/tasks/"+task.ID, tok, "")
		var got db.Task
		_ = json.Unmarshal(cur.Body.Bytes(), &got)
		if got.Status != "queued" && got.Status != "running" && got.Status != "paused" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	all := doJSON(h, http.MethodGet, "/api/tasks/"+task.ID+"/transcript", tok, "")
	if all.Code != http.StatusOK || strings.TrimSpace(all.Body.String()) == "[]" {
		t.Fatalf("expected transcript events, got %d %s", all.Code, all.Body.String())
	}
	planner := doJSON(h, http.MethodGet, "/api/tasks/"+task.ID+"/transcript?agent_id=planner", tok, "")
	if planner.Code != http.StatusOK || !strings.Contains(planner.Body.String(), `"agent_id":"planner"`) {
		t.Fatalf("expected planner transcript, got %d %s", planner.Code, planner.Body.String())
	}
	var events []db.ActivityEvent
	_ = json.Unmarshal(planner.Body.Bytes(), &events)
	for _, ev := range events {
		if ev.AgentID != "planner" {
			t.Fatalf("filter leaked event from %q", ev.AgentID)
		}
	}
}
