package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/samurai-io/ares/db"
)

func TestWorkflowPresetsEndpointAndTaskPolicyValidation(t *testing.T) {
	srv, h, tok := newTestServer(t)
	_ = doJSON(h, http.MethodPost, "/api/settings", tok, `{"key":"safety.beginner_mode","value":"false","confirm":"I_UNDERSTAND_DISABLE_BEGINNER_MODE"}`)
	proj := createVerifiedProjectAPI(t, srv, h, tok, "website", "app.example.org")
	rec := doJSON(h, http.MethodGet, "/api/workflows/presets", tok, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("list presets: %d %s", rec.Code, rec.Body.String())
	}
	var catalog struct {
		Phases  []map[string]any `json:"phases"`
		Presets []map[string]any `json:"presets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &catalog); err != nil {
		t.Fatal(err)
	}
	if len(catalog.Phases) < 5 || len(catalog.Presets) < 6 {
		t.Fatalf("unexpected preset catalog: %d phases, %d presets", len(catalog.Phases), len(catalog.Presets))
	}
	if !strings.Contains(rec.Body.String(), `"id":"exploitation"`) || !strings.Contains(rec.Body.String(), `"requires_approval":true`) || !strings.Contains(rec.Body.String(), `"exploit_poc"`) {
		t.Fatalf("exploitation preset missing from catalog: %s", rec.Body.String())
	}

	// Exploitation requires explicit operator authorization confirmation.
	unauthorized := doJSON(h, http.MethodPost, "/api/tasks", tok, `{"project_id":"`+proj.ID+`","title":"Exploit","goal":"Prove a candidate flaw","scope":["app.example.org"],"workflow":"exploitation"}`)
	if unauthorized.Code != http.StatusForbidden || !strings.Contains(unauthorized.Body.String(), "authorization") {
		t.Fatalf("expected 403 for unauthorized exploitation, got %d %s", unauthorized.Code, unauthorized.Body.String())
	}

	// Authorized exploitation applies the preset tool policy automatically.
	ok := doJSON(h, http.MethodPost, "/api/tasks", tok, `{"project_id":"`+proj.ID+`","title":"Exploit","goal":"Prove a candidate flaw","scope":["app.example.org"],"workflow":"exploitation","authorized":true}`)
	if ok.Code != http.StatusCreated {
		t.Fatalf("create authorized exploitation task: %d %s", ok.Code, ok.Body.String())
	}
	var task db.Task
	if err := json.Unmarshal(ok.Body.Bytes(), &task); err != nil {
		t.Fatal(err)
	}
	if task.Workflow != "exploitation" || len(task.ToolPolicy) == 0 {
		t.Fatalf("workflow/policy not persisted: %+v", task)
	}
	foundExploitPoC := false
	for _, tl := range task.ToolPolicy {
		if tl == "exploit_poc" {
			foundExploitPoC = true
		}
	}
	if !foundExploitPoC {
		t.Fatalf("exploit_poc missing from preset tool policy: %+v", task.ToolPolicy)
	}

	// Tool policy cannot escape the preset's policy.
	escape := doJSON(h, http.MethodPost, "/api/tasks", tok, `{"project_id":"`+proj.ID+`","title":"Escalate","goal":"Try wider tools","scope":["app.example.org"],"workflow":"exploitation","authorized":true,"tool_policy":["asset_lookup","nmap"]}`)
	if escape.Code != http.StatusBadRequest || !strings.Contains(escape.Body.String(), "not permitted by workflow") {
		t.Fatalf("expected policy escape rejected, got %d %s", escape.Code, escape.Body.String())
	}

	if rec := doJSON(h, http.MethodPost, "/api/tasks", tok, `{"project_id":"`+proj.ID+`","title":"Bad wf","goal":"x","scope":["app.example.org"],"workflow":"does-not-exist"}`); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "unknown workflow") {
		t.Fatalf("expected unknown workflow rejected, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doJSON(h, http.MethodPost, "/api/tasks", tok, `{"project_id":"`+proj.ID+`","title":"Bad tool","goal":"x","scope":["app.example.org"],"tool_policy":["not_a_tool"]}`); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "unknown tool") {
		t.Fatalf("expected unknown tool policy rejected, got %d %s", rec.Code, rec.Body.String())
	}

	// Standard target block rules still apply to workflow tasks.
	blockedProj := createVerifiedProjectAPI(t, srv, h, tok, "website", "blocked.internal")
	if rule := doJSON(h, http.MethodPost, "/api/targets/rules", tok, `{"pattern":"blocked.internal","action":"block","note":"out of scope"}`); rule.Code != http.StatusCreated {
		t.Fatalf("create block rule: %d %s", rule.Code, rule.Body.String())
	}
	denied := doJSON(h, http.MethodPost, "/api/tasks", tok, `{"project_id":"`+blockedProj.ID+`","title":"Out of scope","goal":"x","scope":["blocked.internal"],"workflow":"web_recon"}`)
	if denied.Code != http.StatusForbidden {
		t.Fatalf("expected blocked workflow task denied, got %d %s", denied.Code, denied.Body.String())
	}
}
