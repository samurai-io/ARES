package server

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/samurai-io/ares/agent"
	"github.com/samurai-io/ares/db"
	"github.com/samurai-io/ares/sandbox"
)

func createVerifiedProjectAPI(t *testing.T, srv *Server, h http.Handler, tok, kind, target string) db.Project {
	t.Helper()
	method := "dns_txt"
	if kind == "local_repo" {
		method = "local_repo"
	}
	rec := doJSON(h, http.MethodPost, "/api/projects", tok, `{"name":"Test Project","kind":"`+kind+`","target":"`+target+`","owner_name":"Owner","permission_note":"Written permission","permission_attested":true,"verification_method":"`+method+`"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create project failed: %d %s", rec.Code, rec.Body.String())
	}
	var p db.Project
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	if kind == "local_repo" {
		dir := filepath.Join(srv.policy.WorkspaceRoot, p.Target)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, agent.VerificationFileName), []byte(p.VerificationToken), 0o600); err != nil {
			t.Fatal(err)
		}
	} else {
		srv.verifier = &agent.OwnershipVerifier{LookupTXT: func(_ context.Context, _ string) ([]string, error) {
			return []string{"ares-verify=" + p.VerificationToken}, nil
		}}
	}
	vRec := doJSON(h, http.MethodPost, "/api/projects/"+p.ID+"/verify", tok, `{}`)
	if vRec.Code != http.StatusOK {
		t.Fatalf("verify project failed: %d %s", vRec.Code, vRec.Body.String())
	}
	var verified db.Project
	_ = json.Unmarshal(vRec.Body.Bytes(), &verified)
	return verified
}

func newTestServerWithWorkspace(t *testing.T) (*Server, http.Handler, string) {
	t.Helper()
	ws := t.TempDir()
	cipher, _ := db.NewCipher("test-master-secret")
	store := db.NewMemoryStore(cipher)
	pol, err := sandbox.LoadPolicyFromEnv(func(k string) string {
		if k == "ARES_WORKSPACE_ROOT" {
			return ws
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(context.Background(), Config{Store: store, Policy: pol, SetupToken: "bootstrap-test-token"})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	rec := doJSON(h, http.MethodPost, "/api/auth/setup", "", `{"setup_token":"bootstrap-test-token","username":"admin","password":"strong-test-password"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("setup failed: %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return srv, h, out.Token
}

func TestBeginnerSafetyEnforcementEndToEnd(t *testing.T) {
	srv, h, tok := newTestServerWithWorkspace(t)

	// Auth status exposes beginner_mode=true by default.
	statusRec := doJSON(h, http.MethodGet, "/api/auth/status", tok, "")
	if statusRec.Code != http.StatusOK || !strings.Contains(statusRec.Body.String(), `"beginner_mode":true`) {
		t.Fatalf("expected beginner_mode=true in auth status, got %d %s", statusRec.Code, statusRec.Body.String())
	}

	// Task without verified project rejected with 403.
	noProj := doJSON(h, http.MethodPost, "/api/tasks", tok, `{"goal":"Check site","scope":["example.org"]}`)
	if noProj.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without verified project, got %d %s", noProj.Code, noProj.Body.String())
	}

	// Create and verify local repo project.
	proj := createVerifiedProjectAPI(t, srv, h, tok, "local_repo", "sample-app")

	// Exploitation preset blocked in Beginner Mode even with authorized=true.
	expRec := doJSON(h, http.MethodPost, "/api/tasks", tok, `{"project_id":"`+proj.ID+`","goal":"Exploit","scope":["workspace://sample-app"],"workflow":"exploitation","authorized":true}`)
	if expRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for exploitation in Beginner Mode, got %d %s", expRec.Code, expRec.Body.String())
	}

	// Tool unlock blocked in Beginner Mode.
	ulRec := doJSON(h, http.MethodPost, "/api/tools/sqlmap/unlock", tok, `{"agent_id":"worker"}`)
	if ulRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for tool unlock in Beginner Mode, got %d %s", ulRec.Code, ulRec.Body.String())
	}

	// Disabling Beginner Mode without confirm token rejected.
	offBad := doJSON(h, http.MethodPost, "/api/settings", tok, `{"key":"safety.beginner_mode","value":"false"}`)
	if offBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 without confirm token, got %d %s", offBad.Code, offBad.Body.String())
	}

	// Workflow presets endpoint filters to beginner-safe presets only (and omits exploitation phase).
	wfRec := doJSON(h, http.MethodGet, "/api/workflows/presets", tok, "")
	var wfCatalog struct {
		BeginnerMode bool `json:"beginner_mode"`
		Phases       []struct {
			ID string `json:"id"`
		} `json:"phases"`
		Presets []struct {
			ID           string `json:"id"`
			BeginnerSafe bool   `json:"beginner_safe"`
		} `json:"presets"`
	}
	if wfRec.Code != http.StatusOK || json.Unmarshal(wfRec.Body.Bytes(), &wfCatalog) != nil || !wfCatalog.BeginnerMode {
		t.Fatalf("expected beginner workflow catalog, got %d %s", wfRec.Code, wfRec.Body.String())
	}
	for _, ph := range wfCatalog.Phases {
		if ph.ID == "exploitation" {
			t.Fatalf("exploitation phase leaked in Beginner Mode: %+v", wfCatalog.Phases)
		}
	}
	for _, pr := range wfCatalog.Presets {
		if !pr.BeginnerSafe {
			t.Fatalf("non-beginner preset leaked in Beginner Mode: %+v", pr)
		}
	}
	if len(wfCatalog.Presets) != 3 {
		t.Fatalf("expected 3 beginner-safe presets, got %+v", wfCatalog.Presets)
	}

	// Assistant chat proposes a pending action and NEVER starts a task until approved.
	chatRec := doJSON(h, http.MethodPost, "/api/assistant/message", tok, `{"project_id":"`+proj.ID+`","content":"Review my code"}`)
	if chatRec.Code != http.StatusCreated {
		t.Fatalf("assistant message failed: %d %s", chatRec.Code, chatRec.Body.String())
	}
	var chatOut struct {
		Proposals []db.AssistantProposal `json:"proposals"`
	}
	if err := json.Unmarshal(chatRec.Body.Bytes(), &chatOut); err != nil || len(chatOut.Proposals) != 1 {
		t.Fatalf("expected 1 pending proposal, got %s", chatRec.Body.String())
	}
	ap := chatOut.Proposals[0]
	if ap.Status != "pending" || ap.What == "" || ap.Why == "" || ap.Risk == "" || len(ap.Glossary) == 0 {
		t.Fatalf("incomplete proposal card: %+v", ap)
	}
	tasksBefore := doJSON(h, http.MethodGet, "/api/tasks", tok, "")
	if strings.Contains(tasksBefore.Body.String(), ap.Title) {
		t.Fatal("proposal auto-started a task before user approval")
	}

	// Approving proposal starts safe_code_review task cleanly.
	appRec := doJSON(h, http.MethodPost, "/api/assistant/proposals/"+ap.ID+"/approve", tok, `{}`)
	if appRec.Code != http.StatusCreated {
		t.Fatalf("approve proposal failed: %d %s", appRec.Code, appRec.Body.String())
	}

	// Analyst can trigger /api/stop.
	analystTok, _ := srv.signJWT("u-ana", "analyst1", "analyst")
	stopRec := doJSON(h, http.MethodPost, "/api/stop", analystTok, `{}`)
	if stopRec.Code != http.StatusOK {
		t.Fatalf("expected analyst stop 200, got %d %s", stopRec.Code, stopRec.Body.String())
	}

	// Mutating traffic replay blocked in Beginner Mode.
	var webProj = createVerifiedProjectAPI(t, srv, h, tok, "website", "safe.example")
	safeTaskRec := doJSON(h, http.MethodPost, "/api/tasks", tok, `{"project_id":"`+webProj.ID+`","goal":"Check site","scope":["safe.example"],"workflow":"safe_website_check"}`)
	if safeTaskRec.Code != http.StatusCreated {
		t.Fatalf("safe website task failed: %d %s", safeTaskRec.Code, safeTaskRec.Body.String())
	}
	var safeTask db.Task
	_ = json.Unmarshal(safeTaskRec.Body.Bytes(), &safeTask)
	mutReplay := doJSON(h, http.MethodPost, "/api/traffic/replay", tok, `{"task_id":"`+safeTask.ID+`","target":"https://safe.example/form","method":"POST"}`)
	if mutReplay.Code != http.StatusForbidden {
		t.Fatalf("expected POST replay denied in Beginner Mode, got %d %s", mutReplay.Code, mutReplay.Body.String())
	}

	// Revoking project blocks new checks immediately.
	revRec := doJSON(h, http.MethodPost, "/api/projects/"+webProj.ID+"/revoke", tok, `{}`)
	if revRec.Code != http.StatusOK {
		t.Fatalf("revoke failed: %d %s", revRec.Code, revRec.Body.String())
	}
	afterRev := doJSON(h, http.MethodPost, "/api/tasks", tok, `{"project_id":"`+webProj.ID+`","goal":"Check again","scope":["safe.example"]}`)
	if afterRev.Code != http.StatusForbidden {
		t.Fatalf("expected 403 after revoke, got %d %s", afterRev.Code, afterRev.Body.String())
	}

	// LLM test connection rejects missing URL cleanly and never echoes secrets.
	testMissing := doJSON(h, http.MethodPost, "/api/llm/profiles/test", tok, `{"provider":"openai","model":"gpt-4o-mini"}`)
	if testMissing.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing base_url, got %d %s", testMissing.Code, testMissing.Body.String())
	}
	testBlocked := doJSON(h, http.MethodPost, "/api/llm/profiles/test", tok, `{"provider":"openai","base_url":"http://169.254.169.254/v1","model":"x","api_key":"sk-super-secret-never-echo"}`)
	if testBlocked.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 for blocked metadata endpoint, got %d %s", testBlocked.Code, testBlocked.Body.String())
	}
	if strings.Contains(testBlocked.Body.String(), "sk-super-secret-never-echo") {
		t.Fatalf("API key leaked in test response: %s", testBlocked.Body.String())
	}
	// Unknown saved profile returns 404.
	testUnknown := doJSON(h, http.MethodPost, "/api/llm/profiles/test", tok, `{"profile_id":"missing-id"}`)
	if testUnknown.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown profile, got %d %s", testUnknown.Code, testUnknown.Body.String())
	}
}
