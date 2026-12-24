package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/samurai-io/ares/db"
	"github.com/samurai-io/ares/sandbox"
)

func newTestServer(t *testing.T) (*Server, http.Handler, string) {
	t.Helper()
	cipher, err := db.NewCipher("test-master-secret")
	if err != nil {
		t.Fatal(err)
	}
	store := db.NewMemoryStore(cipher)
	return testServerWithStore(t, store)
}

func testServerWithStore(t *testing.T, store db.Store) (*Server, http.Handler, string) {
	t.Helper()
	pol, err := sandbox.LoadPolicyFromEnv(func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(context.Background(), Config{
		Store:      store,
		Policy:     pol,
		SetupToken: "bootstrap-test-token",
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	// Complete first-run setup to receive JWT.
	body := `{"setup_token":"bootstrap-test-token","username":"admin","password":"strong-test-password"}`
	req := httptest.NewRequest(http.MethodPost, "/api/auth/setup", strings.NewReader(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("setup failed: %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return srv, h, out.Token
}

func doJSON(h http.Handler, method, path, token, payload string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, bytes.NewBufferString(payload))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestTargetGateEnforcedOnTaskCreate(t *testing.T) {
	_, h, tok := newTestServer(t)
	if rec := doJSON(h, http.MethodPost, "/api/targets/rules", tok, `{"pattern":"blocked.internal","action":"block","note":"out of scope"}`); rec.Code != http.StatusCreated {
		t.Fatalf("add rule failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doJSON(h, http.MethodPost, "/api/tasks", tok, `{"goal":"Check host","scope":["blocked.internal"]}`); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for blocked target, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doJSON(h, http.MethodGet, "/api/dashboard", "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rec.Code)
	}
}

func TestRotationAndZeroFindingReport(t *testing.T) {
	srv, h, tok := newTestServer(t)
	proj := createVerifiedProjectAPI(t, srv, h, tok, "website", "example.org")
	p1 := doJSON(h, http.MethodPost, "/api/llm/profiles", tok, `{"name":"Local A","provider":"ollama","base_url":"http://host.docker.internal:11434/v1","model":"qwen3","enabled":true,"priority":1}`)
	if p1.Code != http.StatusCreated {
		t.Fatalf("create profile failed: %d %s", p1.Code, p1.Body.String())
	}
	var prof map[string]any
	_ = json.Unmarshal(p1.Body.Bytes(), &prof)
	pid := prof["id"].(string)

	taskRec := doJSON(h, http.MethodPost, "/api/tasks", tok, `{"project_id":"`+proj.ID+`","title":"Audit","goal":"Review control logs","scope":["example.org"]}`)
	if taskRec.Code != http.StatusCreated {
		t.Fatalf("create task failed: %d %s", taskRec.Code, taskRec.Body.String())
	}
	var task map[string]any
	_ = json.Unmarshal(taskRec.Body.Bytes(), &task)
	tid := task["id"].(string)

	rotRec := doJSON(h, http.MethodPost, "/api/tasks/"+tid+"/rotation", tok, `{"provider_chain":["`+pid+`"],"rotate_providers":true}`)
	if rotRec.Code != http.StatusOK {
		t.Fatalf("update rotation failed: %d %s", rotRec.Code, rotRec.Body.String())
	}
	mdRec := doJSON(h, http.MethodGet, "/api/reports/"+tid+"?format=md", tok, "")
	if mdRec.Code != http.StatusOK || !strings.Contains(mdRec.Body.String(), "Zero confirmed findings") {
		t.Fatalf("expected valid zero-finding markdown report, got %d %s", mdRec.Code, mdRec.Body.String())
	}
	csvRec := doJSON(h, http.MethodGet, "/api/reports/"+tid+"?format=csv", tok, "")
	if csvRec.Code != http.StatusOK || !strings.Contains(csvRec.Body.String(), "tested_route") {
		t.Fatalf("expected CSV header, got %d %s", csvRec.Code, csvRec.Body.String())
	}
}

type reviewFailureStore struct {
	db.Store
	operation string
}

func (s reviewFailureStore) ListEvidence(ctx context.Context, taskID string) ([]db.Evidence, error) {
	if s.operation == "evidence" {
		return nil, errors.New("evidence store unavailable")
	}
	return s.Store.ListEvidence(ctx, taskID)
}

func (s reviewFailureStore) AddFact(ctx context.Context, f db.Fact) (db.Fact, error) {
	if s.operation == "fact" {
		return db.Fact{}, errors.New("fact write unavailable")
	}
	return s.Store.AddFact(ctx, f)
}

func awaitReview(t *testing.T, h http.Handler, token, id string) db.Task {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		res := doJSON(h, http.MethodGet, "/api/tasks/"+id, token, "")
		var task db.Task
		if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &task) != nil {
			t.Fatalf("read task: %s", res.Body.String())
		}
		switch task.Status {
		case "queued", "running", "paused":
			time.Sleep(time.Millisecond * 10)
		default:
			return task
		}
	}
	t.Fatal("review did not finish")
	return db.Task{}
}

func TestIncompleteReviewVisibleThroughAPI(t *testing.T) {
	for _, operation := range []string{"evidence", "fact"} {
		t.Run(operation, func(t *testing.T) {
			store := reviewFailureStore{db.NewMemoryStore(nil), operation}
			srv, h, token := testServerWithStore(t, store)
			proj := createVerifiedProjectAPI(t, srv, h, token, "website", "example.org")
			res := doJSON(h, http.MethodPost, "/api/tasks", token, `{"project_id":"`+proj.ID+`","goal":"Review supplied evidence","scope":["example.org"]}`)
			var started db.Task
			if res.Code != 201 || json.Unmarshal(res.Body.Bytes(), &started) != nil {
				t.Fatal(res.Body.String())
			}
			task := awaitReview(t, h, token, started.ID)
			if task.Status != "incomplete" || !strings.Contains(task.Summary, operation) {
				t.Fatalf("review result = %s %q", task.Status, task.Summary)
			}
			graph, err := store.GetExplorationGraph(context.Background(), task.ID)
			if err != nil || len(graph.Goals) == 0 || len(graph.Facts) != 0 {
				t.Fatalf("unexpected graph: %+v %v", graph, err)
			}
			for _, g := range graph.Goals {
				if g.Status == "satisfied" {
					t.Fatal("failed review satisfied a goal")
				}
			}
			for _, format := range []string{"md", "json", "csv"} {
				res = doJSON(h, http.MethodGet, "/api/reports/"+task.ID+"?format="+format, token, "")
				if format == "csv" {
					if res.Code != 409 {
						t.Fatalf("partial CSV exported: %d", res.Code)
					}
					continue
				}
				if res.Code != 200 || !strings.Contains(res.Body.String(), task.Summary) || strings.Contains(res.Body.String(), "Zero confirmed findings") || strings.Contains(res.Body.String(), `"zero_finding_result": true`) {
					t.Fatalf("incorrect %s report: %s", format, res.Body.String())
				}
			}
		})
	}
}
