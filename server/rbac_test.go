package server

import (
	"net/http"
	"testing"
)

func TestRBACAndScopeValidation(t *testing.T) {
	srv, h, adminTok := newTestServer(t)
	viewerTok, err := srv.signJWT("u-view", "viewer1", "viewer")
	if err != nil {
		t.Fatal(err)
	}
	if rec := doJSON(h, http.MethodGet, "/api/dashboard", viewerTok, ""); rec.Code != http.StatusOK {
		t.Fatalf("expected viewer read 200, got %d", rec.Code)
	}
	if rec := doJSON(h, http.MethodPost, "/api/tasks", viewerTok, `{"goal":"x"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("expected viewer blocked from POST /api/tasks (403), got %d", rec.Code)
	}
	if rec := doJSON(h, http.MethodPost, "/api/scope/validate", adminTok, `{"markdown":"Owner: Alice\n"}`); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected incomplete SCOPE.md rejected with 422, got %d", rec.Code)
	}
	if rec := doJSON(h, http.MethodGet, "/api/scope/template", adminTok, ""); rec.Code != http.StatusOK {
		t.Fatalf("expected scope template 200, got %d", rec.Code)
	}
}
