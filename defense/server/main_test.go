package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

func TestDashboardAndEvidenceRoutes(t *testing.T) {
	assets := t.TempDir()
	if err := os.WriteFile(filepath.Join(assets, "index.html"), []byte("console page"), 0600); err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/evidence" || r.URL.Query().Get("kind") != "inventory" {
			t.Errorf("unexpected workspace request %s", r.URL)
		}
		if r.Host != "localhost:8797" || r.Header.Get("Authorization") != "Bearer fixture" {
			t.Error("lost workspace host or credentials")
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer upstream.Close()
	target, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	handler := console(assets, target, "")
	for _, tc := range []struct {
		path, host, origin string
		status             int
	}{
		{"/", "localhost:8797", "", 200},
		{"/api/evidence?kind=inventory", "localhost:8797", "http://localhost:8797", 401},
		{"/api/evidence", "other.example", "", 400},
		{"/api/evidence", "localhost:8797", "http://other.example", 400},
		{"/static/missing", "localhost:8797", "", 404},
	} {
		req := httptest.NewRequest("GET", tc.path, nil)
		req.Host = tc.host
		req.Header.Set("Authorization", "Bearer fixture")
		req.Header.Set("Origin", tc.origin)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		if response.Code != tc.status {
			t.Errorf("%s: got %d, want %d", tc.path, response.Code, tc.status)
		}
		if tc.path == "/" {
			page, _ := io.ReadAll(response.Body)
			if string(page) != "console page" {
				t.Error("dashboard asset was not served")
			}
		}
	}
}

func TestServiceOverviewUsesVerifiedSession(t *testing.T) {
	workspace := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/session" || r.Header.Get("Authorization") != "Bearer fixture" {
			http.Error(w, "Credentials required", http.StatusUnauthorized)
			return
		}
		io.WriteString(w, `{"model":"review:local"}`)
	}))
	defer workspace.Close()
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/tags" || r.Header.Get("Authorization") != "" {
			t.Error("unexpected model request")
		}
		io.WriteString(w, `{"models":[{"name":"review:local"}]}`)
	}))
	defer model.Close()

	target, err := url.Parse(workspace.URL)
	if err != nil {
		t.Fatal(err)
	}
	handler := console(t.TempDir(), target, model.URL)
	req := httptest.NewRequest("GET", "/api/services", nil)
	req.Host = "localhost:8797"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous status %d", response.Code)
	}
	req.Header.Set("Authorization", "Bearer fixture")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	var services []serviceStatus
	if err := json.Unmarshal(response.Body.Bytes(), &services); err != nil {
		t.Fatal(err)
	}
	if len(services) != 4 || services[3].Status != "Ready" || services[3].Detail != "review:local" {
		t.Fatalf("unexpected service health %+v", services)
	}
}
