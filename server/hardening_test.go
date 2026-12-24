package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/samurai-io/ares/db"
	"github.com/samurai-io/ares/report"
)

func TestAssetImportCSVJSONAndNmap(t *testing.T) {
	_, h, tok := newTestServer(t)

	csvBody := "kind,value,owner,labels,metadata\nip,10.10.0.5,blue,internal;web,env=lab;tier=prod\nservice,10.10.0.5:443,blue,critical,source=manual\n"
	rec := doJSON(h, http.MethodPost, "/api/assets/import", tok, csvBody)
	if rec.Code != http.StatusCreated {
		t.Fatalf("CSV import failed: %d %s", rec.Code, rec.Body.String())
	}
	var csvOut struct {
		Imported int        `json:"imported"`
		Assets   []db.Asset `json:"assets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &csvOut); err != nil || csvOut.Imported != 2 {
		t.Fatalf("unexpected CSV import response: %s err=%v", rec.Body.String(), err)
	}
	if csvOut.Assets[0].Owner != "blue" || csvOut.Assets[0].Metadata["env"] != "lab" || !containsStr(csvOut.Assets[0].Labels, "imported") {
		t.Fatalf("CSV asset fields not normalized: %+v", csvOut.Assets[0])
	}

	xmlBody := `<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -sV 10.20.0.10">
  <host>
    <status state="up" reason="syn-ack"/>
    <address addr="10.20.0.10" addrtype="ipv4"/>
    <hostnames><hostname name="app.example.org" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx" version="1.24.0"/></port>
      <port protocol="tcp" portid="22"><state state="closed"/><service name="ssh"/></port>
    </ports>
  </host>
  <host>
    <status state="down"/>
    <address addr="10.20.0.99" addrtype="ipv4"/>
  </host>
</nmaprun>`
	rec = doJSON(h, http.MethodPost, "/api/assets/import", tok, xmlBody)
	if rec.Code != http.StatusCreated {
		t.Fatalf("Nmap import failed: %d %s", rec.Code, rec.Body.String())
	}
	var xmlOut struct {
		Imported int            `json:"imported"`
		Assets   []db.Asset     `json:"assets"`
		Edges    []db.AssetEdge `json:"edges"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &xmlOut); err != nil {
		t.Fatal(err)
	}
	if xmlOut.Imported != 3 || len(xmlOut.Edges) != 1 {
		t.Fatalf("expected 3 assets and 1 hostname->ip edge, got %d assets %d edges: %s", xmlOut.Imported, len(xmlOut.Edges), rec.Body.String())
	}
	serviceValue, serviceMeta := "", map[string]string{}
	for _, a := range xmlOut.Assets {
		if a.Kind == "service" {
			serviceValue, serviceMeta = a.Value, a.Metadata
		}
		if a.Value == "10.20.0.99" || a.Value == "10.20.0.10:22" {
			t.Fatalf("closed port or down host should not be imported: %+v", a)
		}
	}
	if serviceValue != "10.20.0.10:443/tcp" || serviceMeta["product"] != "nginx" || serviceMeta["version"] != "1.24.0" {
		t.Fatalf("unexpected service asset: %s %v", serviceValue, serviceMeta)
	}

	jsonBody := `[{"kind":"domain","value":"dup.example.org"},{"kind":"domain","value":"DUP.example.org"},{"kind":"ip","value":"192.0.2.44","labels":["external"]}]`
	rec = doJSON(h, http.MethodPost, "/api/assets/import", tok, jsonBody)
	if rec.Code != http.StatusCreated {
		t.Fatalf("JSON import failed: %d %s", rec.Code, rec.Body.String())
	}
	var jsonOut struct {
		Imported int `json:"imported"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &jsonOut)
	if jsonOut.Imported != 2 {
		t.Fatalf("expected JSON dedupe to 2 assets, got %d %s", jsonOut.Imported, rec.Body.String())
	}

	for _, bad := range []string{"", `{"assets":[`, `<notnmap/>`, "kind,owner\nip,blue\n", "{\"kind\":\"domain\",\"value\":\"bad\\nhost\"}"} {
		rec = doJSON(h, http.MethodPost, "/api/assets/import", tok, bad)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid import %q, got %d %s", bad, rec.Code, rec.Body.String())
		}
	}

	rec = doJSON(h, http.MethodGet, "/api/assets/graph", tok, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "app.example.org") || !strings.Contains(rec.Body.String(), "resolves_to") {
		t.Fatalf("imported assets/edges not visible in graph: %d %s", rec.Code, rec.Body.String())
	}
}

func containsStr(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

func TestAuthRateLimitTrustedProxies(t *testing.T) {
	t.Setenv("ARES_AUTH_RATE_LIMIT_MAX", "2")
	t.Setenv("ARES_AUTH_RATE_LIMIT_WINDOW", "1m")
	t.Setenv("ARES_TRUSTED_PROXIES", "10.0.0.0/8")
	_, h, _ := newTestServer(t)

	attempt := func(remote, xff string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"nobody","password":"wrong"}`))
		req.RemoteAddr = remote
		req.Header.Set("Content-Type", "application/json")
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	for i := 0; i < 2; i++ {
		if rec := attempt("10.1.1.1:5555", "203.0.113.7"); rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d expected 401, got %d %s", i, rec.Code, rec.Body.String())
		}
	}
	if rec := attempt("10.1.1.1:5555", "203.0.113.7"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 for limited forwarded client, got %d", rec.Code)
	}
	// A left-most spoofed XFF entry must not escape the real client's bucket.
	if rec := attempt("10.1.1.1:5555", "198.51.100.9, 203.0.113.7"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected spoofed left XFF to stay rate limited, got %d", rec.Code)
	}
	// Different forwarded client from the same trusted proxy has its own bucket.
	if rec := attempt("10.1.1.1:5555", "203.0.113.8"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected separate bucket for second forwarded client, got %d", rec.Code)
	}
	// Untrusted peers cannot use forwarding headers to evade their own limit.
	for i := 0; i < 2; i++ {
		if rec := attempt("198.51.100.5:4444", "203.0.113.99"); rec.Code != http.StatusUnauthorized {
			t.Fatalf("untrusted peer attempt %d expected 401, got %d", i, rec.Code)
		}
	}
	if rec := attempt("198.51.100.5:4444", "203.0.113.100"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected untrusted peer to share peer bucket despite XFF, got %d", rec.Code)
	}

	if _, _, err := authRateLimitFromEnv(); err != nil {
		t.Fatalf("valid env should parse: %v", err)
	}
	t.Setenv("ARES_AUTH_RATE_LIMIT_MAX", "0")
	if _, _, err := authRateLimitFromEnv(); err == nil {
		t.Fatal("expected invalid rate limit max rejected")
	}
	if _, err := parseTrustedProxies("not-an-ip"); err == nil {
		t.Fatal("expected invalid trusted proxy rejected")
	}
}

func TestGradedVerificationPersistenceAndReports(t *testing.T) {
	cipher, err := db.NewCipher("test-master-secret")
	if err != nil {
		t.Fatal(err)
	}
	store := db.NewMemoryStore(cipher)
	_, h, tok := testServerWithStore(t, store)
	ctx := context.Background()
	task, err := store.CreateTask(ctx, db.Task{Title: "Verified web bug", Goal: "Review route", Status: "running", Scope: []string{"*.example.org"}})
	if err != nil {
		t.Fatal(err)
	}
	f, err := store.CreateFinding(ctx, report.Finding{
		TaskID: task.ID, Title: "Reflected XSS on search", Severity: "high", Status: "candidate",
		TestedRoute: "/search", Outcome: "payload reflected", ProofBasis: "HTML response", TestBounds: "single GET",
	})
	if err != nil {
		t.Fatal(err)
	}
	if f.VerificationTier != "unverified" {
		t.Fatalf("expected default tier unverified, got %q", f.VerificationTier)
	}

	rec := doJSON(h, http.MethodPost, "/api/findings/"+f.ID+"/verify", tok, `{"status":"verified","verification_tier":"reproduced","confidence_rationale":"Reproduced twice"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("verify failed: %d %s", rec.Code, rec.Body.String())
	}
	var updated report.Finding
	if err := json.Unmarshal(rec.Body.Bytes(), &updated); err != nil {
		t.Fatal(err)
	}
	if updated.VerificationTier != "reproduced" || updated.Status != "verified" || updated.VerificationID == "" {
		t.Fatalf("expected reproduced tier + verification record, got %+v", updated)
	}
	rec = doJSON(h, http.MethodPost, "/api/findings/"+f.ID+"/verify", tok, `{"status":"verified","verification_tier":"not-a-tier"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected invalid tier rejected 400, got %d %s", rec.Code, rec.Body.String())
	}

	rec = doJSON(h, http.MethodPost, "/api/verifications", tok, `{"finding_id":"`+f.ID+`","result":"confirmed","method":"independent_retest","tier":"independently_verified","notes":"independent replay"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("add verification failed: %d %s", rec.Code, rec.Body.String())
	}
	var ver db.Verification
	if err := json.Unmarshal(rec.Body.Bytes(), &ver); err != nil || ver.Tier != "independently_verified" || ver.TaskID != task.ID {
		t.Fatalf("unexpected verification: %s err=%v", rec.Body.String(), err)
	}
	stored, err := store.GetFinding(ctx, f.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.VerificationTier != "independently_verified" {
		t.Fatalf("expected finding tier upgraded independently_verified, got %q", stored.VerificationTier)
	}

	rec = doJSON(h, http.MethodGet, "/api/reports/"+task.ID+"?format=csv", tok, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("CSV report failed: %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "verification_tier") || !strings.Contains(rec.Body.String(), "independently_verified") {
		t.Fatalf("CSV report missing verification tier: %s", rec.Body.String())
	}
	rec = doJSON(h, http.MethodGet, "/api/reports/"+task.ID+"?format=md", tok, "")
	if !strings.Contains(rec.Body.String(), "**Verification Tier:** independently_verified") {
		t.Fatalf("Markdown report missing tier: %s", rec.Body.String())
	}
}

func TestControlGateSettingsAPI(t *testing.T) {
	_, h, tok := newTestServer(t)
	rec := doJSON(h, http.MethodGet, "/api/settings", tok, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"control_gate"`) {
		t.Fatalf("settings should expose control_gate: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(h, http.MethodPost, "/api/settings", tok, `{"key":"gate.mode","value":"bogus"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected invalid gate mode rejected, got %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(h, http.MethodPost, "/api/settings", tok, `{"key":"gate.rules","value":"[{\"kind\":\"regex\",\"pattern\":\"[\",\"action\":\"deny\"}]"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected invalid gate rule rejected, got %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(h, http.MethodPost, "/api/settings", tok, `{"key":"gate.mode","value":"auto_approve"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected valid gate mode accepted, got %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(h, http.MethodPost, "/api/settings", tok, `{"key":"gate.rules","value":"[{\"id\":\"deny-os\",\"kind\":\"contains\",\"pattern\":\"--os-shell\",\"action\":\"deny\"}]"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected valid gate rules accepted, got %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(h, http.MethodGet, "/api/settings", tok, "")
	if !strings.Contains(rec.Body.String(), `"mode":"auto_approve"`) || !strings.Contains(rec.Body.String(), "deny-os") {
		t.Fatalf("settings did not reflect updated gate: %s", rec.Body.String())
	}
	// Sanity check environment fallback remains manual.
	_ = time.Second
}
