package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/samurai-io/ares/traffic"
)

func TestScopeMatching(t *testing.T) {
	for _, bad := range []string{"", "*", "*.", "bad host", "*.localhost"} {
		if _, err := parseHostScope(bad); err == nil {
			t.Fatalf("expected invalid scope %q rejected", bad)
		}
	}
	s, err := parseHostScope("example.org,*.example.org,127.0.0.1,10.20.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"example.org", "EXAMPLE.ORG.", "api.example.org", "a.b.example.org", "127.0.0.1", "10.20.5.6"} {
		if !s.match(host) {
			t.Fatalf("expected %q in scope", host)
		}
	}
	for _, host := range []string{"other.org", "badexample.org", "notexample.org", "*.example.org", "10.21.0.1", "127.0.0.2", ""} {
		if s.match(host) {
			t.Fatalf("expected %q out of scope", host)
		}
	}
	wildOnly, err := parseHostScope("*.example.org")
	if err != nil {
		t.Fatal(err)
	}
	if wildOnly.match("example.org") {
		t.Fatalf("wildcard *.example.org must not match the apex")
	}
	if !wildOnly.match("sub.example.org") {
		t.Fatalf("wildcard should match subdomain")
	}
}

func TestCaptureCAAndLeafCertificate(t *testing.T) {
	dir := t.TempDir()
	ca, err := loadOrCreateCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	if ca.cert.Subject.CommonName != "ARES X Capture CA" || !ca.cert.IsCA {
		t.Fatalf("unexpected CA cert: %+v", ca.cert.Subject)
	}
	leaf, err := ca.leafForHost("api.example.org")
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	if _, err := leaf.Leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "api.example.org"}); err != nil {
		t.Fatalf("leaf verification failed: %v", err)
	}
	ipLeaf, err := ca.leafForHost("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ipLeaf.Leaf.Verify(x509.VerifyOptions{Roots: roots}); err != nil {
		t.Fatalf("IP leaf verification failed: %v", err)
	}
	// Reload existing CA from disk and ensure it remains valid.
	again, err := loadOrCreateCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	if string(again.certPEM) != string(ca.certPEM) {
		t.Fatalf("reload changed CA material")
	}
	inst := installInstructions(dir + "/ca.crt")
	if !strings.Contains(inst, "127.0.0.1:8791/ca.crt") || !strings.Contains(inst, "Firefox") {
		t.Fatalf("install instructions missing proxy/CA guidance: %s", inst)
	}
}

func TestRedactionHelpers(t *testing.T) {
	u, _ := url.Parse("https://user:pass@example.org/a/b?token=abc123&page=2&password=hunter2#frag")
	got := redactTarget(u)
	if strings.Contains(got, "abc123") || strings.Contains(got, "hunter2") || strings.Contains(got, "pass@") || strings.Contains(got, "frag") {
		t.Fatalf("target not redacted: %s", got)
	}
	if !strings.Contains(got, "page=2") || !strings.Contains(got, "REDACTED") {
		t.Fatalf("expected non-sensitive params preserved: %s", got)
	}
	body := `{"password":"topsecret","ok":true,"nested":"Bearer abcdefghijklmnop"}`
	out := redactCapturedText(body, int64(len(body)), 1024)
	if strings.Contains(out, "topsecret") || strings.Contains(out, "abcdefghijklmnop") {
		t.Fatalf("body not redacted: %s", out)
	}
	if !strings.Contains(out, "topsecret") && !strings.Contains(out, "REDACTED") {
		t.Fatalf("unexpected redacted body: %s", out)
	}
	if !strings.Contains(out, `"ok":true`) {
		t.Fatalf("non-secret field lost: %s", out)
	}
	bin := redactCapturedText("\x00\x01\x02\x03", 4, 1024)
	if !strings.Contains(bin, "binary body: 4 bytes") {
		t.Fatalf("unexpected binary summary: %s", bin)
	}
}

func TestIngestReauthenticatesOn401(t *testing.T) {
	var calls atomic.Int32
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/auth/login":
			_, _ = w.Write([]byte(`{"token":"tok2"}`))
		case "/api/traffic":
			n := calls.Add(1)
			if r.Header.Get("Authorization") != "Bearer tok2" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if n < 2 {
				t.Fatalf("expected auth retry after 401")
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mock.Close()
	c, err := newIngestClient(mock.URL, "recorder", "pw", "expired", mock.Client())
	if err != nil {
		t.Fatal(err)
	}
	err = c.postTraffic(context.Background(), traffic.Receipt{Protocol: "http", Method: "GET", Target: "http://example.org/"})
	if err != nil {
		t.Fatalf("expected re-login success, got %v", err)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected 2 traffic attempts, got %d", calls.Load())
	}
}

func TestProxyHTTPForwardingRedactsAndIngests(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer upstream-secret" {
			t.Errorf("expected proxy to forward auth header to upstream, got %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Set-Cookie", "sid=cookiesecret")
		_, _ = w.Write([]byte(`{"password":"topsecret","ok":true}`))
	}))
	defer upstream.Close()

	receipts := make(chan traffic.Receipt, 4)
	authMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/auth/login":
			_, _ = w.Write([]byte(`{"token":"ingest-token"}`))
		case "/api/traffic":
			if r.Header.Get("Authorization") != "Bearer ingest-token" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			var rec traffic.Receipt
			if err := json.NewDecoder(r.Body).Decode(&rec); err != nil {
				t.Errorf("bad receipt JSON: %v", err)
			}
			receipts <- rec
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer authMock.Close()

	scope, err := parseHostScope("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	ingest, err := newIngestClient(authMock.URL, "recorder", "pw", "", authMock.Client())
	if err != nil {
		t.Fatal(err)
	}
	proxy := newCaptureProxy(scope, nil, ingest, nil, "task-1", 4096)
	proxyServer := httptest.NewServer(proxy)
	defer proxyServer.Close()

	proxyURL, _ := url.Parse(proxyServer.URL)
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   5 * time.Second,
	}
	reqURL := upstream.URL + "/api?q=hello&token=querysecret"
	req, _ := http.NewRequest(http.MethodGet, reqURL, nil)
	req.Header.Set("Authorization", "Bearer upstream-secret")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), "topsecret") {
		t.Fatalf("unexpected proxied response %d %s", resp.StatusCode, body)
	}
	select {
	case rec := <-receipts:
		if rec.Source != "recorder" || rec.TaskID != "task-1" || rec.Method != http.MethodGet || rec.StatusCode != 200 {
			t.Fatalf("unexpected receipt metadata: %+v", rec)
		}
		if strings.Contains(rec.Target, "querysecret") || !strings.Contains(rec.Target, "REDACTED") {
			t.Fatalf("query secret not redacted in target: %s", rec.Target)
		}
		if rec.Headers["Authorization"] != "[REDACTED]" {
			t.Fatalf("authorization header not redacted: %v", rec.Headers)
		}
		if strings.Contains(rec.ResponseBody, "topsecret") || !strings.Contains(rec.ResponseBody, "REDACTED") {
			t.Fatalf("response body secret not redacted: %s", rec.ResponseBody)
		}
		if !strings.Contains(rec.ResponseBody, `"ok":true`) {
			t.Fatalf("benign response content missing: %s", rec.ResponseBody)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for ingested receipt")
	}

	// Out-of-scope host must be rejected before forwarding.
	outReq := httptest.NewRequest(http.MethodGet, "http://out-of-scope.example/", nil)
	outReq.RequestURI = "http://out-of-scope.example/"
	rr := httptest.NewRecorder()
	proxy.ServeHTTP(rr, outReq)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for out-of-scope proxy request, got %d", rr.Code)
	}
}

func TestExtensionIngestAuthScopeAndRedaction(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer extension-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()
	scope, _ := parseHostScope("127.0.0.1")
	ingest, err := newIngestClient(upstream.URL, "recorder", "pw", "extension-token", upstream.Client())
	if err != nil {
		t.Fatal(err)
	}
	proxy := newCaptureProxy(scope, nil, ingest, nil, "task-ext", 4096)
	handler := proxy.extensionIngestHandler("ext-secret")
	call := func(auth, target, body string) *httptest.ResponseRecorder {
		payload := `{"method":"POST","target":"` + target + `","status_code":200,"headers":{"Authorization":"Bearer secret","Content-Type":"application/json"},"request_body":"` + body + `","response_body":"{\"token\":\"respsecret\",\"ok\":true}"}`
		r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8791/ingest", strings.NewReader(payload))
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		w := httptest.NewRecorder()
		handler(w, r)
		return w
	}
	if w := call("", "http://127.0.0.1:9999/login", "{}"); w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth, got %d", w.Code)
	}
	if w := call("Bearer wrong", "http://127.0.0.1:9999/login", "{}"); w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with wrong auth, got %d", w.Code)
	}
	if w := call("Bearer ext-secret", "http://outside.example/x", "{}"); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "scope") {
		t.Fatalf("expected scope rejection 400, got %d %s", w.Code, w.Body.String())
	}
	if w := call("Bearer ext-secret", "http://127.0.0.1:9999/login?token=querysecret", `{\"password\":\"topsecret\"}`); w.Code != http.StatusCreated {
		t.Fatalf("expected 201 extension ingest, got %d %s", w.Code, w.Body.String())
	}

	// Verify sanitization directly (the mock ARES captures the receipt).
	rec, err := proxy.sanitizeExtensionReceipt(traffic.Receipt{
		Target: "http://127.0.0.1:9999/login?token=querysecret", Method: "post",
		StatusCode: 200, Headers: map[string]string{"Authorization": "Bearer secret", "Content-Type": "application/json"},
		RequestBody: `{"password":"topsecret"}`, ResponseBody: `{"token":"respsecret","ok":true}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rec.Source != "browser_extension" || rec.Protocol != "http" || rec.Method != "POST" || rec.TaskID != "task-ext" {
		t.Fatalf("unexpected sanitized receipt metadata: %+v", rec)
	}
	if strings.Contains(rec.Target, "querysecret") || !strings.Contains(rec.Target, "REDACTED") {
		t.Fatalf("target query secret not redacted: %s", rec.Target)
	}
	if rec.Headers["Authorization"] != "[REDACTED]" || rec.Headers["Content-Type"] != "application/json" {
		t.Fatalf("headers not redacted properly: %v", rec.Headers)
	}
	if strings.Contains(rec.RequestBody, "topsecret") || !strings.Contains(rec.RequestBody, "REDACTED") {
		t.Fatalf("request body secret leaked: %s", rec.RequestBody)
	}
	if strings.Contains(rec.ResponseBody, "respsecret") || !strings.Contains(rec.ResponseBody, "REDACTED") || !strings.Contains(rec.ResponseBody, `"ok":true`) {
		t.Fatalf("response body redaction failed: %s", rec.ResponseBody)
	}
}
