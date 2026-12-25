package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/samurai-io/ares/db"
	"github.com/samurai-io/ares/sandbox"
)

func TestSessionCookieSecureFlag(t *testing.T) {
	t.Setenv("ARES_TRUSTED_PROXIES", "10.0.0.0/8")
	srv, _, _ := newTestServer(t)

	cases := []struct {
		name   string
		req    *http.Request
		secure bool
	}{
		{"direct http", httptest.NewRequest(http.MethodPost, "http://ares.test/api/auth/login", nil), false},
		{"direct https", httptest.NewRequest(http.MethodPost, "https://ares.test/api/auth/login", nil), true},
		{"trusted proxy https", func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, "/api/auth/login", nil)
			r.RemoteAddr = "10.1.2.3:5555"
			r.Header.Set("X-Forwarded-Proto", "https")
			return r
		}(), true},
		{"untrusted proxy https", func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, "/api/auth/login", nil)
			r.RemoteAddr = "203.0.113.9:5555"
			r.Header.Set("X-Forwarded-Proto", "https")
			return r
		}(), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			srv.setSessionCookie(rec, tc.req, "token-value")
			cookies := rec.Result().Cookies()
			if len(cookies) != 1 {
				t.Fatalf("expected 1 cookie, got %d", len(cookies))
			}
			c := cookies[0]
			if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
				t.Fatalf("missing protective cookie attributes: %+v", c)
			}
			if c.Secure != tc.secure {
				t.Fatalf("Secure=%v want %v", c.Secure, tc.secure)
			}
		})
	}
}

func TestAuthSetupSetsSecureCookieOnlyOverHTTPS(t *testing.T) {
	cipher, err := db.NewCipher("test-master-secret")
	if err != nil {
		t.Fatal(err)
	}
	pol, err := sandbox.LoadPolicyFromEnv(func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		url    string
		secure bool
	}{
		{"http", "http://ares.test/api/auth/setup", false},
		{"https", "https://ares.test/api/auth/setup", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, err := New(context.Background(), Config{
				Store: db.NewMemoryStore(cipher), Policy: pol, SetupToken: "setup-token",
			})
			if err != nil {
				t.Fatal(err)
			}
			body := `{"setup_token":"setup-token","username":"admin","password":"strong-test-password"}`
			req := httptest.NewRequest(http.MethodPost, tc.url, strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusCreated {
				t.Fatalf("setup failed: %d %s", rec.Code, rec.Body.String())
			}
			cookies := rec.Result().Cookies()
			if len(cookies) != 1 || cookies[0].Secure != tc.secure {
				t.Fatalf("unexpected session cookie: %+v", cookies)
			}
		})
	}
}
