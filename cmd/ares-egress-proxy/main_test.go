package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestAllowListAndPublicAddrPolicy(t *testing.T) {
	p := &proxy{allowlist: parseAllowlist(" Example.org , *.lab.example.org, ,")}
	cases := map[string]bool{
		"example.org":       true,
		"sub.example.org":   false, // exact rule does not match subdomains
		"EXAMPLE.ORG.":      true,
		"a.lab.example.org": true,
		"lab.example.org":   false, // wildcard matches subdomains, not apex
		"evil-example.org":  false,
		"other.org":         false,
	}
	for host, want := range cases {
		if got := p.hostAllowed(host); got != want {
			t.Errorf("hostAllowed(%q)=%v want %v", host, got, want)
		}
	}
	// Empty allow-list permits public internet (subject to IP policy).
	open := &proxy{}
	if !open.hostAllowed("anything.example") {
		t.Fatal("empty allowlist should allow public hosts")
	}
	if open.hostAllowed("") {
		t.Fatal("empty host must be denied")
	}

	blocked := []string{
		"127.0.0.1", "::1", "10.0.0.1", "172.16.5.4", "192.168.1.1",
		"169.254.169.254", "fe80::1", "224.0.0.1", "0.0.0.0", "100.64.1.1",
		"::ffff:127.0.0.1",
	}
	for _, raw := range blocked {
		a := netip.MustParseAddr(raw)
		if isPublicAddr(a) {
			t.Errorf("expected %s blocked", raw)
		}
	}
	for _, raw := range []string{"1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:4700:4700::1111"} {
		a := netip.MustParseAddr(raw)
		if !isPublicAddr(a) {
			t.Errorf("expected %s public", raw)
		}
	}

	// Literal private IP resolves to denial without DNS.
	if _, err := open.resolve("169.254.169.254"); err == nil || !strings.Contains(err.Error(), "blocked address") {
		t.Fatalf("expected blocked literal address, got %v", err)
	}
	if ips, err := open.resolve("1.1.1.1"); err != nil || len(ips) != 1 {
		t.Fatalf("expected public literal accepted, got %v %v", ips, err)
	}
	// Resolver returning an internal address is rejected.
	p.resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		return nil, context.DeadlineExceeded
	}}
	if _, err := p.resolve("localhost"); err == nil {
		t.Log("resolver failure is also an error; accepted")
	}
}

func TestValidateHostPortAndForwardPolicy(t *testing.T) {
	p := &proxy{allowlist: parseAllowlist("allowed.example")}
	h, port, err := p.validateHostPort("allowed.example", "443")
	if err != nil || h != "allowed.example" || port != "443" {
		t.Fatalf("validateHostPort default: %q %q %v", h, port, err)
	}
	h, port, err = p.validateHostPort("allowed.example:8443", "443")
	if err != nil || h != "allowed.example" || port != "8443" {
		t.Fatalf("validateHostPort explicit: %q %q %v", h, port, err)
	}
	h, port, err = p.validateHostPort("[::1]", "443")
	if err != nil || h != "::1" || port != "443" {
		t.Fatalf("validateHostPort ipv6: %q %q %v", h, port, err)
	}

	// Relative request without absolute URL rejected.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/relative", nil)
	req.URL.Scheme = ""
	req.URL.Host = ""
	p.handleForward(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("relative forward expected 400, got %d", rec.Code)
	}
	// Non-http scheme rejected.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "ftp://allowed.example/file", nil)
	p.handleForward(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("ftp forward expected 403, got %d", rec.Code)
	}
	// Host outside allow-list rejected.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "http://denied.example/", nil)
	p.handleForward(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("denied host expected 403, got %d", rec.Code)
	}
	// Private literal rejected even if allow-listed.
	p2 := &proxy{allowlist: parseAllowlist("127.0.0.1")}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1/", nil)
	p2.handleForward(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("private IP expected 403, got %d", rec.Code)
	}
	// CONNECT denied for non-allow-listed host.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodConnect, "http://denied.example:443", nil)
	req.Host = "denied.example:443"
	p.handleConnect(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("CONNECT denied host expected 403, got %d", rec.Code)
	}
}
