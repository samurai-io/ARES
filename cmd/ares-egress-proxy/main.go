// Command ares-egress-proxy is the outbound HTTP/HTTPS egress proxy used by
// hardened ARES worker containers. Workers are attached only to an internal
// Docker network shared with this proxy, so all egress (including tool scans
// and web fetches) must pass through here.
//
// Policy enforced by the proxy:
//   - only http/https destinations (CONNECT or absolute-form proxy requests)
//   - no loopback, link-local, multicast, unspecified, or RFC1918/private IPs
//   - optional hostname allow-list via ARES_EGRESS_ALLOWLIST (comma separated,
//     exact hosts or *.example.org wildcards); empty means public internet
//   - DNS is resolved before dialing and the vetted IP is dialed directly so a
//     rebinding second lookup cannot redirect the connection internally
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"
)

type proxy struct {
	allowlist []string
	resolver  *net.Resolver
}

func main() {
	addr := strings.TrimSpace(os.Getenv("ARES_EGRESS_PROXY_LISTEN"))
	if addr == "" {
		addr = "0.0.0.0:8080"
	}
	p := &proxy{
		allowlist: parseAllowlist(os.Getenv("ARES_EGRESS_ALLOWLIST")),
		resolver:  net.DefaultResolver,
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           http.HandlerFunc(p.handleHTTP),
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       90 * time.Second,
	}
	log.Printf("ares-egress-proxy listening on %s (allowlist entries=%d)", addr, len(p.allowlist))
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("egress proxy error: %v", err)
	}
}

func parseAllowlist(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		part = strings.ToLower(strings.TrimSpace(part))
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func (p *proxy) hostAllowed(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" {
		return false
	}
	if len(p.allowlist) == 0 {
		return true
	}
	for _, rule := range p.allowlist {
		if strings.HasPrefix(rule, "*.") {
			suffix := strings.TrimPrefix(rule, "*")
			if strings.HasSuffix(host, suffix) && host != strings.TrimPrefix(suffix, ".") {
				return true
			}
			continue
		}
		if host == rule {
			return true
		}
	}
	return false
}

func isPublicAddr(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() {
		return false
	}
	if a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsMulticast() || a.IsUnspecified() {
		return false
	}
	// Carrier-grade NAT and documentation/reserved ranges are not valid targets.
	if a.Is4() {
		b := a.As4()
		if b[0] == 100 && b[1] >= 64 && b[1] <= 127 {
			return false
		}
	}
	return true
}

func (p *proxy) resolve(host string) ([]net.IP, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		if !isPublicAddr(ip) {
			return nil, fmt.Errorf("blocked address %s", ip)
		}
		return []net.IP{net.IP(ip.AsSlice())}, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	addrs, err := p.resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	var ips []net.IP
	for _, a := range addrs {
		if !isPublicAddr(a) {
			return nil, fmt.Errorf("host %s resolved to blocked address %s", host, a)
		}
		ips = append(ips, net.IP(a.AsSlice()))
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no addresses for %s", host)
	}
	return ips, nil
}

func (p *proxy) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if !p.hostAllowed(host) {
		return nil, fmt.Errorf("host %s not in egress allow-list", host)
	}
	ips, err := p.resolve(host)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, ip := range ips {
		d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		c, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return c, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no dialable addresses")
	}
	return nil, lastErr
}

func (p *proxy) validateHostPort(hostPort string, defaultPort string) (string, string, error) {
	host, port, err := net.SplitHostPort(hostPort)
	if err == nil {
		return host, port, nil
	}
	host = strings.Trim(hostPort, "[]")
	port = defaultPort
	if _, _, err2 := net.SplitHostPort(net.JoinHostPort(host, port)); err2 != nil {
		return "", "", err
	}
	return host, port, nil
}

func (p *proxy) handleHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	p.handleForward(w, r)
}

func (p *proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	host, port, err := p.validateHostPort(r.Host, "443")
	if err != nil || !p.hostAllowed(host) {
		http.Error(w, "egress policy denied host", http.StatusForbidden)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	target, err := p.dial(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		log.Printf("CONNECT %s:%s denied: %v", host, port, err)
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = target.Close()
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	client, buf, err := hj.Hijack()
	if err != nil {
		_ = target.Close()
		return
	}
	defer client.Close()
	defer target.Close()
	_, _ = client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	if buf != nil {
		if n := buf.Reader.Buffered(); n > 0 {
			pending, _ := buf.Reader.Peek(n)
			_, _ = target.Write(pending)
			_, _ = buf.Reader.Discard(n)
		}
	}
	log.Printf("CONNECT %s:%s", host, port)
	errCh := make(chan error, 2)
	go func() { _, err := io.Copy(target, client); errCh <- err }()
	go func() { _, err := io.Copy(client, target); errCh <- err }()
	select {
	case <-errCh:
	case <-time.After(5 * time.Minute):
	}
}

func (p *proxy) handleForward(w http.ResponseWriter, r *http.Request) {
	if r.URL == nil || !r.URL.IsAbs() {
		http.Error(w, "absolute URL required for proxy requests", http.StatusBadRequest)
		return
	}
	scheme := strings.ToLower(r.URL.Scheme)
	if scheme != "http" && scheme != "https" {
		http.Error(w, "only http/https allowed", http.StatusForbidden)
		return
	}
	host := r.URL.Hostname()
	if host == "" || !p.hostAllowed(host) {
		http.Error(w, "egress policy denied host", http.StatusForbidden)
		return
	}
	if addr, err := netip.ParseAddr(host); err == nil && !isPublicAddr(addr) {
		http.Error(w, "egress policy denied address", http.StatusForbidden)
		return
	}
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	outReq.Header.Del("Proxy-Authorization")
	outReq.Header.Del("Proxy-Authenticate")
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			return p.dial(ctx, network, addr)
		},
		TLSHandshakeTimeout: 10 * time.Second,
		DisableKeepAlives:   true,
	}
	defer transport.CloseIdleConnections()
	outReq.URL = &url.URL{Scheme: scheme, Host: r.URL.Host, Path: r.URL.Path, RawPath: r.URL.RawPath, RawQuery: r.URL.RawQuery}
	resp, err := transport.RoundTrip(outReq)
	if err != nil {
		log.Printf("%s %s denied/error: %v", r.Method, r.URL.String(), err)
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	if r.Method != http.MethodHead {
		_, _ = io.Copy(w, io.LimitReader(resp.Body, 16<<20))
	}
	log.Printf("%s %s -> %d", r.Method, r.URL.String(), resp.StatusCode)
}
