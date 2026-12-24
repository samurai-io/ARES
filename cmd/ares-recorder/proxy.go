package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/samurai-io/ares/traffic"
)

const (
	maxCaptureBytes = 64 * 1024
	maxRequestBody  = 8 << 20
)

type captureSink struct {
	limit int
	buf   bytes.Buffer
	total int64
}

func (s *captureSink) Write(p []byte) (int, error) {
	orig := len(p)
	s.total += int64(orig)
	if rem := s.limit - s.buf.Len(); rem > 0 {
		if len(p) > rem {
			p = p[:rem]
		}
		_, _ = s.buf.Write(p)
	}
	return orig, nil
}

type captureReadCloser struct {
	rc   io.ReadCloser
	sink *captureSink
}

func (c *captureReadCloser) Read(p []byte) (int, error) {
	n, err := c.rc.Read(p)
	if n > 0 {
		_, _ = c.sink.Write(p[:n])
	}
	return n, err
}

func (c *captureReadCloser) Close() error { return c.rc.Close() }

type captureMeta struct {
	protocol    string
	method      string
	target      string
	status      int
	reqHeaders  map[string]string
	reqSink     *captureSink
	respHeaders map[string]string
}

type captureProxy struct {
	scope  *hostScope
	ca     *caAuthority
	ingest *ingestClient
	client *http.Client
	taskID string
	limit  int
}

func newCaptureProxy(scope *hostScope, ca *caAuthority, ingest *ingestClient, client *http.Client, taskID string, limit int) *captureProxy {
	if limit <= 0 {
		limit = maxCaptureBytes
	}
	if client == nil {
		tr := &http.Transport{
			Proxy:                 nil,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
			IdleConnTimeout:       60 * time.Second,
			ForceAttemptHTTP2:     false,
			TLSNextProto:          map[string]func(string, *tls.Conn) http.RoundTripper{},
		}
		client = &http.Client{Transport: tr, Timeout: 60 * time.Second}
	}
	return &captureProxy{scope: scope, ca: ca, ingest: ingest, client: client, taskID: taskID, limit: limit}
}

var sensitiveKeyParts = []string{"authorization", "cookie", "token", "secret", "password", "passwd", "api-key", "apikey", "session"}

func isSensitiveKey(k string) bool {
	k = strings.ToLower(k)
	for _, part := range sensitiveKeyParts {
		if strings.Contains(k, part) {
			return true
		}
	}
	return false
}

func redactHeaders(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for k, vals := range h {
		if isSensitiveKey(k) {
			out[k] = "[REDACTED]"
		} else {
			out[k] = strings.Join(vals, ", ")
		}
	}
	return out
}

func sensitiveQueryKeys() map[string]bool {
	return map[string]bool{
		"token": true, "access_token": true, "id_token": true, "api_key": true, "apikey": true, "key": true,
		"password": true, "passwd": true, "pwd": true, "secret": true, "session": true, "sessionid": true,
		"sig": true, "signature": true, "auth": true, "code": true,
	}
}

func redactTarget(u *url.URL) string {
	if u == nil {
		return ""
	}
	cp := *u
	cp.User = nil
	cp.Fragment = ""
	q := cp.Query()
	sensitive := sensitiveQueryKeys()
	for k := range q {
		if sensitive[strings.ToLower(k)] {
			q.Set(k, "[REDACTED]")
		}
	}
	cp.RawQuery = q.Encode()
	return cp.String()
}

var (
	bodySecretRe   = regexp.MustCompile(`(?i)("?(?:password|passwd|pwd|secret|access_token|refresh_token|token|api_key|apikey|authorization|session_id|sessionid)"?"?\s*[:=]\s*)("?)([^"&,\s}]+)("?)`)
	bearerTokenRe  = regexp.MustCompile(`(?i)(Bearer\s+)[A-Za-z0-9._~+/\-=]{8,}`)
	cookieHeaderRe = regexp.MustCompile(`(?i)((?:set-)?cookie\s*:\s*)[^\r\n]+`)
)

func redactCapturedText(raw string, total int64, limit int) string {
	if total == 0 && raw == "" {
		return ""
	}
	data := []byte(raw)
	binary := !utf8.Valid(data)
	if !binary {
		control := 0
		for _, b := range data {
			if b == 0 || (b < 0x20 && b != '\n' && b != '\r' && b != '\t') {
				control++
			}
		}
		if control > 0 && control*20 > len(data) {
			binary = true
		}
	}
	if binary {
		return fmt.Sprintf("<binary body: %d bytes captured>", total)
	}
	text := raw
	text = bearerTokenRe.ReplaceAllString(text, `${1}[REDACTED]`)
	text = bodySecretRe.ReplaceAllString(text, `${1}${2}[REDACTED]${4}`)
	text = cookieHeaderRe.ReplaceAllString(text, `${1}[REDACTED]`)
	if total > int64(len(raw)) {
		text += fmt.Sprintf("\n[truncated: %d bytes total]", total)
	}
	if len(text) > limit {
		text = text[:limit]
	}
	return text
}

func (p *captureProxy) prepareRequest(r *http.Request, scheme string) (*http.Request, *captureMeta, error) {
	out := r.Clone(r.Context())
	out.RequestURI = ""
	if out.URL == nil {
		out.URL = &url.URL{}
	}
	if out.URL.Scheme == "" {
		out.URL.Scheme = scheme
	}
	if out.URL.Scheme != "http" && out.URL.Scheme != "https" {
		return nil, nil, fmt.Errorf("unsupported scheme %q", out.URL.Scheme)
	}
	if out.URL.Host == "" {
		out.URL.Host = out.Host
	}
	host := out.URL.Hostname()
	if !p.scope.match(host) {
		return nil, nil, fmt.Errorf("host %q is outside the configured capture scope", host)
	}
	out.Header = out.Header.Clone()
	if out.Header == nil {
		out.Header = http.Header{}
	}
	removeHopByHopHeaders(out.Header)
	out.Header.Del("Proxy-Authorization")
	out.Close = false
	out.URL.User = nil
	if out.Host == "" {
		out.Host = out.URL.Host
	}
	meta := &captureMeta{
		protocol: out.URL.Scheme,
		method:   out.Method,
		target:   redactTarget(out.URL),
		reqSink:  &captureSink{limit: p.limit},
	}
	if out.Body != nil && out.Body != http.NoBody {
		out.Body = &captureReadCloser{rc: out.Body, sink: meta.reqSink}
	}
	meta.reqHeaders = redactHeaders(out.Header)
	if _, ok := meta.reqHeaders["Host"]; !ok {
		meta.reqHeaders["Host"] = out.Host
	}
	return out, meta, nil
}

func removeHopByHopHeaders(h http.Header) {
	if conn := h.Get("Connection"); conn != "" {
		for _, f := range strings.Split(conn, ",") {
			if name := strings.TrimSpace(f); name != "" {
				h.Del(name)
			}
		}
	}
	for _, name := range []string{
		"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
		"Te", "Trailer", "Transfer-Encoding", "Upgrade",
	} {
		h.Del(name)
	}
}

func (p *captureProxy) roundTrip(req *http.Request, meta *captureMeta) (*http.Response, *captureSink, error) {
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	sink := &captureSink{limit: p.limit}
	meta.status = resp.StatusCode
	meta.respHeaders = redactHeaders(resp.Header)
	if resp.Body != nil {
		resp.Body = &captureReadCloser{rc: resp.Body, sink: sink}
	}
	return resp, sink, nil
}

func (p *captureProxy) submit(ctx context.Context, meta *captureMeta, respSink *captureSink) {
	if p.ingest == nil {
		return
	}
	headers := make(map[string]string, len(meta.reqHeaders)+len(meta.respHeaders))
	for k, v := range meta.reqHeaders {
		headers[k] = v
	}
	for k, v := range meta.respHeaders {
		headers["response."+k] = v
	}
	reqBody := ""
	if meta.reqSink != nil {
		reqBody = redactCapturedText(meta.reqSink.buf.String(), meta.reqSink.total, p.limit)
	}
	respBody := ""
	if respSink != nil {
		respBody = redactCapturedText(respSink.buf.String(), respSink.total, p.limit)
	}
	receipt := traffic.Receipt{
		TaskID: p.taskID, Protocol: meta.protocol, Method: meta.method, Target: meta.target,
		StatusCode: meta.status, Headers: headers, RequestBody: reqBody, ResponseBody: respBody,
		Source: "recorder", CapturedAt: time.Now().UTC(),
	}
	cctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := p.ingest.postTraffic(cctx, receipt); err != nil {
		log.Printf("recorder ingest failed for %s %s: %v", meta.method, meta.target, err)
	}
}

func (p *captureProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	if r.URL == nil || !r.URL.IsAbs() {
		http.Error(w, "recorder is an HTTP/HTTPS proxy; send absolute-form proxy requests or CONNECT", http.StatusBadRequest)
		return
	}
	if p.scope == nil || !p.scope.match(r.URL.Hostname()) {
		http.Error(w, "host is outside the configured capture scope", http.StatusForbidden)
		return
	}
	out, meta, err := p.prepareRequest(r, r.URL.Scheme)
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	resp, respSink, err := p.roundTrip(out, meta)
	if err != nil {
		http.Error(w, "upstream request failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	dst := w.Header()
	for k, vals := range resp.Header {
		if isHopByHop(k) {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	p.submit(r.Context(), meta, respSink)
}

func isHopByHop(k string) bool {
	switch http.CanonicalHeaderKey(k) {
	case "Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
		"Te", "Trailer", "Transfer-Encoding", "Upgrade":
		return true
	}
	return false
}

func splitHostPortDefault(raw, defaultPort string) (string, string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", errors.New("empty host")
	}
	if host, port, err := net.SplitHostPort(raw); err == nil {
		return strings.Trim(host, "[]"), port, nil
	}
	host := strings.Trim(raw, "[]")
	if host == "" {
		return "", "", errors.New("empty host")
	}
	return host, defaultPort, nil
}

func (p *captureProxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	host, port, err := splitHostPortDefault(r.Host, "443")
	if err != nil {
		http.Error(w, "invalid CONNECT target", http.StatusBadRequest)
		return
	}
	if p.scope == nil || !p.scope.match(host) {
		http.Error(w, "host is outside the configured capture scope", http.StatusForbidden)
		return
	}
	if p.ca == nil {
		http.Error(w, "HTTPS capture CA is not configured", http.StatusServiceUnavailable)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()
	// Confirm destination reachability before completing the tunnel.
	probe, derr := net.DialTimeout("tcp", net.JoinHostPort(host, port), 10*time.Second)
	if derr != nil {
		_, _ = io.WriteString(clientConn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	probe.Close()
	_, _ = io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n")
	tlsConn := tls.Server(clientConn, &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			name := hello.ServerName
			if name == "" {
				name = host
			}
			if !p.scope.match(name) {
				return nil, fmt.Errorf("SNI %q outside capture scope", name)
			}
			return p.ca.leafForHost(name)
		},
	})
	hsCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := tlsConn.HandshakeContext(hsCtx); err != nil {
		return
	}
	defer tlsConn.Close()
	br := bufio.NewReader(tlsConn)
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		req.RemoteAddr = r.RemoteAddr
		if req.Host == "" {
			req.Host = net.JoinHostPort(host, port)
		}
		req.URL.Scheme = "https"
		req.URL.Host = req.Host
		// Ensure the request host stays inside scope even if mismatched with CONNECT.
		reqHost := req.URL.Hostname()
		if reqHost == "" {
			reqHost = host
		}
		if !p.scope.match(reqHost) {
			writeTunnelError(tlsConn, http.StatusForbidden, "host outside capture scope")
			if req.Close {
				return
			}
			continue
		}
		out, meta, perr := p.prepareRequest(req, "https")
		if perr != nil {
			writeTunnelError(tlsConn, http.StatusForbidden, perr.Error())
			if req.Close {
				return
			}
			continue
		}
		if req.ContentLength > maxRequestBody {
			writeTunnelError(tlsConn, http.StatusRequestEntityTooLarge, "request body too large for recorder")
			return
		}
		resp, respSink, rerr := p.roundTrip(out, meta)
		if rerr != nil {
			writeTunnelError(tlsConn, http.StatusBadGateway, "upstream request failed")
			if req.Close {
				return
			}
			continue
		}
		removeHopByHopHeaders(resp.Header)
		resp.Request = out
		writeErr := resp.Write(tlsConn)
		resp.Body.Close()
		p.submit(req.Context(), meta, respSink)
		if writeErr != nil || req.Close || resp.Close {
			return
		}
	}
}

func writeTunnelError(conn net.Conn, status int, msg string) {
	body := msg + "\n"
	fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: keep-alive\r\n\r\n%s",
		status, http.StatusText(status), len(body), body)
}
