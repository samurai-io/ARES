package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/samurai-io/ares/traffic"
)

// extensionIngestHandler exposes an explicitly authenticated ingest endpoint
// for the browser capture extension. It enforces the same capture scope and
// redaction as the proxy path, then appends receipts to ARES's hash-chained
// traffic ledger through the normal authenticated ingest client.
func (p *captureProxy) extensionIngestHandler(token string) http.HandlerFunc {
	token = strings.TrimSpace(token)
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeRecorderJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
			return
		}
		if token == "" {
			writeRecorderJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "extension ingest disabled: set ARES_RECORDER_INGEST_TOKEN"})
			return
		}
		auth := strings.TrimSpace(r.Header.Get("Authorization"))
		if !strings.HasPrefix(auth, "Bearer ") {
			writeRecorderJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing bearer ingest token"})
			return
		}
		provided := strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
		if subtle.ConstantTimeCompare([]byte(provided), []byte(token)) != 1 {
			writeRecorderJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid ingest token"})
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2<<20))
		if err != nil {
			writeRecorderJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "receipt payload too large (max 2 MiB)"})
			return
		}
		var in traffic.Receipt
		if err := json.Unmarshal(body, &in); err != nil {
			writeRecorderJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid receipt JSON"})
			return
		}
		receipt, err := p.sanitizeExtensionReceipt(in)
		if err != nil {
			writeRecorderJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()
		if p.ingest == nil {
			writeRecorderJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "ARES ingest is not configured"})
			return
		}
		if err := p.ingest.postTraffic(ctx, receipt); err != nil {
			writeRecorderJSON(w, http.StatusBadGateway, map[string]string{"error": "ARES traffic ingest failed"})
			return
		}
		writeRecorderJSON(w, http.StatusCreated, map[string]any{"ok": true})
	}
}

func (p *captureProxy) sanitizeExtensionReceipt(in traffic.Receipt) (traffic.Receipt, error) {
	target := strings.TrimSpace(in.Target)
	if target == "" {
		return traffic.Receipt{}, errors.New("target is required")
	}
	u, err := url.Parse(target)
	if err != nil || u.Host == "" {
		return traffic.Receipt{}, errors.New("target must be an absolute URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return traffic.Receipt{}, errors.New("target scheme must be http or https")
	}
	if p.scope == nil || !p.scope.match(u.Hostname()) {
		return traffic.Receipt{}, errors.New("target host is outside the configured capture scope")
	}
	method := strings.ToUpper(strings.TrimSpace(in.Method))
	if method == "" {
		method = http.MethodGet
	}
	if len(method) > 16 || strings.ContainsAny(method, " \t\r\n") {
		return traffic.Receipt{}, errors.New("invalid method")
	}
	status := in.StatusCode
	if status < 0 || status > 599 {
		return traffic.Receipt{}, errors.New("invalid status_code")
	}
	headers := map[string]string{}
	for k, v := range in.Headers {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		if len(k) > 256 {
			k = k[:256]
		}
		if isSensitiveKey(k) {
			headers[k] = "[REDACTED]"
		} else {
			headers[k] = v
		}
		if len(headers) >= 128 {
			break
		}
	}
	reqRaw, reqTotal := clipBody(in.RequestBody, p.limit)
	respRaw, respTotal := clipBody(in.ResponseBody, p.limit)
	reqBody := redactCapturedText(reqRaw, reqTotal, p.limit)
	respBody := redactCapturedText(respRaw, respTotal, p.limit)
	taskID := p.taskID
	return traffic.Receipt{
		TaskID: taskID, Protocol: u.Scheme, Method: method, Target: redactTarget(u), StatusCode: status,
		Headers: headers, RequestBody: reqBody, ResponseBody: respBody,
		Source: "browser_extension", CapturedAt: time.Now().UTC(),
	}, nil
}

func writeRecorderJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func clipBody(raw string, limit int) (string, int64) {
	total := int64(len(raw))
	if limit > 0 && len(raw) > limit {
		raw = raw[:limit]
	}
	return raw, total
}
