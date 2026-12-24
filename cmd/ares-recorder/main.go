// Command ares-recorder is ARES X's named, consent-based evidence-capture
// proxy. It terminates in-scope HTTP/HTTPS traffic with a locally generated
// CA, records redacted request/response receipts, and ingests them into the
// ARES hash-chained traffic ledger through the authenticated /api/traffic API.
//
// Fail-closed defaults:
//   - ARES_RECORDER_SCOPE must list explicit hosts/wildcards/CIDRs (never "*").
//   - Unscoped CONNECT/HTTP requests are rejected with 403.
//   - CA private key is generated locally (0600); only ca.crt is distributed.
//   - Authorization/Cookie/API-key headers and secret-like body fields are
//     redacted before receipts leave the recorder.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func envOr(primary, fallback, def string) string {
	if v := strings.TrimSpace(os.Getenv(primary)); v != "" {
		return v
	}
	if v := strings.TrimSpace(os.Getenv(fallback)); v != "" {
		return v
	}
	return def
}

func parseIntEnv(name string, def int) int {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		log.Fatalf("%s must be a positive integer", name)
	}
	return n
}

func main() {
	listen := envOr("ARES_RECORDER_LISTEN", "", "127.0.0.1:8791")
	dataDir := envOr("ARES_RECORDER_DATA", "", "/var/lib/ares/recorder")
	scopeRaw := envOr("ARES_RECORDER_SCOPE", "ARES_SCOPE", "")
	scope, err := parseHostScope(scopeRaw)
	if err != nil {
		log.Fatalf("recorder scope configuration error: %v", err)
	}
	ca, err := loadOrCreateCA(dataDir)
	if err != nil {
		log.Fatalf("recorder CA initialization failed (set ARES_RECORDER_DATA to a writable directory): %v", err)
	}
	installPath := filepath.Join(dataDir, "INSTALL.md")
	if err := os.WriteFile(installPath, []byte(installInstructions(filepath.Join(dataDir, "ca.crt"))), 0o644); err != nil {
		log.Fatalf("write install instructions: %v", err)
	}
	ingest, err := newIngestClient(
		envOr("ARES_RECORDER_URL", "ARES_URL", "http://127.0.0.1:8790"),
		envOr("ARES_RECORDER_USERNAME", "ARES_USERNAME", ""),
		envOr("ARES_RECORDER_PASSWORD", "ARES_PASSWORD", ""),
		strings.TrimSpace(os.Getenv("ARES_RECORDER_TOKEN")),
		&http.Client{Timeout: 10 * time.Second},
	)
	if err != nil {
		log.Fatalf("recorder ingest configuration error: %v", err)
	}
	taskID := envOr("ARES_RECORDER_TASK_ID", "", "")
	bodyLimit := parseIntEnv("ARES_RECORDER_CAPTURE_BYTES", maxCaptureBytes)
	if bodyLimit > 1<<20 {
		bodyLimit = 1 << 20
	}
	proxy := newCaptureProxy(scope, ca, ingest, nil, taskID, bodyLimit)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "service": "ares-recorder", "ca": "ready", "scope_rules": len(scope.exact) + len(scope.zones) + len(scope.ips) + len(scope.ranges)})
	})
	mux.HandleFunc("GET /ca.crt", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/x-x509-ca-cert")
		w.Header().Set("Content-Disposition", `attachment; filename="ares-capture-ca.crt"`)
		_, _ = w.Write(ca.certPEM)
	})
	mux.HandleFunc("GET /install", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(installInstructions(filepath.Join(dataDir, "ca.crt"))))
	})
	extToken := strings.TrimSpace(os.Getenv("ARES_RECORDER_INGEST_TOKEN"))
	mux.HandleFunc("/ingest", proxy.extensionIngestHandler(extToken))
	if extToken != "" {
		log.Printf("browser extension ingest enabled at POST /ingest (bearer token configured)")
	} else {
		log.Printf("browser extension ingest disabled (set ARES_RECORDER_INGEST_TOKEN to enable POST /ingest)")
	}
	root := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect || (r.URL != nil && r.URL.IsAbs()) {
			proxy.ServeHTTP(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	})
	srv := &http.Server{
		Addr:              listen,
		Handler:           root,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       90 * time.Second,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()
	log.Printf("ares-recorder listening on %s (data=%s, install=%s)", listen, dataDir, installPath)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("recorder server error: %v", err)
	}
}
