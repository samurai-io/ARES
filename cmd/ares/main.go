package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/samurai-io/ares/db"
	"github.com/samurai-io/ares/egress"
	"github.com/samurai-io/ares/sandbox"
	"github.com/samurai-io/ares/server"
	"github.com/samurai-io/ares/web"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	policy, err := sandbox.LoadPolicyFromEnv(os.Getenv)
	if err != nil {
		log.Fatalf("Hardened policy check failed: %v", err)
	}
	noise, err := egress.ParseNoiseProfile(os.Getenv("ARES_NOISE_PROFILE"))
	if err != nil {
		log.Fatalf("Egress configuration failed: %v", err)
	}
	gov := egress.NewGovernor(egress.Config{
		NoiseProfile:     noise,
		PrivateEndpoints: egress.ParsePrivateEndpoints(os.Getenv("ARES_LLM_PRIVATE_ENDPOINTS")),
	})

	secretKey := os.Getenv("ARES_SECRET_KEY")
	if secretKey == "" {
		buf := make([]byte, 32)
		_, _ = rand.Read(buf)
		secretKey = hex.EncodeToString(buf)
		log.Printf("Warning: ARES_SECRET_KEY not set; generated ephemeral encryption key for this process.")
	}
	cipher, err := db.NewCipher(secretKey)
	if err != nil {
		log.Fatalf("Secret cipher init failed: %v", err)
	}
	log.Printf("Secret-key warning: back up ARES_SECRET_KEY in a separate secret manager now; if it is lost or overwritten, encrypted LLM API keys and settings are unrecoverable.")

	var store db.Store
	if dsn := os.Getenv("DATABASE_URL"); dsn != "" {
		pgStore, err := db.OpenPostgres(ctx, dsn, cipher)
		if err != nil {
			log.Fatalf("PostgreSQL init failed: %v", err)
		}
		store = pgStore
		log.Printf("Connected to PostgreSQL storage.")
	} else {
		store = db.NewMemoryStore(cipher)
		log.Printf("DATABASE_URL not set; running with in-memory store (non-persistent).")
	}
	defer store.Close()

	staticFS, err := web.DistFS()
	if err != nil {
		log.Fatalf("Embedded dashboard unavailable: %v", err)
	}

	var jwtKey []byte
	if raw := os.Getenv("ARES_JWT_SECRET"); raw != "" {
		jwtKey = []byte(raw)
	}

	srv, err := server.New(ctx, server.Config{
		Store:      store,
		Policy:     policy,
		Governor:   gov,
		JWTSecret:  jwtKey,
		SetupToken: os.Getenv("ARES_SETUP_TOKEN"),
		StaticFS:   staticFS,
	})
	if err != nil {
		log.Fatalf("Server init failed: %v", err)
	}
	srv.StartBackground(ctx)

	addr := os.Getenv("ARES_BIND_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8790"
	}
	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      0, // required for long-lived SSE streams
		IdleTimeout:       120 * time.Second,
	}

	go func() {
		log.Printf("ARES hardened server listening on http://%s (sandbox=%s, egress=%s)", addr, policy.SandboxMode, policy.EgressMode)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("HTTP server error: %v", err)
		}
	}()

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
	log.Printf("ARES shutdown complete.")
}
