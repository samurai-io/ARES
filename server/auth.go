package server

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

const cookieName = "ares_session"

type authClaims struct {
	UserID   string `json:"uid"`
	Username string `json:"usr"`
	Role     string `json:"role"`
	jwt.RegisteredClaims
}

// authLimiter applies a sliding-window per-IP rate limit on auth endpoints (T1 mitigation).
type authLimiter struct {
	mu      sync.Mutex
	window  time.Duration
	maxHits int
	hits    map[string][]time.Time
}

func newAuthLimiter(maxHits int, window time.Duration) *authLimiter {
	return &authLimiter{maxHits: maxHits, window: window, hits: make(map[string][]time.Time)}
}

func (l *authLimiter) allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	cutoff := now.Add(-l.window)
	// Bound memory against spoofed/unique source addresses.
	if len(l.hits) > 4096 {
		for k, entries := range l.hits {
			kept := entries[:0]
			for _, ts := range entries {
				if ts.After(cutoff) {
					kept = append(kept, ts)
				}
			}
			if len(kept) == 0 {
				delete(l.hits, k)
			} else {
				l.hits[k] = kept
			}
		}
	}
	prev := l.hits[ip]
	kept := prev[:0]
	for _, ts := range prev {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= l.maxHits {
		l.hits[ip] = kept
		return false
	}
	l.hits[ip] = append(kept, now)
	return true
}

// authRateLimitFromEnv loads configurable per-IP auth rate limiting.
func authRateLimitFromEnv() (int, time.Duration, error) {
	maxHits := 15
	if raw := strings.TrimSpace(os.Getenv("ARES_AUTH_RATE_LIMIT_MAX")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			return 0, 0, fmt.Errorf("ARES_AUTH_RATE_LIMIT_MAX must be a positive integer")
		}
		maxHits = n
	}
	window := time.Minute
	if raw := strings.TrimSpace(os.Getenv("ARES_AUTH_RATE_LIMIT_WINDOW")); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d < time.Second {
			return 0, 0, fmt.Errorf("ARES_AUTH_RATE_LIMIT_WINDOW must be a duration >= 1s (for example 1m)")
		}
		window = d
	}
	return maxHits, window, nil
}

// parseTrustedProxies parses comma-separated IPs/CIDRs. Only requests whose
// immediate peer falls in a trusted proxy range may supply forwarding headers.
func parseTrustedProxies(raw string) ([]netip.Prefix, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	var out []netip.Prefix
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "/") {
			p, err := netip.ParsePrefix(part)
			if err != nil {
				return nil, fmt.Errorf("invalid ARES_TRUSTED_PROXIES entry %q: %w", part, err)
			}
			out = append(out, p.Masked())
			continue
		}
		addr, err := netip.ParseAddr(part)
		if err != nil {
			return nil, fmt.Errorf("invalid ARES_TRUSTED_PROXIES entry %q: %w", part, err)
		}
		addr = addr.Unmap()
		out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return out, nil
}

func ipInPrefixes(addr netip.Addr, prefixes []netip.Prefix) bool {
	addr = addr.Unmap()
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func parseIPHost(raw string) (netip.Addr, bool) {
	raw = strings.TrimSpace(strings.Trim(raw, `"`))
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	raw = strings.Trim(raw, "[]")
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// clientIP resolves the rate-limit source address. Forwarded headers are
// honored only when the direct peer is in ARES_TRUSTED_PROXIES; X-Forwarded-For
// is walked right-to-left skipping trusted proxies so clients cannot spoof it.
func (s *Server) clientIP(r *http.Request) string {
	remote := r.RemoteAddr
	remoteAddr, ok := parseIPHost(remote)
	if !ok {
		return remote
	}
	peer := remoteAddr.String()
	if !ipInPrefixes(remoteAddr, s.trustedProxies) {
		return peer
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		for i := len(parts) - 1; i >= 0; i-- {
			addr, ok := parseIPHost(parts[i])
			if !ok {
				continue
			}
			if ipInPrefixes(addr, s.trustedProxies) {
				continue
			}
			return addr.String()
		}
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		if addr, ok := parseIPHost(xri); ok {
			return addr.String()
		}
	}
	return peer
}

func generateTokenHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func hashPassword(pw string) (string, error) {
	if len(pw) < 10 {
		return "", errors.New("password must be at least 10 characters")
	}
	b, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
	return string(b), err
}

func checkPassword(hash, pw string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(pw)) == nil
}

func (s *Server) signJWT(uid, username, role string) (string, error) {
	now := time.Now().UTC()
	claims := authClaims{
		UserID:   uid,
		Username: username,
		Role:     role,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "ares-x",
			Subject:   uid,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(24 * time.Hour)),
		},
	}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(s.jwtKey)
}

func (s *Server) parseJWT(r *http.Request) (*authClaims, error) {
	raw := ""
	if h := r.Header.Get("Authorization"); strings.HasPrefix(strings.ToLower(h), "bearer ") {
		raw = strings.TrimSpace(h[7:])
	}
	if raw == "" {
		if c, err := r.Cookie(cookieName); err == nil {
			raw = c.Value
		}
	}
	if raw == "" {
		return nil, errors.New("missing authentication token")
	}
	tok, err := jwt.ParseWithClaims(raw, &authClaims{}, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, errors.New("unexpected signing method")
		}
		return s.jwtKey, nil
	})
	if err != nil || !tok.Valid {
		return nil, errors.New("invalid or expired token")
	}
	claims, ok := tok.Claims.(*authClaims)
	if !ok {
		return nil, errors.New("invalid token claims")
	}
	return claims, nil
}

func constantTimeEq(a, b string) bool {
	return len(a) > 0 && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, token string) {
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: token, Path: "/",
		HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: 86400,
		Secure: s.requestIsHTTPS(r),
	})
}

// requestIsHTTPS reports whether the client connection is HTTPS, either
// directly or through a trusted reverse proxy that sets X-Forwarded-Proto.
func (s *Server) requestIsHTTPS(r *http.Request) bool {
	if r == nil {
		return false
	}
	if r.TLS != nil {
		return true
	}
	addr, ok := parseIPHost(r.RemoteAddr)
	if !ok || !ipInPrefixes(addr, s.trustedProxies) {
		return false
	}
	proto := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0])
	return strings.EqualFold(proto, "https")
}
