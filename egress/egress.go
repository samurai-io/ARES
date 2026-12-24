package egress

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

type NoiseProfile string

const (
	NoiseOff        NoiseProfile = "off" // only permitted in explicit lab mode
	NoiseQuiet      NoiseProfile = "quiet"
	NoiseBalanced   NoiseProfile = "balanced"
	NoiseAggressive NoiseProfile = "aggressive"
)

var (
	ErrBlockedScheme   = errors.New("egress: only http and https schemes are permitted")
	ErrBlockedHost     = errors.New("egress: destination host or address is blocked by policy")
	ErrInvalidEndpoint = errors.New("egress: invalid destination URL")
	ErrRedirectBlocked = errors.New("egress: redirect destination blocked by policy")
)

func ParseNoiseProfile(raw string) (NoiseProfile, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "balanced":
		return NoiseBalanced, nil
	case "quiet":
		return NoiseQuiet, nil
	case "aggressive":
		return NoiseAggressive, nil
	case "off":
		return NoiseOff, nil
	default:
		return "", fmt.Errorf("egress: unsupported noise profile %q (allowed: off, quiet, balanced, aggressive)", raw)
	}
}

func (p NoiseProfile) minInterval() time.Duration {
	switch p {
	case NoiseOff:
		return 0
	case NoiseQuiet:
		return 1000 * time.Millisecond
	case NoiseAggressive:
		return 50 * time.Millisecond
	default:
		return 200 * time.Millisecond
	}
}

type Config struct {
	NoiseProfile     NoiseProfile
	PrivateEndpoints []string
	RequestTimeout   time.Duration
	MaxRedirects     int
}

func ParsePrivateEndpoints(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		p := strings.TrimSpace(strings.ToLower(part))
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

type Governor struct {
	profile  NoiseProfile
	allowed  map[string]struct{}
	timeout  time.Duration
	maxRedir int
	mu       sync.Mutex
	lastReq  map[string]time.Time
	lookup   func(ctx context.Context, host string) ([]netip.Addr, error)
}

func NewGovernor(cfg Config) *Governor {
	profile := cfg.NoiseProfile
	if profile == "" {
		profile = NoiseBalanced
	}
	timeout := cfg.RequestTimeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	maxRedir := cfg.MaxRedirects
	if maxRedir <= 0 {
		maxRedir = 3
	}
	allowed := make(map[string]struct{}, len(cfg.PrivateEndpoints))
	for _, ep := range cfg.PrivateEndpoints {
		ep = strings.TrimSpace(strings.ToLower(ep))
		if ep != "" {
			allowed[ep] = struct{}{}
		}
	}
	return &Governor{
		profile:  profile,
		allowed:  allowed,
		timeout:  timeout,
		maxRedir: maxRedir,
		lastReq:  make(map[string]time.Time),
		lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
	}
}

func (g *Governor) Profile() NoiseProfile { return g.profile }

func (g *Governor) AllowedPrivateEndpoints() []string {
	out := make([]string, 0, len(g.allowed))
	for k := range g.allowed {
		out = append(out, k)
	}
	return out
}

func (g *Governor) ValidateURL(ctx context.Context, rawURL string, allowPrivateAllowlist bool) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("%w: %s", ErrInvalidEndpoint, rawURL)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("%w: %s", ErrBlockedScheme, u.Scheme)
	}
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	hostPort := net.JoinHostPort(host, port)
	if allowPrivateAllowlist {
		if _, ok := g.allowed[hostPort]; ok {
			return u, nil
		}
		if _, ok := g.allowed[host+":"+port]; ok {
			return u, nil
		}
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || host == "metadata.google.internal" {
		return nil, fmt.Errorf("%w: %s", ErrBlockedHost, host)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if isDisallowedAddr(addr) {
			return nil, fmt.Errorf("%w: %s", ErrBlockedHost, addr)
		}
		return u, nil
	}
	addrs, err := g.lookup(ctx, host)
	if err != nil || len(addrs) == 0 {
		return nil, fmt.Errorf("%w: dns lookup failed for %s", ErrBlockedHost, host)
	}
	for _, a := range addrs {
		if isDisallowedAddr(a) {
			return nil, fmt.Errorf("%w: %s resolved to disallowed address %s", ErrBlockedHost, host, a)
		}
	}
	return u, nil
}

func isDisallowedAddr(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsMulticast() || a.IsUnspecified()
}

func (g *Governor) Pace(ctx context.Context, host string) error {
	host = strings.ToLower(host)
	interval := g.profile.minInterval()
	g.mu.Lock()
	last := g.lastReq[host]
	now := time.Now()
	wait := interval - now.Sub(last)
	if wait < 0 {
		wait = 0
	}
	g.lastReq[host] = now.Add(wait)
	g.mu.Unlock()
	if wait == 0 {
		return nil
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (g *Governor) NewClient(allowPrivateAllowlist bool) *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	base := &http.Transport{
		Proxy:               nil,
		TLSHandshakeTimeout: 10 * time.Second,
		IdleConnTimeout:     60 * time.Second,
		MaxIdleConnsPerHost: 4,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("%w: %v", ErrInvalidEndpoint, err)
			}
			hostLower := strings.ToLower(host)
			if allowPrivateAllowlist {
				if _, ok := g.allowed[net.JoinHostPort(hostLower, port)]; ok {
					return dialer.DialContext(ctx, network, addr)
				}
			}
			addrs, err := g.lookup(ctx, hostLower)
			if err != nil || len(addrs) == 0 {
				return nil, fmt.Errorf("%w: lookup failed", ErrBlockedHost)
			}
			for _, a := range addrs {
				if isDisallowedAddr(a) {
					return nil, fmt.Errorf("%w: %s", ErrBlockedHost, a)
				}
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(addrs[0].String(), port))
		},
	}
	return &http.Client{
		Timeout:   g.timeout,
		Transport: &pacedTransport{gov: g, base: base, allowPrivate: allowPrivateAllowlist},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= g.maxRedir {
				return fmt.Errorf("%w: too many redirects", ErrRedirectBlocked)
			}
			if _, err := g.ValidateURL(req.Context(), req.URL.String(), allowPrivateAllowlist); err != nil {
				return fmt.Errorf("%w: %v", ErrRedirectBlocked, err)
			}
			return nil
		},
	}
}

type pacedTransport struct {
	gov          *Governor
	base         http.RoundTripper
	allowPrivate bool
}

func (t *pacedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if _, err := t.gov.ValidateURL(req.Context(), req.URL.String(), t.allowPrivate); err != nil {
		return nil, err
	}
	if err := t.gov.Pace(req.Context(), req.URL.Hostname()); err != nil {
		return nil, err
	}
	return t.base.RoundTrip(req)
}
