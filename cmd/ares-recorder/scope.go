package main

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// hostScope is a fail-closed capture scope. Entries are comma-separated exact
// hosts (example.org), wildcard subdomains (*.example.org, which does NOT match
// the apex), or IPs/CIDRs (10.0.0.5, 10.0.0.0/24). A raw "*" is rejected.
type hostScope struct {
	exact  map[string]bool
	zones  []string
	ips    map[netip.Addr]bool
	ranges []netip.Prefix
}

func parseHostScope(raw string) (*hostScope, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("capture scope is required (ARES_RECORDER_SCOPE)")
	}
	s := &hostScope{exact: map[string]bool{}, ips: map[netip.Addr]bool{}}
	for _, part := range strings.Split(raw, ",") {
		part = strings.ToLower(strings.TrimSpace(part))
		if part == "" {
			continue
		}
		if part == "*" || strings.HasPrefix(part, "*.") && len(strings.TrimPrefix(part, "*.")) == 0 {
			return nil, errors.New("wildcard-only capture scope is not allowed; list explicit hosts")
		}
		if strings.Contains(part, "/") {
			if _, err := netip.ParseAddr(part); err == nil {
				return nil, fmt.Errorf("invalid scope entry %q", part)
			}
			p, err := netip.ParsePrefix(part)
			if err != nil {
				return nil, fmt.Errorf("invalid scope CIDR %q: %w", part, err)
			}
			s.ranges = append(s.ranges, p.Masked())
			continue
		}
		if addr, err := netip.ParseAddr(part); err == nil {
			s.ips[addr.Unmap()] = true
			continue
		}
		if strings.HasPrefix(part, "*.") {
			suffix := strings.TrimPrefix(part, "*.")
			if err := validateHostname(suffix); err != nil {
				return nil, fmt.Errorf("invalid scope wildcard %q: %w", part, err)
			}
			if !strings.Contains(suffix, ".") {
				return nil, fmt.Errorf("wildcard scope %q must include a domain (for example *.example.org)", part)
			}
			s.zones = append(s.zones, "."+suffix)
			continue
		}
		if err := validateHostname(part); err != nil {
			return nil, fmt.Errorf("invalid scope host %q: %w", part, err)
		}
		s.exact[part] = true
	}
	if len(s.exact) == 0 && len(s.zones) == 0 && len(s.ips) == 0 && len(s.ranges) == 0 {
		return nil, errors.New("capture scope has no valid entries")
	}
	return s, nil
}

func validateHostname(host string) error {
	if host == "" || len(host) > 253 {
		return errors.New("hostname length invalid")
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return errors.New("invalid hostname label")
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') && r != '-' && r != '_' {
				return errors.New("invalid hostname character")
			}
		}
	}
	return nil
}

func (s *hostScope) match(rawHost string) bool {
	if s == nil {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rawHost), "."))
	if host == "" || strings.Contains(host, "*") {
		return false
	}
	if addr, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		addr = addr.Unmap()
		if s.ips[addr] {
			return true
		}
		for _, p := range s.ranges {
			if p.Contains(addr) {
				return true
			}
		}
		return false
	}
	if s.exact[host] {
		return true
	}
	for _, z := range s.zones {
		if strings.HasSuffix(host, z) && len(host) > len(z) {
			return true
		}
	}
	return false
}
