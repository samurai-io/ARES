package netcap

import (
	"fmt"
	"strconv"
	"strings"
)

// MatchesFilter evaluates a safe Wireshark-style display filter against a Packet.
// Supported forms: bare protocol/keyword (tcp, dns, http, tls, arp, icmp, syn),
// field comparisons (ip.addr, ip.src, ip.dst, tcp.port, udp.port, port, proto,
// eth.src, eth.dst, length, info, tcp.flags), operators (==, !=, >, <, contains),
// boolean combinators (and/&&, or/||, not/!), and parentheses.
func MatchesFilter(p Packet, expr string) (bool, error) {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return true, nil
	}
	tokens := tokenizeFilter(expr)
	fp := &filterParser{tokens: tokens}
	res, err := fp.parseOr(p)
	if err != nil {
		return false, err
	}
	if fp.pos < len(fp.tokens) {
		return false, fmt.Errorf("unexpected token %q", fp.tokens[fp.pos])
	}
	return res, nil
}

// ValidateFilter parses a filter expression against an empty packet to verify syntax.
func ValidateFilter(expr string) error {
	_, err := MatchesFilter(Packet{Protocol: "TCP"}, expr)
	return err
}

func tokenizeFilter(s string) []string {
	var out []string
	i := 0
	for i < len(s) {
		c := s[i]
		if c == ' ' || c == '\t' || c == '\n' {
			i++
			continue
		}
		if c == '(' || c == ')' {
			out = append(out, string(c))
			i++
			continue
		}
		if c == '"' || c == '\'' {
			q := c
			i++
			start := i
			for i < len(s) && s[i] != q {
				i++
			}
			out = append(out, s[start:i])
			if i < len(s) {
				i++
			}
			continue
		}
		if i+1 < len(s) {
			two := s[i : i+2]
			if two == "==" || two == "!=" || two == "&&" || two == "||" || two == ">=" || two == "<=" {
				out = append(out, two)
				i += 2
				continue
			}
		}
		if c == '!' || c == '>' || c == '<' || c == '=' {
			out = append(out, string(c))
			i++
			continue
		}
		start := i
		for i < len(s) && !strings.ContainsRune(" \t\n()\"'!=<>&|", rune(s[i])) {
			i++
		}
		out = append(out, s[start:i])
	}
	return out
}

type filterParser struct {
	tokens []string
	pos    int
}

func (f *filterParser) peek() string {
	if f.pos >= len(f.tokens) {
		return ""
	}
	return f.tokens[f.pos]
}

func (f *filterParser) next() string {
	t := f.peek()
	f.pos++
	return t
}

func (f *filterParser) parseOr(p Packet) (bool, error) {
	left, err := f.parseAnd(p)
	if err != nil {
		return false, err
	}
	for {
		tok := strings.ToLower(f.peek())
		if tok == "or" || tok == "||" {
			f.next()
			right, err := f.parseAnd(p)
			if err != nil {
				return false, err
			}
			left = left || right
		} else {
			return left, nil
		}
	}
}

func (f *filterParser) parseAnd(p Packet) (bool, error) {
	left, err := f.parseUnary(p)
	if err != nil {
		return false, err
	}
	for {
		tok := strings.ToLower(f.peek())
		if tok == "and" || tok == "&&" {
			f.next()
			right, err := f.parseUnary(p)
			if err != nil {
				return false, err
			}
			left = left && right
		} else {
			return left, nil
		}
	}
}

func (f *filterParser) parseUnary(p Packet) (bool, error) {
	tok := strings.ToLower(f.peek())
	if tok == "not" || tok == "!" {
		f.next()
		v, err := f.parseUnary(p)
		return !v, err
	}
	if tok == "(" {
		f.next()
		v, err := f.parseOr(p)
		if err != nil {
			return false, err
		}
		if f.next() != ")" {
			return false, fmt.Errorf("missing closing parenthesis")
		}
		return v, nil
	}
	return f.parseAtom(p)
}

func (f *filterParser) parseAtom(p Packet) (bool, error) {
	field := f.next()
	if field == "" {
		return false, fmt.Errorf("expected filter term")
	}
	op := strings.ToLower(f.peek())
	if op == "==" || op == "=" || op == "!=" || op == ">" || op == "<" || op == ">=" || op == "<=" || op == "contains" {
		f.next()
		val := f.next()
		if val == "" {
			return false, fmt.Errorf("expected value after %q", op)
		}
		return evalCompare(p, strings.ToLower(field), op, val), nil
	}
	low := strings.ToLower(field)
	if low == "syn" || low == "ack" || low == "fin" || low == "rst" || low == "psh" {
		return strings.Contains(strings.ToLower(p.Flags), low), nil
	}
	if strings.ToLower(p.Protocol) == low {
		return true, nil
	}
	// Match Wireshark layer semantics so "tcp" includes HTTP/TLS and "udp" includes DNS.
	if low == "tcp" {
		for _, ly := range p.Layers {
			if ly.Name == "Transmission Control Protocol" {
				return true, nil
			}
		}
		return false, nil
	}
	if low == "udp" {
		for _, ly := range p.Layers {
			if ly.Name == "User Datagram Protocol" {
				return true, nil
			}
		}
		return false, nil
	}
	// Fallback substring match against info/ips so beginners can type plain keywords like "login" or "192.0.2.10".
	hay := strings.ToLower(p.Protocol + " " + p.SrcIP + " " + p.DstIP + " " + p.Info + " " + p.Flags)
	return strings.Contains(hay, low), nil
}

func evalCompare(p Packet, field, op, val string) bool {
	lv := strings.ToLower(val)
	matchStr := func(actual string) bool {
		la := strings.ToLower(actual)
		switch op {
		case "==", "=":
			return la == lv
		case "!=":
			return la != lv
		case "contains":
			return strings.Contains(la, lv)
		default:
			return false
		}
	}
	matchNum := func(actual int) bool {
		target, err := strconv.Atoi(val)
		if err != nil {
			return false
		}
		switch op {
		case "==", "=":
			return actual == target
		case "!=":
			return actual != target
		case ">":
			return actual > target
		case "<":
			return actual < target
		case ">=":
			return actual >= target
		case "<=":
			return actual <= target
		default:
			return false
		}
	}
	switch field {
	case "ip.addr":
		if op == "!=" {
			return !strings.EqualFold(p.SrcIP, val) && !strings.EqualFold(p.DstIP, val)
		}
		return strings.EqualFold(p.SrcIP, val) || strings.EqualFold(p.DstIP, val)
	case "ip.src":
		return matchStr(p.SrcIP)
	case "ip.dst":
		return matchStr(p.DstIP)
	case "eth.src":
		return matchStr(p.SrcMAC)
	case "eth.dst":
		return matchStr(p.DstMAC)
	case "proto", "protocol":
		return matchStr(p.Protocol)
	case "info":
		return matchStr(p.Info)
	case "tcp.flags", "flags":
		return matchStr(p.Flags)
	case "tcp.port", "udp.port", "port":
		if op == "!=" {
			return !matchNum(int(p.SrcPort)) && !matchNum(int(p.DstPort))
		}
		return matchNum(int(p.SrcPort)) || matchNum(int(p.DstPort))
	case "tcp.srcport", "udp.srcport", "srcport":
		return matchNum(int(p.SrcPort))
	case "tcp.dstport", "udp.dstport", "dstport":
		return matchNum(int(p.DstPort))
	case "length", "len", "frame.len":
		return matchNum(p.Length)
	default:
		return false
	}
}
