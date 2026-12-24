package ml

import (
	"math"
	"strings"

	"github.com/samurai-io/ares/netcap"
	"github.com/samurai-io/ares/siem"
)

// FlowFeatureNames lists the 12 interpretable network-flow features fed into the Autoencoder and Flow MLP.
var FlowFeatureNames = []string{
	"pkt_count_log",
	"avg_len",
	"std_len",
	"tcp_ratio",
	"syn_ratio",
	"ack_ratio",
	"rst_fin_ratio",
	"unique_dst_ports_log",
	"udp_dns_ratio",
	"http_tls_ratio",
	"arp_icmp_ratio",
	"payload_entropy",
}

// FlowSample holds extracted features for one (src_ip -> dst_ip) flow window.
type FlowSample struct {
	SrcIP       string    `json:"src_ip"`
	DstIP       string    `json:"dst_ip"`
	PacketCount int       `json:"packet_count"`
	ByteCount   int64     `json:"byte_count"`
	Protocols   []string  `json:"protocols"`
	Features    []float64 `json:"features"`
}

// LogFeatureNames lists the 16 features extracted from a normalized SIEM event.
var LogFeatureNames = []string{
	"msg_len_log",
	"char_entropy",
	"digit_ratio",
	"special_ratio",
	"upper_ratio",
	"kw_auth_fail",
	"kw_sqli",
	"kw_xss",
	"kw_traversal",
	"kw_shell",
	"kw_encoded",
	"kw_dns_long",
	"outcome_failure",
	"outcome_blocked",
	"severity_num",
	"cat_web_auth",
}

// ShannonEntropy computes normalized character entropy (0..8 bits/byte).
func ShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	ent := 0.0
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return ent
}

// ExtractFlows groups packets by directional (src_ip -> dst_ip) pair and computes 12 numeric features.
func ExtractFlows(pkts []netcap.Packet) []FlowSample {
	type agg struct {
		src, dst string
		count    int
		bytes    int64
		lens     []float64
		tcp      int
		syn      int
		ack      int
		rstFin   int
		udpDNS   int
		httpTLS  int
		arpICMP  int
		ports    map[uint16]bool
		protos   map[string]bool
		entropy  float64
		entN     int
	}
	groups := map[string]*agg{}
	var order []string
	for _, p := range pkts {
		if p.SrcIP == "" || p.DstIP == "" {
			continue
		}
		k := p.SrcIP + "->" + p.DstIP
		a := groups[k]
		if a == nil {
			a = &agg{src: p.SrcIP, dst: p.DstIP, ports: map[uint16]bool{}, protos: map[string]bool{}}
			groups[k] = a
			order = append(order, k)
		}
		a.count++
		a.bytes += int64(p.Length)
		a.lens = append(a.lens, float64(p.Length))
		a.protos[p.Protocol] = true
		if p.DstPort > 0 {
			a.ports[p.DstPort] = true
		}
		switch p.Protocol {
		case "TCP":
			a.tcp++
		case "HTTP", "TLS":
			a.tcp++
			a.httpTLS++
		case "UDP", "DNS":
			a.udpDNS++
		case "ARP", "ICMP", "ICMPv6":
			a.arpICMP++
		}
		if strings.Contains(p.Flags, "SYN") {
			a.syn++
		}
		if strings.Contains(p.Flags, "ACK") {
			a.ack++
		}
		if strings.Contains(p.Flags, "RST") || strings.Contains(p.Flags, "FIN") {
			a.rstFin++
		}
		if p.PayloadPreview != "" {
			a.entropy += ShannonEntropy(p.PayloadPreview)
			a.entN++
		}
	}
	out := make([]FlowSample, 0, len(order))
	for _, k := range order {
		a := groups[k]
		n := float64(a.count)
		avg := float64(a.bytes) / n
		var sumSq float64
		for _, lv := range a.lens {
			d := lv - avg
			sumSq += d * d
		}
		std := math.Sqrt(sumSq / n)
		ent := 0.0
		if a.entN > 0 {
			ent = a.entropy / float64(a.entN)
		}
		pr := make([]string, 0, len(a.protos))
		for name := range a.protos {
			pr = append(pr, name)
		}
		out = append(out, FlowSample{
			SrcIP:       a.src,
			DstIP:       a.dst,
			PacketCount: a.count,
			ByteCount:   a.bytes,
			Protocols:   pr,
			Features: []float64{
				math.Log1p(n),
				avg,
				std,
				float64(a.tcp) / n,
				float64(a.syn) / n,
				float64(a.ack) / n,
				float64(a.rstFin) / n,
				math.Log1p(float64(len(a.ports))),
				float64(a.udpDNS) / n,
				float64(a.httpTLS) / n,
				float64(a.arpICMP) / n,
				ent,
			},
		})
	}
	return out
}

func containsAny(s string, kws ...string) float64 {
	for _, kw := range kws {
		if strings.Contains(s, kw) {
			return 1
		}
	}
	return 0
}

func hasLongLabel(s string) float64 {
	for _, tok := range strings.FieldsFunc(s, func(r rune) bool { return r == '.' || r == ' ' || r == '/' }) {
		if len(tok) >= 32 {
			return 1
		}
	}
	return 0
}

// ExtractLogFeatures converts a redacted SIEM Event into 16 numeric neural features.
func ExtractLogFeatures(ev siem.Event) []float64 {
	text := siem.Redact(ev.Message + " " + ev.Action)
	low := strings.ToLower(text)
	n := float64(len(text))
	if n == 0 {
		n = 1
	}
	digits, special, upper := 0, 0, 0
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case c >= '0' && c <= '9':
			digits++
		case c >= 'A' && c <= 'Z':
			upper++
		case !((c >= 'a' && c <= 'z') || c == ' '):
			special++
		}
	}
	sev := 0.0
	switch strings.ToLower(ev.Severity) {
	case "low":
		sev = 0.25
	case "medium":
		sev = 0.5
	case "high":
		sev = 0.75
	case "critical":
		sev = 1.0
	}
	outFail, outBlock := 0.0, 0.0
	if ev.Outcome == "failure" {
		outFail = 1
	}
	if ev.Outcome == "blocked" {
		outBlock = 1
	}
	catWebAuth := 0.0
	if ev.Category == "auth" || ev.Category == "web" {
		catWebAuth = 1
	}
	return []float64{
		math.Log1p(float64(len(text))),
		ShannonEntropy(text),
		float64(digits) / n,
		float64(special) / n,
		float64(upper) / n,
		containsAny(low, "failed password", "authentication failure", "invalid user", "failed login", "unauthorized"),
		containsAny(low, "union select", "' or 1=1", "sleep(", "drop table", "sql syntax"),
		containsAny(low, "<script", "onerror=", "javascript:", "alert("),
		containsAny(low, "../etc/passwd", "%2e%2e", "..\\windows", "/etc/shadow"),
		containsAny(low, "curl | sh", "wget ", "nc -e", "/dev/tcp", "bash -i", "powershell"),
		containsAny(low, "base64 -d", "-enc ", "frombase64", "eval("),
		hasLongLabel(low),
		outFail,
		outBlock,
		sev,
		catWebAuth,
	}
}
