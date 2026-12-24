package netcap

import (
	"bytes"
	"context"
	"encoding/binary"
	"strings"
	"testing"
)

func TestSamplePCAPDissectAndRedaction(t *testing.T) {
	raw := GenerateSamplePCAP()
	pkts, err := ParseCapture("cap-1", raw)
	if err != nil {
		t.Fatalf("ParseCapture failed: %v", err)
	}
	if len(pkts) != 24 {
		t.Fatalf("expected 24 sample packets, got %d", len(pkts))
	}
	sawARP, sawDNS, sawHTTP, sawTLS, sawICMP := false, false, false, false, false
	for _, p := range pkts {
		switch p.Protocol {
		case "ARP":
			sawARP = true
		case "DNS":
			sawDNS = true
			if !strings.Contains(p.Info, "app.lab.local") {
				t.Errorf("expected DNS name in info, got %q", p.Info)
			}
		case "HTTP":
			sawHTTP = true
			if strings.Contains(p.PayloadPreview, "lab-demo-secret-token") {
				t.Errorf("HTTP Authorization token leaked in PayloadPreview")
			}
			if strings.Contains(p.PayloadPreview, "demo-cookie-value") {
				t.Errorf("HTTP Cookie value leaked in PayloadPreview")
			}
		case "TLS":
			sawTLS = true
			if !strings.Contains(p.Info, "api.lab.local") {
				t.Errorf("expected TLS SNI in info, got %q", p.Info)
			}
		case "ICMP":
			sawICMP = true
		}
	}
	if !(sawARP && sawDNS && sawHTTP && sawTLS && sawICMP) {
		t.Fatalf("missing protocols: arp=%v dns=%v http=%v tls=%v icmp=%v", sawARP, sawDNS, sawHTTP, sawTLS, sawICMP)
	}
	stats := ComputeStats(pkts)
	if stats.TotalPackets != len(pkts) || stats.TotalBytes == 0 || len(stats.TopTalkers) == 0 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	stream := BuildStream(pkts, pkts[4].StreamKey)
	if !strings.Contains(stream.Text, "GET /api/health") || strings.Contains(stream.Text, "lab-demo-secret-token") {
		t.Fatalf("unexpected stream content: %q", stream.Text)
	}
}

func TestDisplayFilter(t *testing.T) {
	pkts, err := ParseCapture("cap-1", GenerateSamplePCAP())
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		expr string
		want int
	}{
		{"dns", 2},
		{"http", 2},
		{"tls", 1},
		{"arp", 2},
		{"icmp", 2},
		{"ip.src == 198.51.100.77 and syn", 12},
		{"port == 443 or port == 53", 5},
		{"info contains \"health\"", 1},
		{"not tcp and not udp", 4},
		{"tcp", 18},
		{"udp", 2},
	}
	for _, tc := range tests {
		got := 0
		for _, p := range pkts {
			ok, err := MatchesFilter(p, tc.expr)
			if err != nil {
				t.Fatalf("filter %q error: %v", tc.expr, err)
			}
			if ok {
				got++
			}
		}
		if got != tc.want {
			t.Errorf("filter %q matched %d packets, want %d", tc.expr, got, tc.want)
		}
	}
	if err := ValidateFilter("(tcp and"); err == nil {
		t.Fatalf("expected invalid filter error")
	}
}

func TestParsePCAPNG(t *testing.T) {
	// Minimal PCAPNG containing SHB + IDB(Ethernet) + 1 EPB wrapping an ARP frame.
	sample, _ := ParseCapture("tmp", GenerateSamplePCAP())
	_ = sample
	rawPcap := GenerateSamplePCAP()
	// Extract first frame payload length from classic PCAP (24-byte hdr + 16-byte rec hdr).
	incl := int(binary.LittleEndian.Uint32(rawPcap[32:36]))
	frame := rawPcap[40 : 40+incl]
	var ng bytes.Buffer
	writeBlock := func(btype uint32, body []byte) {
		for len(body)%4 != 0 {
			body = append(body, 0)
		}
		tlen := uint32(12 + len(body))
		_ = binary.Write(&ng, binary.LittleEndian, btype)
		_ = binary.Write(&ng, binary.LittleEndian, tlen)
		ng.Write(body)
		_ = binary.Write(&ng, binary.LittleEndian, tlen)
	}
	var shb bytes.Buffer
	_ = binary.Write(&shb, binary.LittleEndian, uint32(0x1a2b3c4d))
	_ = binary.Write(&shb, binary.LittleEndian, uint16(1))
	_ = binary.Write(&shb, binary.LittleEndian, uint16(0))
	_ = binary.Write(&shb, binary.LittleEndian, int64(-1))
	writeBlock(0x0a0d0d0a, shb.Bytes())
	var idb bytes.Buffer
	_ = binary.Write(&idb, binary.LittleEndian, uint16(1))
	_ = binary.Write(&idb, binary.LittleEndian, uint16(0))
	_ = binary.Write(&idb, binary.LittleEndian, uint32(65535))
	writeBlock(0x00000001, idb.Bytes())
	var epb bytes.Buffer
	_ = binary.Write(&epb, binary.LittleEndian, uint32(0))
	_ = binary.Write(&epb, binary.LittleEndian, uint32(0))
	_ = binary.Write(&epb, binary.LittleEndian, uint32(1000))
	_ = binary.Write(&epb, binary.LittleEndian, uint32(len(frame)))
	_ = binary.Write(&epb, binary.LittleEndian, uint32(len(frame)))
	epb.Write(frame)
	writeBlock(0x00000006, epb.Bytes())

	pkts, err := ParseCapture("ng-1", ng.Bytes())
	if err != nil {
		t.Fatalf("PCAPNG parse failed: %v", err)
	}
	if len(pkts) != 1 || pkts[0].Protocol != "ARP" {
		t.Fatalf("unexpected PCAPNG packets: %+v", pkts)
	}
}

func TestLiveCaptureDisabledByDefault(t *testing.T) {
	mgr := NewManager(LoadLiveConfigFromEnv(func(string) string { return "" }), nil, nil)
	if mgr.LiveStatus().Enabled {
		t.Fatalf("expected live capture disabled by default")
	}
	if _, err := mgr.StartLive(context.Background(), "lo", "", "admin", 5, 10); err == nil {
		t.Fatalf("expected StartLive error when disabled")
	}
}
