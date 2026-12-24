package siem

import (
	"strings"
	"testing"

	"github.com/samurai-io/ares/netcap"
)

func TestParseFormatsAndRedaction(t *testing.T) {
	syslog := `<34>Dec 24 10:00:01 web1 sshd[123]: Failed password for invalid user admin from 203.0.113.5 port 44123 ssh2 password=SuperSecret123`
	evs, err := ParseIngest("syslog", "syslog", []byte(syslog))
	if err != nil || len(evs) != 1 {
		t.Fatalf("syslog parse failed: %v len=%d", err, len(evs))
	}
	if evs[0].Outcome != "failure" || evs[0].SrcIP != "203.0.113.5" || evs[0].Username != "admin" {
		t.Fatalf("unexpected syslog fields: %+v", evs[0])
	}
	if strings.Contains(evs[0].Message, "SuperSecret123") || strings.Contains(evs[0].Raw, "SuperSecret123") {
		t.Fatalf("secret leaked in syslog event: %+v", evs[0])
	}

	eve := `{"timestamp":"2026-12-24T10:00:00Z","event_type":"alert","src_ip":"198.51.100.2","dest_ip":"192.0.2.1","alert":{"signature":"ET SCAN Test","category":"Attempted Recon","severity":1}}`
	eveRes, err := ParseIngest("eve", "eve", []byte(eve))
	if err != nil || len(eveRes) != 1 || eveRes[0].Category != "alert" || eveRes[0].Severity != "high" {
		t.Fatalf("eve parse failed: %v %+v", err, eveRes)
	}

	cef := `CEF:0|Acme|FW|1.0|DENY|Blocked request|8|src=198.51.100.9 dst=192.0.2.10 dpt=443 proto=tcp`
	cefRes, err := ParseIngest("cef", "cef", []byte(cef))
	if err != nil || len(cefRes) != 1 || cefRes[0].DstPort != 443 || cefRes[0].Severity != "high" {
		t.Fatalf("cef parse failed: %v %+v", err, cefRes)
	}
}

func TestPortScanCorrelationFromSamplePCAP(t *testing.T) {
	pkts, err := netcap.ParseCapture("sample", netcap.GenerateSamplePCAP())
	if err != nil {
		t.Fatal(err)
	}
	evs := EventsFromPackets("sample", pkts)
	rules := DefaultRules()
	var portScanRule DetectionRule
	for _, r := range rules {
		if r.ID == "rule-port-scan-syn" {
			portScanRule = r
		}
	}
	fired := false
	var history []Event
	for _, ev := range evs {
		ok, ids, err := EvaluateCorrelation(portScanRule, ev, history)
		if err != nil {
			t.Fatal(err)
		}
		if ok && len(ids) >= 8 {
			fired = true
			break
		}
		history = append(history, ev)
	}
	if !fired {
		t.Fatalf("expected port scan rule to fire on sample PCAP SYN burst")
	}
}

func TestSyntheticRuleCheck(t *testing.T) {
	var sqli DetectionRule
	for _, r := range DefaultRules() {
		if r.ID == "rule-web-sqli-xss" {
			sqli = r
		}
	}
	res := TestRule(sqli, []string{
		`{"message":"GET /home HTTP/1.1 200 OK"}`,
		`{"message":"GET /search?q=1 UNION SELECT password FROM users"}`,
	})
	if res.Error != "" || !res.Matched || res.MatchedCount != 1 || res.MatchedIndexes[0] != 1 {
		t.Fatalf("unexpected synthetic test result: %+v", res)
	}
}
