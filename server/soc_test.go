package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSOCSIEMAndPacketsEndToEnd(t *testing.T) {
	_, h, token := newTestServer(t)
	do := func(method, path string, body any) *httptest.ResponseRecorder {
		var r *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			r = bytes.NewReader(b)
		} else {
			r = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, r)
		req.Header.Set("Authorization", "Bearer "+token)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}

	// 1. Default detection rules are seeded automatically.
	rulesRec := do("GET", "/api/siem/rules", nil)
	if rulesRec.Code != http.StatusOK {
		t.Fatalf("rules status %d: %s", rulesRec.Code, rulesRec.Body.String())
	}
	var rules []map[string]any
	_ = json.Unmarshal(rulesRec.Body.Bytes(), &rules)
	if len(rules) < 8 {
		t.Fatalf("expected >=8 seeded detection rules, got %d", len(rules))
	}

	// 2. Live capture status is disabled by default and StartLive refuses unauthorized/disabled calls.
	stRec := do("GET", "/api/packets/status", nil)
	if !strings.Contains(stRec.Body.String(), `"enabled":false`) {
		t.Fatalf("expected live capture disabled by default: %s", stRec.Body.String())
	}
	liveDeny := do("POST", "/api/packets/captures/live", map[string]any{"interface": "lo", "confirm_authorized": true})
	if liveDeny.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for disabled live capture, got %d", liveDeny.Code)
	}

	// 3. Create sample PCAP -> dissects 24 packets & emits SOC port-scan alert automatically!
	capRec := do("POST", "/api/packets/captures/sample", nil)
	if capRec.Code != http.StatusCreated {
		t.Fatalf("sample capture failed %d: %s", capRec.Code, capRec.Body.String())
	}
	var capResp struct {
		Capture struct {
			ID          string `json:"id"`
			PacketCount int    `json:"packet_count"`
		} `json:"capture"`
		AlertsEmitted int `json:"alerts_emitted"`
	}
	_ = json.Unmarshal(capRec.Body.Bytes(), &capResp)
	if capResp.Capture.PacketCount != 24 || capResp.AlertsEmitted < 1 {
		t.Fatalf("unexpected sample capture result: %+v", capResp)
	}

	// 4. Wireshark display filter works on capture.
	filtered := do("GET", "/api/packets/captures/"+capResp.Capture.ID+"?filter=http", nil)
	if filtered.Code != http.StatusOK || !strings.Contains(filtered.Body.String(), `"total_matched":2`) {
		t.Fatalf("expected 2 HTTP packets, got %d: %s", filtered.Code, filtered.Body.String())
	}
	if strings.Contains(filtered.Body.String(), "lab-demo-secret-token") {
		t.Fatalf("secret leaked in packet API response")
	}

	// 5. Ingest 5 failed SSH syslog lines -> triggers brute-force alert -> propose containment -> queued as pending approval!
	syslog := strings.Join([]string{
		`<34>Dec 24 10:00:01 web1 sshd[1]: Failed password for admin from 203.0.113.55 port 50001 ssh2`,
		`<34>Dec 24 10:00:02 web1 sshd[2]: Failed password for admin from 203.0.113.55 port 50002 ssh2`,
		`<34>Dec 24 10:00:03 web1 sshd[3]: Failed password for admin from 203.0.113.55 port 50003 ssh2`,
		`<34>Dec 24 10:00:04 web1 sshd[4]: Failed password for admin from 203.0.113.55 port 50004 ssh2`,
		`<34>Dec 24 10:00:05 web1 sshd[5]: Failed password for admin from 203.0.113.55 port 50005 ssh2 password=TopSecret`,
	}, "\n")
	ingRec := do("POST", "/api/siem/ingest", map[string]any{"format": "syslog", "source": "sshd", "payload": syslog})
	if ingRec.Code != http.StatusCreated || !strings.Contains(ingRec.Body.String(), `"alerts_emitted":1`) {
		t.Fatalf("expected brute-force alert, got %d: %s", ingRec.Code, ingRec.Body.String())
	}
	if strings.Contains(ingRec.Body.String(), "TopSecret") {
		t.Fatalf("secret leaked in ingest response")
	}

	// 6. Escalate alert to incident & propose containment (must create pending approval, never auto-execute).
	alertsRec := do("GET", "/api/soc/alerts", nil)
	var alerts []struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(alertsRec.Body.Bytes(), &alerts)
	if len(alerts) < 2 {
		t.Fatalf("expected >=2 alerts, got %d", len(alerts))
	}
	escRec := do("POST", "/api/soc/alerts/"+alerts[0].ID+"/escalate", nil)
	if escRec.Code != http.StatusCreated {
		t.Fatalf("escalate failed %d: %s", escRec.Code, escRec.Body.String())
	}
	propRec := do("POST", "/api/soc/alerts/"+alerts[0].ID+"/propose-containment", map[string]any{})
	if propRec.Code != http.StatusCreated || !strings.Contains(propRec.Body.String(), `"status":"pending"`) {
		t.Fatalf("expected pending approval for containment, got %d: %s", propRec.Code, propRec.Body.String())
	}
}
