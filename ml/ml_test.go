package ml

import (
	"testing"

	"github.com/samurai-io/ares/netcap"
	"github.com/samurai-io/ares/siem"
)

func TestDeepLearningSuiteTrainAndScore(t *testing.T) {
	suite := NewSuite("")
	info := suite.Status()
	if len(info) != 3 {
		t.Fatalf("expected 3 models, got %d", len(info))
	}
	for _, m := range info {
		if m.Parameters <= 0 || len(m.LossCurve) < 5 {
			t.Fatalf("model %s did not train properly: %+v", m.ID, m)
		}
		if m.Kind == "mlp_classifier" && m.ValAccuracy < 0.85 {
			t.Errorf("model %s low val accuracy %.2f", m.ID, m.ValAccuracy)
		}
	}

	// Score sample PCAP: the synthetic SYN scan from 198.51.100.77 should be flagged as port_scan or anomaly.
	pkts, err := netcap.ParseCapture("sample", netcap.GenerateSamplePCAP())
	if err != nil {
		t.Fatal(err)
	}
	preds := suite.ScoreFlows(pkts)
	if len(preds) == 0 {
		t.Fatalf("expected flow predictions")
	}
	sawScan := false
	for _, p := range preds {
		if p.SrcIP == "198.51.100.77" && (p.Predicted == "port_scan" || p.IsAnomaly) {
			sawScan = true
		}
	}
	if !sawScan {
		t.Fatalf("expected scanner flow 198.51.100.77 to be flagged: %+v", preds)
	}

	// Score SIEM logs: SQLi + SSH brute-force should be flagged as threats; health check benign.
	evs := []siem.Event{
		{ID: "1", Category: "web", Severity: "info", Outcome: "success", Message: "GET /api/health HTTP/1.1 200 OK"},
		{ID: "2", Category: "web", Severity: "high", Outcome: "blocked", Message: "GET /search?q=1 UNION SELECT password FROM users"},
		{ID: "3", Category: "auth", Severity: "medium", Outcome: "failure", Message: "Failed password for invalid user admin from 203.0.113.5"},
	}
	lpreds := suite.ScoreEvents(evs)
	if lpreds[0].IsThreat {
		t.Errorf("benign health check misclassified: %+v", lpreds[0])
	}
	if !lpreds[1].IsThreat || lpreds[1].Predicted != "injection" {
		t.Errorf("SQLi misclassified: %+v", lpreds[1])
	}
	if !lpreds[2].IsThreat || lpreds[2].Predicted != "brute_force" {
		t.Errorf("brute force misclassified: %+v", lpreds[2])
	}

	// Save & Load roundtrip + Rollback works in temp dir.
	dir := t.TempDir()
	suite.dataDir = dir
	if err := suite.Save(); err != nil {
		t.Fatal(err)
	}
	info = suite.Status()
	if info[1].MacroF1 < 0.85 || len(info[1].PerClass) != len(FlowClasses) || len(info[1].Confusion) != len(FlowClasses) {
		t.Fatalf("missing F1/confusion metrics: %+v", info[1])
	}
	retrained := suite.RetrainWithFeedback(nil, []LabeledLog{
		{Event: siem.Event{Message: "Internal monitor probe ok", Category: "web", Outcome: "success", Severity: "info"}, Label: "benign"},
	}, 123)
	if retrained[0].Version != info[0].Version+1 {
		t.Fatalf("expected version bump after retrain, got %d vs %d", retrained[0].Version, info[0].Version)
	}
	rolled, err := suite.Rollback()
	if err != nil || rolled[0].Version != info[0].Version {
		t.Fatalf("rollback failed: %v %+v", err, rolled)
	}
	reloaded := NewSuite(dir)
	if len(reloaded.Status()) != 3 {
		t.Fatalf("failed to reload saved models")
	}
}
