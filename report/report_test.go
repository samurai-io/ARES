package report

import (
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func sampleFindings() []Finding {
	return []Finding{{
		ID: "f1", TaskID: "t1", Title: "Header exposure, with comma", Severity: "low", Status: "verified",
		TestedRoute: "GET /health", Preconditions: "reachable", Outcome: "header present",
		MeasuredImpact: "minor info", Counterevidence: "no bypass", ConfidenceRationale: "reproduced",
		TestBounds: "single host", ProofBasis: "evidence:e1", Remediation: "remove header",
		EvidenceIDs: []string{"e1"}, TrafficIDs: []string{"tr1"}, AssetIDs: []string{"a1"},
		VerificationID: "v1", VerifiedBy: "admin", RetestStatus: "verified",
		CreatedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
	}}
}

func TestBundleRendering(t *testing.T) {
	b := BuildBundle("t1", "Report", "Goal", "completed", []string{"example.org"}, sampleFindings())
	if b.ConfirmedCount != 1 || b.ZeroFindingResult {
		t.Fatalf("confirmed count wrong: %+v", b)
	}
	md := RenderMarkdown(b)
	for _, want := range []string{"GET /health", "evidence:e1", "tr1", "a1", "v1", "admin", "remove header", "Confirmed Findings:** 1"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q:\n%s", want, md)
		}
	}
	js, err := RenderJSON(b)
	if err != nil || !json.Valid(js) || !strings.Contains(string(js), `"verification_id": "v1"`) {
		t.Fatalf("json invalid: %v %s", err, js)
	}
	csvBytes, err := RenderCSV(sampleFindings())
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(strings.NewReader(string(csvBytes))).ReadAll()
	if err != nil || len(rows) != 2 || len(rows[0]) != len(rows[1]) {
		t.Fatalf("csv malformed: %v %v", err, rows)
	}
	if rows[1][2] != "Header exposure, with comma" || rows[1][14] != "e1" || rows[1][16] != "a1" || rows[1][17] != "v1" {
		t.Fatalf("csv values wrong: %v", rows[1])
	}
}

func TestZeroFindingResultIsValid(t *testing.T) {
	b := BuildBundle("t1", "Empty", "Goal", "completed", nil, nil)
	if !b.ZeroFindingResult || b.ConfirmedCount != 0 {
		t.Fatalf("zero-finding result not flagged: %+v", b)
	}
	md := RenderMarkdown(b)
	if !strings.Contains(md, "Zero confirmed findings is a valid result") {
		t.Fatalf("zero-finding markdown missing statement: %s", md)
	}
	// Incomplete tasks render summary instead of pretending completion.
	inc := BuildBundle("t1", "Incomplete", "Goal", "incomplete", nil, nil)
	inc.Summary = "budget exhausted"
	if inc.ZeroFindingResult || !strings.Contains(RenderMarkdown(inc), "budget exhausted") {
		t.Fatalf("incomplete handling wrong: %+v", inc)
	}
}
