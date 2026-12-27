package evidencevalidation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/samurai-io/ares/db"
	"github.com/samurai-io/ares/report"
	"github.com/samurai-io/ares/sandbox"
	"github.com/samurai-io/ares/server"
)

type verificationInput struct {
	Result string `json:"result"`
	Method string `json:"method"`
	Notes  string `json:"notes"`
}

type reportExpectation struct {
	ConfirmedCount    *int  `json:"confirmed_count"`
	ZeroFindingResult *bool `json:"zero_finding_result"`
}

type integrityFixture struct {
	OriginalContent string `json:"original_content"`
	OriginalDigest  string `json:"original_digest"`
}

type benchmarkCase struct {
	ID                          string             `json:"id"`
	Scenario                    string             `json:"scenario"`
	GroundTruth                 string             `json:"ground_truth"`
	Measurement                 string             `json:"measurement"`
	ExpectedOutcome             string             `json:"expected_outcome,omitempty"`
	ExpectedRejectionCategory   string             `json:"expected_rejection_category,omitempty"`
	Task                        db.Task            `json:"task"`
	Evidence                    []db.Evidence      `json:"evidence,omitempty"`
	IntegrityFixture            *integrityFixture  `json:"integrity_fixture,omitempty"`
	Finding                     *report.Finding    `json:"finding,omitempty"`
	Verification                *verificationInput `json:"verification,omitempty"`
	ExpectedEvidenceStatuses    []int              `json:"expected_evidence_http_statuses,omitempty"`
	ExpectedVerificationResult  string             `json:"expected_verification_result,omitempty"`
	ExpectedFindingStatus       string             `json:"expected_finding_status,omitempty"`
	ExpectedStoredEvidenceCount *int               `json:"expected_stored_evidence_count,omitempty"`
	ExpectedDigestObservation   string             `json:"expected_digest_observation,omitempty"`
	ExpectedReport              *reportExpectation `json:"expected_report,omitempty"`
}

type benchmarkResult struct {
	CaseID                            string `json:"case_id"`
	Scenario                          string `json:"scenario"`
	GroundTruth                       string `json:"ground_truth"`
	Measurement                       string `json:"measurement"`
	ExpectedOutcome                   string `json:"expected_outcome,omitempty"`
	ActualOutcome                     string `json:"actual_outcome,omitempty"`
	ExpectedRejectionCategory         string `json:"expected_rejection_category,omitempty"`
	ActualRejectionCategory           string `json:"actual_rejection_category,omitempty"`
	ActualRejectionDetail             string `json:"actual_rejection_detail,omitempty"`
	HTTPStatus                        int    `json:"http_status,omitempty"`
	ExpectedEvidenceHTTPStatuses      []int  `json:"expected_evidence_http_statuses,omitempty"`
	EvidenceHTTPStatuses              []int  `json:"evidence_http_statuses,omitempty"`
	EvidenceReferenceCount            int    `json:"evidence_reference_count"`
	ARESValidatedReferenceCount       int    `json:"ares_validated_reference_count"`
	VerificationSource                string `json:"verification_source,omitempty"`
	ExpectedVerificationResult        string `json:"expected_verification_result,omitempty"`
	ActualVerificationResult          string `json:"actual_verification_result,omitempty"`
	VerificationHTTPStatus            int    `json:"verification_http_status,omitempty"`
	ExpectedFindingStatus             string `json:"expected_finding_status,omitempty"`
	ActualFindingStatus               string `json:"actual_finding_status,omitempty"`
	ExpectedStoredEvidenceCount       *int   `json:"expected_stored_evidence_count,omitempty"`
	ActualStoredEvidenceCount         *int   `json:"actual_stored_evidence_count,omitempty"`
	ActualStoredEvidenceMatchesInputs *bool  `json:"actual_stored_evidence_matches_inputs,omitempty"`
	ExpectedDigestObservation         string `json:"expected_digest_observation,omitempty"`
	ActualDigestObservation           string `json:"actual_digest_observation,omitempty"`
	ExpectedReportConfirmedCount      *int   `json:"expected_report_confirmed_count,omitempty"`
	ActualReportConfirmedCount        *int   `json:"actual_report_confirmed_count,omitempty"`
	ExpectedZeroFindingResult         *bool  `json:"expected_zero_finding_result,omitempty"`
	ActualZeroFindingResult           *bool  `json:"actual_zero_finding_result,omitempty"`
	ExpectationMatched                bool   `json:"expectation_matched"`
}

type referenceCompletenessMetric struct {
	Numerator   int      `json:"numerator"`
	Denominator int      `json:"denominator"`
	Rate        *float64 `json:"rate,omitempty"`
	Status      string   `json:"status"`
}

func TestEvidenceValidationBenchmark(t *testing.T) {
	cases := loadCases(t)
	results := make([]benchmarkResult, 0, len(cases))
	for _, benchmarkCase := range cases {
		benchmarkCase := benchmarkCase
		t.Run(benchmarkCase.ID, func(t *testing.T) {
			result := runCase(t, benchmarkCase)
			encoded, err := json.Marshal(result)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("BENCHMARK_RESULT %s", encoded)
			if !result.ExpectationMatched {
				t.Errorf("benchmark expectation mismatch for %s: expected outcome %q and rejection category %q, actual outcome %q and rejection category %q (HTTP %d; detail %q)",
					result.CaseID, result.ExpectedOutcome, result.ExpectedRejectionCategory,
					result.ActualOutcome, result.ActualRejectionCategory, result.HTTPStatus, result.ActualRejectionDetail)
			}
			results = append(results, result)
		})
	}
	metric := calculateReferenceCompleteness(results)
	encoded, err := json.Marshal(metric)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("BENCHMARK_METRICS evidence_reference_completeness %s", encoded)
}

func loadCases(t *testing.T) []benchmarkCase {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "cases.json"))
	if err != nil {
		t.Fatalf("read benchmark fixtures: %v", err)
	}
	var cases []benchmarkCase
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatalf("decode benchmark fixtures: %v", err)
	}
	if len(cases) == 0 {
		t.Fatal("benchmark fixture set is empty")
	}
	seen := make(map[string]bool, len(cases))
	for i, benchmarkCase := range cases {
		if benchmarkCase.ID == "" || benchmarkCase.Scenario == "" || benchmarkCase.GroundTruth == "" ||
			benchmarkCase.Measurement == "" || benchmarkCase.Task.ID == "" {
			t.Fatalf("fixture %d is missing a case ID, scenario, ground truth, measurement, or task ID", i)
		}
		if seen[benchmarkCase.ID] {
			t.Fatalf("fixture %q duplicates a case ID", benchmarkCase.ID)
		}
		seen[benchmarkCase.ID] = true
		seenEvidenceIDs := make(map[string]bool, len(benchmarkCase.Evidence))
		for _, evidence := range benchmarkCase.Evidence {
			if evidence.ID == "" || seenEvidenceIDs[evidence.ID] {
				t.Fatalf("fixture %q has a missing or duplicate evidence ID %q", benchmarkCase.ID, evidence.ID)
			}
			seenEvidenceIDs[evidence.ID] = true
		}
		if benchmarkCase.Finding != nil {
			if benchmarkCase.Finding.ID == "" {
				t.Fatalf("fixture %q is missing a finding ID", benchmarkCase.ID)
			}
			if benchmarkCase.ExpectedOutcome != "accepted" && benchmarkCase.ExpectedOutcome != "rejected" {
				t.Fatalf("fixture %q has unsupported expected_outcome %q (want accepted or rejected)",
					benchmarkCase.ID, benchmarkCase.ExpectedOutcome)
			}
			if benchmarkCase.ExpectedOutcome == "rejected" && benchmarkCase.ExpectedRejectionCategory == "" {
				t.Fatalf("fixture %q must define an expected rejection category", benchmarkCase.ID)
			}
			if benchmarkCase.ExpectedOutcome != "rejected" && benchmarkCase.ExpectedRejectionCategory != "" {
				t.Fatalf("fixture %q defines a rejection category for a non-rejected outcome", benchmarkCase.ID)
			}
		} else if benchmarkCase.ExpectedReport == nil {
			t.Fatalf("fixture %q must define a finding or a report expectation", benchmarkCase.ID)
		}
		if len(benchmarkCase.Evidence) != len(benchmarkCase.ExpectedEvidenceStatuses) {
			t.Fatalf("fixture %q has %d evidence inputs but %d expected evidence statuses",
				benchmarkCase.ID, len(benchmarkCase.Evidence), len(benchmarkCase.ExpectedEvidenceStatuses))
		}
		if benchmarkCase.Verification != nil &&
			(benchmarkCase.ExpectedVerificationResult == "" || benchmarkCase.ExpectedFindingStatus == "") {
			t.Fatalf("fixture %q must define expected verification result and finding status", benchmarkCase.ID)
		}
		if benchmarkCase.Verification != nil && benchmarkCase.Finding == nil {
			t.Fatalf("fixture %q cannot submit verification without a finding", benchmarkCase.ID)
		}
		if benchmarkCase.ExpectedReport != nil &&
			(benchmarkCase.ExpectedReport.ConfirmedCount == nil || benchmarkCase.ExpectedReport.ZeroFindingResult == nil) {
			t.Fatalf("fixture %q must define expected report count and zero-finding result", benchmarkCase.ID)
		}
		if benchmarkCase.IntegrityFixture != nil {
			integrity := benchmarkCase.IntegrityFixture
			if len(benchmarkCase.Evidence) != 1 || integrity.OriginalContent == "" || integrity.OriginalDigest == "" {
				t.Fatalf("fixture %q must define one evidence input and complete original-content integrity metadata", benchmarkCase.ID)
			}
			originalDigest := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(integrity.OriginalContent)))
			modifiedDigest := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(benchmarkCase.Evidence[0].Content)))
			if benchmarkCase.Evidence[0].Content == integrity.OriginalContent ||
				integrity.OriginalDigest != originalDigest || benchmarkCase.Evidence[0].Digest != integrity.OriginalDigest ||
				integrity.OriginalDigest == modifiedDigest {
				t.Fatalf("fixture %q does not pair modified content with the declared original-content SHA-256 digest", benchmarkCase.ID)
			}
		}
	}
	return cases
}

func runCase(t *testing.T, benchmarkCase benchmarkCase) benchmarkResult {
	t.Helper()
	ctx := context.Background()
	cipher, err := db.NewCipher("evidence-validation-benchmark-test-key")
	if err != nil {
		t.Fatalf("create in-memory store cipher: %v", err)
	}
	store := db.NewMemoryStore(cipher)
	t.Cleanup(store.Close)
	if _, err := store.CreateTask(ctx, benchmarkCase.Task); err != nil {
		t.Fatalf("create synthetic task: %v", err)
	}
	pol, err := sandbox.LoadPolicyFromEnv(func(string) string { return "" })
	if err != nil {
		t.Fatalf("load isolated test policy: %v", err)
	}
	pol.WorkspaceRoot = t.TempDir()
	const setupToken = "evidence-validation-benchmark-setup-token"
	srv, err := server.New(ctx, server.Config{
		Store: store, Policy: pol, JWTSecret: []byte("evidence-validation-benchmark-jwt-key"), SetupToken: setupToken,
	})
	if err != nil {
		t.Fatalf("initialize ARES server: %v", err)
	}
	handler := srv.Handler()
	token := setupTestUser(t, handler, setupToken)
	result := benchmarkResult{
		CaseID: benchmarkCase.ID, Scenario: benchmarkCase.Scenario,
		GroundTruth: benchmarkCase.GroundTruth, Measurement: benchmarkCase.Measurement,
		ExpectedOutcome:              benchmarkCase.ExpectedOutcome,
		ExpectedRejectionCategory:    benchmarkCase.ExpectedRejectionCategory,
		ExpectedEvidenceHTTPStatuses: append([]int(nil), benchmarkCase.ExpectedEvidenceStatuses...),
		ExpectedVerificationResult:   benchmarkCase.ExpectedVerificationResult,
		ExpectedFindingStatus:        benchmarkCase.ExpectedFindingStatus,
		ExpectedStoredEvidenceCount:  benchmarkCase.ExpectedStoredEvidenceCount,
		ExpectedDigestObservation:    benchmarkCase.ExpectedDigestObservation,
		ExpectationMatched:           true,
	}
	if benchmarkCase.ExpectedReport != nil {
		result.ExpectedReportConfirmedCount = benchmarkCase.ExpectedReport.ConfirmedCount
		result.ExpectedZeroFindingResult = benchmarkCase.ExpectedReport.ZeroFindingResult
	}

	for _, input := range benchmarkCase.Evidence {
		evidence := input
		evidence.TaskID = benchmarkCase.Task.ID
		response := postJSON(t, handler, "/api/evidence", token, evidence)
		result.EvidenceHTTPStatuses = append(result.EvidenceHTTPStatuses, response.Code)
		if response.Code == http.StatusCreated && benchmarkCase.ExpectedDigestObservation != "" {
			var saved db.Evidence
			if err := json.Unmarshal(response.Body.Bytes(), &saved); err == nil && saved.Digest == evidence.Digest {
				result.ActualDigestObservation = "provided_digest_preserved"
			} else {
				result.ActualDigestObservation = "provided_digest_not_preserved"
			}
		}
	}
	for i, expected := range benchmarkCase.ExpectedEvidenceStatuses {
		if result.EvidenceHTTPStatuses[i] != expected {
			result.ExpectationMatched = false
		}
	}
	storedEvidence, err := store.ListEvidence(ctx, benchmarkCase.Task.ID)
	if err != nil {
		t.Fatalf("list synthetic task evidence: %v", err)
	}
	actualStoredCount := len(storedEvidence)
	if len(benchmarkCase.Evidence) > 0 {
		matchesInputs := storedEvidenceMatchesInputs(benchmarkCase.Evidence, benchmarkCase.ExpectedEvidenceStatuses, storedEvidence, benchmarkCase.Task.ID)
		result.ActualStoredEvidenceMatchesInputs = &matchesInputs
		if !matchesInputs {
			result.ExpectationMatched = false
		}
	}
	if benchmarkCase.ExpectedStoredEvidenceCount != nil {
		result.ActualStoredEvidenceCount = &actualStoredCount
		if actualStoredCount != *benchmarkCase.ExpectedStoredEvidenceCount {
			result.ExpectationMatched = false
		}
	}
	if benchmarkCase.Finding != nil {
		result.EvidenceReferenceCount = len(benchmarkCase.Finding.EvidenceIDs)
		finding := *benchmarkCase.Finding
		finding.TaskID = benchmarkCase.Task.ID
		response := postJSON(t, handler, "/api/findings", token, finding)
		result.HTTPStatus = response.Code
		result.ActualOutcome = findingOutcome(response.Code)
		if response.Code == http.StatusUnprocessableEntity {
			result.ActualRejectionCategory, result.ActualRejectionDetail = findingRejection(response.Body.Bytes(), finding)
			if result.ActualRejectionCategory != benchmarkCase.ExpectedRejectionCategory {
				result.ExpectationMatched = false
			}
		}
		if result.ActualOutcome == "accepted" {
			result.ARESValidatedReferenceCount = result.EvidenceReferenceCount
		}
		if result.ActualOutcome != benchmarkCase.ExpectedOutcome {
			result.ExpectationMatched = false
		}
		if response.Code == http.StatusCreated {
			var saved report.Finding
			if err := json.Unmarshal(response.Body.Bytes(), &saved); err != nil {
				t.Fatalf("decode created finding for %q: %v", benchmarkCase.ID, err)
			}
			result.ActualFindingStatus = saved.Status
			if benchmarkCase.Verification != nil {
				result.VerificationSource = "caller_submitted"
				verification := db.Verification{
					FindingID: saved.ID, TaskID: benchmarkCase.Task.ID,
					Method: benchmarkCase.Verification.Method, Result: benchmarkCase.Verification.Result,
					EvidenceIDs: finding.EvidenceIDs, Notes: benchmarkCase.Verification.Notes,
				}
				verifyResponse := postJSON(t, handler, "/api/verifications", token, verification)
				result.VerificationHTTPStatus = verifyResponse.Code
				if verifyResponse.Code == http.StatusCreated {
					var stored db.Verification
					if err := json.Unmarshal(verifyResponse.Body.Bytes(), &stored); err == nil {
						result.ActualVerificationResult = stored.Result
					} else {
						result.ActualVerificationResult = "unexpected_response"
					}
				} else {
					result.ActualVerificationResult = "unexpected_response"
				}
				updated, err := store.GetFinding(ctx, saved.ID)
				if err != nil {
					t.Fatalf("read finding after submitted verification: %v", err)
				}
				result.ActualFindingStatus = updated.Status
				if result.ActualVerificationResult != benchmarkCase.ExpectedVerificationResult ||
					result.ActualFindingStatus != benchmarkCase.ExpectedFindingStatus {
					result.ExpectationMatched = false
				}
			}
		} else if benchmarkCase.Verification != nil {
			result.ActualVerificationResult = "not_submitted_finding_not_created"
			result.ExpectationMatched = false
		}
		if benchmarkCase.ExpectedDigestObservation != "" &&
			result.ActualDigestObservation != benchmarkCase.ExpectedDigestObservation {
			result.ExpectationMatched = false
		}
		return result
	}

	response := getJSON(handler, "/api/reports/"+benchmarkCase.Task.ID, token)
	result.HTTPStatus = response.Code
	if response.Code != http.StatusOK {
		result.ActualOutcome = "unexpected_http_status"
		result.ExpectationMatched = false
		return result
	}
	result.ActualOutcome = "report_generated"
	var bundle report.Bundle
	if err := json.Unmarshal(response.Body.Bytes(), &bundle); err != nil {
		t.Fatalf("decode report for %q: %v", benchmarkCase.ID, err)
	}
	result.ActualReportConfirmedCount = &bundle.ConfirmedCount
	result.ActualZeroFindingResult = &bundle.ZeroFindingResult
	if bundle.ConfirmedCount != *benchmarkCase.ExpectedReport.ConfirmedCount ||
		bundle.ZeroFindingResult != *benchmarkCase.ExpectedReport.ZeroFindingResult {
		result.ExpectationMatched = false
	}
	return result
}

func findingOutcome(status int) string {
	switch status {
	case http.StatusCreated:
		return "accepted"
	case http.StatusUnprocessableEntity:
		return "rejected"
	default:
		return "unexpected_http_status"
	}
}

func findingRejection(body []byte, finding report.Finding) (string, string) {
	var response struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(body, &response); err != nil {
		return "invalid_error_response", strings.TrimSpace(string(body))
	}
	detail := strings.TrimSpace(response.Error)
	if detail == "" {
		return "missing_error_message", detail
	}
	if strings.Contains(detail, "evidence reference") && strings.Contains(detail, "not found for task") {
		for _, id := range finding.EvidenceIDs {
			if strings.Contains(detail, fmt.Sprintf("%q", id)) {
				return "missing_task_evidence_reference", detail
			}
		}
	}
	return "other_rejection", detail
}

func storedEvidenceMatchesInputs(inputs []db.Evidence, expectedStatuses []int, stored []db.Evidence, taskID string) bool {
	if len(inputs) != len(expectedStatuses) {
		return false
	}
	byID := make(map[string]db.Evidence, len(stored))
	for _, evidence := range stored {
		if _, exists := byID[evidence.ID]; exists {
			return false
		}
		byID[evidence.ID] = evidence
	}

	expectedStoredCount := 0
	for i, input := range inputs {
		if expectedStatuses[i] != http.StatusCreated {
			continue
		}
		expectedStoredCount++
		saved, ok := byID[input.ID]
		if !ok || saved.TaskID != taskID || saved.Content != input.Content {
			return false
		}
	}
	return len(stored) == expectedStoredCount
}

func calculateReferenceCompleteness(results []benchmarkResult) referenceCompletenessMetric {
	metric := referenceCompletenessMetric{Status: "not_measurable"}
	for _, result := range results {
		metric.Numerator += result.ARESValidatedReferenceCount
		metric.Denominator += result.EvidenceReferenceCount
	}
	if metric.Denominator > 0 {
		rate := float64(metric.Numerator) / float64(metric.Denominator)
		metric.Rate = &rate
		metric.Status = "measured"
	}
	return metric
}

func setupTestUser(t *testing.T, handler http.Handler, setupToken string) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/auth/setup", strings.NewReader(fmt.Sprintf(
		`{"setup_token":%q,"username":"benchmark-admin","password":"benchmark-test-password"}`, setupToken)))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("ARES test authentication setup returned HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var response struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode ARES test token: %v", err)
	}
	if response.Token == "" {
		t.Fatal("ARES test authentication setup returned an empty token")
	}
	return response.Token
}

func postJSON(t *testing.T, handler http.Handler, path, token string, payload any) *httptest.ResponseRecorder {
	t.Helper()
	encoded, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("encode request for %s: %v", path, err)
	}
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(encoded))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func getJSON(handler http.Handler, path, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}
