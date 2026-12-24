package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

type Finding struct {
	ID                  string    `json:"id"`
	TaskID              string    `json:"task_id"`
	Title               string    `json:"title"`
	Severity            string    `json:"severity"`
	Status              string    `json:"status"`
	TestedRoute         string    `json:"tested_route"`
	Preconditions       string    `json:"preconditions"`
	Outcome             string    `json:"outcome"`
	MeasuredImpact      string    `json:"measured_impact"`
	Counterevidence     string    `json:"counterevidence"`
	ConfidenceRationale string    `json:"confidence_rationale"`
	TestBounds          string    `json:"test_bounds"`
	ProofBasis          string    `json:"proof_basis"`
	Remediation         string    `json:"remediation"`
	EvidenceIDs         []string  `json:"evidence_ids"`
	TrafficIDs          []string  `json:"traffic_ids"`
	AssetIDs            []string  `json:"asset_ids,omitempty"`
	VerificationID      string    `json:"verification_id,omitempty"`
	VerificationTier    string    `json:"verification_tier,omitempty"`
	VerifiedBy          string    `json:"verified_by,omitempty"`
	RetestStatus        string    `json:"retest_status,omitempty"`
	CreatedAt           time.Time `json:"created_at"`
	UpdatedAt           time.Time `json:"updated_at"`
}

// Graded finding verification tiers, ordered from weakest to strongest proof.
// A finding's status (candidate, verified, refuted, needs_review) is separate
// from its verification tier, which records how strongly the outcome was
// evidenced. Refuted findings still carry a tier describing evaluation depth.
const (
	TierUnverified            = "unverified"
	TierEvidenceLinked        = "evidence_linked"
	TierReproduced            = "reproduced"
	TierIndependentlyVerified = "independently_verified"
	TierOperatorConfirmed     = "operator_confirmed"
)

var verificationTierRank = map[string]int{
	TierUnverified:            0,
	TierEvidenceLinked:        1,
	TierReproduced:            2,
	TierIndependentlyVerified: 3,
	TierOperatorConfirmed:     4,
}

// NormalizeVerificationTier canonicalizes a tier or returns unverified when
// empty. Unknown values are rejected by ParseVerificationTier.
func NormalizeVerificationTier(raw string) string {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return TierUnverified
	}
	return v
}

// ParseVerificationTier validates an operator-supplied tier.
func ParseVerificationTier(raw string) (string, error) {
	v := NormalizeVerificationTier(raw)
	if _, ok := verificationTierRank[v]; !ok {
		return "", fmt.Errorf("verification_tier must be one of unverified, evidence_linked, reproduced, independently_verified, operator_confirmed")
	}
	return v, nil
}

// VerificationTierRank reports the monotonic strength of a tier (0 = weakest).
func VerificationTierRank(raw string) int {
	return verificationTierRank[NormalizeVerificationTier(raw)]
}

// DefaultTierForResult assigns a baseline tier when a verifier does not supply
// one explicitly: independent verification records start at
// independently_verified, operator review at operator_confirmed, and
// evidence-only findings at evidence_linked.
func DefaultTierForResult(result, method string) string {
	m := strings.ToLower(strings.TrimSpace(method))
	switch {
	case strings.Contains(m, "independent"):
		return TierIndependentlyVerified
	case strings.Contains(m, "operator"):
		return TierOperatorConfirmed
	case strings.TrimSpace(result) != "":
		return TierEvidenceLinked
	default:
		return TierUnverified
	}
}

type Bundle struct {
	TaskID            string    `json:"task_id"`
	Title             string    `json:"title"`
	Goal              string    `json:"goal"`
	Status            string    `json:"status"`
	Summary           string    `json:"summary,omitempty"`
	Scope             []string  `json:"scope"`
	GeneratedAt       time.Time `json:"generated_at"`
	ConfirmedCount    int       `json:"confirmed_count"`
	ZeroFindingResult bool      `json:"zero_finding_result"`
	Findings          []Finding `json:"findings"`
}

func BuildBundle(taskID, title, goal, status string, scope []string, findings []Finding) Bundle {
	confirmed := 0
	for _, f := range findings {
		if f.Status == "verified" {
			confirmed++
		}
	}
	return Bundle{
		TaskID:            taskID,
		Title:             title,
		Goal:              goal,
		Status:            status,
		Scope:             scope,
		GeneratedAt:       time.Now().UTC(),
		ConfirmedCount:    confirmed,
		ZeroFindingResult: status == "completed" && confirmed == 0,
		Findings:          findings,
	}
}

func RenderJSON(b Bundle) ([]byte, error) { return json.MarshalIndent(b, "", "  ") }

func RenderMarkdown(b Bundle) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "# ARES Assessment Report: %s\n\n- **Task ID:** `%s`\n- **Status:** `%s`\n- **Generated:** %s\n- **Confirmed Findings:** %d\n",
		b.Title, b.TaskID, b.Status, b.GeneratedAt.UTC().Format(time.RFC3339), b.ConfirmedCount)
	if b.Summary != "" {
		fmt.Fprintf(&sb, "- **Summary:** %s\n", b.Summary)
	}
	fmt.Fprintf(&sb, "\n## Goal\n\n%s\n\n## Findings\n\n", b.Goal)
	if b.Status == "incomplete" || b.Status == "failed" {
		fmt.Fprintf(&sb, "Assessment did not complete cleanly: %s\n", val(b.Summary))
		return sb.String()
	}
	if len(b.Findings) == 0 {
		sb.WriteString("Zero confirmed findings were recorded. Zero confirmed findings is a valid result.\n")
		return sb.String()
	}
	for i, f := range b.Findings {
		fmt.Fprintf(&sb, "### %d. %s (`%s` / `%s`)\n- **Tested Route:** %s\n- **Preconditions:** %s\n- **Outcome:** %s\n- **Measured Impact:** %s\n- **Proof Basis:** %s\n- **Counterevidence:** %s\n- **Confidence Rationale:** %s\n- **Test Bounds:** %s\n- **Evidence IDs:** %s\n- **Traffic IDs:** %s\n- **Asset IDs:** %s\n- **Verification Record:** %s\n- **Verification Tier:** %s\n- **Verified By:** %s\n- **Remediation:** %s\n\n",
			i+1, f.Title, f.Severity, f.Status, val(f.TestedRoute), val(f.Preconditions), val(f.Outcome),
			val(f.MeasuredImpact), val(f.ProofBasis), val(f.Counterevidence), val(f.ConfidenceRationale), val(f.TestBounds),
			val(strings.Join(f.EvidenceIDs, ", ")), val(strings.Join(f.TrafficIDs, ", ")), val(strings.Join(f.AssetIDs, ", ")), val(f.VerificationID), val(NormalizeVerificationTier(f.VerificationTier)), val(f.VerifiedBy), val(f.Remediation))
	}
	return sb.String()
}

func RenderCSV(findings []Finding) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"id", "task_id", "title", "severity", "status", "tested_route", "preconditions", "outcome", "measured_impact", "proof_basis", "counterevidence", "confidence_rationale", "test_bounds", "remediation", "evidence_ids", "traffic_ids", "asset_ids", "verification_id", "verified_by", "retest_status", "created_at", "verification_tier"})
	for _, f := range findings {
		_ = w.Write([]string{f.ID, f.TaskID, f.Title, f.Severity, f.Status, f.TestedRoute, f.Preconditions, f.Outcome, f.MeasuredImpact, f.ProofBasis, f.Counterevidence, f.ConfidenceRationale, f.TestBounds, f.Remediation, strings.Join(f.EvidenceIDs, ";"), strings.Join(f.TrafficIDs, ";"), strings.Join(f.AssetIDs, ";"), f.VerificationID, f.VerifiedBy, f.RetestStatus, f.CreatedAt.UTC().Format(time.RFC3339), NormalizeVerificationTier(f.VerificationTier)})
	}
	w.Flush()
	return buf.Bytes(), w.Error()
}

func val(s string) string {
	if strings.TrimSpace(s) == "" {
		return "n/a"
	}
	return s
}
