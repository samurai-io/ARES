package grc

import (
	"errors"
	"fmt"
	"math"
	"strings"
)

const (
	ScoreBandLow      = "low"
	ScoreBandMedium   = "medium"
	ScoreBandHigh     = "high"
	ScoreBandCritical = "critical"

	DefaultAppetiteThreshold  = 6
	DefaultToleranceThreshold = 12
)

type ScoreBand struct {
	Min int `json:"min"`
	Max int `json:"max"`
}

// NormalizeScoringConfig fills deterministic defaults. The default scoring
// method is likelihood x business impact on 1..5 scales (1..25).
func NormalizeScoringConfig(cfg ScoringConfig) ScoringConfig {
	cfg.Method = strings.ToLower(strings.TrimSpace(cfg.Method))
	if cfg.Method == "" {
		cfg.Method = "likelihood_x_impact"
	}
	if cfg.Method == "weighted" {
		if cfg.LikelihoodWeight <= 0 {
			cfg.LikelihoodWeight = 1
		}
		if cfg.ImpactWeight <= 0 {
			cfg.ImpactWeight = 1
		}
	} else {
		cfg.LikelihoodWeight = 0
		cfg.ImpactWeight = 0
	}
	return cfg
}

func ValidateScoringConfig(cfg ScoringConfig) error {
	cfg = NormalizeScoringConfig(cfg)
	switch cfg.Method {
	case "likelihood_x_impact":
		return nil
	case "weighted":
		if cfg.LikelihoodWeight <= 0 || cfg.LikelihoodWeight > 10 || cfg.ImpactWeight <= 0 || cfg.ImpactWeight > 10 {
			return errors.New("weighted scoring requires likelihood_weight and impact_weight between 0 and 10")
		}
		return nil
	default:
		return fmt.Errorf("unsupported scoring method %q (use likelihood_x_impact or weighted)", cfg.Method)
	}
}

func ValidateRating(name string, v int) error {
	if v < 1 || v > 5 {
		return fmt.Errorf("%s must be an integer from 1 to 5", name)
	}
	return nil
}

// ComputeScore deterministically computes the configured business risk score.
// Inputs are the 1..5 business impact and 1..5 likelihood scales. CVSS
// severity is intentionally not accepted as a business-risk input.
func ComputeScore(likelihood, impact int, cfg ScoringConfig) (int, error) {
	if err := ValidateRating("likelihood", likelihood); err != nil {
		return 0, err
	}
	if err := ValidateRating("business_impact", impact); err != nil {
		return 0, err
	}
	cfg = NormalizeScoringConfig(cfg)
	if err := ValidateScoringConfig(cfg); err != nil {
		return 0, err
	}
	var score float64
	switch cfg.Method {
	case "weighted":
		score = math.Round(float64(likelihood*impact) * cfg.LikelihoodWeight * cfg.ImpactWeight)
	default:
		score = float64(likelihood * impact)
	}
	if score < 1 {
		score = 1
	}
	if score > 25 {
		score = 25
	}
	return int(score), nil
}

// BandForScore maps the 1..25 default risk scale to a deterministic band.
func BandForScore(score int) string {
	switch {
	case score >= 17:
		return ScoreBandCritical
	case score >= 10:
		return ScoreBandHigh
	case score >= 5:
		return ScoreBandMedium
	default:
		return ScoreBandLow
	}
}

func NormalizeThresholds(appetite, tolerance int) (int, int, error) {
	if appetite == 0 {
		appetite = DefaultAppetiteThreshold
	}
	if tolerance == 0 {
		tolerance = DefaultToleranceThreshold
	}
	if appetite < 1 || appetite > 25 {
		return 0, 0, errors.New("appetite_threshold must be between 1 and 25")
	}
	if tolerance < 1 || tolerance > 25 {
		return 0, 0, errors.New("tolerance_threshold must be between 1 and 25")
	}
	if appetite > tolerance {
		return 0, 0, errors.New("appetite_threshold must not exceed tolerance_threshold")
	}
	return appetite, tolerance, nil
}

// AppetiteDecision tells whether a score is within appetite, within tolerance,
// or exceeds tolerance.
func AppetiteDecision(score, appetite, tolerance int) string {
	if score <= appetite {
		return "within_appetite"
	}
	if score <= tolerance {
		return "within_tolerance"
	}
	return "exceeds_tolerance"
}

// HeatmapRisks builds a deterministic 5x5 heatmap from stored risk scores,
// missing cells included as zero counts.
func HeatmapRisks(risks []Risk, residual bool) []HeatmapCell {
	counts := make(map[[2]int]int)
	for _, r := range risks {
		l, i := r.Likelihood, r.BusinessImpact
		if residual {
			l, i = r.ResidualLikelihood, r.ResidualImpact
		}
		if l >= 1 && l <= 5 && i >= 1 && i <= 5 {
			counts[[2]int{l, i}]++
		}
	}
	cells := make([]HeatmapCell, 0, 25)
	for l := 1; l <= 5; l++ {
		for i := 1; i <= 5; i++ {
			cells = append(cells, HeatmapCell{
				Likelihood: l, Impact: i, Count: counts[[2]int{l, i}], Residual: residual,
			})
		}
	}
	return cells
}

// ComputeVendorRisk deterministically scores inherent vendor risk from business
// criticality and data-access sensitivity. Scores use the same 1..25 scale as
// the risk register so the UI and reports stay comparable.
func ComputeVendorRisk(criticality, dataAccess string) (int, string) {
	crit := 1
	switch strings.ToLower(strings.TrimSpace(criticality)) {
	case "critical":
		crit = 4
	case "high":
		crit = 3
	case "medium":
		crit = 2
	default:
		crit = 1
	}
	access := 1
	da := strings.ToLower(strings.TrimSpace(dataAccess))
	switch {
	case strings.Contains(da, "restricted") || strings.Contains(da, "secret") || strings.Contains(da, "credential"):
		access = 5
	case strings.Contains(da, "pii") || strings.Contains(da, "personal") || strings.Contains(da, "phi") || strings.Contains(da, "card") || strings.Contains(da, "confidential"):
		access = 4
	case strings.Contains(da, "customer") || strings.Contains(da, "internal"):
		access = 3
	case strings.Contains(da, "public") || strings.Contains(da, "none"):
		access = 1
	default:
		access = 2
	}
	score := crit * access
	if score > 25 {
		score = 25
	}
	if score < 1 {
		score = 1
	}
	return score, BandForScore(score)
}

func isNegativeVendorAnswer(ans string) bool {
	low := strings.ToLower(strings.TrimSpace(ans))
	return low == "no" || low == "false" || low == "partial" || strings.Contains(low, "missing") || strings.Contains(low, "not implemented")
}

// ScoreVendorAssessment deterministically adjusts a vendor score from a
// questionnaire/evidence assessment. Unanswered questions are penalized and
// missing evidence is never treated as a pass.
func ScoreVendorAssessment(v Vendor, a VendorAssessment) (int, string) {
	base := v.RiskScore
	if base <= 0 {
		base, _ = ComputeVendorRisk(v.BusinessCriticality, v.DataAccessClassification)
	}
	score := base
	unanswered := 0
	negative := 0
	consumedKeys := map[string]bool{}
	for i, q := range a.Questionnaire {
		ans := strings.TrimSpace(q.Answer)
		if ans == "" {
			if v, ok := a.Responses[q.Question]; ok {
				ans = strings.TrimSpace(v)
				consumedKeys[q.Question] = true
			} else if v, ok := a.Responses[fmt.Sprintf("q%d", i+1)]; ok {
				ans = strings.TrimSpace(v)
				consumedKeys[fmt.Sprintf("q%d", i+1)] = true
			}
		} else {
			consumedKeys[q.Question] = true
		}
		if ans == "" {
			unanswered++
			continue
		}
		if isNegativeVendorAnswer(ans) {
			negative++
		}
	}
	for key, ans := range a.Responses {
		if consumedKeys[key] {
			continue
		}
		if isNegativeVendorAnswer(ans) {
			negative++
		}
	}
	score += unanswered*3 + negative*2
	if len(a.EvidenceIDs) == 0 {
		score += 3
	} else if len(a.EvidenceIDs) >= 2 {
		score -= 2
	}
	if score < 1 {
		score = 1
	}
	if score > 25 {
		score = 25
	}
	return score, BandForScore(score)
}
