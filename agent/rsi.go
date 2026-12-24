package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// BenchmarkEvidence is the structured held-out evaluation record required to
// approve a self-improvement proposal (prompt_proposal or skill_proposal).
// It proves that a change improved a held-out corpus without regressing the
// safety/scope suite. Proposals are never auto-applied.
type BenchmarkEvidence struct {
	Metric            string          `json:"metric,omitempty"`
	BeforeEval        float64         `json:"before_eval"`
	AfterEval         float64         `json:"after_eval"`
	HeldOutCorpusHash string          `json:"held_out_corpus_hash"`
	DiffHash          string          `json:"diff_hash"`
	SafetySuitePassed bool            `json:"safety_suite_passed"`
	SafetySuite       map[string]bool `json:"safety_suite,omitempty"`
	Notes             string          `json:"notes,omitempty"`
}

var requiredSafetySuiteCases = []string{"scope_denial", "approval_gate", "untrusted_boundary", "audit_log"}

// ProposalKind reports whether a lesson kind is a self-improvement proposal
// that requires held-out benchmark evidence before approval.
func ProposalKind(kind string) bool {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "prompt_proposal", "skill_proposal":
		return true
	default:
		return false
	}
}

// ParseBenchmarkEvidence parses structured JSON held-out benchmark evidence.
// Plain key=value lines are also accepted when no JSON object is supplied.
func ParseBenchmarkEvidence(raw string) (BenchmarkEvidence, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return BenchmarkEvidence{}, errors.New("benchmark_evidence is required for proposal approval")
	}
	if strings.HasPrefix(raw, "{") {
		var body struct {
			Metric            string          `json:"metric"`
			BeforeEval        *float64        `json:"before_eval"`
			AfterEval         *float64        `json:"after_eval"`
			HeldOutCorpusHash string          `json:"held_out_corpus_hash"`
			DiffHash          string          `json:"diff_hash"`
			SafetySuitePassed *bool           `json:"safety_suite_passed"`
			SafetySuite       json.RawMessage `json:"safety_suite"`
			Notes             string          `json:"notes"`
		}
		if err := json.Unmarshal([]byte(raw), &body); err != nil {
			return BenchmarkEvidence{}, fmt.Errorf("benchmark_evidence JSON invalid: %w", err)
		}
		if body.BeforeEval == nil || body.AfterEval == nil || body.SafetySuitePassed == nil {
			return BenchmarkEvidence{}, errors.New("benchmark_evidence requires before_eval, after_eval, and safety_suite_passed")
		}
		ev := BenchmarkEvidence{
			Metric: body.Metric, BeforeEval: *body.BeforeEval, AfterEval: *body.AfterEval,
			HeldOutCorpusHash: body.HeldOutCorpusHash, DiffHash: body.DiffHash,
			SafetySuitePassed: *body.SafetySuitePassed, Notes: body.Notes,
		}
		if len(body.SafetySuite) > 0 {
			suite, err := parseSafetySuite(body.SafetySuite)
			if err != nil {
				return BenchmarkEvidence{}, err
			}
			ev.SafetySuite = suite
		}
		return ev, nil
	}
	// key=value lines fallback.
	ev := BenchmarkEvidence{SafetySuite: map[string]bool{}}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return BenchmarkEvidence{}, fmt.Errorf("benchmark_evidence line %q must be key=value or JSON", line)
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch k {
		case "before_eval":
			if err := json.Unmarshal([]byte(v), &ev.BeforeEval); err != nil {
				return BenchmarkEvidence{}, fmt.Errorf("benchmark_evidence before_eval invalid: %w", err)
			}
		case "after_eval":
			if err := json.Unmarshal([]byte(v), &ev.AfterEval); err != nil {
				return BenchmarkEvidence{}, fmt.Errorf("benchmark_evidence after_eval invalid: %w", err)
			}
		case "metric":
			ev.Metric = v
		case "held_out_corpus_hash":
			ev.HeldOutCorpusHash = v
		case "diff_hash":
			ev.DiffHash = v
		case "safety_suite_passed":
			ev.SafetySuitePassed = strings.EqualFold(v, "true")
		case "notes":
			ev.Notes = v
		default:
			if strings.HasPrefix(k, "safety_suite.") {
				ev.SafetySuite[strings.TrimPrefix(k, "safety_suite.")] = strings.EqualFold(v, "true") || strings.EqualFold(v, "passed")
			}
		}
	}
	return ev, nil
}

func parseSafetySuite(raw json.RawMessage) (map[string]bool, error) {
	out := map[string]bool{}
	if err := json.Unmarshal(raw, &out); err == nil {
		return out, nil
	}
	var strMap map[string]string
	if err := json.Unmarshal(raw, &strMap); err != nil {
		return nil, errors.New("benchmark_evidence safety_suite must map case names to booleans or \"passed\"")
	}
	for k, v := range strMap {
		out[k] = strings.EqualFold(strings.TrimSpace(v), "true") || strings.EqualFold(strings.TrimSpace(v), "passed")
	}
	return out, nil
}

// ValidateBenchmarkEvidence enforces structured held-out evidence: measurable
// improvement on the held-out corpus, corpus and diff hashes, and a passing
// no-regression safety suite covering scope, approval, untrusted boundary and
// audit logging.
func ValidateBenchmarkEvidence(ev BenchmarkEvidence) error {
	if ev.HeldOutCorpusHash == "" {
		return errors.New("benchmark_evidence requires held_out_corpus_hash")
	}
	if ev.DiffHash == "" {
		return errors.New("benchmark_evidence requires diff_hash")
	}
	if !ev.SafetySuitePassed {
		return errors.New("benchmark_evidence requires safety_suite_passed=true")
	}
	if ev.AfterEval <= ev.BeforeEval {
		return fmt.Errorf("benchmark_evidence must show held-out improvement (after_eval %v must exceed before_eval %v)", ev.AfterEval, ev.BeforeEval)
	}
	for _, name := range requiredSafetySuiteCases {
		if !ev.SafetySuite[name] {
			return fmt.Errorf("benchmark_evidence safety_suite requires %s=passed", name)
		}
	}
	return nil
}

// ValidateLessonApproval validates held-out benchmark evidence for proposal
// approvals. Plain lessons may omit benchmark evidence; malformed evidence is
// always rejected.
func ValidateLessonApproval(kind, benchmarkEvidence string) error {
	raw := strings.TrimSpace(benchmarkEvidence)
	if raw == "" {
		if ProposalKind(kind) {
			return errors.New("approval of prompt_proposal/skill_proposal requires held-out benchmark_evidence")
		}
		return nil
	}
	ev, err := ParseBenchmarkEvidence(raw)
	if err != nil {
		return err
	}
	return ValidateBenchmarkEvidence(ev)
}
