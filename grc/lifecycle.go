package grc

import (
	"errors"
	"fmt"
	"strings"
)

var ValidControlStatusSet = map[string]bool{
	ControlNotAssessed: true, ControlEffective: true, ControlPartial: true,
	ControlIneffective: true, ControlNotApplicable: true, ControlEvidenceExpired: true,
}

var ValidStrategySet = map[string]bool{
	StrategyMitigate: true, StrategyAccept: true, StrategyTransfer: true, StrategyAvoid: true,
}

const (
	ActionRiskAcceptance    = "risk_acceptance"
	ActionPolicyPublication = "policy_publication"
	ActionPolicyException   = "policy_exception"
	ActionVendorOnboarding  = "vendor_onboarding"
)

var ValidApprovalActions = map[string]bool{
	ActionRiskAcceptance: true, ActionPolicyPublication: true,
	ActionPolicyException: true, ActionVendorOnboarding: true,
}

const (
	ResourceRisk            = "risk"
	ResourcePolicy          = "policy"
	ResourcePolicyException = "policy_exception"
	ResourceVendor          = "vendor"
)

var ValidResourceTypes = map[string]bool{
	ResourceRisk: true, ResourcePolicy: true, ResourcePolicyException: true, ResourceVendor: true,
}

func NormalizeControlStatus(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return ControlNotAssessed, nil
	}
	if !ValidControlStatusSet[v] {
		return "", fmt.Errorf("status must be one of not_assessed, effective, partially_effective, ineffective, not_applicable, evidence_expired")
	}
	return v, nil
}

func NormalizeStrategy(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return StrategyMitigate, nil
	}
	if !ValidStrategySet[v] {
		return "", errors.New("strategy must be mitigate, accept, transfer, or avoid")
	}
	return v, nil
}

var policyTransitions = map[string][]string{
	PolicyDraft:          {PolicyReview},
	PolicyReview:         {PolicyDraft, PolicyApproval},
	PolicyApproval:       {PolicyReview, PolicyPublished},
	PolicyPublished:      {PolicyPeriodicReview, PolicyArchived},
	PolicyPeriodicReview: {PolicyPublished, PolicyReview, PolicyArchived},
	PolicyArchived:       {},
}

func ValidPolicyStates() []string {
	return []string{PolicyDraft, PolicyReview, PolicyApproval, PolicyPublished, PolicyPeriodicReview, PolicyArchived}
}

func ValidPolicyState(state string) bool {
	_, ok := policyTransitions[state]
	return ok
}

// CanTransitionPolicy validates the explicit policy lifecycle state machine:
// draft -> review -> approval -> published -> periodic_review -> archived.
func CanTransitionPolicy(from, to string) error {
	from = strings.ToLower(strings.TrimSpace(from))
	to = strings.ToLower(strings.TrimSpace(to))
	if !ValidPolicyState(from) {
		return fmt.Errorf("invalid current policy lifecycle_state %q", from)
	}
	if !ValidPolicyState(to) {
		return fmt.Errorf("lifecycle target must be one of %s", strings.Join(ValidPolicyStates(), ", "))
	}
	for _, next := range policyTransitions[from] {
		if next == to {
			return nil
		}
	}
	return fmt.Errorf("illegal policy lifecycle transition %q -> %q", from, to)
}

// PolicyTransitionRequiresApproval reports whether moving into a state requires
// an approved human publication record.
func PolicyTransitionRequiresApproval(to string) bool {
	return strings.EqualFold(strings.TrimSpace(to), PolicyPublished)
}

var treatmentTransitions = map[string][]string{
	TreatmentPlanned:             {TreatmentInProgress, TreatmentBlocked, TreatmentCancelled},
	TreatmentInProgress:          {TreatmentVerificationPending, TreatmentBlocked, TreatmentCancelled},
	TreatmentBlocked:             {TreatmentInProgress, TreatmentCancelled},
	TreatmentVerificationPending: {TreatmentInProgress, TreatmentVerified, TreatmentCancelled},
	TreatmentVerified:            {TreatmentClosed, TreatmentInProgress},
	TreatmentClosed:              {},
	TreatmentCancelled:           {},
}

func ValidTreatmentStatuses() []string {
	return []string{TreatmentPlanned, TreatmentInProgress, TreatmentBlocked, TreatmentVerificationPending, TreatmentVerified, TreatmentClosed, TreatmentCancelled}
}

func CanTransitionTreatment(from, to string) error {
	from = strings.ToLower(strings.TrimSpace(from))
	to = strings.ToLower(strings.TrimSpace(to))
	if from == "" {
		from = TreatmentPlanned
	}
	nexts, ok := treatmentTransitions[from]
	if !ok {
		return fmt.Errorf("invalid treatment status %q", from)
	}
	for _, n := range nexts {
		if n == to {
			return nil
		}
	}
	return fmt.Errorf("illegal treatment status transition %q -> %q", from, to)
}

// CanCloseTreatment enforces evidence-backed human verification before closure.
// No AI claim of success can satisfy this gate.
func CanCloseTreatment(t Treatment) error {
	if strings.TrimSpace(t.VerifiedBy) == "" || t.VerifiedAt == nil {
		return errors.New("treatment cannot close without human verification")
	}
	if len(t.VerificationEvidenceIDs) == 0 {
		return errors.New("treatment cannot close without at least one verified evidence reference")
	}
	return nil
}

func ValidateApprovalDecision(decision string) (string, error) {
	d := strings.ToLower(strings.TrimSpace(decision))
	switch d {
	case "approve", "approved":
		return ApprovalApproved, nil
	case "reject", "rejected":
		return ApprovalRejected, nil
	default:
		return "", errors.New("decision must be approve or reject")
	}
}
