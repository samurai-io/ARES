package grc

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// LinkedFinding is the deterministic subset of a platform finding used for
// continuous compliance drift detection.
type LinkedFinding struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Status   string `json:"status"`
	TaskID   string `json:"task_id"`
}

type EvaluationInput struct {
	Now            time.Time
	ProjectID      string
	OrganizationID string
	Controls       []Control
	Assessments    []ControlAssessment
	Evidence       []EvidenceMapping
	Risks          []Risk
	Treatments     []Treatment
	Policies       []Policy
	Vendors        []Vendor
	Exceptions     []PolicyException
	Findings       []LinkedFinding
}

type EvaluationResult struct {
	Assessments []ControlAssessment
	Gaps        []Gap
	Summary     AssessmentSummary
}

// EffectiveLinkStatus derives a link status from expiry without trusting a
// stale stored "valid" value.
func EffectiveLinkStatus(link EvidenceMapping, now time.Time) string {
	if link.ExpiresAt != nil && !link.ExpiresAt.After(now) {
		return "expired"
	}
	if strings.EqualFold(link.Status, "expired") {
		return "expired"
	}
	if strings.EqualFold(link.Status, "unverified") {
		return "unverified"
	}
	return "valid"
}

func openAssessmentStatus(status string) bool {
	return status != ControlEffective && status != ControlNotApplicable
}

func containsRevision(note, text string) bool {
	return strings.Contains(strings.ToLower(note), strings.ToLower(text))
}

func appendNote(note, text string) string {
	if containsRevision(note, text) {
		return note
	}
	if strings.TrimSpace(note) == "" {
		return text
	}
	return strings.TrimSpace(note) + " | " + text
}

// Evaluate performs deterministic continuous compliance checks. It can only
// downgrade or mark a control unknown/expired; it never promotes a control to
// effective based on automated evidence or AI output. Missing evidence yields
// not_assessed/unknown, never pass.
func Evaluate(in EvaluationInput) EvaluationResult {
	now := in.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	linksByControl := make(map[string][]EvidenceMapping)
	for _, l := range in.Evidence {
		linksByControl[l.ControlID] = append(linksByControl[l.ControlID], l)
	}
	findingsByID := make(map[string]LinkedFinding, len(in.Findings))
	for _, f := range in.Findings {
		findingsByID[f.ID] = f
	}
	controlsByID := make(map[string]Control, len(in.Controls))
	for _, c := range in.Controls {
		controlsByID[c.ID] = c
	}

	res := EvaluationResult{}
	seenAssessments := make(map[string]bool)
	for _, orig := range in.Assessments {
		if in.ProjectID != "" && orig.ProjectID != "" && orig.ProjectID != in.ProjectID {
			continue
		}
		a := orig
		if a.EvidenceIDs == nil {
			a.EvidenceIDs = []string{}
		}
		if a.FindingIDs == nil {
			a.FindingIDs = []string{}
		}
		control := controlsByID[a.ControlID]
		links := linksByControl[a.ControlID]
		validLinks := 0
		expiredLinks := 0
		for _, l := range links {
			switch EffectiveLinkStatus(l, now) {
			case "valid":
				validLinks++
			case "expired":
				expiredLinks++
			}
		}
		evidenceRefs := len(a.EvidenceIDs) + validLinks
		status := strings.ToLower(strings.TrimSpace(a.Status))
		if status == "" {
			status = ControlNotAssessed
		}
		if a.ValidationStatus == "pending" && strings.EqualFold(a.ProposedBy, "ai") {
			// AI proposals remain unvalidated until an authorized human accepts.
			status = ControlNotAssessed
			a.Notes = appendNote(a.Notes, "AI proposal is pending human validation; not treated as assessed")
		} else if status == ControlNotApplicable {
			// Preserve human not_applicable decisions; applicability is a human
			// determination and does not require control evidence.
		} else if evidenceRefs == 0 {
			if expiredLinks > 0 {
				status = ControlEvidenceExpired
				a.Notes = appendNote(a.Notes, "All linked evidence is expired")
			} else {
				status = ControlNotAssessed
				a.Notes = appendNote(a.Notes, "No current evidence linked; treated as unknown/not assessed")
			}
		} else if status == ControlEffective || status == ControlPartial || status == ControlIneffective {
			// Human-recorded assessment status is kept, subject to expiry and drift checks.
			if expiredLinks > 0 && validLinks == 0 {
				status = ControlEvidenceExpired
				a.Notes = appendNote(a.Notes, "Linked evidence mapping expired; control downgraded to evidence_expired")
			}
		} else if status == ControlEvidenceExpired {
			// stays evidence_expired until fresh evidence arrives
		} else if status == "" {
			status = ControlNotAssessed
		}
		a.Status = status

		// Deterministic drift: confirmed high/critical findings linked to an
		// assessment downgrade an otherwise effective/partially effective control.
		driftFindings := make([]string, 0)
		for _, fid := range a.FindingIDs {
			f, ok := findingsByID[fid]
			if !ok {
				continue
			}
			if strings.EqualFold(f.Status, "verified") &&
				(strings.EqualFold(f.Severity, "critical") || strings.EqualFold(f.Severity, "high")) {
				driftFindings = append(driftFindings, f.ID)
			}
		}
		if len(driftFindings) > 0 && (status == ControlEffective || status == ControlPartial) {
			status = ControlPartial
			a.Status = status
			a.Notes = appendNote(a.Notes, "Drift: linked verified high/critical finding(s) "+strings.Join(driftFindings, ", "))
			res.Gaps = append(res.Gaps, Gap{
				Kind: "control_drift", Severity: "high", ResourceType: "control_assessment", ResourceID: a.ID,
				Message:       fmt.Sprintf("Control %s has linked verified high/critical finding(s): %s", controlLabel(control, a.ControlID), strings.Join(driftFindings, ", ")),
				Deterministic: true,
			})
		}

		switch status {
		case ControlNotAssessed:
			res.Gaps = append(res.Gaps, Gap{
				Kind: "missing_evidence_or_assessment", Severity: "medium", ResourceType: "control_assessment", ResourceID: a.ID,
				Message:       fmt.Sprintf("Control %s is not assessed or has missing evidence (unknown, not passing)", controlLabel(control, a.ControlID)),
				Deterministic: true,
			})
		case ControlEvidenceExpired:
			res.Gaps = append(res.Gaps, Gap{
				Kind: "evidence_expired", Severity: "high", ResourceType: "control_assessment", ResourceID: a.ID,
				Message: fmt.Sprintf("Control %s has expired evidence", controlLabel(control, a.ControlID)), Deterministic: true,
			})
		case ControlIneffective:
			res.Gaps = append(res.Gaps, Gap{
				Kind: "control_ineffective", Severity: "high", ResourceType: "control_assessment", ResourceID: a.ID,
				Message: fmt.Sprintf("Control %s is ineffective and requires remediation", controlLabel(control, a.ControlID)), Deterministic: true,
			})
		}
		if a.ValidationStatus == "pending" {
			res.Gaps = append(res.Gaps, Gap{
				Kind: "ai_proposal_unvalidated", Severity: "medium", ResourceType: "control_assessment", ResourceID: a.ID,
				Message:       fmt.Sprintf("Control %s has an AI proposal awaiting human validation", controlLabel(control, a.ControlID)),
				Deterministic: true,
			})
		}
		review := a.NextReviewAt
		if review == nil {
			review = a.ReviewDeadline
		}
		if review != nil && !review.After(now) && status != ControlNotApplicable {
			res.Gaps = append(res.Gaps, Gap{
				Kind: "overdue_control_review", Severity: "medium", ResourceType: "control_assessment", ResourceID: a.ID,
				Message: fmt.Sprintf("Control %s review is overdue (due %s)", controlLabel(control, a.ControlID), review.UTC().Format("2006-01-02")), Deterministic: true,
			})
		}
		res.Assessments = append(res.Assessments, a)
		seenAssessments[a.ControlID] = true

		// Summary counts.
		res.Summary.ControlsAssessed++
		switch status {
		case ControlEffective:
			res.Summary.Effective++
		case ControlPartial:
			res.Summary.PartiallyEffective++
		case ControlIneffective:
			res.Summary.Ineffective++
		case ControlNotApplicable:
			res.Summary.NotApplicable++
		case ControlEvidenceExpired:
			res.Summary.EvidenceExpired++
		default:
			res.Summary.Unknown++
		}
	}
	res.Summary.ControlsTotal = len(in.Controls)
	if res.Summary.ControlsTotal < res.Summary.ControlsAssessed {
		res.Summary.ControlsTotal = res.Summary.ControlsAssessed
	}
	for _, c := range in.Controls {
		if !seenAssessments[c.ID] {
			res.Summary.Unknown++
			res.Gaps = append(res.Gaps, Gap{
				Kind: "missing_control_assessment", Severity: "medium", ResourceType: "control_assessment", ResourceID: c.ID,
				Message:       fmt.Sprintf("Control %s has no stored assessment (unknown, not passing)", controlLabel(c, c.ID)),
				Deterministic: true,
			})
		}
	}
	if res.Summary.ControlsTotal == 0 {
		res.Summary.ControlsTotal = len(in.Assessments)
	}

	// Risks
	for _, r := range in.Risks {
		if in.ProjectID != "" && r.ProjectID != "" && r.ProjectID != in.ProjectID {
			continue
		}
		if r.Status != RiskStatusClosed && r.Status != RiskStatusAccepted {
			res.Summary.OpenRisks++
			if r.ResidualScore > r.ToleranceThreshold || BandForScore(r.ResidualScore) == ScoreBandCritical {
				res.Summary.HighRisks++
			}
			if r.ResidualScore > r.ToleranceThreshold && r.AcceptanceStatus != ApprovalApproved {
				res.Gaps = append(res.Gaps, Gap{
					Kind: "risk_above_tolerance", Severity: "high", ResourceType: "risk", ResourceID: r.ID,
					Message:       fmt.Sprintf("Risk %q residual score %d exceeds tolerance %d and has no approved acceptance", r.Title, r.ResidualScore, r.ToleranceThreshold),
					Deterministic: true,
				})
			} else if r.ResidualScore > r.AppetiteThreshold && r.AcceptanceStatus != ApprovalApproved {
				res.Gaps = append(res.Gaps, Gap{
					Kind: "risk_above_appetite", Severity: "medium", ResourceType: "risk", ResourceID: r.ID,
					Message:       fmt.Sprintf("Risk %q residual score %d exceeds appetite %d", r.Title, r.ResidualScore, r.AppetiteThreshold),
					Deterministic: true,
				})
			}
			if r.ReviewDeadline != nil && !r.ReviewDeadline.After(now) {
				res.Summary.OverdueRisks++
				res.Gaps = append(res.Gaps, Gap{
					Kind: "overdue_risk_review", Severity: "high", ResourceType: "risk", ResourceID: r.ID,
					Message:       fmt.Sprintf("Risk %q review deadline passed on %s", r.Title, r.ReviewDeadline.UTC().Format("2006-01-02")),
					Deterministic: true,
				})
			}
		}
	}

	// Treatments
	for _, t := range in.Treatments {
		if in.ProjectID != "" && t.ProjectID != "" && t.ProjectID != in.ProjectID {
			continue
		}
		if t.Status == TreatmentClosed || t.Status == TreatmentCancelled {
			continue
		}
		res.Summary.OpenTreatments++
		if t.DueDate != nil && !t.DueDate.After(now) {
			res.Summary.OverdueTreatments++
			res.Gaps = append(res.Gaps, Gap{
				Kind: "overdue_treatment", Severity: "high", ResourceType: "treatment", ResourceID: t.ID,
				Message:       fmt.Sprintf("Treatment %q for risk %s is overdue (due %s, status %s)", t.Description, t.RiskID, t.DueDate.UTC().Format("2006-01-02"), t.Status),
				Deterministic: true,
			})
		}
		if t.Status == TreatmentVerificationPending {
			res.Gaps = append(res.Gaps, Gap{
				Kind: "treatment_verification_pending", Severity: "medium", ResourceType: "treatment", ResourceID: t.ID,
				Message: fmt.Sprintf("Treatment %q awaits human evidence-backed verification", t.Description), Deterministic: true,
			})
		}
	}

	// Policies
	for _, p := range in.Policies {
		if in.ProjectID != "" && p.ProjectID != "" && p.ProjectID != in.ProjectID {
			continue
		}
		if p.LifecycleState == PolicyPublished {
			res.Summary.PublishedPolicies++
		}
		due := p.NextReviewAt
		if due == nil {
			due = p.ReviewDeadline
		}
		if (p.LifecycleState == PolicyPublished || p.LifecycleState == PolicyPeriodicReview) && due != nil && !due.After(now) {
			res.Summary.OverduePolicies++
			res.Gaps = append(res.Gaps, Gap{
				Kind: "overdue_policy_review", Severity: "medium", ResourceType: "policy", ResourceID: p.ID,
				Message: fmt.Sprintf("Policy %q periodic review is overdue (due %s)", p.Title, due.UTC().Format("2006-01-02")), Deterministic: true,
			})
		}
	}

	// Policy exceptions: an approved exception past expiry is a gap.
	for _, ex := range in.Exceptions {
		if in.ProjectID != "" && ex.ProjectID != "" && ex.ProjectID != in.ProjectID {
			continue
		}
		if ex.Status == "approved" && ex.ExpiresAt != nil && !ex.ExpiresAt.After(now) {
			res.Gaps = append(res.Gaps, Gap{
				Kind: "policy_exception_expired", Severity: "high", ResourceType: "policy_exception", ResourceID: ex.ID,
				Message:       fmt.Sprintf("Policy exception for policy %s expired on %s", ex.PolicyID, ex.ExpiresAt.UTC().Format("2006-01-02")),
				Deterministic: true,
			})
		}
	}

	// Vendors
	for _, v := range in.Vendors {
		if in.ProjectID != "" && v.ProjectID != "" && v.ProjectID != in.ProjectID {
			continue
		}
		if v.Status == "offboarded" || v.Status == "rejected" {
			continue
		}
		if v.NextReviewAt != nil && !v.NextReviewAt.After(now) {
			res.Summary.OverdueVendors++
			res.Gaps = append(res.Gaps, Gap{
				Kind: "overdue_vendor_review", Severity: "medium", ResourceType: "vendor", ResourceID: v.ID,
				Message: fmt.Sprintf("Vendor %q review is overdue (due %s)", v.Name, v.NextReviewAt.UTC().Format("2006-01-02")), Deterministic: true,
			})
		}
	}

	// Sort deterministically for reproducible reports/tests.
	sort.SliceStable(res.Gaps, func(i, j int) bool {
		if res.Gaps[i].Kind != res.Gaps[j].Kind {
			return res.Gaps[i].Kind < res.Gaps[j].Kind
		}
		if res.Gaps[i].ResourceType != res.Gaps[j].ResourceType {
			return res.Gaps[i].ResourceType < res.Gaps[j].ResourceType
		}
		return res.Gaps[i].ResourceID < res.Gaps[j].ResourceID
	})
	res.Summary.GapCount = len(res.Gaps)
	return res
}

func controlLabel(c Control, id string) string {
	if strings.TrimSpace(c.ControlID) != "" {
		if c.Title != "" {
			return c.ControlID + " (" + c.Title + ")"
		}
		return c.ControlID
	}
	return id
}
