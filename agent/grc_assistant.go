package agent

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/samurai-io/ares/db"
	"github.com/samurai-io/ares/grc"
)

// grcRuntimeContext returns a concise, stored-data-only GRC summary for the
// unified assistant's operator context. It never invents scores or claims.
func (e *Engine) grcRuntimeContext(ctx context.Context, projectID string) string {
	var sb strings.Builder
	controls, _ := e.store.ListControls(ctx, "")
	assessments, _ := e.store.ListControlAssessments(ctx, projectID, "")
	risks, _ := e.store.ListRisks(ctx, projectID)
	policies, _ := e.store.ListPolicies(ctx, projectID)
	treatments, _ := e.store.ListTreatments(ctx, projectID, "")
	vendors, _ := e.store.ListVendors(ctx, projectID)
	approvals, _ := e.store.ListGRCApprovals(ctx, projectID, "")
	evidence, _ := e.store.ListEvidence(ctx, "")
	links, _ := e.store.ListEvidenceMappings(ctx, projectID, "", "")
	exceptionList, _ := e.store.ListPolicyExceptions(ctx, "", projectID)
	findings := e.collectLinkedFindings(ctx, projectID)

	now := time.Now().UTC()
	in := grc.EvaluationInput{
		Now: now, ProjectID: projectID, OrganizationID: grc.DefaultOrganization,
		Controls: controls, Assessments: assessments, Evidence: links,
		Risks: risks, Treatments: treatments, Policies: policies,
		Vendors: vendors, Exceptions: exceptionList, Findings: findings,
	}
	res := grc.Evaluate(in)
	fmt.Fprintf(&sb, "GRC stored records: controls=%d assessments=%d risks=%d policies=%d treatments=%d vendors=%d evidence=%d pending_approvals=%d gaps=%d\n",
		len(controls), len(assessments), len(risks), len(policies), len(treatments), len(vendors), len(evidence), res.Summary.PendingApprovals, len(res.Gaps))
	for _, a := range approvals {
		if a.Status == grc.ApprovalPending && len(approvals) > 0 {
			fmt.Fprintf(&sb, "GRC pending approval: %s %s %s (requested by %s)\n", a.Action, a.ResourceType, a.ResourceID, a.RequestedBy)
			break
		}
	}
	if len(res.Gaps) > 0 {
		fmt.Fprintf(&sb, "GRC top deterministic gap: [%s] %s\n", res.Gaps[0].Severity, res.Gaps[0].Message)
	}
	return strings.TrimSpace(sb.String())
}

func (e *Engine) collectLinkedFindings(ctx context.Context, projectID string) []grc.LinkedFinding {
	var out []grc.LinkedFinding
	tasks, err := e.store.ListTasks(ctx)
	if err != nil {
		return out
	}
	for _, t := range tasks {
		if projectID != "" && t.ProjectID != projectID {
			continue
		}
		findings, ferr := e.store.ListFindings(ctx, t.ID)
		if ferr != nil {
			continue
		}
		for _, f := range findings {
			out = append(out, grc.LinkedFinding{ID: f.ID, Title: f.Title, Severity: f.Severity, Status: f.Status, TaskID: f.TaskID})
		}
	}
	return out
}

// knownEvidenceRef checks that an evidence reference exists in storage and,
// when a project is selected, belongs to a task in that project. Shared
// evidence without a task id is allowed through (explicitly unverified link).
func (e *Engine) knownEvidenceRef(ctx context.Context, evidenceID, projectID string) bool {
	if strings.TrimSpace(evidenceID) == "" {
		return false
	}
	list, err := e.store.ListEvidence(ctx, "")
	if err != nil {
		return false
	}
	for _, ev := range list {
		if ev.ID != evidenceID {
			continue
		}
		if projectID != "" && ev.TaskID != "" {
			if t, terr := e.store.GetTask(ctx, ev.TaskID); terr == nil && t.ProjectID != "" && t.ProjectID != projectID {
				return false
			}
		}
		return true
	}
	return false
}

// answerGRCQuestion routes a GRC domain question to an existing ARES X role
// and returns a deterministic answer grounded in stored records. It never
// mutates data, expands permissions, or starts tasks.
func (e *Engine) answerGRCQuestion(ctx context.Context, projectID, question string) (string, bool) {
	topic, roleID, roleName, ok := grc.ClassifyAssistantQuestion(question)
	if !ok {
		return "", false
	}
	now := time.Now().UTC()
	facts := grc.AssistantFactSet{
		ProjectID: projectID,
		Limitations: []string{
			"Answers use stored ARES records only; missing data is reported as unknown.",
			"AI recommendations require authorized human review and never change stored state.",
			"Automated checks do not establish certification or legal compliance.",
		},
	}
	controls, _ := e.store.ListControls(ctx, "")
	controlByID := make(map[string]grc.Control, len(controls))
	for _, c := range controls {
		controlByID[c.ID] = c
	}
	assessments, _ := e.store.ListControlAssessments(ctx, projectID, "")
	links, _ := e.store.ListEvidenceMappings(ctx, projectID, "", "")
	risks, _ := e.store.ListRisks(ctx, projectID)
	treatments, _ := e.store.ListTreatments(ctx, projectID, "")
	policies, _ := e.store.ListPolicies(ctx, projectID)
	exceptions, _ := e.store.ListPolicyExceptions(ctx, "", projectID)
	vendors, _ := e.store.ListVendors(ctx, projectID)
	approvals, _ := e.store.ListGRCApprovals(ctx, projectID, "")
	runs, _ := e.store.ListAssessmentRuns(ctx, projectID)
	findings := e.collectLinkedFindings(ctx, projectID)
	evidence, _ := e.store.ListEvidence(ctx, "")
	frameworks, _ := e.store.ListFrameworks(ctx)
	in := grc.EvaluationInput{
		Now: now, ProjectID: projectID, OrganizationID: grc.DefaultOrganization,
		Controls: controls, Assessments: assessments, Evidence: links, Risks: risks,
		Treatments: treatments, Policies: policies, Vendors: vendors, Exceptions: exceptions, Findings: findings,
	}
	result := grc.Evaluate(in)
	pendingApprovals := 0
	for _, a := range approvals {
		if a.Status == grc.ApprovalPending {
			pendingApprovals++
		}
	}
	result.Summary.PendingApprovals = pendingApprovals

	addEvidence := func(ids ...string) {
		seen := map[string]bool{}
		for _, existing := range facts.VerifiedEvidence {
			seen[existing] = true
		}
		for _, id := range ids {
			id = strings.TrimSpace(id)
			if id == "" || seen[id] || !e.knownEvidenceRef(ctx, id, projectID) {
				continue
			}
			seen[id] = true
			facts.VerifiedEvidence = append(facts.VerifiedEvidence, id)
		}
	}

	// Resolve framework context for question naming a framework.
	fwQuery := strings.ToLower(question)
	for _, f := range frameworks {
		name := strings.ToLower(f.Name)
		if strings.Contains(fwQuery, name) || strings.Contains(fwQuery, strings.ToLower(f.Version)) && strings.Contains(fwQuery, "nist") {
			facts.FrameworkName = f.Name
			facts.FrameworkVersion = f.Version
			break
		}
	}

	switch topic {
	case "risk_register":
		facts.FrameworkName = "Enterprise Risk Register"
		if len(risks) == 0 {
			facts.Unknowns = append(facts.Unknowns, "No risks are stored for this scope.")
			break
		}
		sorted := append([]grc.Risk(nil), risks...)
		sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].ResidualScore > sorted[j].ResidualScore })
		for i, r := range sorted {
			if i >= 12 {
				facts.Unknowns = append(facts.Unknowns, fmt.Sprintf("%d additional risks omitted from this summary; open Security & Compliance → Risk Register.", len(sorted)-12))
				break
			}
			facts.VerifiedStored = append(facts.VerifiedStored, fmt.Sprintf("Risk %s: %q | owner=%s | inherent=%d residual=%d (appetite %d, tolerance %d) | status=%s | acceptance=%s | likelihood=%d impact=%d",
				r.ID, r.Title, r.Owner, r.InherentScore, r.ResidualScore, r.AppetiteThreshold, r.ToleranceThreshold, r.Status, r.AcceptanceStatus, r.Likelihood, r.BusinessImpact))
			if r.ReviewDeadline != nil && !r.ReviewDeadline.After(now) {
				facts.Unknowns = append(facts.Unknowns, fmt.Sprintf("Risk %q review deadline passed on %s.", r.Title, r.ReviewDeadline.UTC().Format("2006-01-02")))
			}
			if r.AcceptanceStatus == "pending" {
				facts.Unknowns = append(facts.Unknowns, fmt.Sprintf("Risk %q acceptance is pending human approval; not accepted yet.", r.Title))
			} else if r.ResidualScore > r.ToleranceThreshold && r.AcceptanceStatus != grc.ApprovalApproved {
				facts.AIRecommendations = append(facts.AIRecommendations, fmt.Sprintf("Risk %q exceeds tolerance %d; consider treatment (mitigate/transfer/avoid) or request a human-approved acceptance with justification.", r.Title, r.ToleranceThreshold))
			}
		}
		facts.NextSteps = append(facts.NextSteps, "Review and edit scores via Security & Compliance → Risk Register (AI score recommendations never apply automatically).")
	case "framework_assessment":
		if facts.FrameworkName == "" {
			names := make([]string, 0, len(frameworks))
			for _, f := range frameworks {
				names = append(names, f.Name+" "+f.Version)
			}
			facts.FrameworkName = fmt.Sprintf("%d stored framework(s)", len(frameworks))
			if len(names) > 0 {
				facts.VerifiedStored = append(facts.VerifiedStored, "Frameworks available: "+strings.Join(names, "; "))
			}
			if len(frameworks) > 0 {
				facts.FrameworkName = "All stored frameworks"
				facts.FrameworkVersion = "mixed versions"
			}
		} else {
			facts.VerifiedStored = append(facts.VerifiedStored, fmt.Sprintf("Framework %s %s is stored in the framework library.", facts.FrameworkName, facts.FrameworkVersion))
		}
		var scopedFrameworkID string
		for _, f := range frameworks {
			if f.Name == facts.FrameworkName && f.Version == facts.FrameworkVersion {
				scopedFrameworkID = f.ID
			}
		}
		assessedByID := map[string]grc.ControlAssessment{}
		for _, a := range assessments {
			assessedByID[a.ID] = a
			for _, eid := range a.EvidenceIDs {
				addEvidence(eid)
			}
		}
		seenControls := map[string]bool{}
		controlCount := 0
		for _, c := range controls {
			if scopedFrameworkID != "" && c.FrameworkID != scopedFrameworkID {
				continue
			}
			controlCount++
			seenControls[c.ID] = true
		}
		if controlCount == 0 {
			facts.Unknowns = append(facts.Unknowns, "No controls are stored for the requested framework/scope.")
		}
		for _, a := range assessments {
			if scopedFrameworkID != "" {
				if c, ok := controlByID[a.ControlID]; !ok || c.FrameworkID != scopedFrameworkID {
					continue
				}
			}
			label := a.ControlID
			if c, ok := controlByID[a.ControlID]; ok {
				label = c.ControlID + " (" + c.Title + ")"
			}
			facts.VerifiedStored = append(facts.VerifiedStored, fmt.Sprintf("Assessment %s for control %s: status=%s validation=%s", a.ID, label, a.Status, a.ValidationStatus))
			if a.ValidationStatus == "pending" {
				facts.AIRecommendations = append(facts.AIRecommendations, fmt.Sprintf("Control %s has a pending proposal (%s); validate or reject it after reviewing evidence.", label, a.ProposedStatus))
			}
			if a.Status == grc.ControlNotAssessed || a.Status == grc.ControlEvidenceExpired {
				facts.Unknowns = append(facts.Unknowns, fmt.Sprintf("Control %s is %s (not treated as passing).", label, a.Status))
			}
			if a.Status == grc.ControlEffective && len(a.EvidenceIDs) == 0 {
				validLinks := 0
				for _, l := range links {
					if l.ControlID == a.ControlID && grc.EffectiveLinkStatus(l, now) == "valid" {
						validLinks++
					}
				}
				if validLinks == 0 {
					facts.Unknowns = append(facts.Unknowns, fmt.Sprintf("Control %s is marked effective without current evidence mapping.", label))
				}
			}
		}
		if scopedFrameworkID != "" {
			assessedControls := map[string]bool{}
			for _, a := range assessments {
				if _, ok := assessedByID[a.ID]; ok {
					if c, cok := controlByID[a.ControlID]; cok && c.FrameworkID == scopedFrameworkID {
						assessedControls[a.ControlID] = true
					}
				}
			}
			missing := controlCount - len(assessedControls)
			if missing > 0 {
				facts.Unknowns = append(facts.Unknowns, fmt.Sprintf("%d of %d controls have no stored assessment (unknown).", missing, controlCount))
			}
		}
		facts.VerifiedStored = append(facts.VerifiedStored, fmt.Sprintf("Evaluation summary: controls=%d assessed=%d effective=%d partially_effective=%d ineffective=%d evidence_expired=%d unknown=%d gaps=%d",
			result.Summary.ControlsTotal, result.Summary.ControlsAssessed, result.Summary.Effective, result.Summary.PartiallyEffective,
			result.Summary.Ineffective, result.Summary.EvidenceExpired, result.Summary.Unknown, result.Summary.GapCount))
		facts.Limitations = append(facts.Limitations, "Only stored assessments and verified evidence references are reported; no live control testing was performed and no certification is implied.")
		facts.NextSteps = append(facts.NextSteps, "Open Security & Compliance → Compliance to assess controls and link evidence.")
	case "missing_evidence":
		facts.FrameworkName = "Control evidence coverage"
		nowLinks := make(map[string][]grc.EvidenceMapping)
		for _, l := range links {
			nowLinks[l.ControlID] = append(nowLinks[l.ControlID], l)
		}
		assessedControls := map[string]bool{}
		for _, a := range assessments {
			assessedControls[a.ControlID] = true
			label := a.ControlID
			if c, ok := controlByID[a.ControlID]; ok {
				label = c.ControlID + " (" + c.Title + ")"
			}
			hasValid := false
			for _, l := range nowLinks[a.ControlID] {
				if grc.EffectiveLinkStatus(l, now) == "valid" {
					hasValid = true
				}
			}
			if a.Status == grc.ControlNotAssessed || a.Status == grc.ControlEvidenceExpired || len(a.EvidenceIDs) == 0 && !hasValid {
				facts.VerifiedStored = append(facts.VerifiedStored, fmt.Sprintf("Control %s: assessment %s status=%s evidence_links=%d", label, a.ID, a.Status, len(a.EvidenceIDs)))
				facts.Unknowns = append(facts.Unknowns, fmt.Sprintf("Control %s has missing, unassessed, or expired evidence — unknown, not passing.", label))
			}
			for _, eid := range a.EvidenceIDs {
				addEvidence(eid)
			}
		}
		for _, c := range controls {
			if !assessedControls[c.ID] {
				facts.Unknowns = append(facts.Unknowns, fmt.Sprintf("Control %s (%s) has no stored assessment and no verified evidence.", c.ControlID, c.Title))
			}
		}
		for _, l := range links {
			if grc.EffectiveLinkStatus(l, now) == "expired" {
				facts.Unknowns = append(facts.Unknowns, fmt.Sprintf("Evidence mapping %s for control %s is expired.", l.ID, l.ControlID))
			}
		}
		if len(facts.Unknowns) == 0 && len(controls) == 0 {
			facts.Unknowns = append(facts.Unknowns, "No controls are stored, so evidence coverage cannot be determined.")
		}
		if len(facts.VerifiedStored) == 0 && len(facts.Unknowns) > 0 {
			facts.VerifiedStored = append(facts.VerifiedStored, fmt.Sprintf("Checked %d stored controls, %d assessments, and %d evidence mappings; no comprehensive coverage evidence exists for the items listed as unknown.", len(controls), len(assessments), len(links)))
		}
		facts.NextSteps = append(facts.NextSteps, "Link stored evidence to controls in Security & Compliance → Compliance, then record a human assessment.")
	case "policy_lifecycle":
		facts.FrameworkName = "Organizational Policy Lifecycle"
		if len(policies) == 0 {
			facts.Unknowns = append(facts.Unknowns, "No policies are stored for this scope.")
		}
		stateCounts := map[string]int{}
		for _, p := range policies {
			stateCounts[p.LifecycleState]++
			facts.VerifiedStored = append(facts.VerifiedStored, fmt.Sprintf("Policy %s: %q | category=%s | state=%s | version=%d | owner=%s | approved_by=%s",
				p.ID, p.Title, p.Category, p.LifecycleState, p.CurrentVersion, p.Owner, p.ApprovedBy))
			due := p.NextReviewAt
			if due == nil {
				due = p.ReviewDeadline
			}
			if (p.LifecycleState == grc.PolicyPublished || p.LifecycleState == grc.PolicyPeriodicReview) && due != nil && !due.After(now) {
				facts.Unknowns = append(facts.Unknowns, fmt.Sprintf("Policy %q periodic review is overdue (due %s).", p.Title, due.UTC().Format("2006-01-02")))
			}
		}
		for _, ex := range exceptions {
			if ex.Status == "approved" && ex.ExpiresAt != nil && !ex.ExpiresAt.After(now) {
				facts.Unknowns = append(facts.Unknowns, fmt.Sprintf("Policy exception %s for policy %s expired on %s.", ex.ID, ex.PolicyID, ex.ExpiresAt.UTC().Format("2006-01-02")))
			}
		}
		var parts []string
		for _, st := range []string{grc.PolicyDraft, grc.PolicyReview, grc.PolicyApproval, grc.PolicyPublished, grc.PolicyPeriodicReview, grc.PolicyArchived} {
			if stateCounts[st] > 0 {
				parts = append(parts, fmt.Sprintf("%s=%d", st, stateCounts[st]))
			}
		}
		facts.VerifiedStored = append(facts.VerifiedStored, "Lifecycle: Draft → Review → Approval → Published → Periodic Review → Archived. Stored counts: "+strings.Join(parts, ", "))
		facts.AIRecommendations = append(facts.AIRecommendations, "Policy drafting can be prepared as text, but creating a policy requires an authorized human request to POST /api/grc/policies; publication requires an approved policy_publication approval by a reviewer.")
		facts.Unknowns = append(facts.Unknowns, "No policy was created or modified by this assistant answer.")
		facts.NextSteps = append(facts.NextSteps, "Open Security & Compliance → Policies to create a draft, move it through review, request publication approval, and attach exceptions with compensating controls.")
	case "overdue_remediation":
		facts.FrameworkName = "Risk Treatment and Remediation"
		if len(treatments) == 0 {
			facts.Unknowns = append(facts.Unknowns, "No treatment plans are stored for this scope.")
		}
		for _, t := range treatments {
			if t.Status == grc.TreatmentClosed || t.Status == grc.TreatmentCancelled {
				continue
			}
			line := fmt.Sprintf("Treatment %s for risk %s: strategy=%s status=%s owner=%s due=%s task=%s verified_by=%s",
				t.ID, t.RiskID, t.Strategy, t.Status, t.Owner, fmtTimePtr(t.DueDate), t.TaskID, t.VerifiedBy)
			facts.VerifiedStored = append(facts.VerifiedStored, line)
			if t.DueDate != nil && !t.DueDate.After(now) {
				facts.Unknowns = append(facts.Unknowns, fmt.Sprintf("Treatment %s is overdue (due %s, status %s, owner %s).", t.ID, t.DueDate.UTC().Format("2006-01-02"), t.Status, t.Owner))
			}
			if t.Status == grc.TreatmentVerificationPending {
				facts.AIRecommendations = append(facts.AIRecommendations, fmt.Sprintf("Treatment %s awaits human verification with stored evidence before closure.", t.ID))
			}
			if t.Status == grc.TreatmentVerified || t.Status == grc.TreatmentClosed {
				for _, eid := range t.VerificationEvidenceIDs {
					addEvidence(eid)
				}
			}
		}
		for _, r := range risks {
			if r.Status != grc.RiskStatusClosed && r.Status != grc.RiskStatusAccepted && r.ReviewDeadline != nil && !r.ReviewDeadline.After(now) {
				facts.Unknowns = append(facts.Unknowns, fmt.Sprintf("Risk %q review is overdue (due %s, owner %s).", r.Title, r.ReviewDeadline.UTC().Format("2006-01-02"), r.Owner))
			}
		}
		facts.VerifiedStored = append(facts.VerifiedStored, fmt.Sprintf("Open treatments=%d overdue treatments=%d overdue risks=%d", result.Summary.OpenTreatments, result.Summary.OverdueTreatments, result.Summary.OverdueRisks))
		facts.AIRecommendations = append(facts.AIRecommendations, "Overdue treatments need owner follow-up; remediation tasks must run through the authorized ARES task engine with verified project permission, and closure requires stored verification evidence and human review.")
		facts.NextSteps = append(facts.NextSteps, "Open Security & Compliance → Risk Treatment to update due dates, start an authorized ARES task, or record evidence-backed verification.")
	case "vendor_questionnaire":
		facts.FrameworkName = "Vendor Risk Management"
		if len(vendors) == 0 {
			facts.Unknowns = append(facts.Unknowns, "No vendors are stored for this scope.")
		}
		for _, v := range vendors {
			facts.VerifiedStored = append(facts.VerifiedStored, fmt.Sprintf("Vendor %s: %q | status=%s onboarding=%s criticality=%s data_access=%s risk_score=%d rating=%s owner=%s next_review=%s",
				v.ID, v.Name, v.Status, v.OnboardingStatus, v.BusinessCriticality, v.DataAccessClassification, v.RiskScore, v.RiskRating, v.Owner, fmtTimePtr(v.NextReviewAt)))
			if v.NextReviewAt != nil && !v.NextReviewAt.After(now) && v.Status != "offboarded" && v.Status != "rejected" {
				facts.Unknowns = append(facts.Unknowns, fmt.Sprintf("Vendor %q review is overdue (due %s).", v.Name, v.NextReviewAt.UTC().Format("2006-01-02")))
			}
			if v.OnboardingStatus == "pending_approval" {
				facts.Unknowns = append(facts.Unknowns, fmt.Sprintf("Vendor %q onboarding awaits human approval; not yet approved.", v.Name))
			}
			for _, eid := range v.AssessmentEvidenceIDs {
				addEvidence(eid)
			}
			assessments, _ := e.store.ListVendorAssessments(ctx, v.ID)
			for _, a := range assessments {
				facts.VerifiedStored = append(facts.VerifiedStored, fmt.Sprintf("Vendor %q assessment %s: status=%s score=%d rating=%s questions=%d assessor=%s",
					v.Name, a.ID, a.Status, a.Score, a.RiskRating, len(a.Questionnaire), a.Assessor))
				for _, eid := range a.EvidenceIDs {
					addEvidence(eid)
				}
				if a.Status == "pending_review" {
					facts.Unknowns = append(facts.Unknowns, fmt.Sprintf("Vendor %q assessment %s is pending human validation.", v.Name, a.ID))
				}
			}
		}
		facts.AIRecommendations = append(facts.AIRecommendations, "Use the stored vendor questionnaire fields to request documentation; ARES never performs active testing against vendors without explicit authorization.")
		facts.NextSteps = append(facts.NextSteps, "Open Security & Compliance → Vendors to send/record a questionnaire, attach evidence, and request onboarding approval.")
	case "audit_readiness":
		facts.FrameworkName = "Audit & Evidence Readiness"
		facts.VerifiedStored = append(facts.VerifiedStored, fmt.Sprintf("Stored evidence artifacts=%d, evidence mappings=%d, linked findings=%d, pending approvals=%d, assessment runs=%d",
			len(evidence), len(links), len(findings), pendingApprovals, len(runs)))
		if len(evidence) == 0 {
			facts.Unknowns = append(facts.Unknowns, "No stored evidence artifacts exist; audit readiness cannot be demonstrated.")
		}
		for _, ev := range evidence {
			if len(facts.VerifiedEvidence) >= 10 {
				break
			}
			if projectID == "" || e.knownEvidenceRef(ctx, ev.ID, projectID) {
				facts.VerifiedEvidence = append(facts.VerifiedEvidence, fmt.Sprintf("%s (%s, digest=%s)", ev.ID, ev.Kind, ev.Digest))
			}
		}
		for i, g := range result.Gaps {
			if i >= 10 {
				break
			}
			facts.Unknowns = append(facts.Unknowns, fmt.Sprintf("Gap [%s] %s", g.Severity, g.Message))
		}
		facts.VerifiedStored = append(facts.VerifiedStored, fmt.Sprintf("Deterministic evaluation: controls effective=%d partial=%d ineffective=%d unknown=%d expired=%d | risks open=%d high=%d overdue=%d | policies published=%d overdue=%d | vendors overdue=%d | total gaps=%d",
			result.Summary.Effective, result.Summary.PartiallyEffective, result.Summary.Ineffective, result.Summary.Unknown, result.Summary.EvidenceExpired,
			result.Summary.OpenRisks, result.Summary.HighRisks, result.Summary.OverdueRisks, result.Summary.PublishedPolicies, result.Summary.OverduePolicies,
			result.Summary.OverdueVendors, result.Summary.GapCount))
		facts.Limitations = append(facts.Limitations, "Audit readiness summarizes stored technical and human records only; it is not an audit opinion or compliance certification.")
		facts.NextSteps = append(facts.NextSteps, "Generate an audit evidence package from Security & Compliance → Reports or open Security & Compliance → Audit & Evidence.")
	case "posture":
		facts.FrameworkName = "GRC Posture Overview"
		facts.VerifiedStored = append(facts.VerifiedStored, fmt.Sprintf("Deterministic evaluation as of %s: controls=%d assessed=%d effective=%d partial=%d ineffective=%d evidence_expired=%d unknown=%d | risks open=%d high=%d overdue=%d | treatments open=%d overdue=%d | policies published=%d overdue=%d | vendors overdue=%d | pending approvals=%d | gaps=%d",
			now.Format(time.RFC3339), result.Summary.ControlsTotal, result.Summary.ControlsAssessed, result.Summary.Effective,
			result.Summary.PartiallyEffective, result.Summary.Ineffective, result.Summary.EvidenceExpired, result.Summary.Unknown,
			result.Summary.OpenRisks, result.Summary.HighRisks, result.Summary.OverdueRisks, result.Summary.OpenTreatments,
			result.Summary.OverdueTreatments, result.Summary.PublishedPolicies, result.Summary.OverduePolicies,
			result.Summary.OverdueVendors, result.Summary.PendingApprovals, result.Summary.GapCount))
		if result.Summary.ControlsTotal == 0 && len(risks) == 0 && len(policies) == 0 && len(vendors) == 0 {
			facts.Unknowns = append(facts.Unknowns, "No GRC records are stored yet; posture is unknown, not passing.")
		}
		for i, g := range result.Gaps {
			if i >= 12 {
				break
			}
			if g.Severity == "high" || g.Severity == "critical" {
				facts.Unknowns = append(facts.Unknowns, fmt.Sprintf("Priority gap [%s] %s", g.Severity, g.Message))
			}
		}
		if result.Summary.GapCount > 12 {
			facts.Unknowns = append(facts.Unknowns, fmt.Sprintf("%d additional stored gaps exist; open Security & Compliance → Overview to review all.", result.Summary.GapCount-12))
		}
		if result.Summary.OverdueTreatments > 0 || result.Summary.OverdueRisks > 0 {
			facts.AIRecommendations = append(facts.AIRecommendations, "Start with overdue treatments and risks whose residual score exceeds tolerance; assign owners and request human approval where acceptance is proposed.")
		} else if result.Summary.Unknown > 0 || result.Summary.EvidenceExpired > 0 {
			facts.AIRecommendations = append(facts.AIRecommendations, "Prioritize controls with missing, unassessed, or expired evidence; link stored evidence and record human assessments.")
		} else if result.Summary.GapCount > 0 {
			facts.AIRecommendations = append(facts.AIRecommendations, "Review the deterministic gaps listed above with the responsible control, policy, and vendor owners.")
		} else if result.Summary.ControlsTotal > 0 {
			facts.AIRecommendations = append(facts.AIRecommendations, "No deterministic gaps were found in stored records; continue scheduled reviews and validate evidence freshness.")
		}
		facts.NextSteps = append(facts.NextSteps, "Open Security & Compliance → Overview to review posture, heatmaps, and recent assessment runs.")
	}
	return grc.FormatAssistantAnswer(topic, roleID, roleName, facts), true
}

func fmtTimePtr(t *time.Time) string {
	if t == nil {
		return "not set"
	}
	return t.UTC().Format("2006-01-02")
}

// compile-time reminder that this file only uses the embedded GRC store
// methods on db.Store; it does not expand agent permissions or tools.
var _ = db.ErrNotFound
