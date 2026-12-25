package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/samurai-io/ares/grc"
)

// GRCReportData is the full stored dataset supplied by the server for a
// point-in-time GRC report. Unknowns are never treated as passing.
type GRCReportData struct {
	Frameworks       []grc.Framework
	Controls         []grc.Control
	Assessments      []grc.ControlAssessment
	EvidenceMappings []grc.EvidenceMapping
	EvidenceRefs     []string
	Risks            []grc.Risk
	Treatments       []grc.Treatment
	Policies         []grc.Policy
	Exceptions       []grc.PolicyException
	Vendors          []grc.Vendor
	VendorAssess     []grc.VendorAssessment
	Approvals        []grc.GRCApproval
	Runs             []grc.AssessmentRun
	Findings         []grc.LinkedFinding
	Summary          grc.AssessmentSummary
	Gaps             []grc.Gap
}

// GRCReport is the portable, versioned report bundle for all GRC report types.
type GRCReport struct {
	ReportType        string                  `json:"report_type"`
	Title             string                  `json:"title"`
	GeneratedAt       time.Time               `json:"generated_at"`
	AssessmentDate    time.Time               `json:"assessment_date"`
	OrganizationID    string                  `json:"organization_id"`
	ProjectID         string                  `json:"project_id,omitempty"`
	Scope             string                  `json:"scope"`
	FrameworkVersions []string                `json:"framework_versions"`
	Summary           grc.AssessmentSummary   `json:"summary"`
	ExecutiveSummary  string                  `json:"executive_summary"`
	Risks             []grc.Risk              `json:"risks,omitempty"`
	Treatments        []grc.Treatment         `json:"treatments,omitempty"`
	Controls          []grc.Control           `json:"controls,omitempty"`
	Assessments       []grc.ControlAssessment `json:"assessments,omitempty"`
	EvidenceMappings  []grc.EvidenceMapping   `json:"evidence_mappings,omitempty"`
	EvidenceRefs      []string                `json:"evidence_refs"`
	Policies          []grc.Policy            `json:"policies,omitempty"`
	Exceptions        []grc.PolicyException   `json:"exceptions,omitempty"`
	Vendors           []grc.Vendor            `json:"vendors,omitempty"`
	VendorAssessments []grc.VendorAssessment  `json:"vendor_assessments,omitempty"`
	Approvals         []grc.GRCApproval       `json:"approvals,omitempty"`
	Findings          []grc.LinkedFinding     `json:"linked_findings,omitempty"`
	Gaps              []grc.Gap               `json:"gaps"`
	Unknowns          []string                `json:"unknowns"`
	Limitations       []string                `json:"limitations"`
}

var ValidGRCReportTypes = map[string]string{
	"enterprise_risk":            "Enterprise Risk Report",
	"treatment":                  "Risk Treatment Report",
	"compliance_gap":             "Compliance Gap Report",
	"control_assessment":         "Control Assessment Report",
	"policy_review":              "Policy Review Report",
	"vendor_risk":                "Vendor Risk Report",
	"executive_security_summary": "Executive Security Summary",
	"audit_evidence":             "Audit Evidence Package",
}

// BuildGRCReport selects relevant sections for a report type and always
// includes scope, framework versions, assessment date, unknowns, and limits.
func BuildGRCReport(reportType, projectID, orgID string, now time.Time, data GRCReportData) GRCReport {
	reportType = strings.ToLower(strings.TrimSpace(reportType))
	title, ok := ValidGRCReportTypes[reportType]
	if !ok {
		reportType = "executive_security_summary"
		title = ValidGRCReportTypes[reportType]
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	scope := "organization-wide (" + orgID + ")"
	if strings.TrimSpace(projectID) != "" {
		scope = "project " + projectID
	}
	rep := GRCReport{
		ReportType: reportType, Title: title, GeneratedAt: now, AssessmentDate: now,
		OrganizationID: orgID, ProjectID: projectID, Scope: scope,
		Summary: data.Summary, Gaps: nonNilGaps(data.Gaps),
		EvidenceRefs: append([]string{}, data.EvidenceRefs...),
		Findings:     append([]grc.LinkedFinding{}, data.Findings...),
	}
	seenFW := map[string]bool{}
	for _, f := range data.Frameworks {
		v := strings.TrimSpace(f.Name + " " + f.Version)
		if v != "" && !seenFW[v] {
			seenFW[v] = true
			rep.FrameworkVersions = append(rep.FrameworkVersions, v)
		}
	}
	if len(rep.FrameworkVersions) == 0 {
		rep.FrameworkVersions = []string{"none stored"}
	}
	rep.Limitations = []string{
		"Automated checks, stored evidence, and AI proposals never establish certification or legal compliance; qualified human review is required for any compliance conclusion.",
		"Missing, unassessed, or expired evidence is reported as unknown and is never treated as passing.",
		"Report reflects stored ARES records at the assessment date; no live testing, external audit, or vendor active testing was performed.",
		"Framework definitions are summary metadata/requirements only and do not reproduce copyrighted standard text; consult the official publisher for authoritative requirements.",
	}

	switch reportType {
	case "enterprise_risk", "executive_security_summary":
		rep.Risks = append([]grc.Risk{}, data.Risks...)
		rep.Policies = append([]grc.Policy{}, data.Policies...)
		rep.Treatments = append([]grc.Treatment{}, data.Treatments...)
		rep.Vendors = append([]grc.Vendor{}, data.Vendors...)
		rep.Controls = append([]grc.Control{}, data.Controls...)
		rep.Assessments = append([]grc.ControlAssessment{}, data.Assessments...)
	case "treatment":
		rep.Treatments = append([]grc.Treatment{}, data.Treatments...)
		rep.Risks = append([]grc.Risk{}, data.Risks...)
	case "compliance_gap", "control_assessment":
		rep.Controls = append([]grc.Control{}, data.Controls...)
		rep.Assessments = append([]grc.ControlAssessment{}, data.Assessments...)
		rep.EvidenceMappings = append([]grc.EvidenceMapping{}, data.EvidenceMappings...)
	case "policy_review":
		rep.Policies = append([]grc.Policy{}, data.Policies...)
		rep.Exceptions = append([]grc.PolicyException{}, data.Exceptions...)
	case "vendor_risk":
		rep.Vendors = append([]grc.Vendor{}, data.Vendors...)
		rep.VendorAssessments = append([]grc.VendorAssessment{}, data.VendorAssess...)
	case "audit_evidence":
		rep.EvidenceMappings = append([]grc.EvidenceMapping{}, data.EvidenceMappings...)
		rep.Assessments = append([]grc.ControlAssessment{}, data.Assessments...)
		rep.Controls = append([]grc.Control{}, data.Controls...)
		rep.Approvals = append([]grc.GRCApproval{}, data.Approvals...)
		rep.Policies = append([]grc.Policy{}, data.Policies...)
		rep.Vendors = append([]grc.Vendor{}, data.Vendors...)
	}

	rep.Unknowns = deriveGRCUnknowns(reportType, rep, data, now)
	rep.ExecutiveSummary = buildGRCExecutiveSummary(rep, now)
	if rep.EvidenceRefs == nil {
		rep.EvidenceRefs = []string{}
	}
	if rep.Unknowns == nil {
		rep.Unknowns = []string{}
	}
	if rep.Gaps == nil {
		rep.Gaps = []grc.Gap{}
	}
	return rep
}

func nonNilGaps(in []grc.Gap) []grc.Gap {
	if in == nil {
		return []grc.Gap{}
	}
	out := append([]grc.Gap{}, in...)
	return out
}

func deriveGRCUnknowns(reportType string, rep GRCReport, data GRCReportData, now time.Time) []string {
	var out []string
	add := func(s string) { out = append(out, s) }
	for _, a := range data.Assessments {
		if a.Status == grc.ControlNotAssessed || a.Status == grc.ControlEvidenceExpired {
			add(fmt.Sprintf("Control assessment %s (%s) is %s; treated as unknown/not passing.", a.ID, a.ControlID, a.Status))
		}
		if a.ValidationStatus == "pending" {
			add(fmt.Sprintf("Control assessment %s has an unvalidated AI proposal (%s); not applied.", a.ID, a.ProposedStatus))
		}
	}
	if len(data.Assessments) == 0 && len(data.Controls) > 0 {
		add("No control assessments are stored; all stored controls are unknown/not assessed.")
	}
	if len(data.Controls) == 0 {
		add("No controls are stored for this scope; compliance status is unknown.")
	}
	for _, l := range data.EvidenceMappings {
		if grc.EffectiveLinkStatus(l, now) != "valid" {
			add(fmt.Sprintf("Evidence mapping %s for control %s is %s.", l.ID, l.ControlID, grc.EffectiveLinkStatus(l, now)))
		}
	}
	for _, r := range data.Risks {
		if r.AcceptanceStatus == "pending" {
			add(fmt.Sprintf("Risk %q acceptance is pending human approval.", r.Title))
		}
		if r.ReviewDeadline != nil && !r.ReviewDeadline.After(now) && r.Status != grc.RiskStatusClosed && r.Status != grc.RiskStatusAccepted {
			add(fmt.Sprintf("Risk %q review deadline passed on %s.", r.Title, r.ReviewDeadline.UTC().Format("2006-01-02")))
		}
	}
	for _, t := range data.Treatments {
		if t.Status == grc.TreatmentClosed || t.Status == grc.TreatmentCancelled {
			continue
		}
		if t.DueDate != nil && !t.DueDate.After(now) {
			add(fmt.Sprintf("Treatment %s is overdue since %s (status %s).", t.ID, t.DueDate.UTC().Format("2006-01-02"), t.Status))
		}
		if t.Status == grc.TreatmentVerificationPending || (t.Status != grc.TreatmentVerified && t.Status != grc.TreatmentClosed && len(t.VerificationEvidenceIDs) == 0) {
			add(fmt.Sprintf("Treatment %s lacks evidence-backed human verification for closure.", t.ID))
		}
	}
	for _, p := range data.Policies {
		due := p.NextReviewAt
		if due == nil {
			due = p.ReviewDeadline
		}
		if (p.LifecycleState == grc.PolicyPublished || p.LifecycleState == grc.PolicyPeriodicReview) && due != nil && !due.After(now) {
			add(fmt.Sprintf("Policy %q review is overdue (due %s).", p.Title, due.UTC().Format("2006-01-02")))
		}
	}
	for _, ex := range data.Exceptions {
		if ex.Status == "approved" && ex.ExpiresAt != nil && !ex.ExpiresAt.After(now) {
			add(fmt.Sprintf("Policy exception %s expired on %s.", ex.ID, ex.ExpiresAt.UTC().Format("2006-01-02")))
		}
	}
	for _, v := range data.Vendors {
		if v.NextReviewAt != nil && !v.NextReviewAt.After(now) && v.Status != "offboarded" && v.Status != "rejected" {
			add(fmt.Sprintf("Vendor %q review is overdue since %s.", v.Name, v.NextReviewAt.UTC().Format("2006-01-02")))
		}
		if v.OnboardingStatus == "pending_approval" {
			add(fmt.Sprintf("Vendor %q onboarding approval is pending.", v.Name))
		}
	}
	for _, a := range data.VendorAssess {
		if a.Status == "pending_review" {
			add(fmt.Sprintf("Vendor assessment %s is pending human validation.", a.ID))
		}
		if len(a.EvidenceIDs) == 0 {
			add(fmt.Sprintf("Vendor assessment %s has no evidence references.", a.ID))
		}
	}
	pending := 0
	for _, a := range data.Approvals {
		if a.Status == grc.ApprovalPending {
			pending++
			add(fmt.Sprintf("Approval %s (%s for %s %s) is pending authorized human decision.", a.ID, a.Action, a.ResourceType, a.ResourceID))
		}
	}
	if len(data.EvidenceRefs) == 0 && (reportType == "audit_evidence" || reportType == "executive_security_summary") {
		add("No stored evidence references are available; audit evidence coverage is unknown.")
	}
	if len(out) == 0 {
		add("No unknown/missing data was detected in the selected stored records; this does not establish certification or legal compliance.")
	}
	// dedupe preserving order
	seen := map[string]bool{}
	uniq := out[:0]
	for _, u := range out {
		if !seen[u] {
			seen[u] = true
			uniq = append(uniq, u)
		}
	}
	return uniq
}

func buildGRCExecutiveSummary(rep GRCReport, now time.Time) string {
	s := rep.Summary
	var sb strings.Builder
	fmt.Fprintf(&sb, "As of %s, scope %s: %d control(s) assessed of %d stored; %d effective, %d partially effective, %d ineffective, %d unknown, %d with expired evidence. ",
		now.UTC().Format("2006-01-02"), rep.Scope, s.ControlsAssessed, s.ControlsTotal, s.Effective, s.PartiallyEffective, s.Ineffective, s.Unknown, s.EvidenceExpired)
	fmt.Fprintf(&sb, "Risks: %d open (%d high, %d overdue); treatments: %d open (%d overdue); policies: %d published (%d overdue); vendors: %d overdue review; pending approvals: %d; deterministic gaps: %d. ",
		s.OpenRisks, s.HighRisks, s.OverdueRisks, s.OpenTreatments, s.OverdueTreatments, s.PublishedPolicies, s.OverduePolicies, s.OverdueVendors, s.PendingApprovals, s.GapCount)
	sb.WriteString("Unknown or missing evidence is not treated as passing, and this report is not a certification or legal compliance opinion.")
	return sb.String()
}

func RenderGRCJSON(rep GRCReport) ([]byte, error) { return json.MarshalIndent(rep, "", "  ") }

func RenderGRCMarkdown(rep GRCReport) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "# %s\n\n- **Report type:** `%s`\n- **Scope:** %s\n- **Organization:** %s\n- **Framework versions:** %s\n- **Assessment date:** %s\n- **Generated at:** %s\n\n## Executive Summary\n\n%s\n",
		rep.Title, rep.ReportType, rep.Scope, rep.OrganizationID, strings.Join(rep.FrameworkVersions, "; "),
		rep.AssessmentDate.UTC().Format(time.RFC3339), rep.GeneratedAt.UTC().Format(time.RFC3339), rep.ExecutiveSummary)
	if len(rep.Risks) > 0 {
		sb.WriteString("\n## Enterprise Risks\n\n| ID | Title | Owner | Inherent | Residual | Appetite | Tolerance | Status | Acceptance |\n|---|---|---|---|---|---|---|---|---|\n")
		for _, r := range rep.Risks {
			fmt.Fprintf(&sb, "| %s | %s | %s | %d | %d | %d | %d | %s | %s |\n", r.ID, escMD(r.Title), escMD(r.Owner), r.InherentScore, r.ResidualScore, r.AppetiteThreshold, r.ToleranceThreshold, r.Status, r.AcceptanceStatus)
		}
	}
	if len(rep.Treatments) > 0 {
		sb.WriteString("\n## Risk Treatments\n\n| ID | Risk | Strategy | Status | Owner | Due | Task | Verified By | Evidence |\n|---|---|---|---|---|---|---|---|---|\n")
		for _, t := range rep.Treatments {
			fmt.Fprintf(&sb, "| %s | %s | %s | %s | %s | %s | %s | %s | %s |\n", t.ID, t.RiskID, t.Strategy, t.Status, escMD(t.Owner), ptrDate(t.DueDate), t.TaskID, t.VerifiedBy, strings.Join(t.VerificationEvidenceIDs, ", "))
		}
	}
	if len(rep.Controls) > 0 {
		sb.WriteString("\n## Controls\n\n| ID | Framework | Control | Title | Category | Requirement |\n|---|---|---|---|---|---|\n")
		for _, c := range rep.Controls {
			fmt.Fprintf(&sb, "| %s | %s %s | %s | %s | %s | %s |\n", c.ID, escMD(c.FrameworkName), escMD(c.FrameworkVersion), escMD(c.ControlID), escMD(c.Title), escMD(c.Category), escMD(c.Requirement))
		}
	}
	if len(rep.Assessments) > 0 {
		sb.WriteString("\n## Control Assessments\n\n| ID | Control | Status | Validation | Owner | Assessed By | Evidence IDs | Notes |\n|---|---|---|---|---|---|---|---|\n")
		for _, a := range rep.Assessments {
			fmt.Fprintf(&sb, "| %s | %s | %s | %s | %s | %s | %s | %s |\n", a.ID, a.ControlID, a.Status, a.ValidationStatus, escMD(a.Owner), escMD(a.AssessedBy), strings.Join(a.EvidenceIDs, ", "), escMD(a.Notes))
		}
	}
	if len(rep.EvidenceMappings) > 0 {
		sb.WriteString("\n## Evidence Mappings\n\n| ID | Control | Assessment | Evidence | Kind | Digest | Source | Status | Expires |\n|---|---|---|---|---|---|---|---|---|\n")
		for _, e := range rep.EvidenceMappings {
			fmt.Fprintf(&sb, "| %s | %s | %s | %s | %s | %s | %s | %s | %s |\n", e.ID, e.ControlID, e.AssessmentID, e.EvidenceID, escMD(e.EvidenceKind), escMD(e.EvidenceDigest), escMD(e.EvidenceSource), e.Status, ptrDate(e.ExpiresAt))
		}
	}
	if len(rep.Policies) > 0 {
		sb.WriteString("\n## Policies\n\n| ID | Title | Category | State | Version | Owner | Approved By | Approval | Next Review |\n|---|---|---|---|---|---|---|---|---|\n")
		for _, p := range rep.Policies {
			due := p.NextReviewAt
			if due == nil {
				due = p.ReviewDeadline
			}
			fmt.Fprintf(&sb, "| %s | %s | %s | %s | %d | %s | %s | %s | %s |\n", p.ID, escMD(p.Title), p.Category, p.LifecycleState, p.CurrentVersion, escMD(p.Owner), escMD(p.ApprovedBy), p.ApprovalID, ptrDate(due))
		}
	}
	if len(rep.Exceptions) > 0 {
		sb.WriteString("\n## Policy Exceptions\n\n| ID | Policy | Status | Reason | Scope | Compensating Controls | Expires |\n|---|---|---|---|---|---|---|\n")
		for _, ex := range rep.Exceptions {
			fmt.Fprintf(&sb, "| %s | %s | %s | %s | %s | %s | %s |\n", ex.ID, ex.PolicyID, ex.Status, escMD(ex.Reason), escMD(ex.Scope), escMD(ex.CompensatingControls), ptrDate(ex.ExpiresAt))
		}
	}
	if len(rep.Vendors) > 0 {
		sb.WriteString("\n## Vendors\n\n| ID | Name | Status | Onboarding | Criticality | Data Access | Risk Score | Rating | Owner | Next Review |\n|---|---|---|---|---|---|---|---|---|---|\n")
		for _, v := range rep.Vendors {
			fmt.Fprintf(&sb, "| %s | %s | %s | %s | %s | %s | %d | %s | %s | %s |\n", v.ID, escMD(v.Name), v.Status, v.OnboardingStatus, v.BusinessCriticality, escMD(v.DataAccessClassification), v.RiskScore, v.RiskRating, escMD(v.Owner), ptrDate(v.NextReviewAt))
		}
	}
	if len(rep.VendorAssessments) > 0 {
		sb.WriteString("\n## Vendor Assessments\n\n| ID | Vendor | Status | Score | Rating | Questions | Assessor | Evidence IDs |\n|---|---|---|---|---|---|---|---|\n")
		for _, a := range rep.VendorAssessments {
			fmt.Fprintf(&sb, "| %s | %s | %s | %d | %s | %d | %s | %s |\n", a.ID, a.VendorID, a.Status, a.Score, a.RiskRating, len(a.Questionnaire), escMD(a.Assessor), strings.Join(a.EvidenceIDs, ", "))
		}
	}
	if len(rep.Approvals) > 0 {
		sb.WriteString("\n## Approvals\n\n| ID | Action | Resource | Status | Requested By | Decided By | Decided At | Rationale |\n|---|---|---|---|---|---|---|---|\n")
		for _, a := range rep.Approvals {
			fmt.Fprintf(&sb, "| %s | %s | %s:%s | %s | %s | %s | %s | %s |\n", a.ID, a.Action, a.ResourceType, a.ResourceID, a.Status, escMD(a.RequestedBy), escMD(a.DecidedBy), ptrDate(a.DecidedAt), escMD(a.Rationale))
		}
	}
	if len(rep.Findings) > 0 {
		sb.WriteString("\n## Linked Verification Findings\n\n| ID | Title | Severity | Status | Task |\n|---|---|---|---|---|\n")
		for _, f := range rep.Findings {
			fmt.Fprintf(&sb, "| %s | %s | %s | %s | %s |\n", f.ID, escMD(f.Title), f.Severity, f.Status, f.TaskID)
		}
	}
	if len(rep.Gaps) > 0 {
		sb.WriteString("\n## Deterministic Gaps\n\n")
		for _, g := range rep.Gaps {
			fmt.Fprintf(&sb, "- **[%s]** `%s` (%s %s): %s\n", g.Severity, g.Kind, g.ResourceType, g.ResourceID, g.Message)
		}
	}
	sb.WriteString("\n## Evidence References\n\n")
	if len(rep.EvidenceRefs) == 0 {
		sb.WriteString("- No stored evidence references in this scope.\n")
	} else {
		for _, e := range rep.EvidenceRefs {
			sb.WriteString("- " + e + "\n")
		}
	}
	sb.WriteString("\n## Unknowns and Missing Data\n\n")
	for _, u := range rep.Unknowns {
		sb.WriteString("- " + u + "\n")
	}
	sb.WriteString("\n## Limitations\n\n")
	for _, l := range rep.Limitations {
		sb.WriteString("- " + l + "\n")
	}
	return sb.String()
}

func RenderGRCCSV(rep GRCReport) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"report_type", "scope", "framework_versions", "assessment_date", "generated_at", "record_type", "id", "name", "status", "score", "owner", "evidence_refs", "details", "unknowns", "limitations"})
	meta := []string{rep.ReportType, rep.Scope, strings.Join(rep.FrameworkVersions, "; "), rep.AssessmentDate.UTC().Format(time.RFC3339), rep.GeneratedAt.UTC().Format(time.RFC3339)}
	unknownText := strings.Join(rep.Unknowns, " | ")
	limitText := strings.Join(rep.Limitations, " | ")
	writeRow := func(recType, id, name, status, score, owner, ev, details string) {
		row := append(append([]string{}, meta...), recType, id, name, status, score, owner, ev, details, unknownText, limitText)
		for i := range row {
			row[i] = csvSafe(row[i])
		}
		_ = w.Write(row)
	}
	for _, r := range rep.Risks {
		writeRow("risk", r.ID, r.Title, r.Status, fmt.Sprintf("inherent=%d;residual=%d;appetite=%d;tolerance=%d", r.InherentScore, r.ResidualScore, r.AppetiteThreshold, r.ToleranceThreshold), r.Owner, strings.Join(r.FindingIDs, ";"), "acceptance="+r.AcceptanceStatus+"; strategy="+r.TreatmentStrategy+"; description="+r.Description)
	}
	for _, t := range rep.Treatments {
		writeRow("treatment", t.ID, t.Description, t.Status, fmt.Sprintf("expected_residual=%d", t.ExpectedResidualScore), t.Owner, strings.Join(t.VerificationEvidenceIDs, ";"), "risk="+t.RiskID+"; strategy="+t.Strategy+"; due="+ptrDate(t.DueDate)+"; task="+t.TaskID)
	}
	for _, c := range rep.Controls {
		writeRow("control", c.ID, c.Title, "", "", c.DefaultOwner, "", "framework="+c.FrameworkName+" "+c.FrameworkVersion+"; control_id="+c.ControlID+"; requirement="+c.Requirement)
	}
	for _, a := range rep.Assessments {
		writeRow("control_assessment", a.ID, a.ControlID, a.Status, "", a.Owner, strings.Join(a.EvidenceIDs, ";"), "validation="+a.ValidationStatus+"; assessed_by="+a.AssessedBy+"; notes="+a.Notes)
	}
	for _, e := range rep.EvidenceMappings {
		writeRow("evidence_mapping", e.ID, e.ControlID, e.Status, "", e.LinkedBy, e.EvidenceID, "evidence_digest="+e.EvidenceDigest+"; kind="+e.EvidenceKind+"; expires="+ptrDate(e.ExpiresAt)+"; source="+e.EvidenceSource)
	}
	for _, p := range rep.Policies {
		due := p.NextReviewAt
		if due == nil {
			due = p.ReviewDeadline
		}
		writeRow("policy", p.ID, p.Title, p.LifecycleState, fmt.Sprintf("version=%d", p.CurrentVersion), p.Owner, "", "category="+p.Category+"; approved_by="+p.ApprovedBy+"; next_review="+ptrDate(due))
	}
	for _, ex := range rep.Exceptions {
		writeRow("policy_exception", ex.ID, ex.PolicyID, ex.Status, "", ex.DecidedBy, "", "reason="+ex.Reason+"; scope="+ex.Scope+"; compensating="+ex.CompensatingControls+"; expires="+ptrDate(ex.ExpiresAt))
	}
	for _, v := range rep.Vendors {
		writeRow("vendor", v.ID, v.Name, v.Status, fmt.Sprintf("risk_score=%d;rating=%s", v.RiskScore, v.RiskRating), v.Owner, strings.Join(v.AssessmentEvidenceIDs, ";"), "criticality="+v.BusinessCriticality+"; data_access="+v.DataAccessClassification+"; onboarding="+v.OnboardingStatus+"; next_review="+ptrDate(v.NextReviewAt))
	}
	for _, a := range rep.VendorAssessments {
		writeRow("vendor_assessment", a.ID, a.VendorID, a.Status, fmt.Sprintf("score=%d;rating=%s", a.Score, a.RiskRating), a.Assessor, strings.Join(a.EvidenceIDs, ";"), fmt.Sprintf("questions=%d;notes=%s", len(a.Questionnaire), a.Notes))
	}
	for _, a := range rep.Approvals {
		writeRow("approval", a.ID, a.ResourceType+":"+a.ResourceID, a.Status, "", a.DecidedBy, "", "action="+a.Action+"; requested_by="+a.RequestedBy+"; rationale="+a.Rationale)
	}
	for _, f := range rep.Findings {
		writeRow("linked_finding", f.ID, f.Title, f.Status, "", "", "", "severity="+f.Severity+"; task="+f.TaskID)
	}
	for _, g := range rep.Gaps {
		writeRow("gap", g.ResourceID, g.Message, g.Kind, "-", "", "", "severity="+g.Severity+"; resource="+g.ResourceType)
	}
	if len(rep.Risks)+len(rep.Treatments)+len(rep.Controls)+len(rep.Assessments)+len(rep.EvidenceMappings)+len(rep.Policies)+len(rep.Exceptions)+len(rep.Vendors)+len(rep.VendorAssessments)+len(rep.Approvals)+len(rep.Findings)+len(rep.Gaps) == 0 {
		writeRow("summary", "", rep.Title, "", "", "", strings.Join(rep.EvidenceRefs, ";"), rep.ExecutiveSummary)
	}
	w.Flush()
	return buf.Bytes(), w.Error()
}

// csvSafe neutralizes cells that spreadsheet applications could interpret as
// formulas (CSV injection) by prefixing them with a single quote.
func csvSafe(s string) string {
	if s == "" {
		return s
	}
	if s[0] == '\t' || s[0] == '\r' || s[0] == '\n' {
		return "'" + s
	}
	trimmed := strings.TrimLeft(s, " \t\r\n")
	if trimmed != "" && strings.ContainsRune("=+-@", rune(trimmed[0])) {
		return "'" + s
	}
	return s
}

func escMD(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}

func ptrDate(t *time.Time) string {
	if t == nil {
		return "not set"
	}
	return t.UTC().Format("2006-01-02")
}
