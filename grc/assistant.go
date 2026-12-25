package grc

import (
	"strings"
)

// AssistantFactSet is populated from stored GRC records by the server. The
// formatter keeps verified stored evidence, AI recommendations, and unknown or
// missing data visibly separated.
type AssistantFactSet struct {
	ProjectID         string
	FrameworkName     string
	FrameworkVersion  string
	VerifiedStored    []string
	VerifiedEvidence  []string
	AIRecommendations []string
	Unknowns          []string
	Limitations       []string
	NextSteps         []string
}

var assistantRoleNames = map[string]string{
	"security_auditor":         "Security Auditor",
	"data_analyst":             "Data Analyst",
	"researcher":               "Researcher",
	"report_writer":            "Report Writer",
	"blue_team":                "Blue Team",
	"independent_verification": "Independent Verification Assistant",
	"orchestrator":             "Orchestrator",
}

// ClassifyAssistantQuestion maps a GRC question to one of the existing ARES X
// agent roles and a GRC topic. It never creates a new agent or chatbot.
func ClassifyAssistantQuestion(question string) (topic, roleID, roleName string, handled bool) {
	q := strings.ToLower(strings.TrimSpace(question))
	if q == "" {
		return "", "", "", false
	}
	has := func(terms ...string) bool {
		for _, t := range terms {
			if strings.Contains(q, t) {
				return true
			}
		}
		return false
	}
	switch {
	case has("grc posture", "security posture", "compliance posture", "compliance overview", "overall posture", "governance posture", "posture summary", "what should i fix first"):
		return "posture", "orchestrator", assistantRoleNames["orchestrator"], true
	case has("missing evidence", "missing-evidence", "no evidence", "evidence expired", "expired evidence", "unassessed", "not assessed", "unknown control"):
		return "missing_evidence", "independent_verification", assistantRoleNames["independent_verification"], true
	case has("nist csf", "nist", "framework", "compliance posture", "compliance status", "compliance gap", "iso 27001", "soc 2", "pci dss", "owasp asvs", "gdpr", "dpdp"):
		return "framework_assessment", "security_auditor", assistantRoleNames["security_auditor"], true
	case has("risk register", "risk appetite", "top risks", "highest risks", "business risk", "residual risk", "risk score", "risk heatmap"):
		return "risk_register", "data_analyst", assistantRoleNames["data_analyst"], true
	case has("policy creation", "create a policy", "create policy", "draft policy", "policy lifecycle", "publish policy", "policy review", "policy exception", "policies"):
		return "policy_lifecycle", "security_auditor", assistantRoleNames["security_auditor"], true
	case has("overdue remediation", "overdue treatment", "overdue task", "past due", "overdue risk", "remediation status", "treatment plan", "overdue"):
		return "overdue_remediation", "blue_team", assistantRoleNames["blue_team"], true
	case has("vendor questionnaire", "vendor risk", "vendor assessment", "third party", "third-party", "supplier risk", "vendor review", "vendors"):
		return "vendor_questionnaire", "researcher", assistantRoleNames["researcher"], true
	case has("audit readiness", "audit-ready", "audit ready", "evidence package", "audit evidence", "ready for audit", "audit prep"):
		return "audit_readiness", "report_writer", assistantRoleNames["report_writer"], true
	}
	return "", "", "", false
}

// FormatAssistantAnswer produces a deterministic, grounded response from stored
// facts. Empty sections explicitly state that no stored data exists rather than
// inventing results.
func FormatAssistantAnswer(topic, roleID, roleName string, f AssistantFactSet) string {
	if roleName == "" {
		roleName = assistantRoleNames[roleID]
	}
	if roleName == "" {
		roleName = "Orchestrator"
	}
	title := map[string]string{
		"risk_register":        "Risk register",
		"framework_assessment": "Compliance framework assessment",
		"missing_evidence":     "Controls missing or expired evidence",
		"policy_lifecycle":     "Policy lifecycle",
		"overdue_remediation":  "Overdue remediation and treatment",
		"vendor_questionnaire": "Vendor risk and questionnaire",
		"audit_readiness":      "Audit readiness",
		"posture":              "GRC posture",
	}[topic]
	if title == "" {
		title = "GRC"
	}
	var sb strings.Builder
	sb.WriteString("**" + title + "** — answered by ARES X **" + roleName + "** using stored platform data.\n\n")
	if f.FrameworkName != "" {
		sb.WriteString("- **Framework:** " + f.FrameworkName + " " + f.FrameworkVersion + "\n")
	}
	if f.ProjectID != "" {
		sb.WriteString("- **Scope:** project `" + f.ProjectID + "`\n")
	}
	sb.WriteString("\n**Verified stored data (from ARES records / linked evidence)**\n")
	if len(f.VerifiedStored) == 0 && len(f.VerifiedEvidence) == 0 {
		sb.WriteString("- No matching stored GRC records were found.\n")
	} else {
		for _, line := range f.VerifiedStored {
			sb.WriteString("- " + line + "\n")
		}
		for _, line := range f.VerifiedEvidence {
			sb.WriteString("- Verified evidence reference: " + line + "\n")
		}
	}
	sb.WriteString("\n**AI recommendations (proposals only — require human validation)**\n")
	if len(f.AIRecommendations) == 0 {
		sb.WriteString("- No AI recommendations were generated. Deterministic stored values are shown above.\n")
	} else {
		for _, line := range f.AIRecommendations {
			sb.WriteString("- " + line + "\n")
		}
	}
	sb.WriteString("\n**Unknown / missing data (not treated as passing)**\n")
	if len(f.Unknowns) == 0 {
		sb.WriteString("- None identified in the queried records; this is not a certification or legal-compliance conclusion.\n")
	} else {
		for _, line := range f.Unknowns {
			sb.WriteString("- " + line + "\n")
		}
	}
	if len(f.Limitations) > 0 {
		sb.WriteString("\n**Limitations**\n")
		for _, line := range f.Limitations {
			sb.WriteString("- " + line + "\n")
		}
	}
	if len(f.NextSteps) > 0 {
		sb.WriteString("\n**Next steps**\n")
		for _, line := range f.NextSteps {
			sb.WriteString("- " + line + "\n")
		}
	}
	sb.WriteString("\n*Automated checks and AI suggestions never establish certification or legal compliance, and never expand agent permissions.*")
	return sb.String()
}
