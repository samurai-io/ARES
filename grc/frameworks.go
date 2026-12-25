package grc

import (
	"errors"
	"fmt"
	"strings"
)

// FrameworkSeed is a versioned framework plus its starter control catalog.
type FrameworkSeed struct {
	Framework Framework
	Controls  []Control
}

// BuiltinFrameworkCatalog returns ARES X's versioned starter library. Entries
// contain concise original summaries and canonical identifiers only; they do
// not redistribute copyrighted framework text. Organizations must import
// licensed full requirements from an authorized source when needed.
func BuiltinFrameworkCatalog() []FrameworkSeed {
	type ctl struct{ id, title, req, category string }
	build := func(f Framework, list []ctl) FrameworkSeed {
		controls := make([]Control, 0, len(list))
		for _, c := range list {
			controls = append(controls, Control{
				FrameworkName: f.Name, FrameworkVersion: f.Version,
				ControlID: c.id, Title: c.title, Requirement: c.req, Category: c.category,
				Method: "manual_and_evidence_review", Applicability: "organization_defined",
			})
		}
		return FrameworkSeed{Framework: f, Controls: controls}
	}

	return []FrameworkSeed{
		build(Framework{
			Name: "NIST Cybersecurity Framework (CSF)", Version: "2.0",
			Publisher: "NIST", License: "Public domain (U.S. Government work)",
			SourceURL:   "https://www.nist.gov/cyberframework",
			Description: "Starter governance, identify, protect, detect, respond, and recover outcome catalog. Use the official NIST publication for authoritative wording and implementation guidance.",
		}, []ctl{
			{"GV.RM-01", "Risk management objectives established", "Document risk management objectives, risk appetite, and tolerance with executive ownership.", "Govern"},
			{"GV.RR-01", "Roles and responsibilities assigned", "Assign cybersecurity risk accountability, ownership, and escalation paths.", "Govern"},
			{"ID.RA-01", "Asset and vulnerability inventory", "Identify and record assets, vulnerabilities, and associated business context.", "Identify"},
			{"PR.AA-01", "Identity and access managed", "Manage identities, credentials, and least-privilege access to assets and services.", "Protect"},
			{"PR.DS-01", "Data protection controls", "Protect data in transit and at rest according to classification and business need.", "Protect"},
			{"DE.CM-01", "Continuous monitoring", "Monitor networks, systems, and logs for adverse events and control drift.", "Detect"},
			{"RS.MA-01", "Incident response executed", "Execute and document incident triage, escalation, containment, and coordination.", "Respond"},
			{"RC.RP-01", "Recovery plan executed", "Restore affected services from recovery plans and validate restoration with evidence.", "Recover"},
		}),
		build(Framework{
			Name: "NIST SP 800-53", Version: "Rev. 5",
			Publisher: "NIST", License: "Public domain (U.S. Government work)",
			SourceURL:   "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final",
			Description: "Starter security and privacy control catalog. Use the official NIST control baselines for complete control text and tailoring.",
		}, []ctl{
			{"AC-2", "Account management", "Create, enable, modify, review, disable, and remove accounts through an authorized process.", "Access Control"},
			{"AC-6", "Least privilege", "Restrict users and services to the minimum privileges needed for assigned duties.", "Access Control"},
			{"AU-2", "Event logging", "Define and record auditable events needed for monitoring, investigation, and accountability.", "Audit and Accountability"},
			{"AU-6", "Audit record review", "Review and correlate audit records for inappropriate activity or control failures.", "Audit and Accountability"},
			{"CM-6", "Configuration settings", "Establish, document, and verify secure configuration baselines.", "Configuration Management"},
			{"IA-2", "Identification and authentication", "Uniquely identify and authenticate users and services before granting access.", "Identification and Authentication"},
			{"IR-4", "Incident handling", "Implement incident handling, containment, eradication, recovery, and post-incident review.", "Incident Response"},
			{"RA-5", "Vulnerability monitoring and scanning", "Scan, analyze, remediate, and verify vulnerabilities within defined timeframes.", "Risk Assessment"},
			{"SC-7", "Boundary protection", "Control and monitor network boundary traffic and block unauthorized communication.", "System and Communications Protection"},
			{"SI-2", "Flaw remediation", "Identify, prioritize, and remediate flaws using evidence of resolution.", "System and Information Integrity"},
		}),
		build(Framework{
			Name: "ISO/IEC 27001", Version: "2022",
			Publisher: "ISO/IEC", License: "Copyrighted standard; license required from ISO",
			SourceURL:   "https://www.iso.org/standard/27001",
			Description: "Starter Annex A theme reference catalog. Original concise summaries only; obtain the licensed standard for authoritative requirements.",
		}, []ctl{
			{"A.5.1", "Policies for information security", "Define, approve, publish, and review information security policies.", "Organizational Controls"},
			{"A.5.7", "Threat intelligence", "Collect and use relevant threat intelligence to inform controls.", "Organizational Controls"},
			{"A.5.19", "Supplier security", "Assess and manage information security risks in supplier relationships.", "Organizational Controls"},
			{"A.5.23", "Cloud service security", "Define and manage security responsibilities when using cloud services.", "Organizational Controls"},
			{"A.6.3", "Security awareness and training", "Provide role-relevant security education and record completion.", "People Controls"},
			{"A.8.2", "Privileged access rights", "Restrict and review privileged access rights.", "Technological Controls"},
			{"A.8.8", "Technical vulnerability management", "Identify, assess, and remediate technical vulnerabilities.", "Technological Controls"},
			{"A.8.15", "Logging", "Produce, protect, and retain event logs for monitoring and investigation.", "Technological Controls"},
			{"A.8.16", "Monitoring activities", "Monitor systems and networks for anomalous behavior and respond.", "Technological Controls"},
		}),
		build(Framework{
			Name: "CIS Critical Security Controls", Version: "v8.1",
			Publisher: "Center for Internet Security (CIS)", License: "CIS license terms apply; obtain authorized content from CIS",
			SourceURL:   "https://www.cisecurity.org/controls",
			Description: "Starter safeguard category catalog. Obtain official CIS safeguards and implementation groups under CIS licensing.",
		}, []ctl{
			{"1", "Inventory and control of enterprise assets", "Maintain an accurate inventory of authorized and unauthorized assets.", "Basic"},
			{"2", "Inventory and control of software assets", "Maintain and govern an inventory of authorized software and libraries.", "Basic"},
			{"3", "Data protection", "Classify data and protect it through encryption, access control, and retention.", "Foundational"},
			{"4", "Secure configuration", "Establish and enforce secure configuration baselines for assets.", "Foundational"},
			{"5", "Account management", "Manage identities, credentials, and access lifecycle.", "Foundational"},
			{"6", "Access control management", "Enforce least privilege and review access rights.", "Foundational"},
			{"7", "Continuous vulnerability management", "Identify, prioritize, remediate, and verify vulnerabilities.", "Foundational"},
			{"8", "Audit log management", "Collect, retain, review, and alert on audit logs.", "Foundational"},
			{"17", "Incident response management", "Maintain and exercise incident response plans and evidence handling.", "Organizational"},
		}),
		build(Framework{
			Name: "SOC 2 Trust Services Criteria", Version: "2017 (2022 points of focus)",
			Publisher: "AICPA", License: "AICPA copyrighted material; license required for full criteria",
			SourceURL:   "https://www.aicpa-cima.com/topic/audit-assurance/audit-and-assurance-greater-than-soc-2",
			Description: "Starter trust services criteria reference catalog. Original summaries only; obtain licensed AICPA criteria for audit use.",
		}, []ctl{
			{"CC6.1", "Logical access security", "Protect systems and data through logical access controls and authentication.", "Common Criteria"},
			{"CC6.6", "Boundary protection", "Protect against unauthorized external and internal threats at system boundaries.", "Common Criteria"},
			{"CC7.1", "Configuration and vulnerability detection", "Detect configuration changes and vulnerabilities that affect service commitments.", "Common Criteria"},
			{"CC7.2", "Monitoring and anomaly detection", "Monitor system components for anomalies and security events.", "Common Criteria"},
			{"CC7.3", "Security incident evaluation", "Evaluate security incidents, notify affected parties, and track remediation.", "Common Criteria"},
			{"CC8.1", "Change management", "Authorize, test, approve, and implement changes to infrastructure and software.", "Common Criteria"},
			{"A1.2", "Availability capacity and recovery", "Maintain capacity and recovery capabilities to meet availability commitments.", "Availability"},
		}),
		build(Framework{
			Name: "PCI DSS", Version: "v4.0.1",
			Publisher: "PCI Security Standards Council", License: "PCI SSC license terms apply; obtain official standard from PCI SSC",
			SourceURL:   "https://www.pcisecuritystandards.org/",
			Description: "Starter cardholder-data security requirement catalog. Original summaries only; assessment requires a qualified assessor where applicable.",
		}, []ctl{
			{"1.2", "Network security controls configured", "Configure and maintain network security controls to protect cardholder data.", "Build and Maintain Secure Network"},
			{"2.2", "Secure configurations", "Configure system components securely and manage defaults and credentials.", "Secure Configurations"},
			{"3.4", "Stored account data protection", "Protect stored account data using approved encryption and key management.", "Protect Stored Account Data"},
			{"5.2", "Malicious software prevention", "Deploy and maintain anti-malware mechanisms where applicable.", "Vulnerability Management"},
			{"6.3", "Security vulnerabilities identified and addressed", "Identify, risk-rank, and remediate vulnerabilities through secure development and patching.", "Vulnerability Management"},
			{"8.3", "Strong authentication", "Enforce strong authentication for users and administrative access.", "Identity and Access"},
			{"10.2", "Audit logs recorded", "Record audit logs for user access and administrative actions, protect and review them.", "Monitoring and Testing"},
			{"11.3", "Security posture tested", "Test the security posture through internal and external penetration or vulnerability assessments.", "Monitoring and Testing"},
		}),
		build(Framework{
			Name: "GDPR", Version: "Regulation (EU) 2016/679",
			Publisher: "European Union", License: "Official EU legal text; attribution and official EUR-Lex source apply",
			SourceURL:   "https://eur-lex.europa.eu/eli/reg/2016/679/oj",
			Description: "Starter data protection governance reference catalog. This is not legal advice; consult official text and qualified counsel.",
		}, []ctl{
			{"Art.5", "Data processing principles", "Process personal data lawfully, fairly, transparently, and only for specified purposes with storage limitation and security.", "Principles"},
			{"Art.6", "Lawful basis", "Identify and document a valid lawful basis for each processing activity.", "Lawfulness"},
			{"Art.25", "Data protection by design and default", "Implement technical and organizational measures and privacy-protective defaults.", "Accountability"},
			{"Art.30", "Processing records", "Maintain records of processing activities and make them available to authorities.", "Accountability"},
			{"Art.32", "Security of processing", "Apply risk-appropriate technical and organizational security measures.", "Security"},
			{"Art.33", "Breach notification", "Notify the supervisory authority of qualifying personal data breaches within required timelines.", "Breach Response"},
			{"Art.35", "Data protection impact assessment", "Perform DPIAs for high-risk processing and consult authorities where required.", "Risk"},
		}),
		build(Framework{
			Name: "India Digital Personal Data Protection Act", Version: "DPDP Act 2023",
			Publisher: "Government of India", License: "Government of India publication; refer to official Gazette text",
			SourceURL:   "https://www.meity.gov.in/data-protection-framework",
			Description: "Starter Indian personal data protection reference catalog. Not legal advice; refer to notified rules and official Gazette text.",
		}, []ctl{
			{"Sec.4", "Lawful processing of digital personal data", "Process digital personal data for a lawful purpose with consent or another permitted ground.", "Lawful Processing"},
			{"Sec.6", "Consent and notice", "Provide clear notice and obtain free, specific, informed, unconditional, and unambiguous consent.", "Consent"},
			{"Sec.8", "Data Fiduciary obligations", "Implement security safeguards, breach notification, grievance redressal, and data accuracy duties.", "Obligations"},
			{"Sec.9", "Children's data", "Process children's data only with verifiable parental consent and avoid tracking or behavioral advertising.", "Children"},
			{"Sec.10", "Significant Data Fiduciary duties", "Perform data protection impact assessments and audits where designated significant.", "Accountability"},
			{"Sec.11", "Data Principal rights", "Support access, correction, erasure, grievance redressal, and nomination rights.", "Rights"},
			{"Sec.16", "Cross-border transfer restrictions", "Restrict transfers to notified countries or territories as applicable.", "Transfers"},
		}),
		build(Framework{
			Name: "OWASP Application Security Verification Standard (ASVS)", Version: "5.0",
			Publisher: "OWASP Foundation", License: "Creative Commons Attribution-ShareAlike 4.0 (CC BY-SA 4.0)",
			SourceURL:   "https://owasp.org/www-project-application-security-verification-standard/",
			Description: "Starter application security verification chapter catalog. Use official ASVS with required attribution and share-alike terms.",
		}, []ctl{
			{"V1", "Encoding and sanitization", "Apply context-appropriate encoding and sanitization to untrusted input.", "Application Security"},
			{"V2", "Validation and business logic", "Validate input and enforce business logic and workflow limits.", "Application Security"},
			{"V3", "Web frontend security", "Configure browser security controls, CSP, CSRF protections, and safe rendering.", "Web Security"},
			{"V4", "API and web service security", "Authenticate, authorize, validate, and rate-limit web services and APIs.", "API Security"},
			{"V5", "File handling", "Validate uploaded files, store them safely, and prevent path traversal.", "Application Security"},
			{"V6", "Authentication", "Implement secure authentication, credential storage, MFA, and reset flows.", "Authentication"},
			{"V7", "Session management", "Protect session tokens, cookies, expiry, rotation, and logout behavior.", "Session Management"},
			{"V8", "Authorization", "Enforce least privilege, server-side access checks, and object-level authorization.", "Authorization"},
		}),
	}
}

type FrameworkImport struct {
	Framework           Framework `json:"framework"`
	Controls            []Control `json:"controls"`
	LicenseAcknowledged bool      `json:"license_acknowledged"`
}

// ValidateFrameworkImport validates operator-imported framework metadata and
// licensed requirement controls. The caller remains responsible for lawful use
// of any imported text.
func ValidateFrameworkImport(req FrameworkImport) (Framework, []Control, error) {
	f := req.Framework
	f.Name = strings.TrimSpace(f.Name)
	f.Version = strings.TrimSpace(f.Version)
	f.Publisher = strings.TrimSpace(f.Publisher)
	f.License = strings.TrimSpace(f.License)
	f.SourceURL = strings.TrimSpace(f.SourceURL)
	f.LicenseURL = strings.TrimSpace(f.LicenseURL)
	f.Description = strings.TrimSpace(f.Description)
	f.Builtin = false
	if f.Name == "" || f.Version == "" {
		return f, nil, errors.New("framework name and version are required")
	}
	if f.Publisher == "" || f.License == "" {
		return f, nil, errors.New("framework publisher and license are required")
	}
	if !req.LicenseAcknowledged {
		return f, nil, errors.New("license_acknowledged must be true to confirm you are authorized to import this framework content")
	}
	if len(req.Controls) == 0 {
		return f, nil, errors.New("at least one control is required")
	}
	if len(req.Controls) > 2000 {
		return f, nil, errors.New("import is limited to 2000 controls per framework")
	}
	seen := make(map[string]bool, len(req.Controls))
	controls := make([]Control, 0, len(req.Controls))
	for i, c := range req.Controls {
		c.ControlID = strings.TrimSpace(c.ControlID)
		c.Title = strings.TrimSpace(c.Title)
		c.Requirement = strings.TrimSpace(c.Requirement)
		c.Category = strings.TrimSpace(c.Category)
		c.Guidance = strings.TrimSpace(c.Guidance)
		c.Applicability = strings.TrimSpace(c.Applicability)
		c.DefaultOwner = strings.TrimSpace(c.DefaultOwner)
		c.Method = strings.TrimSpace(c.Method)
		c.RemediationRequirements = strings.TrimSpace(c.RemediationRequirements)
		if c.ControlID == "" || c.Title == "" || c.Requirement == "" {
			return f, nil, fmt.Errorf("control %d requires control_id, title, and requirement", i+1)
		}
		if len(c.ControlID) > 64 || len(c.Title) > 240 || len(c.Requirement) > 4000 {
			return f, nil, fmt.Errorf("control %d exceeds maximum field lengths", i+1)
		}
		key := strings.ToLower(c.ControlID)
		if seen[key] {
			return f, nil, fmt.Errorf("duplicate control_id %q in import", c.ControlID)
		}
		seen[key] = true
		c.ID = ""
		c.FrameworkID = ""
		c.FrameworkName = f.Name
		c.FrameworkVersion = f.Version
		controls = append(controls, c)
	}
	return f, controls, nil
}
