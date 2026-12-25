package db

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/samurai-io/ares/grc"
)

func grcOrg(org string) string {
	if strings.TrimSpace(org) == "" {
		return grc.DefaultOrganization
	}
	return strings.TrimSpace(org)
}

func (m *MemoryStore) UpsertFramework(_ context.Context, f grc.Framework) (grc.Framework, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if strings.TrimSpace(f.Name) == "" || strings.TrimSpace(f.Version) == "" {
		return grc.Framework{}, grc.ErrValidation("framework name and version are required")
	}
	for _, ex := range m.grcFrameworks {
		if strings.EqualFold(ex.Name, f.Name) && ex.Version == f.Version {
			if f.ID != "" && f.ID != ex.ID {
				return grc.Framework{}, ErrConflict
			}
			f.ID = ex.ID
			if f.CreatedAt.IsZero() {
				f.CreatedAt = ex.CreatedAt
			}
		}
	}
	now := time.Now().UTC()
	if f.ID == "" {
		f.ID = ensureID("")
	}
	if f.CreatedAt.IsZero() {
		f.CreatedAt = now
	}
	m.grcFrameworks[f.ID] = f
	return f, nil
}

func (m *MemoryStore) GetFramework(_ context.Context, id string) (grc.Framework, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	f, ok := m.grcFrameworks[id]
	if !ok {
		return grc.Framework{}, ErrNotFound
	}
	return f, nil
}

func (m *MemoryStore) ListFrameworks(_ context.Context) ([]grc.Framework, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]grc.Framework, 0, len(m.grcFrameworks))
	for _, f := range m.grcFrameworks {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name+out[i].Version < out[j].Name+out[j].Version })
	return out, nil
}

func (m *MemoryStore) UpsertControl(_ context.Context, c grc.Control) (grc.Control, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if strings.TrimSpace(c.FrameworkID) == "" || strings.TrimSpace(c.ControlID) == "" || strings.TrimSpace(c.Title) == "" {
		return grc.Control{}, grc.ErrValidation("framework_id, control_id, and title are required")
	}
	f, ok := m.grcFrameworks[c.FrameworkID]
	if !ok {
		return grc.Control{}, ErrNotFound
	}
	for _, ex := range m.grcControls {
		if ex.FrameworkID == c.FrameworkID && strings.EqualFold(ex.ControlID, c.ControlID) {
			if c.ID != "" && c.ID != ex.ID {
				return grc.Control{}, ErrConflict
			}
			c.ID = ex.ID
			if c.CreatedAt.IsZero() {
				c.CreatedAt = ex.CreatedAt
			}
		}
	}
	if c.ID == "" {
		c.ID = ensureID("")
	}
	if c.CreatedAt.IsZero() {
		c.CreatedAt = time.Now().UTC()
	}
	c.FrameworkName = f.Name
	c.FrameworkVersion = f.Version
	m.grcControls[c.ID] = c
	return c, nil
}

func (m *MemoryStore) GetControl(_ context.Context, id string) (grc.Control, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	c, ok := m.grcControls[id]
	if !ok {
		return grc.Control{}, ErrNotFound
	}
	return c, nil
}

func (m *MemoryStore) ListControls(_ context.Context, frameworkID string) ([]grc.Control, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []grc.Control
	for _, c := range m.grcControls {
		if frameworkID == "" || c.FrameworkID == frameworkID {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].FrameworkName != out[j].FrameworkName {
			return out[i].FrameworkName < out[j].FrameworkName
		}
		if out[i].FrameworkVersion != out[j].FrameworkVersion {
			return out[i].FrameworkVersion < out[j].FrameworkVersion
		}
		return out[i].ControlID < out[j].ControlID
	})
	return out, nil
}

func (m *MemoryStore) CreateControlAssessment(_ context.Context, a grc.ControlAssessment) (grc.ControlAssessment, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	if a.ID == "" {
		a.ID = ensureID("")
	}
	if a.OrganizationID == "" {
		a.OrganizationID = grc.DefaultOrganization
	}
	if a.Status == "" {
		a.Status = grc.ControlNotAssessed
	}
	if a.ValidationStatus == "" {
		a.ValidationStatus = "not_required"
	}
	if a.EvidenceIDs == nil {
		a.EvidenceIDs = []string{}
	}
	if a.FindingIDs == nil {
		a.FindingIDs = []string{}
	}
	a.CreatedAt, a.UpdatedAt = now, now
	m.grcAssessments[a.ID] = a
	return a, nil
}

func (m *MemoryStore) GetControlAssessment(_ context.Context, id string) (grc.ControlAssessment, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	a, ok := m.grcAssessments[id]
	if !ok {
		return grc.ControlAssessment{}, ErrNotFound
	}
	return a, nil
}

func (m *MemoryStore) ListControlAssessments(_ context.Context, projectID, controlID string) ([]grc.ControlAssessment, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []grc.ControlAssessment
	for _, a := range m.grcAssessments {
		if projectID != "" && a.ProjectID != projectID {
			continue
		}
		if controlID != "" && a.ControlID != controlID {
			continue
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *MemoryStore) UpdateControlAssessment(_ context.Context, a grc.ControlAssessment) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.grcAssessments[a.ID]; !ok {
		return ErrNotFound
	}
	a.UpdatedAt = time.Now().UTC()
	m.grcAssessments[a.ID] = a
	return nil
}

func (m *MemoryStore) CreateEvidenceMapping(_ context.Context, e grc.EvidenceMapping) (grc.EvidenceMapping, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	if e.ID == "" {
		e.ID = ensureID("")
	}
	if e.OrganizationID == "" {
		e.OrganizationID = grc.DefaultOrganization
	}
	if e.Status == "" {
		e.Status = "valid"
	}
	e.CreatedAt, e.UpdatedAt = now, now
	m.grcEvidence[e.ID] = e
	return e, nil
}

func (m *MemoryStore) GetEvidenceMapping(_ context.Context, id string) (grc.EvidenceMapping, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	e, ok := m.grcEvidence[id]
	if !ok {
		return grc.EvidenceMapping{}, ErrNotFound
	}
	return e, nil
}

func (m *MemoryStore) ListEvidenceMappings(_ context.Context, projectID, controlID, assessmentID string) ([]grc.EvidenceMapping, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []grc.EvidenceMapping
	for _, e := range m.grcEvidence {
		if projectID != "" && e.ProjectID != projectID {
			continue
		}
		if controlID != "" && e.ControlID != controlID {
			continue
		}
		if assessmentID != "" && e.AssessmentID != assessmentID {
			continue
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *MemoryStore) UpdateEvidenceMapping(_ context.Context, e grc.EvidenceMapping) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.grcEvidence[e.ID]; !ok {
		return ErrNotFound
	}
	e.UpdatedAt = time.Now().UTC()
	m.grcEvidence[e.ID] = e
	return nil
}

func (m *MemoryStore) CreateRisk(_ context.Context, r grc.Risk) (grc.Risk, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	if r.ID == "" {
		r.ID = ensureID("")
	}
	r.OrganizationID = grcOrg(r.OrganizationID)
	if r.Status == "" {
		r.Status = grc.RiskStatusOpen
	}
	if r.AcceptanceStatus == "" {
		r.AcceptanceStatus = "none"
	}
	if r.AssetIDs == nil {
		r.AssetIDs = []string{}
	}
	if r.FindingIDs == nil {
		r.FindingIDs = []string{}
	}
	if r.History == nil {
		r.History = []grc.RiskHistoryEntry{}
	}
	r.CreatedAt, r.UpdatedAt = now, now
	m.grcRisks[r.ID] = r
	return r, nil
}

func (m *MemoryStore) GetRisk(_ context.Context, id string) (grc.Risk, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	r, ok := m.grcRisks[id]
	if !ok {
		return grc.Risk{}, ErrNotFound
	}
	return r, nil
}

func (m *MemoryStore) ListRisks(_ context.Context, projectID string) ([]grc.Risk, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []grc.Risk
	for _, r := range m.grcRisks {
		if projectID == "" || r.ProjectID == projectID {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *MemoryStore) UpdateRisk(_ context.Context, r grc.Risk) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.grcRisks[r.ID]; !ok {
		return ErrNotFound
	}
	r.UpdatedAt = time.Now().UTC()
	m.grcRisks[r.ID] = r
	return nil
}

func (m *MemoryStore) DeleteRisk(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.grcRisks[id]; !ok {
		return ErrNotFound
	}
	delete(m.grcRisks, id)
	for tid, t := range m.grcTreatments {
		if t.RiskID == id {
			delete(m.grcTreatments, tid)
		}
	}
	return nil
}

func (m *MemoryStore) CreatePolicy(_ context.Context, p grc.Policy) (grc.Policy, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	if p.ID == "" {
		p.ID = ensureID("")
	}
	p.OrganizationID = grcOrg(p.OrganizationID)
	if p.LifecycleState == "" {
		p.LifecycleState = grc.PolicyDraft
	}
	if p.CurrentVersion <= 0 {
		p.CurrentVersion = 1
	}
	p.CreatedAt, p.UpdatedAt = now, now
	m.grcPolicies[p.ID] = p
	return p, nil
}

func (m *MemoryStore) GetPolicy(_ context.Context, id string) (grc.Policy, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	p, ok := m.grcPolicies[id]
	if !ok {
		return grc.Policy{}, ErrNotFound
	}
	return p, nil
}

func (m *MemoryStore) ListPolicies(_ context.Context, projectID string) ([]grc.Policy, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []grc.Policy
	for _, p := range m.grcPolicies {
		if projectID == "" || p.ProjectID == projectID {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *MemoryStore) UpdatePolicy(_ context.Context, p grc.Policy) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.grcPolicies[p.ID]; !ok {
		return ErrNotFound
	}
	p.UpdatedAt = time.Now().UTC()
	m.grcPolicies[p.ID] = p
	return nil
}

func (m *MemoryStore) CreatePolicyVersion(_ context.Context, v grc.PolicyVersion) (grc.PolicyVersion, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.grcPolicies[v.PolicyID]; !ok {
		return grc.PolicyVersion{}, ErrNotFound
	}
	for _, ex := range m.grcPolicyVersions[v.PolicyID] {
		if ex.Version == v.Version {
			return grc.PolicyVersion{}, ErrConflict
		}
	}
	now := time.Now().UTC()
	if v.ID == "" {
		v.ID = ensureID("")
	}
	if v.Status == "" {
		v.Status = "draft"
	}
	v.CreatedAt = now
	m.grcPolicyVersions[v.PolicyID] = append(m.grcPolicyVersions[v.PolicyID], v)
	return v, nil
}

func (m *MemoryStore) UpdatePolicyVersion(_ context.Context, v grc.PolicyVersion) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	versions := m.grcPolicyVersions[v.PolicyID]
	for i := range versions {
		if versions[i].ID == v.ID {
			versions[i] = v
			m.grcPolicyVersions[v.PolicyID] = versions
			return nil
		}
	}
	return ErrNotFound
}

func (m *MemoryStore) ListPolicyVersions(_ context.Context, policyID string) ([]grc.PolicyVersion, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	versions := m.grcPolicyVersions[policyID]
	out := append([]grc.PolicyVersion(nil), versions...)
	sort.Slice(out, func(i, j int) bool { return out[i].Version < out[j].Version })
	return out, nil
}

func (m *MemoryStore) CreatePolicyException(_ context.Context, e grc.PolicyException) (grc.PolicyException, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	if e.ID == "" {
		e.ID = ensureID("")
	}
	e.OrganizationID = grcOrg(e.OrganizationID)
	if e.Status == "" {
		e.Status = "pending"
	}
	e.CreatedAt, e.UpdatedAt = now, now
	m.grcExceptions[e.ID] = e
	return e, nil
}

func (m *MemoryStore) GetPolicyException(_ context.Context, id string) (grc.PolicyException, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	e, ok := m.grcExceptions[id]
	if !ok {
		return grc.PolicyException{}, ErrNotFound
	}
	return e, nil
}

func (m *MemoryStore) ListPolicyExceptions(_ context.Context, policyID, projectID string) ([]grc.PolicyException, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []grc.PolicyException
	for _, e := range m.grcExceptions {
		if policyID != "" && e.PolicyID != policyID {
			continue
		}
		if projectID != "" && e.ProjectID != projectID {
			continue
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *MemoryStore) UpdatePolicyException(_ context.Context, e grc.PolicyException) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.grcExceptions[e.ID]; !ok {
		return ErrNotFound
	}
	e.UpdatedAt = time.Now().UTC()
	m.grcExceptions[e.ID] = e
	return nil
}

func (m *MemoryStore) CreateTreatment(_ context.Context, t grc.Treatment) (grc.Treatment, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	if t.ID == "" {
		t.ID = ensureID("")
	}
	t.OrganizationID = grcOrg(t.OrganizationID)
	if t.Status == "" {
		t.Status = grc.TreatmentPlanned
	}
	if t.Milestones == nil {
		t.Milestones = []grc.TreatmentMilestone{}
	}
	if t.VerificationRequirements == nil {
		t.VerificationRequirements = []string{}
	}
	if t.VerificationEvidenceIDs == nil {
		t.VerificationEvidenceIDs = []string{}
	}
	if t.History == nil {
		t.History = []grc.TreatmentHistoryEntry{}
	}
	t.CreatedAt, t.UpdatedAt = now, now
	m.grcTreatments[t.ID] = t
	return t, nil
}

func (m *MemoryStore) GetTreatment(_ context.Context, id string) (grc.Treatment, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	t, ok := m.grcTreatments[id]
	if !ok {
		return grc.Treatment{}, ErrNotFound
	}
	return t, nil
}

func (m *MemoryStore) ListTreatments(_ context.Context, projectID, riskID string) ([]grc.Treatment, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []grc.Treatment
	for _, t := range m.grcTreatments {
		if projectID != "" && t.ProjectID != projectID {
			continue
		}
		if riskID != "" && t.RiskID != riskID {
			continue
		}
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *MemoryStore) UpdateTreatment(_ context.Context, t grc.Treatment) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.grcTreatments[t.ID]; !ok {
		return ErrNotFound
	}
	t.UpdatedAt = time.Now().UTC()
	m.grcTreatments[t.ID] = t
	return nil
}

func (m *MemoryStore) CreateVendor(_ context.Context, v grc.Vendor) (grc.Vendor, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	if v.ID == "" {
		v.ID = ensureID("")
	}
	v.OrganizationID = grcOrg(v.OrganizationID)
	if v.Status == "" {
		v.Status = "onboarding"
	}
	if v.OnboardingStatus == "" {
		v.OnboardingStatus = "pending_approval"
	}
	if v.RiskRating == "" {
		v.RiskRating = "medium"
	}
	if v.ContractRefs == nil {
		v.ContractRefs = []string{}
	}
	if v.CertificationRefs == nil {
		v.CertificationRefs = []string{}
	}
	if v.AssessmentEvidenceIDs == nil {
		v.AssessmentEvidenceIDs = []string{}
	}
	v.CreatedAt, v.UpdatedAt = now, now
	m.grcVendors[v.ID] = v
	return v, nil
}

func (m *MemoryStore) GetVendor(_ context.Context, id string) (grc.Vendor, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v, ok := m.grcVendors[id]
	if !ok {
		return grc.Vendor{}, ErrNotFound
	}
	return v, nil
}

func (m *MemoryStore) ListVendors(_ context.Context, projectID string) ([]grc.Vendor, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []grc.Vendor
	for _, v := range m.grcVendors {
		if projectID == "" || v.ProjectID == projectID {
			out = append(out, v)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *MemoryStore) UpdateVendor(_ context.Context, v grc.Vendor) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.grcVendors[v.ID]; !ok {
		return ErrNotFound
	}
	v.UpdatedAt = time.Now().UTC()
	m.grcVendors[v.ID] = v
	return nil
}

func (m *MemoryStore) CreateVendorAssessment(_ context.Context, a grc.VendorAssessment) (grc.VendorAssessment, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.grcVendors[a.VendorID]; !ok {
		return grc.VendorAssessment{}, ErrNotFound
	}
	now := time.Now().UTC()
	if a.ID == "" {
		a.ID = ensureID("")
	}
	a.OrganizationID = grcOrg(a.OrganizationID)
	if a.Status == "" {
		a.Status = "pending_review"
	}
	if a.RiskRating == "" {
		a.RiskRating = "medium"
	}
	if a.Questionnaire == nil {
		a.Questionnaire = []grc.VendorAnswer{}
	}
	if a.Responses == nil {
		a.Responses = map[string]string{}
	}
	if a.EvidenceIDs == nil {
		a.EvidenceIDs = []string{}
	}
	if a.AssessedAt.IsZero() {
		a.AssessedAt = now
	}
	a.CreatedAt = now
	m.grcVendorAssess[a.ID] = a
	return a, nil
}

func (m *MemoryStore) GetVendorAssessment(_ context.Context, id string) (grc.VendorAssessment, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	a, ok := m.grcVendorAssess[id]
	if !ok {
		return grc.VendorAssessment{}, ErrNotFound
	}
	return a, nil
}

func (m *MemoryStore) ListVendorAssessments(_ context.Context, vendorID string) ([]grc.VendorAssessment, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []grc.VendorAssessment
	for _, a := range m.grcVendorAssess {
		if vendorID == "" || a.VendorID == vendorID {
			out = append(out, a)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *MemoryStore) UpdateVendorAssessment(_ context.Context, a grc.VendorAssessment) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.grcVendorAssess[a.ID]; !ok {
		return ErrNotFound
	}
	if a.Questionnaire == nil {
		a.Questionnaire = []grc.VendorAnswer{}
	}
	if a.Responses == nil {
		a.Responses = map[string]string{}
	}
	if a.EvidenceIDs == nil {
		a.EvidenceIDs = []string{}
	}
	m.grcVendorAssess[a.ID] = a
	return nil
}

func (m *MemoryStore) CreateGRCApproval(_ context.Context, a grc.GRCApproval) (grc.GRCApproval, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	if a.ID == "" {
		a.ID = ensureID("")
	}
	a.OrganizationID = grcOrg(a.OrganizationID)
	if a.Status == "" {
		a.Status = grc.ApprovalPending
	}
	a.CreatedAt, a.UpdatedAt = now, now
	m.grcApprovals[a.ID] = a
	return a, nil
}

func (m *MemoryStore) GetGRCApproval(_ context.Context, id string) (grc.GRCApproval, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	a, ok := m.grcApprovals[id]
	if !ok {
		return grc.GRCApproval{}, ErrNotFound
	}
	return a, nil
}

func (m *MemoryStore) ListGRCApprovals(_ context.Context, projectID, status string) ([]grc.GRCApproval, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []grc.GRCApproval
	for _, a := range m.grcApprovals {
		if projectID != "" && a.ProjectID != projectID {
			continue
		}
		if status != "" && !strings.EqualFold(a.Status, status) {
			continue
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *MemoryStore) UpdateGRCApproval(_ context.Context, a grc.GRCApproval) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.grcApprovals[a.ID]; !ok {
		return ErrNotFound
	}
	a.UpdatedAt = time.Now().UTC()
	m.grcApprovals[a.ID] = a
	return nil
}

func (m *MemoryStore) CreateAssessmentRun(_ context.Context, r grc.AssessmentRun) (grc.AssessmentRun, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	if r.ID == "" {
		r.ID = ensureID("")
	}
	r.OrganizationID = grcOrg(r.OrganizationID)
	if r.Status == "" {
		r.Status = "completed"
	}
	if r.Trigger == "" {
		r.Trigger = "manual"
	}
	if r.Gaps == nil {
		r.Gaps = []grc.Gap{}
	}
	if r.StartedAt.IsZero() {
		r.StartedAt = now
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = now
	}
	m.grcRuns = append(m.grcRuns, r)
	return r, nil
}

func (m *MemoryStore) ListAssessmentRuns(_ context.Context, projectID string) ([]grc.AssessmentRun, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []grc.AssessmentRun
	for _, r := range m.grcRuns {
		if projectID == "" || r.ProjectID == projectID {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].StartedAt.After(out[j].StartedAt) })
	return out, nil
}
