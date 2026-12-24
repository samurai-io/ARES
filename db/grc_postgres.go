package db

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/samurai-io/ares/grc"
)

func isPgConflict(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "duplicate") || strings.Contains(s, "unique") || strings.Contains(s, "23505")
}

func decodeJSON(raw []byte, dst any) {
	if len(raw) == 0 {
		return
	}
	_ = json.Unmarshal(raw, dst)
}

func (p *PostgresStore) UpsertFramework(ctx context.Context, f grc.Framework) (grc.Framework, error) {
	if strings.TrimSpace(f.Name) == "" || strings.TrimSpace(f.Version) == "" {
		return grc.Framework{}, grc.ErrValidation("framework name and version are required")
	}
	if f.ID == "" {
		f.ID = ensureID("")
	}
	if f.CreatedAt.IsZero() {
		f.CreatedAt = time.Now().UTC()
	}
	err := p.pool.QueryRow(ctx,
		`INSERT INTO grc_frameworks (id, name, version, publisher, license, license_url, source_url, description, builtin, imported_by, created_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
		 ON CONFLICT (name, version) DO UPDATE SET publisher=EXCLUDED.publisher, license=EXCLUDED.license, license_url=EXCLUDED.license_url,
		   source_url=EXCLUDED.source_url, description=EXCLUDED.description, builtin=EXCLUDED.builtin, imported_by=EXCLUDED.imported_by
		 RETURNING id, created_at`,
		f.ID, f.Name, f.Version, f.Publisher, f.License, f.LicenseURL, f.SourceURL, f.Description, f.Builtin, f.ImportedBy, f.CreatedAt,
	).Scan(&f.ID, &f.CreatedAt)
	return f, err
}

func scanFramework(row interface{ Scan(...any) error }) (grc.Framework, error) {
	var f grc.Framework
	err := row.Scan(&f.ID, &f.Name, &f.Version, &f.Publisher, &f.License, &f.LicenseURL, &f.SourceURL, &f.Description, &f.Builtin, &f.ImportedBy, &f.CreatedAt)
	return f, err
}

const frameworkCols = `id, name, version, publisher, license, license_url, source_url, description, builtin, imported_by, created_at`

func (p *PostgresStore) GetFramework(ctx context.Context, id string) (grc.Framework, error) {
	row := p.pool.QueryRow(ctx, `SELECT `+frameworkCols+` FROM grc_frameworks WHERE id=$1 OR lower(name)=lower($1) LIMIT 1`, id)
	f, err := scanFramework(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return grc.Framework{}, ErrNotFound
	}
	return f, err
}

func (p *PostgresStore) ListFrameworks(ctx context.Context) ([]grc.Framework, error) {
	rows, err := p.pool.Query(ctx, `SELECT `+frameworkCols+` FROM grc_frameworks ORDER BY name, version`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []grc.Framework
	for rows.Next() {
		f, err := scanFramework(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpsertControl(ctx context.Context, c grc.Control) (grc.Control, error) {
	if strings.TrimSpace(c.FrameworkID) == "" || strings.TrimSpace(c.ControlID) == "" || strings.TrimSpace(c.Title) == "" {
		return grc.Control{}, grc.ErrValidation("framework_id, control_id, and title are required")
	}
	f, err := p.GetFramework(ctx, c.FrameworkID)
	if err != nil {
		return grc.Control{}, err
	}
	c.FrameworkName, c.FrameworkVersion = f.Name, f.Version
	if c.ID == "" {
		c.ID = ensureID("")
	}
	if c.CreatedAt.IsZero() {
		c.CreatedAt = time.Now().UTC()
	}
	err = p.pool.QueryRow(ctx,
		`INSERT INTO grc_controls (id, framework_id, framework_name, framework_version, control_id, title, requirement, category, guidance, applicability, default_owner, method, remediation_requirements, created_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
		 ON CONFLICT (framework_id, control_id) DO UPDATE SET framework_name=EXCLUDED.framework_name, framework_version=EXCLUDED.framework_version,
		   title=EXCLUDED.title, requirement=EXCLUDED.requirement, category=EXCLUDED.category, guidance=EXCLUDED.guidance,
		   applicability=EXCLUDED.applicability, default_owner=EXCLUDED.default_owner, method=EXCLUDED.method,
		   remediation_requirements=EXCLUDED.remediation_requirements
		 RETURNING id, created_at`,
		c.ID, c.FrameworkID, c.FrameworkName, c.FrameworkVersion, c.ControlID, c.Title, c.Requirement, c.Category, c.Guidance,
		c.Applicability, c.DefaultOwner, c.Method, c.RemediationRequirements, c.CreatedAt,
	).Scan(&c.ID, &c.CreatedAt)
	return c, err
}

const controlCols = `id, framework_id, framework_name, framework_version, control_id, title, requirement, category, guidance, applicability, default_owner, method, remediation_requirements, created_at`

func scanControl(row interface{ Scan(...any) error }) (grc.Control, error) {
	var c grc.Control
	err := row.Scan(&c.ID, &c.FrameworkID, &c.FrameworkName, &c.FrameworkVersion, &c.ControlID, &c.Title, &c.Requirement,
		&c.Category, &c.Guidance, &c.Applicability, &c.DefaultOwner, &c.Method, &c.RemediationRequirements, &c.CreatedAt)
	return c, err
}

func (p *PostgresStore) GetControl(ctx context.Context, id string) (grc.Control, error) {
	row := p.pool.QueryRow(ctx, `SELECT `+controlCols+` FROM grc_controls WHERE id=$1`, id)
	c, err := scanControl(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return grc.Control{}, ErrNotFound
	}
	return c, err
}

func (p *PostgresStore) ListControls(ctx context.Context, frameworkID string) ([]grc.Control, error) {
	rows, err := p.pool.Query(ctx, `SELECT `+controlCols+` FROM grc_controls WHERE ($1='' OR framework_id=$1) ORDER BY framework_name, framework_version, control_id`, frameworkID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []grc.Control
	for rows.Next() {
		c, err := scanControl(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

const assessmentCols = `id, project_id, organization_id, control_id, status, applicability, owner, method, notes, assessed_by, evidence_ids, finding_ids, proposed_status, proposed_by, proposal_rationale, validation_status, reviewed_by, assessed_at, review_deadline, next_review_at, created_at, updated_at`

func scanControlAssessment(row interface{ Scan(...any) error }) (grc.ControlAssessment, error) {
	var a grc.ControlAssessment
	var evRaw, findRaw []byte
	err := row.Scan(&a.ID, &a.ProjectID, &a.OrganizationID, &a.ControlID, &a.Status, &a.Applicability, &a.Owner, &a.Method,
		&a.Notes, &a.AssessedBy, &evRaw, &findRaw, &a.ProposedStatus, &a.ProposedBy, &a.ProposalRationale, &a.ValidationStatus,
		&a.ReviewedBy, &a.AssessedAt, &a.ReviewDeadline, &a.NextReviewAt, &a.CreatedAt, &a.UpdatedAt)
	if err != nil {
		return grc.ControlAssessment{}, err
	}
	decodeJSON(evRaw, &a.EvidenceIDs)
	decodeJSON(findRaw, &a.FindingIDs)
	if a.EvidenceIDs == nil {
		a.EvidenceIDs = []string{}
	}
	if a.FindingIDs == nil {
		a.FindingIDs = []string{}
	}
	return a, nil
}

func (p *PostgresStore) CreateControlAssessment(ctx context.Context, a grc.ControlAssessment) (grc.ControlAssessment, error) {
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
	_, err := p.pool.Exec(ctx,
		`INSERT INTO grc_control_assessments (`+assessmentCols+`) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22)`,
		a.ID, a.ProjectID, a.OrganizationID, a.ControlID, a.Status, a.Applicability, a.Owner, a.Method, a.Notes, a.AssessedBy,
		mustJSON(a.EvidenceIDs), mustJSON(a.FindingIDs), a.ProposedStatus, a.ProposedBy, a.ProposalRationale, a.ValidationStatus,
		a.ReviewedBy, a.AssessedAt, a.ReviewDeadline, a.NextReviewAt, a.CreatedAt, a.UpdatedAt)
	if isPgConflict(err) {
		return grc.ControlAssessment{}, ErrConflict
	}
	return a, err
}

func (p *PostgresStore) GetControlAssessment(ctx context.Context, id string) (grc.ControlAssessment, error) {
	row := p.pool.QueryRow(ctx, `SELECT `+assessmentCols+` FROM grc_control_assessments WHERE id=$1`, id)
	a, err := scanControlAssessment(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return grc.ControlAssessment{}, ErrNotFound
	}
	return a, err
}

func (p *PostgresStore) ListControlAssessments(ctx context.Context, projectID, controlID string) ([]grc.ControlAssessment, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT `+assessmentCols+` FROM grc_control_assessments WHERE ($1='' OR project_id=$1) AND ($2='' OR control_id=$2) ORDER BY created_at DESC`, projectID, controlID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []grc.ControlAssessment
	for rows.Next() {
		a, err := scanControlAssessment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpdateControlAssessment(ctx context.Context, a grc.ControlAssessment) error {
	if a.EvidenceIDs == nil {
		a.EvidenceIDs = []string{}
	}
	if a.FindingIDs == nil {
		a.FindingIDs = []string{}
	}
	tag, err := p.pool.Exec(ctx,
		`UPDATE grc_control_assessments SET status=$2, applicability=$3, owner=$4, method=$5, notes=$6, assessed_by=$7,
		   evidence_ids=$8, finding_ids=$9, proposed_status=$10, proposed_by=$11, proposal_rationale=$12, validation_status=$13,
		   reviewed_by=$14, assessed_at=$15, review_deadline=$16, next_review_at=$17, updated_at=NOW()
		 WHERE id=$1`,
		a.ID, a.Status, a.Applicability, a.Owner, a.Method, a.Notes, a.AssessedBy, mustJSON(a.EvidenceIDs), mustJSON(a.FindingIDs),
		a.ProposedStatus, a.ProposedBy, a.ProposalRationale, a.ValidationStatus, a.ReviewedBy, a.AssessedAt, a.ReviewDeadline, a.NextReviewAt)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

const evidenceMappingCols = `id, project_id, organization_id, control_id, assessment_id, evidence_id, evidence_kind, evidence_digest, evidence_source, status, notes, linked_by, expires_at, verified_at, created_at, updated_at`

func scanEvidenceMapping(row interface{ Scan(...any) error }) (grc.EvidenceMapping, error) {
	var e grc.EvidenceMapping
	err := row.Scan(&e.ID, &e.ProjectID, &e.OrganizationID, &e.ControlID, &e.AssessmentID, &e.EvidenceID, &e.EvidenceKind,
		&e.EvidenceDigest, &e.EvidenceSource, &e.Status, &e.Notes, &e.LinkedBy, &e.ExpiresAt, &e.VerifiedAt, &e.CreatedAt, &e.UpdatedAt)
	return e, err
}

func (p *PostgresStore) CreateEvidenceMapping(ctx context.Context, e grc.EvidenceMapping) (grc.EvidenceMapping, error) {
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
	_, err := p.pool.Exec(ctx,
		`INSERT INTO grc_evidence_mappings (`+evidenceMappingCols+`) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`,
		e.ID, e.ProjectID, e.OrganizationID, e.ControlID, e.AssessmentID, e.EvidenceID, e.EvidenceKind, e.EvidenceDigest,
		e.EvidenceSource, e.Status, e.Notes, e.LinkedBy, e.ExpiresAt, e.VerifiedAt, e.CreatedAt, e.UpdatedAt)
	return e, err
}

func (p *PostgresStore) GetEvidenceMapping(ctx context.Context, id string) (grc.EvidenceMapping, error) {
	row := p.pool.QueryRow(ctx, `SELECT `+evidenceMappingCols+` FROM grc_evidence_mappings WHERE id=$1`, id)
	e, err := scanEvidenceMapping(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return grc.EvidenceMapping{}, ErrNotFound
	}
	return e, err
}

func (p *PostgresStore) ListEvidenceMappings(ctx context.Context, projectID, controlID, assessmentID string) ([]grc.EvidenceMapping, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT `+evidenceMappingCols+` FROM grc_evidence_mappings WHERE ($1='' OR project_id=$1) AND ($2='' OR control_id=$2) AND ($3='' OR assessment_id=$3) ORDER BY created_at DESC`,
		projectID, controlID, assessmentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []grc.EvidenceMapping
	for rows.Next() {
		e, err := scanEvidenceMapping(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpdateEvidenceMapping(ctx context.Context, e grc.EvidenceMapping) error {
	tag, err := p.pool.Exec(ctx,
		`UPDATE grc_evidence_mappings SET status=$2, notes=$3, expires_at=$4, verified_at=$5, updated_at=NOW() WHERE id=$1`,
		e.ID, e.Status, e.Notes, e.ExpiresAt, e.VerifiedAt)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

const riskCols = `id, project_id, organization_id, title, description, category, asset_ids, finding_ids, business_impact, likelihood, inherent_score,
 residual_likelihood, residual_impact, residual_score, scoring_method, scoring_config, status, owner, existing_controls, treatment_plan,
 treatment_strategy, review_deadline, appetite_threshold, tolerance_threshold, acceptance_status, acceptance_approval_id,
 acceptance_approved_by, acceptance_approved_at, acceptance_justification, history, created_by, created_at, updated_at`

func scanRisk(row interface{ Scan(...any) error }) (grc.Risk, error) {
	var r grc.Risk
	var assetRaw, findingRaw, cfgRaw, histRaw []byte
	err := row.Scan(&r.ID, &r.ProjectID, &r.OrganizationID, &r.Title, &r.Description, &r.Category, &assetRaw, &findingRaw,
		&r.BusinessImpact, &r.Likelihood, &r.InherentScore, &r.ResidualLikelihood, &r.ResidualImpact, &r.ResidualScore,
		&r.ScoringMethod, &cfgRaw, &r.Status, &r.Owner, &r.ExistingControls, &r.TreatmentPlan, &r.TreatmentStrategy,
		&r.ReviewDeadline, &r.AppetiteThreshold, &r.ToleranceThreshold, &r.AcceptanceStatus, &r.AcceptanceApprovalID,
		&r.AcceptanceApprovedBy, &r.AcceptanceApprovedAt, &r.AcceptanceJustification, &histRaw, &r.CreatedBy, &r.CreatedAt, &r.UpdatedAt)
	if err != nil {
		return grc.Risk{}, err
	}
	decodeJSON(assetRaw, &r.AssetIDs)
	decodeJSON(findingRaw, &r.FindingIDs)
	decodeJSON(cfgRaw, &r.ScoringConfig)
	decodeJSON(histRaw, &r.History)
	if r.AssetIDs == nil {
		r.AssetIDs = []string{}
	}
	if r.FindingIDs == nil {
		r.FindingIDs = []string{}
	}
	if r.History == nil {
		r.History = []grc.RiskHistoryEntry{}
	}
	return r, nil
}

func (p *PostgresStore) CreateRisk(ctx context.Context, r grc.Risk) (grc.Risk, error) {
	now := time.Now().UTC()
	if r.ID == "" {
		r.ID = ensureID("")
	}
	if r.OrganizationID == "" {
		r.OrganizationID = grc.DefaultOrganization
	}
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
	args := []any{r.ID, r.ProjectID, r.OrganizationID, r.Title, r.Description, r.Category, mustJSON(r.AssetIDs), mustJSON(r.FindingIDs),
		r.BusinessImpact, r.Likelihood, r.InherentScore, r.ResidualLikelihood, r.ResidualImpact, r.ResidualScore, r.ScoringMethod,
		mustJSON(r.ScoringConfig), r.Status, r.Owner, r.ExistingControls, r.TreatmentPlan, r.TreatmentStrategy, r.ReviewDeadline,
		r.AppetiteThreshold, r.ToleranceThreshold, r.AcceptanceStatus, r.AcceptanceApprovalID, r.AcceptanceApprovedBy,
		r.AcceptanceApprovedAt, r.AcceptanceJustification, mustJSON(r.History), r.CreatedBy, r.CreatedAt, r.UpdatedAt}
	_, err := p.pool.Exec(ctx,
		`INSERT INTO grc_risks (`+riskCols+`) VALUES (`+placeholders(len(args))+`)`, args...)
	if isPgConflict(err) {
		return grc.Risk{}, ErrConflict
	}
	return r, err
}

func (p *PostgresStore) GetRisk(ctx context.Context, id string) (grc.Risk, error) {
	row := p.pool.QueryRow(ctx, `SELECT `+riskCols+` FROM grc_risks WHERE id=$1`, id)
	r, err := scanRisk(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return grc.Risk{}, ErrNotFound
	}
	return r, err
}

func (p *PostgresStore) ListRisks(ctx context.Context, projectID string) ([]grc.Risk, error) {
	rows, err := p.pool.Query(ctx, `SELECT `+riskCols+` FROM grc_risks WHERE ($1='' OR project_id=$1) ORDER BY created_at DESC`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []grc.Risk
	for rows.Next() {
		r, err := scanRisk(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpdateRisk(ctx context.Context, r grc.Risk) error {
	if r.AssetIDs == nil {
		r.AssetIDs = []string{}
	}
	if r.FindingIDs == nil {
		r.FindingIDs = []string{}
	}
	if r.History == nil {
		r.History = []grc.RiskHistoryEntry{}
	}
	tag, err := p.pool.Exec(ctx,
		`UPDATE grc_risks SET title=$2, description=$3, category=$4, asset_ids=$5, finding_ids=$6, business_impact=$7, likelihood=$8,
		 inherent_score=$9, residual_likelihood=$10, residual_impact=$11, residual_score=$12, scoring_method=$13, scoring_config=$14,
		 status=$15, owner=$16, existing_controls=$17, treatment_plan=$18, treatment_strategy=$19, review_deadline=$20,
		 appetite_threshold=$21, tolerance_threshold=$22, acceptance_status=$23, acceptance_approval_id=$24,
		 acceptance_approved_by=$25, acceptance_approved_at=$26, acceptance_justification=$27, history=$28, updated_at=NOW()
		 WHERE id=$1`,
		r.ID, r.Title, r.Description, r.Category, mustJSON(r.AssetIDs), mustJSON(r.FindingIDs), r.BusinessImpact, r.Likelihood,
		r.InherentScore, r.ResidualLikelihood, r.ResidualImpact, r.ResidualScore, r.ScoringMethod, mustJSON(r.ScoringConfig),
		r.Status, r.Owner, r.ExistingControls, r.TreatmentPlan, r.TreatmentStrategy, r.ReviewDeadline, r.AppetiteThreshold,
		r.ToleranceThreshold, r.AcceptanceStatus, r.AcceptanceApprovalID, r.AcceptanceApprovedBy, r.AcceptanceApprovedAt,
		r.AcceptanceJustification, mustJSON(r.History))
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) DeleteRisk(ctx context.Context, id string) error {
	tag, err := p.pool.Exec(ctx, `DELETE FROM grc_risks WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

const policyCols = `id, project_id, organization_id, title, category, description, owner, lifecycle_state, current_version,
 effective_at, review_deadline, next_review_at, published_at, approved_by, approval_id, created_by, created_at, updated_at`

func scanPolicy(row interface{ Scan(...any) error }) (grc.Policy, error) {
	var p grc.Policy
	err := row.Scan(&p.ID, &p.ProjectID, &p.OrganizationID, &p.Title, &p.Category, &p.Description, &p.Owner,
		&p.LifecycleState, &p.CurrentVersion, &p.EffectiveAt, &p.ReviewDeadline, &p.NextReviewAt, &p.PublishedAt,
		&p.ApprovedBy, &p.ApprovalID, &p.CreatedBy, &p.CreatedAt, &p.UpdatedAt)
	return p, err
}

func (p *PostgresStore) CreatePolicy(ctx context.Context, pol grc.Policy) (grc.Policy, error) {
	now := time.Now().UTC()
	if pol.ID == "" {
		pol.ID = ensureID("")
	}
	if pol.OrganizationID == "" {
		pol.OrganizationID = grc.DefaultOrganization
	}
	if pol.LifecycleState == "" {
		pol.LifecycleState = grc.PolicyDraft
	}
	if pol.CurrentVersion <= 0 {
		pol.CurrentVersion = 1
	}
	pol.CreatedAt, pol.UpdatedAt = now, now
	_, err := p.pool.Exec(ctx,
		`INSERT INTO grc_policies (`+policyCols+`) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)`,
		pol.ID, pol.ProjectID, pol.OrganizationID, pol.Title, pol.Category, pol.Description, pol.Owner, pol.LifecycleState,
		pol.CurrentVersion, pol.EffectiveAt, pol.ReviewDeadline, pol.NextReviewAt, pol.PublishedAt, pol.ApprovedBy,
		pol.ApprovalID, pol.CreatedBy, pol.CreatedAt, pol.UpdatedAt)
	return pol, err
}

func (p *PostgresStore) GetPolicy(ctx context.Context, id string) (grc.Policy, error) {
	row := p.pool.QueryRow(ctx, `SELECT `+policyCols+` FROM grc_policies WHERE id=$1`, id)
	pol, err := scanPolicy(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return grc.Policy{}, ErrNotFound
	}
	return pol, err
}

func (p *PostgresStore) ListPolicies(ctx context.Context, projectID string) ([]grc.Policy, error) {
	rows, err := p.pool.Query(ctx, `SELECT `+policyCols+` FROM grc_policies WHERE ($1='' OR project_id=$1) ORDER BY created_at DESC`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []grc.Policy
	for rows.Next() {
		pol, err := scanPolicy(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, pol)
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpdatePolicy(ctx context.Context, pol grc.Policy) error {
	tag, err := p.pool.Exec(ctx,
		`UPDATE grc_policies SET title=$2, category=$3, description=$4, owner=$5, lifecycle_state=$6, current_version=$7,
		 effective_at=$8, review_deadline=$9, next_review_at=$10, published_at=$11, approved_by=$12, approval_id=$13, updated_at=NOW()
		 WHERE id=$1`,
		pol.ID, pol.Title, pol.Category, pol.Description, pol.Owner, pol.LifecycleState, pol.CurrentVersion,
		pol.EffectiveAt, pol.ReviewDeadline, pol.NextReviewAt, pol.PublishedAt, pol.ApprovedBy, pol.ApprovalID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

const policyVersionCols = `id, policy_id, version, title, content, change_summary, status, created_by, approved_by, approved_at, effective_at, created_at`

func scanPolicyVersion(row interface{ Scan(...any) error }) (grc.PolicyVersion, error) {
	var v grc.PolicyVersion
	err := row.Scan(&v.ID, &v.PolicyID, &v.Version, &v.Title, &v.Content, &v.ChangeSummary, &v.Status, &v.CreatedBy,
		&v.ApprovedBy, &v.ApprovedAt, &v.EffectiveAt, &v.CreatedAt)
	return v, err
}

func (p *PostgresStore) CreatePolicyVersion(ctx context.Context, v grc.PolicyVersion) (grc.PolicyVersion, error) {
	if v.ID == "" {
		v.ID = ensureID("")
	}
	if v.Status == "" {
		v.Status = "draft"
	}
	if v.CreatedAt.IsZero() {
		v.CreatedAt = time.Now().UTC()
	}
	_, err := p.pool.Exec(ctx,
		`INSERT INTO grc_policy_versions (`+policyVersionCols+`) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
		v.ID, v.PolicyID, v.Version, v.Title, v.Content, v.ChangeSummary, v.Status, v.CreatedBy, v.ApprovedBy,
		v.ApprovedAt, v.EffectiveAt, v.CreatedAt)
	if isPgConflict(err) {
		return grc.PolicyVersion{}, ErrConflict
	}
	if err != nil {
		return grc.PolicyVersion{}, err
	}
	return v, nil
}

func (p *PostgresStore) UpdatePolicyVersion(ctx context.Context, v grc.PolicyVersion) error {
	tag, err := p.pool.Exec(ctx,
		`UPDATE grc_policy_versions SET title=$2, content=$3, change_summary=$4, status=$5, approved_by=$6, approved_at=$7, effective_at=$8 WHERE id=$1`,
		v.ID, v.Title, v.Content, v.ChangeSummary, v.Status, v.ApprovedBy, v.ApprovedAt, v.EffectiveAt)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) ListPolicyVersions(ctx context.Context, policyID string) ([]grc.PolicyVersion, error) {
	rows, err := p.pool.Query(ctx, `SELECT `+policyVersionCols+` FROM grc_policy_versions WHERE policy_id=$1 ORDER BY version ASC`, policyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []grc.PolicyVersion
	for rows.Next() {
		v, err := scanPolicyVersion(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

const policyExceptionCols = `id, project_id, organization_id, policy_id, reason, scope, compensating_controls, expires_at, status,
 requested_by, decided_by, decision_note, decided_at, approval_id, created_at, updated_at`

func scanPolicyException(row interface{ Scan(...any) error }) (grc.PolicyException, error) {
	var e grc.PolicyException
	err := row.Scan(&e.ID, &e.ProjectID, &e.OrganizationID, &e.PolicyID, &e.Reason, &e.Scope, &e.CompensatingControls,
		&e.ExpiresAt, &e.Status, &e.RequestedBy, &e.DecidedBy, &e.DecisionNote, &e.DecidedAt, &e.ApprovalID, &e.CreatedAt, &e.UpdatedAt)
	return e, err
}

func (p *PostgresStore) CreatePolicyException(ctx context.Context, e grc.PolicyException) (grc.PolicyException, error) {
	now := time.Now().UTC()
	if e.ID == "" {
		e.ID = ensureID("")
	}
	if e.OrganizationID == "" {
		e.OrganizationID = grc.DefaultOrganization
	}
	if e.Status == "" {
		e.Status = "pending"
	}
	e.CreatedAt, e.UpdatedAt = now, now
	_, err := p.pool.Exec(ctx,
		`INSERT INTO grc_policy_exceptions (`+policyExceptionCols+`) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`,
		e.ID, e.ProjectID, e.OrganizationID, e.PolicyID, e.Reason, e.Scope, e.CompensatingControls, e.ExpiresAt, e.Status,
		e.RequestedBy, e.DecidedBy, e.DecisionNote, e.DecidedAt, e.ApprovalID, e.CreatedAt, e.UpdatedAt)
	return e, err
}

func (p *PostgresStore) GetPolicyException(ctx context.Context, id string) (grc.PolicyException, error) {
	row := p.pool.QueryRow(ctx, `SELECT `+policyExceptionCols+` FROM grc_policy_exceptions WHERE id=$1`, id)
	e, err := scanPolicyException(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return grc.PolicyException{}, ErrNotFound
	}
	return e, err
}

func (p *PostgresStore) ListPolicyExceptions(ctx context.Context, policyID, projectID string) ([]grc.PolicyException, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT `+policyExceptionCols+` FROM grc_policy_exceptions WHERE ($1='' OR policy_id=$1) AND ($2='' OR project_id=$2) ORDER BY created_at DESC`,
		policyID, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []grc.PolicyException
	for rows.Next() {
		e, err := scanPolicyException(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpdatePolicyException(ctx context.Context, e grc.PolicyException) error {
	tag, err := p.pool.Exec(ctx,
		`UPDATE grc_policy_exceptions SET reason=$2, scope=$3, compensating_controls=$4, expires_at=$5, status=$6,
		 decided_by=$7, decision_note=$8, decided_at=$9, approval_id=$10, updated_at=NOW() WHERE id=$1`,
		e.ID, e.Reason, e.Scope, e.CompensatingControls, e.ExpiresAt, e.Status, e.DecidedBy, e.DecisionNote, e.DecidedAt, e.ApprovalID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

const treatmentCols = `id, project_id, organization_id, risk_id, strategy, description, owner, status, due_date, milestones,
 remediation_task, task_id, verification_requirements, verification_evidence_ids, verification_notes, verified_by, verified_at,
 expected_residual_score, approval_id, history, created_by, created_at, updated_at`

func scanTreatment(row interface{ Scan(...any) error }) (grc.Treatment, error) {
	var t grc.Treatment
	var msRaw, reqRaw, evRaw, histRaw []byte
	err := row.Scan(&t.ID, &t.ProjectID, &t.OrganizationID, &t.RiskID, &t.Strategy, &t.Description, &t.Owner, &t.Status,
		&t.DueDate, &msRaw, &t.RemediationTask, &t.TaskID, &reqRaw, &evRaw, &t.VerificationNotes, &t.VerifiedBy, &t.VerifiedAt,
		&t.ExpectedResidualScore, &t.ApprovalID, &histRaw, &t.CreatedBy, &t.CreatedAt, &t.UpdatedAt)
	if err != nil {
		return grc.Treatment{}, err
	}
	decodeJSON(msRaw, &t.Milestones)
	decodeJSON(reqRaw, &t.VerificationRequirements)
	decodeJSON(evRaw, &t.VerificationEvidenceIDs)
	decodeJSON(histRaw, &t.History)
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
	return t, nil
}

func (p *PostgresStore) CreateTreatment(ctx context.Context, t grc.Treatment) (grc.Treatment, error) {
	now := time.Now().UTC()
	if t.ID == "" {
		t.ID = ensureID("")
	}
	if t.OrganizationID == "" {
		t.OrganizationID = grc.DefaultOrganization
	}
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
	_, err := p.pool.Exec(ctx,
		`INSERT INTO grc_treatments (`+treatmentCols+`) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23)`,
		t.ID, t.ProjectID, t.OrganizationID, t.RiskID, t.Strategy, t.Description, t.Owner, t.Status, t.DueDate,
		mustJSON(t.Milestones), t.RemediationTask, t.TaskID, mustJSON(t.VerificationRequirements),
		mustJSON(t.VerificationEvidenceIDs), t.VerificationNotes, t.VerifiedBy, t.VerifiedAt, t.ExpectedResidualScore,
		t.ApprovalID, mustJSON(t.History), t.CreatedBy, t.CreatedAt, t.UpdatedAt)
	return t, err
}

func (p *PostgresStore) GetTreatment(ctx context.Context, id string) (grc.Treatment, error) {
	row := p.pool.QueryRow(ctx, `SELECT `+treatmentCols+` FROM grc_treatments WHERE id=$1`, id)
	t, err := scanTreatment(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return grc.Treatment{}, ErrNotFound
	}
	return t, err
}

func (p *PostgresStore) ListTreatments(ctx context.Context, projectID, riskID string) ([]grc.Treatment, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT `+treatmentCols+` FROM grc_treatments WHERE ($1='' OR project_id=$1) AND ($2='' OR risk_id=$2) ORDER BY created_at DESC`,
		projectID, riskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []grc.Treatment
	for rows.Next() {
		t, err := scanTreatment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpdateTreatment(ctx context.Context, t grc.Treatment) error {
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
	tag, err := p.pool.Exec(ctx,
		`UPDATE grc_treatments SET strategy=$2, description=$3, owner=$4, status=$5, due_date=$6, milestones=$7,
		 remediation_task=$8, task_id=$9, verification_requirements=$10, verification_evidence_ids=$11, verification_notes=$12,
		 verified_by=$13, verified_at=$14, expected_residual_score=$15, approval_id=$16, history=$17, updated_at=NOW() WHERE id=$1`,
		t.ID, t.Strategy, t.Description, t.Owner, t.Status, t.DueDate, mustJSON(t.Milestones), t.RemediationTask, t.TaskID,
		mustJSON(t.VerificationRequirements), mustJSON(t.VerificationEvidenceIDs), t.VerificationNotes, t.VerifiedBy,
		t.VerifiedAt, t.ExpectedResidualScore, t.ApprovalID, mustJSON(t.History))
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

const vendorCols = `id, project_id, organization_id, name, service_description, business_criticality, data_access_classification,
 owner, status, onboarding_status, risk_rating, risk_score, contract_refs, certification_refs, assessment_evidence_ids,
 supply_chain_risk_notes, offboarding_record, review_interval_days, next_review_at, approval_id, approved_by, approved_at,
 created_by, created_at, updated_at`

func scanVendor(row interface{ Scan(...any) error }) (grc.Vendor, error) {
	var v grc.Vendor
	var contractRaw, certRaw, evRaw []byte
	err := row.Scan(&v.ID, &v.ProjectID, &v.OrganizationID, &v.Name, &v.ServiceDescription, &v.BusinessCriticality,
		&v.DataAccessClassification, &v.Owner, &v.Status, &v.OnboardingStatus, &v.RiskRating, &v.RiskScore, &contractRaw,
		&certRaw, &evRaw, &v.SupplyChainRiskNotes, &v.OffboardingRecord, &v.ReviewIntervalDays, &v.NextReviewAt,
		&v.ApprovalID, &v.ApprovedBy, &v.ApprovedAt, &v.CreatedBy, &v.CreatedAt, &v.UpdatedAt)
	if err != nil {
		return grc.Vendor{}, err
	}
	decodeJSON(contractRaw, &v.ContractRefs)
	decodeJSON(certRaw, &v.CertificationRefs)
	decodeJSON(evRaw, &v.AssessmentEvidenceIDs)
	if v.ContractRefs == nil {
		v.ContractRefs = []string{}
	}
	if v.CertificationRefs == nil {
		v.CertificationRefs = []string{}
	}
	if v.AssessmentEvidenceIDs == nil {
		v.AssessmentEvidenceIDs = []string{}
	}
	return v, nil
}

func (p *PostgresStore) CreateVendor(ctx context.Context, v grc.Vendor) (grc.Vendor, error) {
	now := time.Now().UTC()
	if v.ID == "" {
		v.ID = ensureID("")
	}
	if v.OrganizationID == "" {
		v.OrganizationID = grc.DefaultOrganization
	}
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
	_, err := p.pool.Exec(ctx,
		`INSERT INTO grc_vendors (`+vendorCols+`) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25)`,
		v.ID, v.ProjectID, v.OrganizationID, v.Name, v.ServiceDescription, v.BusinessCriticality, v.DataAccessClassification,
		v.Owner, v.Status, v.OnboardingStatus, v.RiskRating, v.RiskScore, mustJSON(v.ContractRefs), mustJSON(v.CertificationRefs),
		mustJSON(v.AssessmentEvidenceIDs), v.SupplyChainRiskNotes, v.OffboardingRecord, v.ReviewIntervalDays, v.NextReviewAt,
		v.ApprovalID, v.ApprovedBy, v.ApprovedAt, v.CreatedBy, v.CreatedAt, v.UpdatedAt)
	return v, err
}

func (p *PostgresStore) GetVendor(ctx context.Context, id string) (grc.Vendor, error) {
	row := p.pool.QueryRow(ctx, `SELECT `+vendorCols+` FROM grc_vendors WHERE id=$1`, id)
	v, err := scanVendor(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return grc.Vendor{}, ErrNotFound
	}
	return v, err
}

func (p *PostgresStore) ListVendors(ctx context.Context, projectID string) ([]grc.Vendor, error) {
	rows, err := p.pool.Query(ctx, `SELECT `+vendorCols+` FROM grc_vendors WHERE ($1='' OR project_id=$1) ORDER BY created_at DESC`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []grc.Vendor
	for rows.Next() {
		v, err := scanVendor(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpdateVendor(ctx context.Context, v grc.Vendor) error {
	if v.ContractRefs == nil {
		v.ContractRefs = []string{}
	}
	if v.CertificationRefs == nil {
		v.CertificationRefs = []string{}
	}
	if v.AssessmentEvidenceIDs == nil {
		v.AssessmentEvidenceIDs = []string{}
	}
	tag, err := p.pool.Exec(ctx,
		`UPDATE grc_vendors SET name=$2, service_description=$3, business_criticality=$4, data_access_classification=$5,
		 owner=$6, status=$7, onboarding_status=$8, risk_rating=$9, risk_score=$10, contract_refs=$11, certification_refs=$12,
		 assessment_evidence_ids=$13, supply_chain_risk_notes=$14, offboarding_record=$15, review_interval_days=$16,
		 next_review_at=$17, approval_id=$18, approved_by=$19, approved_at=$20, updated_at=NOW() WHERE id=$1`,
		v.ID, v.Name, v.ServiceDescription, v.BusinessCriticality, v.DataAccessClassification, v.Owner, v.Status,
		v.OnboardingStatus, v.RiskRating, v.RiskScore, mustJSON(v.ContractRefs), mustJSON(v.CertificationRefs),
		mustJSON(v.AssessmentEvidenceIDs), v.SupplyChainRiskNotes, v.OffboardingRecord, v.ReviewIntervalDays, v.NextReviewAt,
		v.ApprovalID, v.ApprovedBy, v.ApprovedAt)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

const vendorAssessmentCols = `id, vendor_id, project_id, organization_id, questionnaire, responses, evidence_ids, score,
 risk_rating, status, assessor, notes, assessed_at, next_review_at, created_at`

func scanVendorAssessment(row interface{ Scan(...any) error }) (grc.VendorAssessment, error) {
	var a grc.VendorAssessment
	var qRaw, respRaw, evRaw []byte
	err := row.Scan(&a.ID, &a.VendorID, &a.ProjectID, &a.OrganizationID, &qRaw, &respRaw, &evRaw, &a.Score,
		&a.RiskRating, &a.Status, &a.Assessor, &a.Notes, &a.AssessedAt, &a.NextReviewAt, &a.CreatedAt)
	if err != nil {
		return grc.VendorAssessment{}, err
	}
	decodeJSON(qRaw, &a.Questionnaire)
	decodeJSON(respRaw, &a.Responses)
	decodeJSON(evRaw, &a.EvidenceIDs)
	if a.Questionnaire == nil {
		a.Questionnaire = []grc.VendorAnswer{}
	}
	if a.Responses == nil {
		a.Responses = map[string]string{}
	}
	if a.EvidenceIDs == nil {
		a.EvidenceIDs = []string{}
	}
	return a, nil
}

func (p *PostgresStore) CreateVendorAssessment(ctx context.Context, a grc.VendorAssessment) (grc.VendorAssessment, error) {
	now := time.Now().UTC()
	if a.ID == "" {
		a.ID = ensureID("")
	}
	if a.OrganizationID == "" {
		a.OrganizationID = grc.DefaultOrganization
	}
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
	_, err := p.pool.Exec(ctx,
		`INSERT INTO grc_vendor_assessments (`+vendorAssessmentCols+`) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`,
		a.ID, a.VendorID, a.ProjectID, a.OrganizationID, mustJSON(a.Questionnaire), mustJSON(a.Responses), mustJSON(a.EvidenceIDs),
		a.Score, a.RiskRating, a.Status, a.Assessor, a.Notes, a.AssessedAt, a.NextReviewAt, a.CreatedAt)
	return a, err
}

func (p *PostgresStore) GetVendorAssessment(ctx context.Context, id string) (grc.VendorAssessment, error) {
	row := p.pool.QueryRow(ctx, `SELECT `+vendorAssessmentCols+` FROM grc_vendor_assessments WHERE id=$1`, id)
	a, err := scanVendorAssessment(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return grc.VendorAssessment{}, ErrNotFound
	}
	return a, err
}

func (p *PostgresStore) ListVendorAssessments(ctx context.Context, vendorID string) ([]grc.VendorAssessment, error) {
	rows, err := p.pool.Query(ctx, `SELECT `+vendorAssessmentCols+` FROM grc_vendor_assessments WHERE ($1='' OR vendor_id=$1) ORDER BY created_at DESC`, vendorID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []grc.VendorAssessment
	for rows.Next() {
		a, err := scanVendorAssessment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpdateVendorAssessment(ctx context.Context, a grc.VendorAssessment) error {
	tag, err := p.pool.Exec(ctx,
		`UPDATE grc_vendor_assessments SET questionnaire=$2, responses=$3, evidence_ids=$4, score=$5, risk_rating=$6,
		 status=$7, assessor=$8, notes=$9, assessed_at=$10, next_review_at=$11 WHERE id=$1`,
		a.ID, mustJSON(a.Questionnaire), mustJSON(a.Responses), mustJSON(a.EvidenceIDs), a.Score, a.RiskRating,
		a.Status, a.Assessor, a.Notes, a.AssessedAt, a.NextReviewAt)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

const approvalCols = `id, project_id, organization_id, resource_type, resource_id, action, requested_by, rationale, status,
 decided_by, decision_note, decided_at, created_at, updated_at`

func scanApproval(row interface{ Scan(...any) error }) (grc.GRCApproval, error) {
	var a grc.GRCApproval
	err := row.Scan(&a.ID, &a.ProjectID, &a.OrganizationID, &a.ResourceType, &a.ResourceID, &a.Action, &a.RequestedBy,
		&a.Rationale, &a.Status, &a.DecidedBy, &a.DecisionNote, &a.DecidedAt, &a.CreatedAt, &a.UpdatedAt)
	return a, err
}

func (p *PostgresStore) CreateGRCApproval(ctx context.Context, a grc.GRCApproval) (grc.GRCApproval, error) {
	now := time.Now().UTC()
	if a.ID == "" {
		a.ID = ensureID("")
	}
	if a.OrganizationID == "" {
		a.OrganizationID = grc.DefaultOrganization
	}
	if a.Status == "" {
		a.Status = grc.ApprovalPending
	}
	a.CreatedAt, a.UpdatedAt = now, now
	_, err := p.pool.Exec(ctx,
		`INSERT INTO grc_approvals (`+approvalCols+`) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
		a.ID, a.ProjectID, a.OrganizationID, a.ResourceType, a.ResourceID, a.Action, a.RequestedBy, a.Rationale, a.Status,
		a.DecidedBy, a.DecisionNote, a.DecidedAt, a.CreatedAt, a.UpdatedAt)
	return a, err
}

func (p *PostgresStore) GetGRCApproval(ctx context.Context, id string) (grc.GRCApproval, error) {
	row := p.pool.QueryRow(ctx, `SELECT `+approvalCols+` FROM grc_approvals WHERE id=$1`, id)
	a, err := scanApproval(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return grc.GRCApproval{}, ErrNotFound
	}
	return a, err
}

func (p *PostgresStore) ListGRCApprovals(ctx context.Context, projectID, status string) ([]grc.GRCApproval, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT `+approvalCols+` FROM grc_approvals WHERE ($1='' OR project_id=$1) AND ($2='' OR lower(status)=lower($2)) ORDER BY created_at DESC`,
		projectID, status)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []grc.GRCApproval
	for rows.Next() {
		a, err := scanApproval(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpdateGRCApproval(ctx context.Context, a grc.GRCApproval) error {
	tag, err := p.pool.Exec(ctx,
		`UPDATE grc_approvals SET rationale=$2, status=$3, decided_by=$4, decision_note=$5, decided_at=$6, updated_at=NOW() WHERE id=$1`,
		a.ID, a.Rationale, a.Status, a.DecidedBy, a.DecisionNote, a.DecidedAt)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

const runCols = `id, project_id, organization_id, trigger, status, started_at, completed_at, summary, gaps, notes, created_at`

func scanRun(row interface{ Scan(...any) error }) (grc.AssessmentRun, error) {
	var r grc.AssessmentRun
	var sumRaw, gapsRaw []byte
	err := row.Scan(&r.ID, &r.ProjectID, &r.OrganizationID, &r.Trigger, &r.Status, &r.StartedAt, &r.CompletedAt,
		&sumRaw, &gapsRaw, &r.Notes, &r.CreatedAt)
	if err != nil {
		return grc.AssessmentRun{}, err
	}
	decodeJSON(sumRaw, &r.Summary)
	decodeJSON(gapsRaw, &r.Gaps)
	if r.Gaps == nil {
		r.Gaps = []grc.Gap{}
	}
	return r, nil
}

func (p *PostgresStore) CreateAssessmentRun(ctx context.Context, r grc.AssessmentRun) (grc.AssessmentRun, error) {
	now := time.Now().UTC()
	if r.ID == "" {
		r.ID = ensureID("")
	}
	if r.OrganizationID == "" {
		r.OrganizationID = grc.DefaultOrganization
	}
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
	_, err := p.pool.Exec(ctx,
		`INSERT INTO grc_assessment_runs (`+runCols+`) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
		r.ID, r.ProjectID, r.OrganizationID, r.Trigger, r.Status, r.StartedAt, r.CompletedAt, mustJSON(r.Summary),
		mustJSON(r.Gaps), r.Notes, r.CreatedAt)
	return r, err
}

func (p *PostgresStore) ListAssessmentRuns(ctx context.Context, projectID string) ([]grc.AssessmentRun, error) {
	rows, err := p.pool.Query(ctx, `SELECT `+runCols+` FROM grc_assessment_runs WHERE ($1='' OR project_id=$1) ORDER BY started_at DESC`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []grc.AssessmentRun
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func placeholders(n int) string {
	var sb strings.Builder
	for i := 1; i <= n; i++ {
		if i > 1 {
			sb.WriteByte(',')
		}
		sb.WriteByte('$')
		// small n (<= 40) so simple formatting is enough
		sb.WriteString(intToString(i))
	}
	return sb.String()
}

func intToString(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
