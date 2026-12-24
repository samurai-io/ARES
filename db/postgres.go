package db

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/samurai-io/ares/intercept"
	"github.com/samurai-io/ares/llmpool"
	"github.com/samurai-io/ares/llmrec"
	"github.com/samurai-io/ares/mcphttp"
	"github.com/samurai-io/ares/report"
	"github.com/samurai-io/ares/traffic"
)

//go:embed schema.sql
var schemaSQL string

// PostgresStore persists ARES state in PostgreSQL 16.
type PostgresStore struct {
	pool   *pgxpool.Pool
	cipher *Cipher
}

// OpenPostgres connects to PostgreSQL and executes idempotent schema migrations.
func OpenPostgres(ctx context.Context, dsn string, cipher *Cipher) (*PostgresStore, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("db: connect postgres: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("db: ping postgres: %w", err)
	}
	if _, err := pool.Exec(ctx, schemaSQL); err != nil {
		pool.Close()
		return nil, fmt.Errorf("db: migrate schema: %w", err)
	}
	return &PostgresStore{pool: pool, cipher: cipher}, nil
}

func (p *PostgresStore) Close() { p.pool.Close() }

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return []byte("{}")
	}
	return b
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func (p *PostgresStore) UserCount(ctx context.Context) (int, error) {
	var n int
	err := p.pool.QueryRow(ctx, `SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

func (p *PostgresStore) CreateUser(ctx context.Context, u User) (User, error) {
	u.ID = ensureID(u.ID)
	if u.Role == "" {
		u.Role = "admin"
	}
	if u.CreatedAt.IsZero() {
		u.CreatedAt = time.Now().UTC()
	}
	_, err := p.pool.Exec(ctx,
		`INSERT INTO users (id, username, password_hash, role, created_at) VALUES ($1,$2,$3,$4,$5)`,
		u.ID, strings.ToLower(u.Username), u.PasswordHash, u.Role, u.CreatedAt,
	)
	if err != nil {
		if strings.Contains(err.Error(), "duplicate") || strings.Contains(err.Error(), "unique") {
			return User{}, ErrConflict
		}
		return User{}, err
	}
	return u, nil
}

func (p *PostgresStore) GetUserByUsername(ctx context.Context, username string) (User, error) {
	var u User
	err := p.pool.QueryRow(ctx,
		`SELECT id, username, password_hash, role, created_at FROM users WHERE LOWER(username)=LOWER($1)`,
		username,
	).Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, ErrNotFound
	}
	return u, err
}

func (p *PostgresStore) GetSetting(ctx context.Context, key string) (string, bool, error) {
	var val string
	var enc bool
	err := p.pool.QueryRow(ctx, `SELECT value, encrypted FROM settings WHERE key=$1`, key).Scan(&val, &enc)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if enc && p.cipher != nil {
		pt, derr := p.cipher.Decrypt(val)
		return pt, true, derr
	}
	return val, true, nil
}

func (p *PostgresStore) SetSetting(ctx context.Context, key, value string, encrypted bool) error {
	storeVal := value
	if encrypted && p.cipher != nil {
		enc, err := p.cipher.Encrypt(value)
		if err != nil {
			return err
		}
		storeVal = enc
	}
	_, err := p.pool.Exec(ctx,
		`INSERT INTO settings (key, value, encrypted, updated_at) VALUES ($1,$2,$3,NOW())
		 ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, encrypted=EXCLUDED.encrypted, updated_at=NOW()`,
		key, storeVal, encrypted,
	)
	return err
}

func (p *PostgresStore) ListSettings(ctx context.Context) (map[string]string, error) {
	rows, err := p.pool.Query(ctx, `SELECT key, value, encrypted FROM settings`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]string)
	for rows.Next() {
		var k, v string
		var enc bool
		if err := rows.Scan(&k, &v, &enc); err != nil {
			return nil, err
		}
		if enc {
			out[k] = "[ENCRYPTED]"
		} else {
			out[k] = v
		}
	}
	return out, rows.Err()
}

func (p *PostgresStore) ListTargetRules(ctx context.Context) ([]intercept.TargetRule, error) {
	rows, err := p.pool.Query(ctx, `SELECT id, pattern, action, note FROM target_rules ORDER BY pattern`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []intercept.TargetRule
	for rows.Next() {
		var r intercept.TargetRule
		var act string
		if err := rows.Scan(&r.ID, &r.Pattern, &act, &r.Note); err != nil {
			return nil, err
		}
		r.Action = intercept.RuleAction(act)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (p *PostgresStore) AddTargetRule(ctx context.Context, r intercept.TargetRule) (intercept.TargetRule, error) {
	r.ID = ensureID(r.ID)
	_, err := p.pool.Exec(ctx,
		`INSERT INTO target_rules (id, pattern, action, note) VALUES ($1,$2,$3,$4)`,
		r.ID, r.Pattern, string(r.Action), r.Note,
	)
	return r, err
}

func (p *PostgresStore) DeleteTargetRule(ctx context.Context, id string) error {
	tag, err := p.pool.Exec(ctx, `DELETE FROM target_rules WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

const projectSelectColumns = `id, name, kind, target, excluded_paths, owner_name, permission_note, permission_recorded_by, permission_recorded_at, permission_expires_at, verification_method, verification_token, verification_status, verification_error, verified_at, last_checked_at, created_at, updated_at`

func scanProject(row pgx.Row) (Project, error) {
	var pr Project
	var exclRaw []byte
	err := row.Scan(
		&pr.ID, &pr.Name, &pr.Kind, &pr.Target, &exclRaw,
		&pr.OwnerName, &pr.PermissionNote, &pr.PermissionRecordedBy, &pr.PermissionRecordedAt, &pr.PermissionExpiresAt,
		&pr.VerificationMethod, &pr.VerificationToken, &pr.VerificationStatus, &pr.VerificationError,
		&pr.VerifiedAt, &pr.LastCheckedAt, &pr.CreatedAt, &pr.UpdatedAt,
	)
	if err != nil {
		return Project{}, err
	}
	_ = json.Unmarshal(exclRaw, &pr.ExcludedPaths)
	if pr.ExcludedPaths == nil {
		pr.ExcludedPaths = []string{}
	}
	return pr, nil
}

func (p *PostgresStore) CreateProject(ctx context.Context, pr Project) (Project, error) {
	now := time.Now().UTC()
	pr.ID = ensureID(pr.ID)
	if pr.ExcludedPaths == nil {
		pr.ExcludedPaths = []string{}
	}
	if pr.VerificationStatus == "" {
		pr.VerificationStatus = "pending"
	}
	pr.CreatedAt, pr.UpdatedAt = now, now
	_, err := p.pool.Exec(ctx,
		`INSERT INTO projects (`+projectSelectColumns+`) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)`,
		pr.ID, pr.Name, pr.Kind, pr.Target, mustJSON(pr.ExcludedPaths),
		pr.OwnerName, pr.PermissionNote, pr.PermissionRecordedBy, pr.PermissionRecordedAt, pr.PermissionExpiresAt,
		pr.VerificationMethod, pr.VerificationToken, pr.VerificationStatus, pr.VerificationError,
		pr.VerifiedAt, pr.LastCheckedAt, pr.CreatedAt, pr.UpdatedAt,
	)
	return pr, err
}

func (p *PostgresStore) GetProject(ctx context.Context, id string) (Project, error) {
	row := p.pool.QueryRow(ctx, `SELECT `+projectSelectColumns+` FROM projects WHERE id=$1`, id)
	pr, err := scanProject(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return Project{}, ErrNotFound
	}
	return pr, err
}

func (p *PostgresStore) ListProjects(ctx context.Context) ([]Project, error) {
	rows, err := p.pool.Query(ctx, `SELECT `+projectSelectColumns+` FROM projects ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Project
	for rows.Next() {
		pr, err := scanProject(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, pr)
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpdateProject(ctx context.Context, pr Project) error {
	if pr.ExcludedPaths == nil {
		pr.ExcludedPaths = []string{}
	}
	tag, err := p.pool.Exec(ctx,
		`UPDATE projects SET name=$2, kind=$3, target=$4, excluded_paths=$5, owner_name=$6, permission_note=$7, permission_recorded_by=$8, permission_recorded_at=$9, permission_expires_at=$10, verification_method=$11, verification_token=$12, verification_status=$13, verification_error=$14, verified_at=$15, last_checked_at=$16, updated_at=NOW() WHERE id=$1`,
		pr.ID, pr.Name, pr.Kind, pr.Target, mustJSON(pr.ExcludedPaths),
		pr.OwnerName, pr.PermissionNote, pr.PermissionRecordedBy, pr.PermissionRecordedAt, pr.PermissionExpiresAt,
		pr.VerificationMethod, pr.VerificationToken, pr.VerificationStatus, pr.VerificationError,
		pr.VerifiedAt, pr.LastCheckedAt,
	)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) DeleteProject(ctx context.Context, id string) error {
	tag, err := p.pool.Exec(ctx, `DELETE FROM projects WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

const proposalSelectColumns = `id, conversation_id, project_id, finding_id, action_kind, title, what, why, risk, risk_note, glossary, scope, goal, status, decided_by, decided_at, task_id, created_at`

func scanProposal(row pgx.Row) (AssistantProposal, error) {
	var ap AssistantProposal
	var glossRaw, scopeRaw []byte
	err := row.Scan(
		&ap.ID, &ap.ConversationID, &ap.ProjectID, &ap.FindingID, &ap.ActionKind,
		&ap.Title, &ap.What, &ap.Why, &ap.Risk, &ap.RiskNote,
		&glossRaw, &scopeRaw, &ap.Goal, &ap.Status, &ap.DecidedBy, &ap.DecidedAt,
		&ap.TaskID, &ap.CreatedAt,
	)
	if err != nil {
		return AssistantProposal{}, err
	}
	_ = json.Unmarshal(glossRaw, &ap.Glossary)
	_ = json.Unmarshal(scopeRaw, &ap.Scope)
	if ap.Glossary == nil {
		ap.Glossary = []GlossaryTerm{}
	}
	if ap.Scope == nil {
		ap.Scope = []string{}
	}
	return ap, nil
}

func (p *PostgresStore) CreateProposal(ctx context.Context, ap AssistantProposal) (AssistantProposal, error) {
	ap.ID = ensureID(ap.ID)
	if ap.Status == "" {
		ap.Status = "pending"
	}
	if ap.Glossary == nil {
		ap.Glossary = []GlossaryTerm{}
	}
	if ap.Scope == nil {
		ap.Scope = []string{}
	}
	if ap.CreatedAt.IsZero() {
		ap.CreatedAt = time.Now().UTC()
	}
	_, err := p.pool.Exec(ctx,
		`INSERT INTO assistant_proposals (`+proposalSelectColumns+`) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)`,
		ap.ID, ap.ConversationID, ap.ProjectID, ap.FindingID, ap.ActionKind,
		ap.Title, ap.What, ap.Why, ap.Risk, ap.RiskNote,
		mustJSON(ap.Glossary), mustJSON(ap.Scope), ap.Goal, ap.Status, ap.DecidedBy, ap.DecidedAt,
		ap.TaskID, ap.CreatedAt,
	)
	return ap, err
}

func (p *PostgresStore) GetProposal(ctx context.Context, id string) (AssistantProposal, error) {
	row := p.pool.QueryRow(ctx, `SELECT `+proposalSelectColumns+` FROM assistant_proposals WHERE id=$1`, id)
	ap, err := scanProposal(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return AssistantProposal{}, ErrNotFound
	}
	return ap, err
}

func (p *PostgresStore) ListProposals(ctx context.Context, conversationID string) ([]AssistantProposal, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT `+proposalSelectColumns+` FROM assistant_proposals WHERE ($1='' OR conversation_id=$1) ORDER BY created_at ASC`,
		conversationID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AssistantProposal
	for rows.Next() {
		ap, err := scanProposal(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, ap)
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpdateProposal(ctx context.Context, ap AssistantProposal) error {
	tag, err := p.pool.Exec(ctx,
		`UPDATE assistant_proposals SET status=$2, decided_by=$3, decided_at=$4, task_id=$5 WHERE id=$1`,
		ap.ID, ap.Status, ap.DecidedBy, ap.DecidedAt, ap.TaskID,
	)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) CreateCompany(ctx context.Context, c Company) (Company, error) {
	c.ID = ensureID(c.ID)
	if c.CreatedAt.IsZero() {
		c.CreatedAt = time.Now().UTC()
	}
	_, err := p.pool.Exec(ctx,
		`INSERT INTO companies (id, name, description, created_at) VALUES ($1,$2,$3,$4)
		 ON CONFLICT (name) DO UPDATE SET description=EXCLUDED.description`,
		c.ID, c.Name, c.Description, c.CreatedAt,
	)
	return c, err
}

func (p *PostgresStore) ListCompanies(ctx context.Context) ([]Company, error) {
	rows, err := p.pool.Query(ctx, `SELECT id, name, description, created_at FROM companies ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Company
	for rows.Next() {
		var c Company
		if err := rows.Scan(&c.ID, &c.Name, &c.Description, &c.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpsertAsset(ctx context.Context, a Asset) (Asset, error) {
	a.ID = ensureID(a.ID)
	if a.Labels == nil {
		a.Labels = []string{}
	}
	if a.Metadata == nil {
		a.Metadata = map[string]string{}
	}
	if a.CreatedAt.IsZero() {
		a.CreatedAt = time.Now().UTC()
	}
	err := p.pool.QueryRow(ctx,
		`INSERT INTO assets (id, company_id, kind, value, owner, labels, metadata, created_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		 ON CONFLICT (kind, value) DO UPDATE SET owner=EXCLUDED.owner, labels=EXCLUDED.labels, metadata=EXCLUDED.metadata
		 RETURNING id, created_at`,
		a.ID, nullIfEmpty(a.CompanyID), a.Kind, a.Value, a.Owner, mustJSON(a.Labels), mustJSON(a.Metadata), a.CreatedAt,
	).Scan(&a.ID, &a.CreatedAt)
	return a, err
}

func (p *PostgresStore) ListAssets(ctx context.Context, query string) ([]Asset, error) {
	q := "%" + strings.ToLower(strings.TrimSpace(query)) + "%"
	rows, err := p.pool.Query(ctx,
		`SELECT id, COALESCE(company_id,''), kind, value, owner, labels, metadata, created_at
		 FROM assets WHERE ($1='%%' OR LOWER(value) LIKE $1 OR LOWER(kind) LIKE $1 OR LOWER(owner) LIKE $1)
		 ORDER BY created_at`, q,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Asset
	for rows.Next() {
		var a Asset
		var labelsRaw, metaRaw []byte
		if err := rows.Scan(&a.ID, &a.CompanyID, &a.Kind, &a.Value, &a.Owner, &labelsRaw, &metaRaw, &a.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(labelsRaw, &a.Labels)
		_ = json.Unmarshal(metaRaw, &a.Metadata)
		out = append(out, a)
	}
	return out, rows.Err()
}

func (p *PostgresStore) AddAssetEdge(ctx context.Context, e AssetEdge) (AssetEdge, error) {
	e.ID = ensureID(e.ID)
	if e.CreatedAt.IsZero() {
		e.CreatedAt = time.Now().UTC()
	}
	_, err := p.pool.Exec(ctx,
		`INSERT INTO asset_edges (id, from_asset_id, to_asset_id, relation, created_at) VALUES ($1,$2,$3,$4,$5)`,
		e.ID, e.FromAssetID, e.ToAssetID, e.Relation, e.CreatedAt,
	)
	return e, err
}

func (p *PostgresStore) ListAssetEdges(ctx context.Context) ([]AssetEdge, error) {
	rows, err := p.pool.Query(ctx, `SELECT id, from_asset_id, to_asset_id, relation, created_at FROM asset_edges ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AssetEdge
	for rows.Next() {
		var e AssetEdge
		if err := rows.Scan(&e.ID, &e.FromAssetID, &e.ToAssetID, &e.Relation, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (p *PostgresStore) AddObservation(ctx context.Context, o Observation) (Observation, error) {
	o.ID = ensureID(o.ID)
	if o.CreatedAt.IsZero() {
		o.CreatedAt = time.Now().UTC()
	}
	_, err := p.pool.Exec(ctx,
		`INSERT INTO observations (id, asset_id, source, summary, data, created_at) VALUES ($1,$2,$3,$4,$5,$6)`,
		o.ID, o.AssetID, o.Source, o.Summary, mustJSON(o.Data), o.CreatedAt,
	)
	return o, err
}

func (p *PostgresStore) GetAssetGraph(ctx context.Context) (AssetGraph, error) {
	c, err := p.ListCompanies(ctx)
	if err != nil {
		return AssetGraph{}, err
	}
	a, err := p.ListAssets(ctx, "")
	if err != nil {
		return AssetGraph{}, err
	}
	e, err := p.ListAssetEdges(ctx)
	if err != nil {
		return AssetGraph{}, err
	}
	return AssetGraph{Companies: c, Assets: a, Edges: e}, nil
}

func (p *PostgresStore) CreateTask(ctx context.Context, t Task) (Task, error) {
	now := time.Now().UTC()
	t.ID = ensureID(t.ID)
	if t.Status == "" {
		t.Status = "queued"
	}
	if t.Concurrency <= 0 {
		t.Concurrency = 2
	}
	if t.Scope == nil {
		t.Scope = []string{}
	}
	if t.ToolPolicy == nil {
		t.ToolPolicy = []string{}
	}
	if t.ProviderChain == nil {
		t.ProviderChain = []string{}
	}
	if t.SteerNotes == nil {
		t.SteerNotes = []string{}
	}
	t.CreatedAt, t.UpdatedAt = now, now
	_, err := p.pool.Exec(ctx,
		`INSERT INTO tasks (id, parent_task_id, project_id, permission_record_id, beginner_mode, title, goal, status, phase, round, max_rounds, scope, workflow, tool_policy, provider_chain, rotate_providers, concurrency, tokens_used, turns_used, token_budget, turn_budget, intent_token_budget, intent_turn_budget, steer_notes, summary, created_at, updated_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27)`,
		t.ID, nullIfEmpty(t.ParentTaskID), t.ProjectID, t.PermissionRecordID, t.BeginnerMode, t.Title, t.Goal, t.Status, t.Phase, t.Round, t.MaxRounds,
		mustJSON(t.Scope), t.Workflow, mustJSON(t.ToolPolicy), mustJSON(t.ProviderChain), t.RotateProviders,
		t.Concurrency, t.TokensUsed, t.TurnsUsed, t.TokenBudget, t.TurnBudget,
		t.IntentTokenBudget, t.IntentTurnBudget,
		mustJSON(t.SteerNotes), t.Summary, t.CreatedAt, t.UpdatedAt,
	)
	return t, err
}

func scanTask(row pgx.Row) (Task, error) {
	var t Task
	var scopeRaw, policyRaw, chainRaw, steerRaw []byte
	err := row.Scan(
		&t.ID, &t.ParentTaskID, &t.ProjectID, &t.PermissionRecordID, &t.BeginnerMode, &t.Title, &t.Goal, &t.Status, &t.Phase, &t.Round, &t.MaxRounds,
		&scopeRaw, &t.Workflow, &policyRaw, &chainRaw, &t.RotateProviders, &t.Concurrency,
		&t.TokensUsed, &t.TurnsUsed, &t.TokenBudget, &t.TurnBudget,
		&t.IntentTokenBudget, &t.IntentTurnBudget,
		&steerRaw, &t.Summary, &t.CreatedAt, &t.UpdatedAt,
	)
	if err != nil {
		return Task{}, err
	}
	_ = json.Unmarshal(scopeRaw, &t.Scope)
	_ = json.Unmarshal(policyRaw, &t.ToolPolicy)
	_ = json.Unmarshal(chainRaw, &t.ProviderChain)
	_ = json.Unmarshal(steerRaw, &t.SteerNotes)
	return t, nil
}

const taskSelectColumns = `id, COALESCE(parent_task_id,''), project_id, permission_record_id, beginner_mode, title, goal, status, phase, round, max_rounds, scope, workflow, tool_policy, provider_chain, rotate_providers, concurrency, tokens_used, turns_used, token_budget, turn_budget, intent_token_budget, intent_turn_budget, steer_notes, summary, created_at, updated_at`

func (p *PostgresStore) GetTask(ctx context.Context, id string) (Task, error) {
	row := p.pool.QueryRow(ctx,
		`SELECT `+taskSelectColumns+` FROM tasks WHERE id=$1`, id)
	t, err := scanTask(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return Task{}, ErrNotFound
	}
	return t, err
}

func (p *PostgresStore) ListTasks(ctx context.Context) ([]Task, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT `+taskSelectColumns+` FROM tasks ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Task
	for rows.Next() {
		t, err := scanTask(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpdateTask(ctx context.Context, t Task) error {
	_, err := p.pool.Exec(ctx,
		`UPDATE tasks SET title=$2, goal=$3, status=$4, phase=$5, round=$6, max_rounds=$7, scope=$8, workflow=$9, tool_policy=$10, provider_chain=$11, rotate_providers=$12, concurrency=$13, tokens_used=$14, turns_used=$15, token_budget=$16, turn_budget=$17, intent_token_budget=$18, intent_turn_budget=$19, steer_notes=$20, summary=$21, updated_at=NOW() WHERE id=$1`,
		t.ID, t.Title, t.Goal, t.Status, t.Phase, t.Round, t.MaxRounds, mustJSON(t.Scope), t.Workflow, mustJSON(t.ToolPolicy), mustJSON(t.ProviderChain),
		t.RotateProviders, t.Concurrency, t.TokensUsed, t.TurnsUsed, t.TokenBudget, t.TurnBudget, t.IntentTokenBudget, t.IntentTurnBudget, mustJSON(t.SteerNotes), t.Summary,
	)
	return err
}

func (p *PostgresStore) FinishReview(ctx context.Context, t Task) error {
	goalStatus, intentStatus, err := t.closingStates()
	if err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		phase := t.Phase
		if phase == "" {
			phase = "done"
		}
		tag, err := tx.Exec(ctx, `UPDATE tasks SET status=$2, summary=$3, tokens_used=$4, turns_used=$5, phase=$6, updated_at=NOW()
   WHERE id=$1 AND status IN ('queued','running','paused')`, t.ID, t.Status, t.Summary, t.TokensUsed, t.TurnsUsed, phase)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrConflict
		}
		if _, err = tx.Exec(ctx, `UPDATE goals SET status=$2, updated_at=NOW() WHERE task_id=$1 AND status='open'`, t.ID, goalStatus); err != nil {
			return err
		}
		if intentStatus != "" {
			_, err = tx.Exec(ctx, `UPDATE intents SET status=$2, result=$3, updated_at=NOW() WHERE task_id=$1 AND status IN ('pending','running')`, t.ID, intentStatus, t.Summary)
		}
		return err
	})
}

func (p *PostgresStore) CreateGoal(ctx context.Context, g Goal) (Goal, error) {
	now := time.Now().UTC()
	g.ID = ensureID(g.ID)
	if g.Status == "" {
		g.Status = "open"
	}
	g.CreatedAt, g.UpdatedAt = now, now
	_, err := p.pool.Exec(ctx,
		`INSERT INTO goals (id, task_id, title, description, status, proof_criteria, proof_summary, created_at, updated_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		g.ID, g.TaskID, g.Title, g.Description, g.Status, g.ProofCriteria, g.ProofSummary, g.CreatedAt, g.UpdatedAt,
	)
	return g, err
}

func (p *PostgresStore) ListGoals(ctx context.Context, taskID string) ([]Goal, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT id, task_id, title, description, status, proof_criteria, proof_summary, created_at, updated_at FROM goals WHERE ($1='' OR task_id=$1) ORDER BY created_at`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Goal
	for rows.Next() {
		var g Goal
		if err := rows.Scan(&g.ID, &g.TaskID, &g.Title, &g.Description, &g.Status, &g.ProofCriteria, &g.ProofSummary, &g.CreatedAt, &g.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpdateGoal(ctx context.Context, g Goal) error {
	_, err := p.pool.Exec(ctx,
		`UPDATE goals SET status=$2, proof_criteria=$3, proof_summary=$4, updated_at=NOW() WHERE id=$1`,
		g.ID, g.Status, g.ProofCriteria, g.ProofSummary,
	)
	return err
}

func (p *PostgresStore) CreateIntent(ctx context.Context, in Intent) (Intent, error) {
	now := time.Now().UTC()
	in.ID = ensureID(in.ID)
	if in.Status == "" {
		in.Status = "pending"
	}
	in.CreatedAt, in.UpdatedAt = now, now
	_, err := p.pool.Exec(ctx,
		`INSERT INTO intents (id, task_id, goal_id, agent_id, title, status, assigned_profile, result, approval_id, attempts, tokens_used, turns_used, created_at, updated_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
		in.ID, in.TaskID, nullIfEmpty(in.GoalID), in.AgentID, in.Title, in.Status, in.AssignedProfile, in.Result, in.ApprovalID, in.Attempts, in.TokensUsed, in.TurnsUsed, in.CreatedAt, in.UpdatedAt,
	)
	return in, err
}

func (p *PostgresStore) ClaimIntent(ctx context.Context, id string) (Intent, error) {
	row := p.pool.QueryRow(ctx,
		`UPDATE intents SET status='running', attempts=attempts+1, updated_at=NOW() WHERE id=$1 AND status='pending'
		 RETURNING id, task_id, COALESCE(goal_id,''), agent_id, title, status, assigned_profile, result, approval_id, attempts, tokens_used, turns_used, created_at, updated_at`, id)
	var in Intent
	err := row.Scan(&in.ID, &in.TaskID, &in.GoalID, &in.AgentID, &in.Title, &in.Status, &in.AssignedProfile, &in.Result, &in.ApprovalID, &in.Attempts, &in.TokensUsed, &in.TurnsUsed, &in.CreatedAt, &in.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Intent{}, ErrConflict
	}
	return in, err
}

func (p *PostgresStore) ListIntents(ctx context.Context, taskID string) ([]Intent, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT id, task_id, COALESCE(goal_id,''), agent_id, title, status, assigned_profile, result, approval_id, attempts, tokens_used, turns_used, created_at, updated_at FROM intents WHERE ($1='' OR task_id=$1) ORDER BY created_at`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Intent
	for rows.Next() {
		var in Intent
		if err := rows.Scan(&in.ID, &in.TaskID, &in.GoalID, &in.AgentID, &in.Title, &in.Status, &in.AssignedProfile, &in.Result, &in.ApprovalID, &in.Attempts, &in.TokensUsed, &in.TurnsUsed, &in.CreatedAt, &in.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, in)
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpdateIntent(ctx context.Context, in Intent) error {
	_, err := p.pool.Exec(ctx,
		`UPDATE intents SET status=$2, assigned_profile=$3, result=$4, approval_id=$5, attempts=$6, tokens_used=$7, turns_used=$8, updated_at=NOW() WHERE id=$1`,
		in.ID, in.Status, in.AssignedProfile, in.Result, in.ApprovalID, in.Attempts, in.TokensUsed, in.TurnsUsed,
	)
	return err
}

func (p *PostgresStore) AddFact(ctx context.Context, f Fact) (Fact, error) {
	f.ID = ensureID(f.ID)
	if f.CreatedAt.IsZero() {
		f.CreatedAt = time.Now().UTC()
	}
	_, err := p.pool.Exec(ctx,
		`INSERT INTO facts (id, task_id, goal_id, intent_id, statement, source, confidence, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		f.ID, f.TaskID, nullIfEmpty(f.GoalID), nullIfEmpty(f.IntentID), f.Statement, f.Source, f.Confidence, f.CreatedAt,
	)
	return f, err
}

func (p *PostgresStore) ListFacts(ctx context.Context, taskID string) ([]Fact, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT id, task_id, COALESCE(goal_id,''), COALESCE(intent_id,''), statement, source, confidence, created_at FROM facts WHERE ($1='' OR task_id=$1) ORDER BY created_at`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Fact
	for rows.Next() {
		var f Fact
		if err := rows.Scan(&f.ID, &f.TaskID, &f.GoalID, &f.IntentID, &f.Statement, &f.Source, &f.Confidence, &f.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func (p *PostgresStore) GetExplorationGraph(ctx context.Context, taskID string) (ExplorationGraph, error) {
	t, err := p.GetTask(ctx, taskID)
	if err != nil {
		return ExplorationGraph{}, err
	}
	goals, _ := p.ListGoals(ctx, taskID)
	intents, _ := p.ListIntents(ctx, taskID)
	facts, _ := p.ListFacts(ctx, taskID)
	rFindings, _ := p.ListFindings(ctx, taskID)
	findings := make([]Finding, 0, len(rFindings))
	for _, f := range rFindings {
		findings = append(findings, fromReportFinding(f))
	}
	act, _ := p.ListActivity(ctx, taskID, 200)
	return ExplorationGraph{Task: t, Goals: goals, Intents: intents, Facts: facts, Findings: findings, Activity: act}, nil
}

func (p *PostgresStore) AddEvidence(ctx context.Context, e Evidence) (Evidence, error) {
	e.ID = ensureID(e.ID)
	if e.Digest == "" {
		sum := sha256.Sum256([]byte(e.Content))
		e.Digest = hex.EncodeToString(sum[:])
	}
	if e.CreatedAt.IsZero() {
		e.CreatedAt = time.Now().UTC()
	}
	_, err := p.pool.Exec(ctx,
		`INSERT INTO evidence_artifacts (id, task_id, title, kind, content, digest, source, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		e.ID, nullIfEmpty(e.TaskID), e.Title, e.Kind, e.Content, e.Digest, e.Source, e.CreatedAt,
	)
	return e, err
}

func (p *PostgresStore) ListEvidence(ctx context.Context, taskID string) ([]Evidence, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT id, COALESCE(task_id,''), title, kind, content, digest, source, created_at FROM evidence_artifacts WHERE ($1='' OR task_id=$1) ORDER BY created_at DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Evidence
	for rows.Next() {
		var e Evidence
		if err := rows.Scan(&e.ID, &e.TaskID, &e.Title, &e.Kind, &e.Content, &e.Digest, &e.Source, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (p *PostgresStore) AppendTraffic(ctx context.Context, r traffic.Receipt) (traffic.Receipt, error) {
	r.ID = ensureID(r.ID)
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return traffic.Receipt{}, err
	}
	defer tx.Rollback(ctx)
	// Serialize hash-chain appends per PostgreSQL advisory transaction lock.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(7391827)`); err != nil {
		return traffic.Receipt{}, err
	}
	var prev string
	err = tx.QueryRow(ctx, `SELECT chain_hash FROM traffic_receipts ORDER BY seq DESC LIMIT 1`).Scan(&prev)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return traffic.Receipt{}, err
	}
	sealed := traffic.Seal(r, prev)
	_, err = tx.Exec(ctx,
		`INSERT INTO traffic_receipts (id, task_id, protocol, method, target, status_code, headers, request_body, response_body, content_digest, prev_hash, chain_hash, source, captured_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
		sealed.ID, nullIfEmpty(sealed.TaskID), sealed.Protocol, sealed.Method, sealed.Target, sealed.StatusCode,
		mustJSON(sealed.Headers), sealed.RequestBody, sealed.ResponseBody,
		sealed.ContentDigest, sealed.PrevHash, sealed.ChainHash, sealed.Source, sealed.CapturedAt,
	)
	if err != nil {
		return traffic.Receipt{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return traffic.Receipt{}, err
	}
	return sealed, nil
}

func (p *PostgresStore) ListTraffic(ctx context.Context, taskID string) ([]traffic.Receipt, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT id, COALESCE(task_id,''), protocol, method, target, status_code, headers, request_body, response_body, content_digest, prev_hash, chain_hash, source, captured_at
		 FROM traffic_receipts WHERE ($1='' OR task_id=$1) ORDER BY seq ASC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []traffic.Receipt
	for rows.Next() {
		var r traffic.Receipt
		var hdrRaw []byte
		if err := rows.Scan(&r.ID, &r.TaskID, &r.Protocol, &r.Method, &r.Target, &r.StatusCode, &hdrRaw, &r.RequestBody, &r.ResponseBody, &r.ContentDigest, &r.PrevHash, &r.ChainHash, &r.Source, &r.CapturedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(hdrRaw, &r.Headers)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (p *PostgresStore) CreateFinding(ctx context.Context, f report.Finding) (report.Finding, error) {
	now := time.Now().UTC()
	f.ID = ensureID(f.ID)
	if f.Status == "" {
		f.Status = "candidate"
	}
	if f.EvidenceIDs == nil {
		f.EvidenceIDs = []string{}
	}
	if f.TrafficIDs == nil {
		f.TrafficIDs = []string{}
	}
	f.VerificationTier = report.NormalizeVerificationTier(f.VerificationTier)
	if f.AssetIDs == nil {
		f.AssetIDs = []string{}
	}
	f.CreatedAt, f.UpdatedAt = now, now
	_, err := p.pool.Exec(ctx,
		`INSERT INTO findings (id, task_id, title, severity, status, tested_route, preconditions, outcome, measured_impact, counterevidence, confidence_rationale, test_bounds, proof_basis, remediation, evidence_ids, traffic_ids, asset_ids, verification_id, verification_tier, verified_by, retest_status, created_at, updated_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23)`,
		f.ID, f.TaskID, f.Title, f.Severity, f.Status, f.TestedRoute, f.Preconditions, f.Outcome,
		f.MeasuredImpact, f.Counterevidence, f.ConfidenceRationale, f.TestBounds, f.ProofBasis, f.Remediation,
		mustJSON(f.EvidenceIDs), mustJSON(f.TrafficIDs), mustJSON(f.AssetIDs), f.VerificationID, f.VerificationTier, f.VerifiedBy, f.RetestStatus, f.CreatedAt, f.UpdatedAt,
	)
	return f, err
}

func scanFinding(row pgx.Row) (report.Finding, error) {
	var f report.Finding
	var evRaw, trRaw, asRaw []byte
	err := row.Scan(&f.ID, &f.TaskID, &f.Title, &f.Severity, &f.Status, &f.TestedRoute, &f.Preconditions, &f.Outcome,
		&f.MeasuredImpact, &f.Counterevidence, &f.ConfidenceRationale, &f.TestBounds, &f.ProofBasis, &f.Remediation,
		&evRaw, &trRaw, &asRaw, &f.VerificationID, &f.VerificationTier, &f.VerifiedBy, &f.RetestStatus, &f.CreatedAt, &f.UpdatedAt)
	if err != nil {
		return report.Finding{}, err
	}
	_ = json.Unmarshal(evRaw, &f.EvidenceIDs)
	_ = json.Unmarshal(trRaw, &f.TrafficIDs)
	_ = json.Unmarshal(asRaw, &f.AssetIDs)
	f.VerificationTier = report.NormalizeVerificationTier(f.VerificationTier)
	return f, nil
}

func (p *PostgresStore) GetFinding(ctx context.Context, id string) (report.Finding, error) {
	row := p.pool.QueryRow(ctx,
		`SELECT id, task_id, title, severity, status, tested_route, preconditions, outcome, measured_impact, counterevidence, confidence_rationale, test_bounds, proof_basis, remediation, evidence_ids, traffic_ids, asset_ids, verification_id, verification_tier, verified_by, retest_status, created_at, updated_at FROM findings WHERE id=$1`, id)
	f, err := scanFinding(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return report.Finding{}, ErrNotFound
	}
	return f, err
}

func (p *PostgresStore) ListFindings(ctx context.Context, taskID string) ([]report.Finding, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT id, task_id, title, severity, status, tested_route, preconditions, outcome, measured_impact, counterevidence, confidence_rationale, test_bounds, proof_basis, remediation, evidence_ids, traffic_ids, asset_ids, verification_id, verification_tier, verified_by, retest_status, created_at, updated_at FROM findings WHERE ($1='' OR task_id=$1) ORDER BY created_at DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []report.Finding
	for rows.Next() {
		f, err := scanFinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpdateFinding(ctx context.Context, f report.Finding) error {
	f.VerificationTier = report.NormalizeVerificationTier(f.VerificationTier)
	_, err := p.pool.Exec(ctx,
		`UPDATE findings SET status=$2, counterevidence=$3, confidence_rationale=$4, verified_by=$5, retest_status=$6, remediation=$7, verification_id=$8, verification_tier=$9, updated_at=NOW() WHERE id=$1`,
		f.ID, f.Status, f.Counterevidence, f.ConfidenceRationale, f.VerifiedBy, f.RetestStatus, f.Remediation, f.VerificationID, f.VerificationTier,
	)
	return err
}

func (p *PostgresStore) AppendActivity(ctx context.Context, ev ActivityEvent) (ActivityEvent, error) {
	ev.ID = ensureID(ev.ID)
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = time.Now().UTC()
	}
	err := p.pool.QueryRow(ctx,
		`INSERT INTO activity_events (id, task_id, agent_id, kind, message, metadata, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING seq`,
		ev.ID, ev.TaskID, ev.AgentID, ev.Kind, ev.Message, mustJSON(ev.Metadata), ev.CreatedAt,
	).Scan(&ev.Seq)
	return ev, err
}

func (p *PostgresStore) ListActivity(ctx context.Context, taskID string, limit int) ([]ActivityEvent, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := p.pool.Query(ctx,
		`SELECT seq, id, task_id, agent_id, kind, message, metadata, created_at FROM activity_events WHERE ($1='' OR task_id=$1) ORDER BY seq DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ActivityEvent
	for rows.Next() {
		var ev ActivityEvent
		var metaRaw []byte
		if err := rows.Scan(&ev.Seq, &ev.ID, &ev.TaskID, &ev.AgentID, &ev.Kind, &ev.Message, &metaRaw, &ev.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(metaRaw, &ev.Metadata)
		out = append(out, ev)
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpsertLLMProfile(ctx context.Context, prof llmpool.Profile) (llmpool.Profile, error) {
	prof.ID = ensureID(prof.ID)
	prof.UpdatedAt = time.Now().UTC()
	encKey := ""
	if prof.APIKey != "" {
		if p.cipher != nil {
			var err error
			encKey, err = p.cipher.Encrypt(prof.APIKey)
			if err != nil {
				return llmpool.Profile{}, err
			}
		} else {
			encKey = prof.APIKey
		}
		prof.HasAPIKey = true
	}
	if prof.ExtraHeaders == nil {
		prof.ExtraHeaders = map[string]string{}
	}
	// An empty API key on update preserves the stored encrypted key; use an
	// explicit sentinel only when rotating a key via the API.
	_, err := p.pool.Exec(ctx,
		`INSERT INTO llm_profiles (id, name, provider, base_url, model, encrypted_api_key, enabled, priority, context_window, max_retries, breaker_threshold, cooldown_seconds, extra_headers, aws_region, updated_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
		 ON CONFLICT (id) DO UPDATE SET name=EXCLUDED.name, provider=EXCLUDED.provider, base_url=EXCLUDED.base_url, model=EXCLUDED.model,
		   encrypted_api_key=CASE WHEN EXCLUDED.encrypted_api_key='' THEN llm_profiles.encrypted_api_key ELSE EXCLUDED.encrypted_api_key END,
		   enabled=EXCLUDED.enabled, priority=EXCLUDED.priority, context_window=EXCLUDED.context_window, max_retries=EXCLUDED.max_retries,
		   breaker_threshold=EXCLUDED.breaker_threshold, cooldown_seconds=EXCLUDED.cooldown_seconds, extra_headers=EXCLUDED.extra_headers,
		   aws_region=EXCLUDED.aws_region, updated_at=NOW()`,
		prof.ID, prof.Name, prof.Provider, prof.BaseURL, prof.Model, encKey, prof.Enabled, prof.Priority, prof.ContextWindow, prof.MaxRetries, prof.BreakerThresh, prof.CooldownSec, mustJSON(prof.ExtraHeaders), prof.AWSRegion, prof.UpdatedAt,
	)
	if err != nil {
		return llmpool.Profile{}, err
	}
	if encKey == "" {
		// Reflect whether a previously stored key exists.
		_ = p.pool.QueryRow(ctx, `SELECT encrypted_api_key FROM llm_profiles WHERE id=$1`, prof.ID).Scan(&encKey)
	}
	prof.HasAPIKey = encKey != ""
	prof.APIKey = ""
	return prof, nil
}

func (p *PostgresStore) ListLLMProfiles(ctx context.Context, includeSecrets bool) ([]llmpool.Profile, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT id, name, provider, base_url, model, encrypted_api_key, enabled, priority, context_window, max_retries, breaker_threshold, cooldown_seconds, extra_headers, aws_region, updated_at FROM llm_profiles ORDER BY priority, name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []llmpool.Profile
	for rows.Next() {
		var prof llmpool.Profile
		var encKey string
		var hdrRaw []byte
		if err := rows.Scan(&prof.ID, &prof.Name, &prof.Provider, &prof.BaseURL, &prof.Model, &encKey, &prof.Enabled, &prof.Priority, &prof.ContextWindow, &prof.MaxRetries, &prof.BreakerThresh, &prof.CooldownSec, &hdrRaw, &prof.AWSRegion, &prof.UpdatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(hdrRaw, &prof.ExtraHeaders)
		prof.HasAPIKey = encKey != ""
		if includeSecrets && encKey != "" {
			if strings.HasPrefix(encKey, encPrefix) && p.cipher != nil {
				if pt, err := p.cipher.Decrypt(encKey); err == nil {
					prof.APIKey = pt
				}
			} else {
				prof.APIKey = encKey
			}
		}
		out = append(out, prof)
	}
	return out, rows.Err()
}

func (p *PostgresStore) DeleteLLMProfile(ctx context.Context, id string) error {
	tag, err := p.pool.Exec(ctx, `DELETE FROM llm_profiles WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) SetLLMBinding(ctx context.Context, roleName, profileID string) error {
	_, err := p.pool.Exec(ctx,
		`INSERT INTO llm_bindings (role_name, profile_id, updated_at) VALUES ($1,$2,NOW())
		 ON CONFLICT (role_name) DO UPDATE SET profile_id=EXCLUDED.profile_id, updated_at=NOW()`,
		strings.ToLower(roleName), profileID,
	)
	return err
}

func (p *PostgresStore) GetLLMBindings(ctx context.Context) (map[string]string, error) {
	rows, err := p.pool.Query(ctx, `SELECT role_name, profile_id FROM llm_bindings`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]string)
	for rows.Next() {
		var r, id string
		if err := rows.Scan(&r, &id); err != nil {
			return nil, err
		}
		out[r] = id
	}
	return out, rows.Err()
}

func (p *PostgresStore) SaveBreakerState(ctx context.Context, b llmpool.BreakerState) error {
	_, err := p.pool.Exec(ctx,
		`INSERT INTO llm_breaker_state (profile_id, state, consecutive_failures, last_failure, opened_at, cooldown_until, updated_at)
		 VALUES ($1,$2,$3,$4,$5,$6,NOW())
		 ON CONFLICT (profile_id) DO UPDATE SET state=EXCLUDED.state, consecutive_failures=EXCLUDED.consecutive_failures, last_failure=EXCLUDED.last_failure, opened_at=EXCLUDED.opened_at, cooldown_until=EXCLUDED.cooldown_until, updated_at=NOW()`,
		b.ProfileID, b.State, b.ConsecutiveFailures, b.LastFailure, b.OpenedAt, b.CooldownUntil,
	)
	return err
}

func (p *PostgresStore) ListBreakerStates(ctx context.Context) ([]llmpool.BreakerState, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT profile_id, state, consecutive_failures, last_failure, opened_at, cooldown_until, updated_at FROM llm_breaker_state`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []llmpool.BreakerState
	for rows.Next() {
		var b llmpool.BreakerState
		if err := rows.Scan(&b.ProfileID, &b.State, &b.ConsecutiveFailures, &b.LastFailure, &b.OpenedAt, &b.CooldownUntil, &b.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (p *PostgresStore) AddLLMUsage(ctx context.Context, rec llmrec.Record) error {
	rec.ID = ensureID(rec.ID)
	_, err := p.pool.Exec(ctx,
		`INSERT INTO llm_usage_records (id, task_id, intent_id, agent_id, profile_id, profile_name, provider, model, prompt_tokens, completion_tokens, total_tokens, duration_ms, status, error, prompt_excerpt, response_excerpt, created_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)`,
		rec.ID, rec.TaskID, rec.IntentID, rec.AgentID, rec.ProfileID, rec.ProfileName, rec.Provider, rec.Model,
		rec.PromptTokens, rec.CompletionTokens, rec.TotalTokens, rec.DurationMs, rec.Status, rec.Error,
		rec.PromptExcerpt, rec.ResponseExcerpt, rec.CreatedAt,
	)
	return err
}

func (p *PostgresStore) ListLLMUsage(ctx context.Context, limit int) ([]llmrec.Record, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := p.pool.Query(ctx,
		`SELECT id, task_id, intent_id, agent_id, profile_id, profile_name, provider, model, prompt_tokens, completion_tokens, total_tokens, duration_ms, status, error, prompt_excerpt, response_excerpt, created_at
		 FROM llm_usage_records ORDER BY created_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []llmrec.Record
	for rows.Next() {
		var r llmrec.Record
		if err := rows.Scan(&r.ID, &r.TaskID, &r.IntentID, &r.AgentID, &r.ProfileID, &r.ProfileName, &r.Provider, &r.Model,
			&r.PromptTokens, &r.CompletionTokens, &r.TotalTokens, &r.DurationMs, &r.Status, &r.Error,
			&r.PromptExcerpt, &r.ResponseExcerpt, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpsertAgent(ctx context.Context, a AgentRecord) (AgentRecord, error) {
	a.UpdatedAt = time.Now().UTC()
	if a.PromptVersion == 0 {
		a.PromptVersion = 1
	}
	if a.AllowedTools == nil {
		a.AllowedTools = []string{}
	}
	if a.AllowedMCP == nil {
		a.AllowedMCP = []string{}
	}
	_, err := p.pool.Exec(ctx,
		`INSERT INTO agents (id, name, category, role_summary, system_prompt, prompt_version, bound_profile_role, allowed_tools, allowed_mcp, web_search_enabled, shell_enabled, enabled, updated_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
		 ON CONFLICT (id) DO UPDATE SET name=EXCLUDED.name, category=EXCLUDED.category, role_summary=EXCLUDED.role_summary, allowed_mcp=EXCLUDED.allowed_mcp, web_search_enabled=EXCLUDED.web_search_enabled, shell_enabled=EXCLUDED.shell_enabled, updated_at=NOW()`,
		a.ID, a.Name, a.Category, a.RoleSummary, a.SystemPrompt, a.PromptVersion, a.BoundProfileRole, mustJSON(a.AllowedTools), mustJSON(a.AllowedMCP), a.WebSearchEnabled, a.ShellEnabled, a.Enabled, a.UpdatedAt,
	)
	return a, err
}

func (p *PostgresStore) ListAgents(ctx context.Context) ([]AgentRecord, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT id, name, category, role_summary, system_prompt, prompt_version, bound_profile_role, allowed_tools, allowed_mcp, web_search_enabled, shell_enabled, enabled, updated_at FROM agents ORDER BY category, name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AgentRecord
	for rows.Next() {
		var a AgentRecord
		var toolsRaw, mcpRaw []byte
		if err := rows.Scan(&a.ID, &a.Name, &a.Category, &a.RoleSummary, &a.SystemPrompt, &a.PromptVersion, &a.BoundProfileRole, &toolsRaw, &mcpRaw, &a.WebSearchEnabled, &a.ShellEnabled, &a.Enabled, &a.UpdatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(toolsRaw, &a.AllowedTools)
		_ = json.Unmarshal(mcpRaw, &a.AllowedMCP)
		out = append(out, a)
	}
	return out, rows.Err()
}

func (p *PostgresStore) GetAgent(ctx context.Context, id string) (AgentRecord, error) {
	var a AgentRecord
	var toolsRaw, mcpRaw []byte
	err := p.pool.QueryRow(ctx,
		`SELECT id, name, category, role_summary, system_prompt, prompt_version, bound_profile_role, allowed_tools, allowed_mcp, web_search_enabled, shell_enabled, enabled, updated_at FROM agents WHERE id=$1`, id,
	).Scan(&a.ID, &a.Name, &a.Category, &a.RoleSummary, &a.SystemPrompt, &a.PromptVersion, &a.BoundProfileRole, &toolsRaw, &mcpRaw, &a.WebSearchEnabled, &a.ShellEnabled, &a.Enabled, &a.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return AgentRecord{}, ErrNotFound
	}
	_ = json.Unmarshal(toolsRaw, &a.AllowedTools)
	_ = json.Unmarshal(mcpRaw, &a.AllowedMCP)
	return a, err
}

func (p *PostgresStore) UpdateAgentPrompt(ctx context.Context, agentID, prompt, author, note string) (AgentRecord, PromptVersion, error) {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return AgentRecord{}, PromptVersion{}, err
	}
	defer tx.Rollback(ctx)
	var a AgentRecord
	var toolsRaw, mcpRaw []byte
	err = tx.QueryRow(ctx,
		`UPDATE agents SET system_prompt=$2, prompt_version=prompt_version+1, updated_at=NOW() WHERE id=$1
		 RETURNING id, name, category, role_summary, system_prompt, prompt_version, bound_profile_role, allowed_tools, allowed_mcp, web_search_enabled, shell_enabled, enabled, updated_at`,
		agentID, prompt,
	).Scan(&a.ID, &a.Name, &a.Category, &a.RoleSummary, &a.SystemPrompt, &a.PromptVersion, &a.BoundProfileRole, &toolsRaw, &mcpRaw, &a.WebSearchEnabled, &a.ShellEnabled, &a.Enabled, &a.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return AgentRecord{}, PromptVersion{}, ErrNotFound
	}
	if err != nil {
		return AgentRecord{}, PromptVersion{}, err
	}
	_ = json.Unmarshal(toolsRaw, &a.AllowedTools)
	_ = json.Unmarshal(mcpRaw, &a.AllowedMCP)
	pv := PromptVersion{ID: ensureID(""), AgentID: agentID, Version: a.PromptVersion, Prompt: prompt, Author: author, Note: note, CreatedAt: a.UpdatedAt}
	_, err = tx.Exec(ctx,
		`INSERT INTO agent_prompt_versions (id, agent_id, version, prompt, author, note, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		pv.ID, pv.AgentID, pv.Version, pv.Prompt, pv.Author, pv.Note, pv.CreatedAt,
	)
	if err != nil {
		return AgentRecord{}, PromptVersion{}, err
	}
	return a, pv, tx.Commit(ctx)
}

func (p *PostgresStore) UpdateAgentConfig(ctx context.Context, a AgentRecord, author, note string) (AgentRecord, error) {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return AgentRecord{}, err
	}
	defer tx.Rollback(ctx)
	var existingPrompt string
	var existingVersion int
	err = tx.QueryRow(ctx, `SELECT system_prompt, prompt_version FROM agents WHERE id=$1 FOR UPDATE`, a.ID).Scan(&existingPrompt, &existingVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return AgentRecord{}, ErrNotFound
	}
	if err != nil {
		return AgentRecord{}, err
	}
	promptChanged := strings.TrimSpace(a.SystemPrompt) != "" && a.SystemPrompt != existingPrompt
	if strings.TrimSpace(a.SystemPrompt) == "" {
		a.SystemPrompt = existingPrompt
	}
	a.PromptVersion = existingVersion
	if promptChanged {
		a.PromptVersion++
	}
	if a.AllowedTools == nil {
		a.AllowedTools = []string{}
	}
	if a.AllowedMCP == nil {
		a.AllowedMCP = []string{}
	}
	a.UpdatedAt = time.Now().UTC()
	_, err = tx.Exec(ctx,
		`UPDATE agents SET name=$2, category=$3, role_summary=$4, system_prompt=$5, prompt_version=$6, bound_profile_role=$7, allowed_tools=$8, allowed_mcp=$9, web_search_enabled=$10, shell_enabled=$11, enabled=$12, updated_at=$13 WHERE id=$1`,
		a.ID, a.Name, a.Category, a.RoleSummary, a.SystemPrompt, a.PromptVersion, a.BoundProfileRole, mustJSON(a.AllowedTools), mustJSON(a.AllowedMCP), a.WebSearchEnabled, a.ShellEnabled, a.Enabled, a.UpdatedAt,
	)
	if err != nil {
		return AgentRecord{}, err
	}
	if promptChanged {
		pv := PromptVersion{ID: ensureID(""), AgentID: a.ID, Version: a.PromptVersion, Prompt: a.SystemPrompt, Author: author, Note: note, CreatedAt: a.UpdatedAt}
		if _, err := tx.Exec(ctx, `INSERT INTO agent_prompt_versions (id, agent_id, version, prompt, author, note, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
			pv.ID, pv.AgentID, pv.Version, pv.Prompt, pv.Author, pv.Note, pv.CreatedAt); err != nil {
			return AgentRecord{}, err
		}
	}
	return a, tx.Commit(ctx)
}

func (p *PostgresStore) ListPromptVersions(ctx context.Context, agentID string) ([]PromptVersion, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT id, agent_id, version, prompt, author, note, created_at FROM agent_prompt_versions WHERE agent_id=$1 ORDER BY version DESC`, agentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PromptVersion
	for rows.Next() {
		var pv PromptVersion
		if err := rows.Scan(&pv.ID, &pv.AgentID, &pv.Version, &pv.Prompt, &pv.Author, &pv.Note, &pv.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, pv)
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpsertMCPServer(ctx context.Context, s mcphttp.ServerConfig) (mcphttp.ServerConfig, error) {
	s.ID = ensureID(s.ID)
	if s.CreatedAt.IsZero() {
		s.CreatedAt = time.Now().UTC()
	}
	if s.TimeoutSeconds <= 0 {
		s.TimeoutSeconds = 30
	}
	_, err := p.pool.Exec(ctx,
		`INSERT INTO mcp_servers (id, name, transport, endpoint, command, args, env, workdir, timeout_seconds, enabled, headers, allowed_agents, description, created_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
		 ON CONFLICT (id) DO UPDATE SET name=EXCLUDED.name, transport=EXCLUDED.transport, endpoint=EXCLUDED.endpoint, command=EXCLUDED.command, args=EXCLUDED.args, env=EXCLUDED.env, workdir=EXCLUDED.workdir, timeout_seconds=EXCLUDED.timeout_seconds, enabled=EXCLUDED.enabled, headers=EXCLUDED.headers, allowed_agents=EXCLUDED.allowed_agents, description=EXCLUDED.description`,
		s.ID, s.Name, s.Transport, s.Endpoint, s.Command, mustJSON(s.Args), mustJSON(s.Env), s.WorkDir, s.TimeoutSeconds, s.Enabled, mustJSON(s.Headers), mustJSON(s.AllowedAgents), s.Description, s.CreatedAt,
	)
	return s, err
}

func (p *PostgresStore) ListMCPServers(ctx context.Context) ([]mcphttp.ServerConfig, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT id, name, transport, endpoint, command, args, env, workdir, timeout_seconds, enabled, headers, allowed_agents, description, created_at FROM mcp_servers ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []mcphttp.ServerConfig
	for rows.Next() {
		var s mcphttp.ServerConfig
		var hdrRaw, agRaw, argsRaw, envRaw []byte
		if err := rows.Scan(&s.ID, &s.Name, &s.Transport, &s.Endpoint, &s.Command, &argsRaw, &envRaw, &s.WorkDir, &s.TimeoutSeconds, &s.Enabled, &hdrRaw, &agRaw, &s.Description, &s.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(hdrRaw, &s.Headers)
		_ = json.Unmarshal(agRaw, &s.AllowedAgents)
		_ = json.Unmarshal(argsRaw, &s.Args)
		_ = json.Unmarshal(envRaw, &s.Env)
		out = append(out, s)
	}
	return out, rows.Err()
}

func (p *PostgresStore) DeleteMCPServer(ctx context.Context, id string) error {
	tag, err := p.pool.Exec(ctx, `DELETE FROM mcp_servers WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) UpsertTool(ctx context.Context, t ToolRecord) (ToolRecord, error) {
	if t.ID == "" {
		t.ID = t.Name
	}
	t.UpdatedAt = time.Now().UTC()
	if t.AllowedAgents == nil {
		t.AllowedAgents = []string{}
	}
	if t.Defaults == nil {
		t.Defaults = map[string]string{}
	}
	_, err := p.pool.Exec(ctx,
		`INSERT INTO tools (id, name, description, category, builtin, enabled, deferred, requires_scope, approval_required, defaults, allowed_agents, usage_count, updated_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
		 ON CONFLICT (id) DO UPDATE SET description=EXCLUDED.description, category=EXCLUDED.category, builtin=EXCLUDED.builtin, enabled=EXCLUDED.enabled, deferred=EXCLUDED.deferred, requires_scope=EXCLUDED.requires_scope, approval_required=EXCLUDED.approval_required, defaults=EXCLUDED.defaults, allowed_agents=EXCLUDED.allowed_agents, updated_at=NOW()`,
		t.ID, t.Name, t.Description, t.Category, t.Builtin, t.Enabled, t.Deferred, t.RequiresScope, t.ApprovalRequired, mustJSON(t.Defaults), mustJSON(t.AllowedAgents), t.UsageCount, t.UpdatedAt,
	)
	return t, err
}

func (p *PostgresStore) ListTools(ctx context.Context) ([]ToolRecord, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT id, name, description, category, builtin, enabled, deferred, requires_scope, approval_required, defaults, allowed_agents, usage_count, updated_at FROM tools ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ToolRecord
	for rows.Next() {
		t, err := scanTool(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func scanTool(row interface{ Scan(...any) error }) (ToolRecord, error) {
	var t ToolRecord
	var defRaw, agRaw []byte
	if err := row.Scan(&t.ID, &t.Name, &t.Description, &t.Category, &t.Builtin, &t.Enabled, &t.Deferred, &t.RequiresScope, &t.ApprovalRequired, &defRaw, &agRaw, &t.UsageCount, &t.UpdatedAt); err != nil {
		return ToolRecord{}, err
	}
	_ = json.Unmarshal(defRaw, &t.Defaults)
	_ = json.Unmarshal(agRaw, &t.AllowedAgents)
	if t.Defaults == nil {
		t.Defaults = map[string]string{}
	}
	if t.AllowedAgents == nil {
		t.AllowedAgents = []string{}
	}
	return t, nil
}

func (p *PostgresStore) GetTool(ctx context.Context, nameOrID string) (ToolRecord, error) {
	row := p.pool.QueryRow(ctx,
		`SELECT id, name, description, category, builtin, enabled, deferred, requires_scope, approval_required, defaults, allowed_agents, usage_count, updated_at FROM tools WHERE id=$1 OR name=$1 LIMIT 1`, nameOrID)
	t, err := scanTool(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return ToolRecord{}, ErrNotFound
	}
	return t, err
}

func (p *PostgresStore) UnlockTool(ctx context.Context, u ToolUnlock) error {
	if u.CreatedAt.IsZero() {
		u.CreatedAt = time.Now().UTC()
	}
	_, err := p.pool.Exec(ctx,
		`INSERT INTO tool_unlocks (agent_id, tool_name, task_id, created_at) VALUES ($1,$2,$3,$4) ON CONFLICT (agent_id, tool_name, task_id) DO NOTHING`,
		u.AgentID, u.ToolName, u.TaskID, u.CreatedAt)
	return err
}

func (p *PostgresStore) ListUnlockedTools(ctx context.Context, agentID, taskID string) ([]ToolUnlock, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT agent_id, tool_name, task_id, created_at FROM tool_unlocks WHERE ($1='' OR agent_id=$1) AND ($2='' OR task_id='' OR task_id=$2) ORDER BY created_at`, agentID, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ToolUnlock
	for rows.Next() {
		var u ToolUnlock
		if err := rows.Scan(&u.AgentID, &u.ToolName, &u.TaskID, &u.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (p *PostgresStore) AddAudit(ctx context.Context, a AuditEntry) (AuditEntry, error) {
	a.ID = ensureID(a.ID)
	if a.CreatedAt.IsZero() {
		a.CreatedAt = time.Now().UTC()
	}
	_, err := p.pool.Exec(ctx,
		`INSERT INTO audit_log (id, actor, task_id, agent_id, tool, target, command, arguments, result, status, error, duration_ms, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
		a.ID, a.Actor, a.TaskID, a.AgentID, a.Tool, a.Target, a.Command, a.Arguments, a.Result, a.Status, a.Error, a.DurationMs, a.CreatedAt)
	return a, err
}

func (p *PostgresStore) ListAudit(ctx context.Context, limit int) ([]AuditEntry, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := p.pool.Query(ctx,
		`SELECT id, actor, task_id, agent_id, tool, target, command, arguments, result, status, error, duration_ms, created_at FROM audit_log ORDER BY created_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var a AuditEntry
		if err := rows.Scan(&a.ID, &a.Actor, &a.TaskID, &a.AgentID, &a.Tool, &a.Target, &a.Command, &a.Arguments, &a.Result, &a.Status, &a.Error, &a.DurationMs, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (p *PostgresStore) AddVerification(ctx context.Context, v Verification) (Verification, error) {
	v.ID = ensureID(v.ID)
	v.Tier = report.NormalizeVerificationTier(v.Tier)
	if v.CreatedAt.IsZero() {
		v.CreatedAt = time.Now().UTC()
	}
	_, err := p.pool.Exec(ctx,
		`INSERT INTO verifications (id, finding_id, task_id, verifier, method, result, tier, evidence_ids, traffic_ids, notes, counterevidence, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
		v.ID, v.FindingID, v.TaskID, v.Verifier, v.Method, v.Result, v.Tier, mustJSON(v.EvidenceIDs), mustJSON(v.TrafficIDs), v.Notes, v.Counterevidence, v.CreatedAt)
	return v, err
}

func (p *PostgresStore) scanVerification(row interface{ Scan(...any) error }) (Verification, error) {
	var v Verification
	var evRaw, trRaw []byte
	if err := row.Scan(&v.ID, &v.FindingID, &v.TaskID, &v.Verifier, &v.Method, &v.Result, &v.Tier, &evRaw, &trRaw, &v.Notes, &v.Counterevidence, &v.CreatedAt); err != nil {
		return Verification{}, err
	}
	_ = json.Unmarshal(evRaw, &v.EvidenceIDs)
	_ = json.Unmarshal(trRaw, &v.TrafficIDs)
	v.Tier = report.NormalizeVerificationTier(v.Tier)
	return v, nil
}

func (p *PostgresStore) GetVerification(ctx context.Context, id string) (Verification, error) {
	row := p.pool.QueryRow(ctx,
		`SELECT id, finding_id, task_id, verifier, method, result, tier, evidence_ids, traffic_ids, notes, counterevidence, created_at FROM verifications WHERE id=$1`, id)
	v, err := p.scanVerification(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return Verification{}, ErrNotFound
	}
	return v, err
}

func (p *PostgresStore) ListVerifications(ctx context.Context, findingID string) ([]Verification, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT id, finding_id, task_id, verifier, method, result, tier, evidence_ids, traffic_ids, notes, counterevidence, created_at FROM verifications WHERE ($1='' OR finding_id=$1) ORDER BY created_at DESC`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Verification
	for rows.Next() {
		v, err := p.scanVerification(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (p *PostgresStore) IncrementToolUsage(ctx context.Context, toolID string) error {
	_, err := p.pool.Exec(ctx, `UPDATE tools SET usage_count=usage_count+1 WHERE id=$1`, toolID)
	return err
}

func (p *PostgresStore) AddSkillUsage(ctx context.Context, s SkillUsage) error {
	s.ID = ensureID(s.ID)
	_, err := p.pool.Exec(ctx,
		`INSERT INTO skill_usage (id, skill_name, agent_id, task_id, outcome) VALUES ($1,$2,$3,$4,$5)`,
		s.ID, s.SkillName, s.AgentID, s.TaskID, s.Outcome,
	)
	return err
}

func (p *PostgresStore) AddCapabilityGap(ctx context.Context, g CapabilityGap) (CapabilityGap, error) {
	g.ID = ensureID(g.ID)
	if g.Status == "" {
		g.Status = "open"
	}
	if g.CreatedAt.IsZero() {
		g.CreatedAt = time.Now().UTC()
	}
	_, err := p.pool.Exec(ctx,
		`INSERT INTO capability_gaps (id, title, description, task_id, status, created_at) VALUES ($1,$2,$3,$4,$5,$6)`,
		g.ID, g.Title, g.Description, g.TaskID, g.Status, g.CreatedAt,
	)
	return g, err
}

func (p *PostgresStore) ListCapabilityGaps(ctx context.Context) ([]CapabilityGap, error) {
	rows, err := p.pool.Query(ctx, `SELECT id, title, description, task_id, status, created_at FROM capability_gaps ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CapabilityGap
	for rows.Next() {
		var g CapabilityGap
		if err := rows.Scan(&g.ID, &g.Title, &g.Description, &g.TaskID, &g.Status, &g.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (p *PostgresStore) CreateConversation(ctx context.Context, c Conversation) (Conversation, error) {
	now := time.Now().UTC()
	c.ID = ensureID(c.ID)
	if c.Mode == "" {
		c.Mode = "individual"
	}
	c.CreatedAt, c.UpdatedAt = now, now
	_, err := p.pool.Exec(ctx,
		`INSERT INTO conversations (id, title, mode, task_id, agent_ids, created_at, updated_at) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		c.ID, c.Title, c.Mode, nullIfEmpty(c.TaskID), mustJSON(c.AgentIDs), c.CreatedAt, c.UpdatedAt,
	)
	return c, err
}

func (p *PostgresStore) GetConversation(ctx context.Context, id string) (Conversation, error) {
	var c Conversation
	var agRaw []byte
	err := p.pool.QueryRow(ctx,
		`SELECT id, title, mode, COALESCE(task_id,''), agent_ids, created_at, updated_at FROM conversations WHERE id=$1`, id,
	).Scan(&c.ID, &c.Title, &c.Mode, &c.TaskID, &agRaw, &c.CreatedAt, &c.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Conversation{}, ErrNotFound
	}
	_ = json.Unmarshal(agRaw, &c.AgentIDs)
	return c, err
}

func (p *PostgresStore) ListConversations(ctx context.Context) ([]Conversation, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT id, title, mode, COALESCE(task_id,''), agent_ids, created_at, updated_at FROM conversations ORDER BY updated_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Conversation
	for rows.Next() {
		var c Conversation
		var agRaw []byte
		if err := rows.Scan(&c.ID, &c.Title, &c.Mode, &c.TaskID, &agRaw, &c.CreatedAt, &c.UpdatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(agRaw, &c.AgentIDs)
		out = append(out, c)
	}
	return out, rows.Err()
}

func (p *PostgresStore) AddMessage(ctx context.Context, m Message) (Message, error) {
	m.ID = ensureID(m.ID)
	if m.CreatedAt.IsZero() {
		m.CreatedAt = time.Now().UTC()
	}
	_, err := p.pool.Exec(ctx,
		`INSERT INTO messages (id, conversation_id, role, agent_id, content, created_at) VALUES ($1,$2,$3,$4,$5,$6)`,
		m.ID, m.ConversationID, m.Role, m.AgentID, m.Content, m.CreatedAt,
	)
	if err == nil {
		_, _ = p.pool.Exec(ctx, `UPDATE conversations SET updated_at=NOW() WHERE id=$1`, m.ConversationID)
	}
	return m, err
}

func (p *PostgresStore) ListMessages(ctx context.Context, conversationID string) ([]Message, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT id, conversation_id, role, agent_id, content, created_at FROM messages WHERE conversation_id=$1 ORDER BY created_at ASC`, conversationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Message
	for rows.Next() {
		var m Message
		if err := rows.Scan(&m.ID, &m.ConversationID, &m.Role, &m.AgentID, &m.Content, &m.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (p *PostgresStore) AddLesson(ctx context.Context, l Lesson) (Lesson, error) {
	now := time.Now().UTC()
	l.ID = ensureID(l.ID)
	if l.Status == "" {
		l.Status = "shadow"
	}
	if l.Kind == "" {
		l.Kind = "lesson"
	}
	l.CreatedAt, l.UpdatedAt = now, now
	_, err := p.pool.Exec(ctx,
		`INSERT INTO lessons (id, task_id, summary, evidence_ref, kind, target_agent_id, proposed_change, benchmark_evidence, status, reviewed_by, created_at, updated_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
		l.ID, l.TaskID, l.Summary, l.EvidenceRef, l.Kind, l.TargetAgentID, l.ProposedChange, l.BenchmarkEvidence, l.Status, l.ReviewedBy, l.CreatedAt, l.UpdatedAt,
	)
	return l, err
}

const lessonColumns = `id, task_id, summary, evidence_ref, kind, target_agent_id, proposed_change, benchmark_evidence, status, reviewed_by, created_at, updated_at`

func scanLesson(row interface{ Scan(...any) error }) (Lesson, error) {
	var l Lesson
	err := row.Scan(&l.ID, &l.TaskID, &l.Summary, &l.EvidenceRef, &l.Kind, &l.TargetAgentID, &l.ProposedChange, &l.BenchmarkEvidence, &l.Status, &l.ReviewedBy, &l.CreatedAt, &l.UpdatedAt)
	if err != nil {
		return Lesson{}, err
	}
	if l.Kind == "" {
		l.Kind = "lesson"
	}
	return l, nil
}

func (p *PostgresStore) ListLessons(ctx context.Context) ([]Lesson, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT `+lessonColumns+` FROM lessons ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Lesson
	for rows.Next() {
		l, err := scanLesson(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

func (p *PostgresStore) DecideLesson(ctx context.Context, id, status, reviewer string) (Lesson, error) {
	row := p.pool.QueryRow(ctx,
		`UPDATE lessons SET status=$2, reviewed_by=$3, updated_at=NOW() WHERE id=$1
		 RETURNING `+lessonColumns,
		id, status, reviewer,
	)
	l, err := scanLesson(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return Lesson{}, ErrNotFound
	}
	return l, err
}

func (p *PostgresStore) CreateApproval(ctx context.Context, a Approval) (Approval, error) {
	a.ID = ensureID(a.ID)
	if a.Status == "" {
		a.Status = "pending"
	}
	if a.CreatedAt.IsZero() {
		a.CreatedAt = time.Now().UTC()
	}
	_, err := p.pool.Exec(ctx,
		`INSERT INTO approvals (id, task_id, agent_id, action, payload, reason, status, decided_by, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		a.ID, a.TaskID, a.AgentID, a.Action, a.Payload, a.Reason, a.Status, a.DecidedBy, a.CreatedAt,
	)
	return a, err
}

func (p *PostgresStore) GetApproval(ctx context.Context, id string) (Approval, error) {
	var a Approval
	err := p.pool.QueryRow(ctx,
		`SELECT id, task_id, agent_id, action, payload, reason, status, decided_by, created_at, decided_at FROM approvals WHERE id=$1`, id,
	).Scan(&a.ID, &a.TaskID, &a.AgentID, &a.Action, &a.Payload, &a.Reason, &a.Status, &a.DecidedBy, &a.CreatedAt, &a.DecidedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Approval{}, ErrNotFound
	}
	return a, err
}

func (p *PostgresStore) ListApprovals(ctx context.Context) ([]Approval, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT id, task_id, agent_id, action, payload, reason, status, decided_by, created_at, decided_at FROM approvals ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Approval
	for rows.Next() {
		var a Approval
		if err := rows.Scan(&a.ID, &a.TaskID, &a.AgentID, &a.Action, &a.Payload, &a.Reason, &a.Status, &a.DecidedBy, &a.CreatedAt, &a.DecidedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (p *PostgresStore) DecideApproval(ctx context.Context, id, status, reviewer string) (Approval, error) {
	var a Approval
	err := p.pool.QueryRow(ctx,
		`UPDATE approvals SET status=$2, decided_by=$3, decided_at=NOW() WHERE id=$1
		 RETURNING id, task_id, agent_id, action, payload, reason, status, decided_by, created_at, decided_at`,
		id, status, reviewer,
	).Scan(&a.ID, &a.TaskID, &a.AgentID, &a.Action, &a.Payload, &a.Reason, &a.Status, &a.DecidedBy, &a.CreatedAt, &a.DecidedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Approval{}, ErrNotFound
	}
	return a, err
}

func (p *PostgresStore) UpsertTrigger(ctx context.Context, t Trigger) (Trigger, error) {
	t.ID = ensureID(t.ID)
	if t.ExecutionMode == "" {
		t.ExecutionMode = "serial"
	}
	if t.CreatedAt.IsZero() {
		t.CreatedAt = time.Now().UTC()
	}
	_, err := p.pool.Exec(ctx,
		`INSERT INTO agent_triggers (id, name, event_kind, agent_ids, execution_mode, prompt_template, enabled, created_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		 ON CONFLICT (id) DO UPDATE SET name=EXCLUDED.name, event_kind=EXCLUDED.event_kind, agent_ids=EXCLUDED.agent_ids, execution_mode=EXCLUDED.execution_mode, prompt_template=EXCLUDED.prompt_template, enabled=EXCLUDED.enabled`,
		t.ID, t.Name, t.EventKind, mustJSON(t.AgentIDs), t.ExecutionMode, t.PromptTemplate, t.Enabled, t.CreatedAt,
	)
	return t, err
}

func (p *PostgresStore) ListTriggers(ctx context.Context) ([]Trigger, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT id, name, event_kind, agent_ids, execution_mode, prompt_template, enabled, created_at FROM agent_triggers ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Trigger
	for rows.Next() {
		var t Trigger
		var agRaw []byte
		if err := rows.Scan(&t.ID, &t.Name, &t.EventKind, &agRaw, &t.ExecutionMode, &t.PromptTemplate, &t.Enabled, &t.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(agRaw, &t.AgentIDs)
		out = append(out, t)
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpsertSchedule(ctx context.Context, s Schedule) (Schedule, error) {
	s.ID = ensureID(s.ID)
	if s.IntervalSeconds <= 0 {
		s.IntervalSeconds = 86400
	}
	if s.CreatedAt.IsZero() {
		s.CreatedAt = time.Now().UTC()
	}
	_, err := p.pool.Exec(ctx,
		`INSERT INTO schedules (id, name, goal, interval_seconds, enabled, next_run_at, last_run_at, created_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		 ON CONFLICT (id) DO UPDATE SET name=EXCLUDED.name, goal=EXCLUDED.goal, interval_seconds=EXCLUDED.interval_seconds, enabled=EXCLUDED.enabled, next_run_at=EXCLUDED.next_run_at, last_run_at=EXCLUDED.last_run_at`,
		s.ID, s.Name, s.Goal, s.IntervalSeconds, s.Enabled, s.NextRunAt, s.LastRunAt, s.CreatedAt,
	)
	return s, err
}

func (p *PostgresStore) ListSchedules(ctx context.Context) ([]Schedule, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT id, name, goal, interval_seconds, enabled, next_run_at, last_run_at, created_at FROM schedules ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Schedule
	for rows.Next() {
		var s Schedule
		if err := rows.Scan(&s.ID, &s.Name, &s.Goal, &s.IntervalSeconds, &s.Enabled, &s.NextRunAt, &s.LastRunAt, &s.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}
