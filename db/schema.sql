-- ARES X PostgreSQL 16 schema: relational records plus the two persistent
-- graphs (asset graph and exploration graph) modeled as typed tables/edges.

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'admin',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    encrypted BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS target_rules (
    id TEXT PRIMARY KEY,
    pattern TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('allow', 'block')),
    note TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ASSET GRAPH -----------------------------------------------------------------
CREATE TABLE IF NOT EXISTS companies (
    id TEXT PRIMARY KEY,
    name TEXT UNIQUE NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS assets (
    id TEXT PRIMARY KEY,
    company_id TEXT REFERENCES companies(id) ON DELETE SET NULL,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    owner TEXT NOT NULL DEFAULT '',
    labels JSONB NOT NULL DEFAULT '[]'::jsonb,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (kind, value)
);
CREATE TABLE IF NOT EXISTS asset_edges (
    id TEXT PRIMARY KEY,
    from_asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    to_asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    relation TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS observations (
    id TEXT PRIMARY KEY,
    asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    source TEXT NOT NULL,
    summary TEXT NOT NULL,
    data JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS projects (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('website', 'local_repo')),
    target TEXT NOT NULL,
    excluded_paths JSONB NOT NULL DEFAULT '[]'::jsonb,
    owner_name TEXT NOT NULL DEFAULT '',
    permission_note TEXT NOT NULL DEFAULT '',
    permission_recorded_by TEXT NOT NULL DEFAULT '',
    permission_recorded_at TIMESTAMPTZ,
    permission_expires_at TIMESTAMPTZ,
    verification_method TEXT NOT NULL CHECK (verification_method IN ('dns_txt', 'file_upload', 'local_repo')),
    verification_token TEXT NOT NULL,
    verification_status TEXT NOT NULL DEFAULT 'pending' CHECK (verification_status IN ('pending', 'verified', 'failed', 'revoked')),
    verification_error TEXT NOT NULL DEFAULT '',
    verified_at TIMESTAMPTZ,
    last_checked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS assistant_proposals (
    id TEXT PRIMARY KEY,
    conversation_id TEXT NOT NULL DEFAULT '',
    project_id TEXT NOT NULL DEFAULT '',
    finding_id TEXT NOT NULL DEFAULT '',
    action_kind TEXT NOT NULL,
    title TEXT NOT NULL,
    what TEXT NOT NULL,
    why TEXT NOT NULL,
    risk TEXT NOT NULL DEFAULT 'low',
    risk_note TEXT NOT NULL DEFAULT '',
    glossary JSONB NOT NULL DEFAULT '[]'::jsonb,
    scope JSONB NOT NULL DEFAULT '[]'::jsonb,
    goal TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'cancelled', 'executed')),
    decided_by TEXT NOT NULL DEFAULT '',
    decided_at TIMESTAMPTZ,
    task_id TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- EXPLORATION GRAPH -----------------------------------------------------------
CREATE TABLE IF NOT EXISTS tasks (
    id TEXT PRIMARY KEY,
    parent_task_id TEXT REFERENCES tasks(id) ON DELETE SET NULL,
    project_id TEXT NOT NULL DEFAULT '',
    permission_record_id TEXT NOT NULL DEFAULT '',
    beginner_mode BOOLEAN NOT NULL DEFAULT TRUE,
    title TEXT NOT NULL,
    goal TEXT NOT NULL,
    status TEXT NOT NULL,
    phase TEXT NOT NULL DEFAULT 'queued',
    round INT NOT NULL DEFAULT 0,
    max_rounds INT NOT NULL DEFAULT 4,
    scope JSONB NOT NULL DEFAULT '[]'::jsonb,
    workflow TEXT NOT NULL DEFAULT '',
    tool_policy JSONB NOT NULL DEFAULT '[]'::jsonb,
    provider_chain JSONB NOT NULL DEFAULT '[]'::jsonb,
    rotate_providers BOOLEAN NOT NULL DEFAULT TRUE,
    concurrency INT NOT NULL DEFAULT 2,
    tokens_used INT NOT NULL DEFAULT 0,
    turns_used INT NOT NULL DEFAULT 0,
    token_budget INT NOT NULL DEFAULT 250000,
    turn_budget INT NOT NULL DEFAULT 40,
    intent_token_budget INT NOT NULL DEFAULT 32000,
    intent_turn_budget INT NOT NULL DEFAULT 10,
    steer_notes JSONB NOT NULL DEFAULT '[]'::jsonb,
    summary TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS goals (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    status TEXT NOT NULL,
    proof_criteria TEXT NOT NULL DEFAULT '',
    proof_summary TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS intents (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    goal_id TEXT REFERENCES goals(id) ON DELETE CASCADE,
    agent_id TEXT NOT NULL,
    title TEXT NOT NULL,
    status TEXT NOT NULL,
    assigned_profile TEXT NOT NULL DEFAULT '',
    result TEXT NOT NULL DEFAULT '',
    approval_id TEXT NOT NULL DEFAULT '',
    attempts INT NOT NULL DEFAULT 0,
    tokens_used INT NOT NULL DEFAULT 0,
    turns_used INT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS facts (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    goal_id TEXT REFERENCES goals(id) ON DELETE SET NULL,
    intent_id TEXT REFERENCES intents(id) ON DELETE SET NULL,
    statement TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT '',
    confidence REAL NOT NULL DEFAULT 0.7,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS evidence_artifacts (
    id TEXT PRIMARY KEY,
    task_id TEXT REFERENCES tasks(id) ON DELETE SET NULL,
    title TEXT NOT NULL,
    kind TEXT NOT NULL,
    content TEXT NOT NULL,
    digest TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS traffic_receipts (
    id TEXT PRIMARY KEY,
    task_id TEXT REFERENCES tasks(id) ON DELETE SET NULL,
    protocol TEXT NOT NULL,
    method TEXT NOT NULL DEFAULT '',
    target TEXT NOT NULL,
    status_code INT NOT NULL DEFAULT 0,
    headers JSONB NOT NULL DEFAULT '{}'::jsonb,
    request_body TEXT NOT NULL DEFAULT '',
    response_body TEXT NOT NULL DEFAULT '',
    content_digest TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    chain_hash TEXT NOT NULL,
    source TEXT NOT NULL,
    captured_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    seq BIGSERIAL
);
CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    tested_route TEXT NOT NULL DEFAULT '',
    preconditions TEXT NOT NULL DEFAULT '',
    outcome TEXT NOT NULL DEFAULT '',
    measured_impact TEXT NOT NULL DEFAULT '',
    counterevidence TEXT NOT NULL DEFAULT '',
    confidence_rationale TEXT NOT NULL DEFAULT '',
    test_bounds TEXT NOT NULL DEFAULT '',
    proof_basis TEXT NOT NULL DEFAULT '',
    remediation TEXT NOT NULL DEFAULT '',
    evidence_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    traffic_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    asset_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    verification_id TEXT NOT NULL DEFAULT '',
    verification_tier TEXT NOT NULL DEFAULT 'unverified',
    verified_by TEXT NOT NULL DEFAULT '',
    retest_status TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS verifications (
    id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    task_id TEXT NOT NULL,
    verifier TEXT NOT NULL DEFAULT '',
    method TEXT NOT NULL DEFAULT '',
    result TEXT NOT NULL,
    tier TEXT NOT NULL DEFAULT 'unverified',
    evidence_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    traffic_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    notes TEXT NOT NULL DEFAULT '',
    counterevidence TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS activity_events (
    seq BIGSERIAL PRIMARY KEY,
    id TEXT NOT NULL UNIQUE,
    task_id TEXT NOT NULL DEFAULT '',
    agent_id TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL,
    message TEXT NOT NULL,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS audit_log (
    id TEXT PRIMARY KEY,
    actor TEXT NOT NULL DEFAULT '',
    task_id TEXT NOT NULL DEFAULT '',
    agent_id TEXT NOT NULL DEFAULT '',
    tool TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    command TEXT NOT NULL DEFAULT '',
    arguments TEXT NOT NULL DEFAULT '',
    result TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    error TEXT NOT NULL DEFAULT '',
    duration_ms BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- LLM GATEWAY -----------------------------------------------------------------
CREATE TABLE IF NOT EXISTS llm_profiles (
    id TEXT PRIMARY KEY,
    name TEXT UNIQUE NOT NULL,
    provider TEXT NOT NULL,
    base_url TEXT NOT NULL,
    model TEXT NOT NULL,
    encrypted_api_key TEXT NOT NULL DEFAULT '',
    extra_headers JSONB NOT NULL DEFAULT '{}'::jsonb,
    aws_region TEXT NOT NULL DEFAULT '',
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    priority INT NOT NULL DEFAULT 10,
    context_window INT NOT NULL DEFAULT 16384,
    max_retries INT NOT NULL DEFAULT 2,
    breaker_threshold INT NOT NULL DEFAULT 3,
    cooldown_seconds INT NOT NULL DEFAULT 60,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS llm_bindings (
    role_name TEXT PRIMARY KEY,
    profile_id TEXT NOT NULL REFERENCES llm_profiles(id) ON DELETE CASCADE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS llm_breaker_state (
    profile_id TEXT PRIMARY KEY REFERENCES llm_profiles(id) ON DELETE CASCADE,
    state TEXT NOT NULL,
    consecutive_failures INT NOT NULL DEFAULT 0,
    last_failure TEXT NOT NULL DEFAULT '',
    opened_at TIMESTAMPTZ,
    cooldown_until TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS llm_usage_records (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL DEFAULT '',
    intent_id TEXT NOT NULL DEFAULT '',
    agent_id TEXT NOT NULL DEFAULT '',
    profile_id TEXT NOT NULL,
    profile_name TEXT NOT NULL,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    prompt_tokens INT NOT NULL DEFAULT 0,
    completion_tokens INT NOT NULL DEFAULT 0,
    total_tokens INT NOT NULL DEFAULT 0,
    duration_ms BIGINT NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    error TEXT NOT NULL DEFAULT '',
    prompt_excerpt TEXT NOT NULL DEFAULT '',
    response_excerpt TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- AGENTS, TOOLS, MCP, SKILLS --------------------------------------------------
CREATE TABLE IF NOT EXISTS agents (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    role_summary TEXT NOT NULL,
    system_prompt TEXT NOT NULL,
    prompt_version INT NOT NULL DEFAULT 1,
    bound_profile_role TEXT NOT NULL DEFAULT 'worker',
    allowed_tools JSONB NOT NULL DEFAULT '[]'::jsonb,
    allowed_mcp JSONB NOT NULL DEFAULT '[]'::jsonb,
    web_search_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    shell_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS agent_prompt_versions (
    id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    version INT NOT NULL,
    prompt TEXT NOT NULL,
    author TEXT NOT NULL DEFAULT 'system',
    note TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS mcp_servers (
    id TEXT PRIMARY KEY,
    name TEXT UNIQUE NOT NULL,
    transport TEXT NOT NULL,
    endpoint TEXT NOT NULL DEFAULT '',
    command TEXT NOT NULL DEFAULT '',
    args JSONB NOT NULL DEFAULT '[]'::jsonb,
    env JSONB NOT NULL DEFAULT '{}'::jsonb,
    workdir TEXT NOT NULL DEFAULT '',
    timeout_seconds INT NOT NULL DEFAULT 30,
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    headers JSONB NOT NULL DEFAULT '{}'::jsonb,
    allowed_agents JSONB NOT NULL DEFAULT '[]'::jsonb,
    description TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS tools (
    id TEXT PRIMARY KEY,
    name TEXT UNIQUE NOT NULL,
    description TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'general',
    builtin BOOLEAN NOT NULL DEFAULT TRUE,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    deferred BOOLEAN NOT NULL DEFAULT FALSE,
    requires_scope BOOLEAN NOT NULL DEFAULT FALSE,
    approval_required BOOLEAN NOT NULL DEFAULT FALSE,
    defaults JSONB NOT NULL DEFAULT '{}'::jsonb,
    allowed_agents JSONB NOT NULL DEFAULT '[]'::jsonb,
    usage_count BIGINT NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS tool_unlocks (
    agent_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    task_id TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (agent_id, tool_name, task_id)
);
CREATE TABLE IF NOT EXISTS skill_usage (
    id TEXT PRIMARY KEY,
    skill_name TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    task_id TEXT NOT NULL DEFAULT '',
    outcome TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS capability_gaps (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    task_id TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'open',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- MEMORY, GOVERANCE & AUTOMATION ----------------------------------------------
CREATE TABLE IF NOT EXISTS conversations (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    mode TEXT NOT NULL DEFAULT 'individual',
    task_id TEXT REFERENCES tasks(id) ON DELETE SET NULL,
    agent_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS messages (
    id TEXT PRIMARY KEY,
    conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    role TEXT NOT NULL,
    agent_id TEXT NOT NULL DEFAULT '',
    content TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS lessons (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL,
    evidence_ref TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL DEFAULT 'lesson',
    target_agent_id TEXT NOT NULL DEFAULT '',
    proposed_change TEXT NOT NULL DEFAULT '',
    benchmark_evidence TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'shadow',
    reviewed_by TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL DEFAULT '',
    agent_id TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL,
    payload TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    decided_by TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    decided_at TIMESTAMPTZ
);
CREATE TABLE IF NOT EXISTS agent_triggers (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    event_kind TEXT NOT NULL,
    agent_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    execution_mode TEXT NOT NULL DEFAULT 'serial',
    prompt_template TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS schedules (
    id TEXT PRIMARY KEY,
    name TEXT UNIQUE NOT NULL,
    goal TEXT NOT NULL,
    scope JSONB NOT NULL DEFAULT '[]'::jsonb,
    interval_seconds INT NOT NULL DEFAULT 86400,
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    next_run_at TIMESTAMPTZ,
    last_run_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- IDEMPOTENT UPGRADES FOR EXISTING DATABASES ----------------------------------
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS phase TEXT NOT NULL DEFAULT 'queued';
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS round INT NOT NULL DEFAULT 0;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS max_rounds INT NOT NULL DEFAULT 4;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS intent_token_budget INT NOT NULL DEFAULT 32000;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS intent_turn_budget INT NOT NULL DEFAULT 10;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS workflow TEXT NOT NULL DEFAULT '';
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS tool_policy JSONB NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS project_id TEXT NOT NULL DEFAULT '';
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS permission_record_id TEXT NOT NULL DEFAULT '';
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS beginner_mode BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE goals ADD COLUMN IF NOT EXISTS proof_summary TEXT NOT NULL DEFAULT '';
ALTER TABLE intents ADD COLUMN IF NOT EXISTS approval_id TEXT NOT NULL DEFAULT '';
ALTER TABLE intents ADD COLUMN IF NOT EXISTS tokens_used INT NOT NULL DEFAULT 0;
ALTER TABLE intents ADD COLUMN IF NOT EXISTS turns_used INT NOT NULL DEFAULT 0;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS asset_ids JSONB NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS verification_id TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS verification_tier TEXT NOT NULL DEFAULT 'unverified';
ALTER TABLE verifications ADD COLUMN IF NOT EXISTS tier TEXT NOT NULL DEFAULT 'unverified';
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS extra_headers JSONB NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS aws_region TEXT NOT NULL DEFAULT '';
ALTER TABLE agents ADD COLUMN IF NOT EXISTS allowed_mcp JSONB NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS web_search_enabled BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS shell_enabled BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE mcp_servers ADD COLUMN IF NOT EXISTS command TEXT NOT NULL DEFAULT '';
ALTER TABLE mcp_servers ADD COLUMN IF NOT EXISTS args JSONB NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE mcp_servers ADD COLUMN IF NOT EXISTS env JSONB NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE mcp_servers ADD COLUMN IF NOT EXISTS workdir TEXT NOT NULL DEFAULT '';
ALTER TABLE mcp_servers ADD COLUMN IF NOT EXISTS timeout_seconds INT NOT NULL DEFAULT 30;
ALTER TABLE tools ADD COLUMN IF NOT EXISTS category TEXT NOT NULL DEFAULT 'general';
ALTER TABLE tools ADD COLUMN IF NOT EXISTS builtin BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE tools ADD COLUMN IF NOT EXISTS requires_scope BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE tools ADD COLUMN IF NOT EXISTS approval_required BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE lessons ADD COLUMN IF NOT EXISTS kind TEXT NOT NULL DEFAULT 'lesson';
ALTER TABLE lessons ADD COLUMN IF NOT EXISTS target_agent_id TEXT NOT NULL DEFAULT '';
ALTER TABLE lessons ADD COLUMN IF NOT EXISTS proposed_change TEXT NOT NULL DEFAULT '';
ALTER TABLE lessons ADD COLUMN IF NOT EXISTS benchmark_evidence TEXT NOT NULL DEFAULT '';
ALTER TABLE approvals ADD COLUMN IF NOT EXISTS payload TEXT NOT NULL DEFAULT '';
ALTER TABLE schedules ADD COLUMN IF NOT EXISTS scope JSONB NOT NULL DEFAULT '[]'::jsonb;

CREATE INDEX IF NOT EXISTS idx_goals_task ON goals(task_id);
CREATE INDEX IF NOT EXISTS idx_intents_task ON intents(task_id);
CREATE INDEX IF NOT EXISTS idx_intents_status ON intents(task_id, status);
CREATE INDEX IF NOT EXISTS idx_facts_task ON facts(task_id);
CREATE INDEX IF NOT EXISTS idx_findings_task ON findings(task_id);
CREATE INDEX IF NOT EXISTS idx_activity_task ON activity_events(task_id);
CREATE INDEX IF NOT EXISTS idx_activity_created ON activity_events(created_at);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log(created_at);
CREATE INDEX IF NOT EXISTS idx_audit_task ON audit_log(task_id);
CREATE INDEX IF NOT EXISTS idx_messages_conv ON messages(conversation_id);
CREATE INDEX IF NOT EXISTS idx_verifications_finding ON verifications(finding_id);
CREATE INDEX IF NOT EXISTS idx_projects_target ON projects(target);
CREATE INDEX IF NOT EXISTS idx_tasks_project ON tasks(project_id);
CREATE INDEX IF NOT EXISTS idx_proposals_conv ON assistant_proposals(conversation_id);

-- SOC, SIEM & PACKET ANALYZER --------------------------------------------------
CREATE TABLE IF NOT EXISTS siem_events (
    id TEXT PRIMARY KEY,
    timestamp TIMESTAMPTZ NOT NULL,
    source TEXT NOT NULL,
    host TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT 'network',
    action TEXT NOT NULL DEFAULT '',
    outcome TEXT NOT NULL DEFAULT 'unknown',
    severity TEXT NOT NULL DEFAULT 'info',
    src_ip TEXT NOT NULL DEFAULT '',
    src_port INT NOT NULL DEFAULT 0,
    dst_ip TEXT NOT NULL DEFAULT '',
    dst_port INT NOT NULL DEFAULT 0,
    protocol TEXT NOT NULL DEFAULT '',
    username TEXT NOT NULL DEFAULT '',
    message TEXT NOT NULL,
    raw TEXT NOT NULL DEFAULT '',
    tags JSONB NOT NULL DEFAULT '[]'::jsonb,
    mitre_id TEXT NOT NULL DEFAULT '',
    capture_id TEXT NOT NULL DEFAULT '',
    packet_index INT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS detection_rules (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    severity TEXT NOT NULL DEFAULT 'medium',
    mitre_tactic TEXT NOT NULL DEFAULT '',
    mitre_technique TEXT NOT NULL DEFAULT '',
    source_filter TEXT NOT NULL DEFAULT '',
    category_filter TEXT NOT NULL DEFAULT '',
    match_field TEXT NOT NULL DEFAULT '',
    match_op TEXT NOT NULL DEFAULT 'contains',
    match_value TEXT NOT NULL DEFAULT '',
    keywords JSONB NOT NULL DEFAULT '[]'::jsonb,
    keywords_all BOOLEAN NOT NULL DEFAULT FALSE,
    threshold_count INT NOT NULL DEFAULT 0,
    threshold_window_sec INT NOT NULL DEFAULT 0,
    group_by TEXT NOT NULL DEFAULT '',
    distinct_field TEXT NOT NULL DEFAULT '',
    response_steps JSONB NOT NULL DEFAULT '[]'::jsonb,
    false_positives JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS soc_alerts (
    id TEXT PRIMARY KEY,
    rule_id TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'medium',
    status TEXT NOT NULL DEFAULT 'new',
    mitre_tactic TEXT NOT NULL DEFAULT '',
    mitre_technique TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    src_ip TEXT NOT NULL DEFAULT '',
    dst_ip TEXT NOT NULL DEFAULT '',
    host TEXT NOT NULL DEFAULT '',
    username TEXT NOT NULL DEFAULT '',
    event_count INT NOT NULL DEFAULT 1,
    event_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    assignee TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    incident_id TEXT NOT NULL DEFAULT '',
    approval_id TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS soc_incidents (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'medium',
    status TEXT NOT NULL DEFAULT 'open',
    owner TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    mitre_tactics JSONB NOT NULL DEFAULT '[]'::jsonb,
    alert_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    affected_assets JSONB NOT NULL DEFAULT '[]'::jsonb,
    timeline JSONB NOT NULL DEFAULT '[]'::jsonb,
    containment_proposal TEXT NOT NULL DEFAULT '',
    approval_id TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS packet_captures (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    source TEXT NOT NULL,
    interface TEXT NOT NULL DEFAULT '',
    filter TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'completed',
    packet_count INT NOT NULL DEFAULT 0,
    byte_count BIGINT NOT NULL DEFAULT 0,
    protocols JSONB NOT NULL DEFAULT '{}'::jsonb,
    packets JSONB NOT NULL DEFAULT '[]'::jsonb,
    error TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    stopped_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_siem_events_ts ON siem_events(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_siem_events_src ON siem_events(src_ip);
CREATE INDEX IF NOT EXISTS idx_siem_events_cat ON siem_events(category);
CREATE INDEX IF NOT EXISTS idx_soc_alerts_status ON soc_alerts(status);
CREATE INDEX IF NOT EXISTS idx_soc_alerts_created ON soc_alerts(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_soc_incidents_created ON soc_incidents(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_packet_captures_created ON packet_captures(created_at DESC);

-- GRC PLATFORM: versioned frameworks, controls, risk register, policies,
-- treatments, vendors, human approvals, and continuous assessment runs --------
CREATE TABLE IF NOT EXISTS grc_frameworks (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    publisher TEXT NOT NULL DEFAULT '',
    license TEXT NOT NULL DEFAULT '',
    license_url TEXT NOT NULL DEFAULT '',
    source_url TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    builtin BOOLEAN NOT NULL DEFAULT FALSE,
    imported_by TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (name, version)
);
CREATE TABLE IF NOT EXISTS grc_controls (
    id TEXT PRIMARY KEY,
    framework_id TEXT NOT NULL REFERENCES grc_frameworks(id) ON DELETE CASCADE,
    framework_name TEXT NOT NULL DEFAULT '',
    framework_version TEXT NOT NULL DEFAULT '',
    control_id TEXT NOT NULL,
    title TEXT NOT NULL,
    requirement TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT '',
    guidance TEXT NOT NULL DEFAULT '',
    applicability TEXT NOT NULL DEFAULT '',
    default_owner TEXT NOT NULL DEFAULT '',
    method TEXT NOT NULL DEFAULT '',
    remediation_requirements TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (framework_id, control_id)
);
CREATE TABLE IF NOT EXISTS grc_control_assessments (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL DEFAULT '',
    organization_id TEXT NOT NULL DEFAULT 'default',
    control_id TEXT NOT NULL REFERENCES grc_controls(id) ON DELETE CASCADE,
    status TEXT NOT NULL DEFAULT 'not_assessed',
    applicability TEXT NOT NULL DEFAULT '',
    owner TEXT NOT NULL DEFAULT '',
    method TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    assessed_by TEXT NOT NULL DEFAULT '',
    evidence_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    finding_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    proposed_status TEXT NOT NULL DEFAULT '',
    proposed_by TEXT NOT NULL DEFAULT '',
    proposal_rationale TEXT NOT NULL DEFAULT '',
    validation_status TEXT NOT NULL DEFAULT 'not_required',
    reviewed_by TEXT NOT NULL DEFAULT '',
    assessed_at TIMESTAMPTZ,
    review_deadline TIMESTAMPTZ,
    next_review_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS grc_evidence_mappings (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL DEFAULT '',
    organization_id TEXT NOT NULL DEFAULT 'default',
    control_id TEXT NOT NULL REFERENCES grc_controls(id) ON DELETE CASCADE,
    assessment_id TEXT NOT NULL DEFAULT '',
    evidence_id TEXT NOT NULL DEFAULT '',
    evidence_kind TEXT NOT NULL DEFAULT '',
    evidence_digest TEXT NOT NULL DEFAULT '',
    evidence_source TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'valid',
    notes TEXT NOT NULL DEFAULT '',
    linked_by TEXT NOT NULL DEFAULT '',
    expires_at TIMESTAMPTZ,
    verified_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS grc_risks (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL DEFAULT '',
    organization_id TEXT NOT NULL DEFAULT 'default',
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT '',
    asset_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    finding_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    business_impact INT NOT NULL,
    likelihood INT NOT NULL,
    inherent_score INT NOT NULL,
    residual_likelihood INT NOT NULL,
    residual_impact INT NOT NULL,
    residual_score INT NOT NULL,
    scoring_method TEXT NOT NULL DEFAULT 'likelihood_x_impact',
    scoring_config JSONB NOT NULL DEFAULT '{}'::jsonb,
    status TEXT NOT NULL DEFAULT 'open',
    owner TEXT NOT NULL DEFAULT '',
    existing_controls TEXT NOT NULL DEFAULT '',
    treatment_plan TEXT NOT NULL DEFAULT '',
    treatment_strategy TEXT NOT NULL DEFAULT '',
    review_deadline TIMESTAMPTZ,
    appetite_threshold INT NOT NULL DEFAULT 6,
    tolerance_threshold INT NOT NULL DEFAULT 12,
    acceptance_status TEXT NOT NULL DEFAULT 'none',
    acceptance_approval_id TEXT NOT NULL DEFAULT '',
    acceptance_approved_by TEXT NOT NULL DEFAULT '',
    acceptance_approved_at TIMESTAMPTZ,
    acceptance_justification TEXT NOT NULL DEFAULT '',
    history JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_by TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS grc_policies (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL DEFAULT '',
    organization_id TEXT NOT NULL DEFAULT 'default',
    title TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    owner TEXT NOT NULL DEFAULT '',
    lifecycle_state TEXT NOT NULL DEFAULT 'draft',
    current_version INT NOT NULL DEFAULT 1,
    effective_at TIMESTAMPTZ,
    review_deadline TIMESTAMPTZ,
    next_review_at TIMESTAMPTZ,
    published_at TIMESTAMPTZ,
    approved_by TEXT NOT NULL DEFAULT '',
    approval_id TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS grc_policy_versions (
    id TEXT PRIMARY KEY,
    policy_id TEXT NOT NULL REFERENCES grc_policies(id) ON DELETE CASCADE,
    version INT NOT NULL,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    change_summary TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'draft',
    created_by TEXT NOT NULL DEFAULT '',
    approved_by TEXT NOT NULL DEFAULT '',
    approved_at TIMESTAMPTZ,
    effective_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (policy_id, version)
);
CREATE TABLE IF NOT EXISTS grc_policy_exceptions (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL DEFAULT '',
    organization_id TEXT NOT NULL DEFAULT 'default',
    policy_id TEXT NOT NULL REFERENCES grc_policies(id) ON DELETE CASCADE,
    reason TEXT NOT NULL,
    scope TEXT NOT NULL DEFAULT '',
    compensating_controls TEXT NOT NULL DEFAULT '',
    expires_at TIMESTAMPTZ,
    status TEXT NOT NULL DEFAULT 'pending',
    requested_by TEXT NOT NULL DEFAULT '',
    decided_by TEXT NOT NULL DEFAULT '',
    decision_note TEXT NOT NULL DEFAULT '',
    decided_at TIMESTAMPTZ,
    approval_id TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS grc_treatments (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL DEFAULT '',
    organization_id TEXT NOT NULL DEFAULT 'default',
    risk_id TEXT NOT NULL REFERENCES grc_risks(id) ON DELETE CASCADE,
    strategy TEXT NOT NULL,
    description TEXT NOT NULL,
    owner TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'planned',
    due_date TIMESTAMPTZ,
    milestones JSONB NOT NULL DEFAULT '[]'::jsonb,
    remediation_task TEXT NOT NULL DEFAULT '',
    task_id TEXT NOT NULL DEFAULT '',
    verification_requirements JSONB NOT NULL DEFAULT '[]'::jsonb,
    verification_evidence_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    verification_notes TEXT NOT NULL DEFAULT '',
    verified_by TEXT NOT NULL DEFAULT '',
    verified_at TIMESTAMPTZ,
    expected_residual_score INT NOT NULL DEFAULT 0,
    approval_id TEXT NOT NULL DEFAULT '',
    history JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_by TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS grc_vendors (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL DEFAULT '',
    organization_id TEXT NOT NULL DEFAULT 'default',
    name TEXT NOT NULL,
    service_description TEXT NOT NULL DEFAULT '',
    business_criticality TEXT NOT NULL DEFAULT 'medium',
    data_access_classification TEXT NOT NULL DEFAULT '',
    owner TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'onboarding',
    onboarding_status TEXT NOT NULL DEFAULT 'pending_approval',
    risk_rating TEXT NOT NULL DEFAULT 'medium',
    risk_score INT NOT NULL DEFAULT 0,
    contract_refs JSONB NOT NULL DEFAULT '[]'::jsonb,
    certification_refs JSONB NOT NULL DEFAULT '[]'::jsonb,
    assessment_evidence_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    supply_chain_risk_notes TEXT NOT NULL DEFAULT '',
    offboarding_record TEXT NOT NULL DEFAULT '',
    review_interval_days INT NOT NULL DEFAULT 365,
    next_review_at TIMESTAMPTZ,
    approval_id TEXT NOT NULL DEFAULT '',
    approved_by TEXT NOT NULL DEFAULT '',
    approved_at TIMESTAMPTZ,
    created_by TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS grc_vendor_assessments (
    id TEXT PRIMARY KEY,
    vendor_id TEXT NOT NULL REFERENCES grc_vendors(id) ON DELETE CASCADE,
    project_id TEXT NOT NULL DEFAULT '',
    organization_id TEXT NOT NULL DEFAULT 'default',
    questionnaire JSONB NOT NULL DEFAULT '[]'::jsonb,
    responses JSONB NOT NULL DEFAULT '{}'::jsonb,
    evidence_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    score INT NOT NULL DEFAULT 0,
    risk_rating TEXT NOT NULL DEFAULT 'medium',
    status TEXT NOT NULL DEFAULT 'pending_review',
    assessor TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    assessed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    next_review_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS grc_approvals (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL DEFAULT '',
    organization_id TEXT NOT NULL DEFAULT 'default',
    resource_type TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    action TEXT NOT NULL,
    requested_by TEXT NOT NULL DEFAULT '',
    rationale TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',
    decided_by TEXT NOT NULL DEFAULT '',
    decision_note TEXT NOT NULL DEFAULT '',
    decided_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS grc_assessment_runs (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL DEFAULT '',
    organization_id TEXT NOT NULL DEFAULT 'default',
    trigger TEXT NOT NULL DEFAULT 'manual',
    status TEXT NOT NULL DEFAULT 'completed',
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ,
    summary JSONB NOT NULL DEFAULT '{}'::jsonb,
    gaps JSONB NOT NULL DEFAULT '[]'::jsonb,
    notes TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_grc_controls_framework ON grc_controls(framework_id);
CREATE INDEX IF NOT EXISTS idx_grc_assessments_project ON grc_control_assessments(project_id, control_id);
CREATE INDEX IF NOT EXISTS idx_grc_evidence_control ON grc_evidence_mappings(control_id, project_id);
CREATE INDEX IF NOT EXISTS idx_grc_risks_project ON grc_risks(project_id, status);
CREATE INDEX IF NOT EXISTS idx_grc_policies_project ON grc_policies(project_id, lifecycle_state);
CREATE INDEX IF NOT EXISTS idx_grc_treatments_risk ON grc_treatments(risk_id, project_id);
CREATE INDEX IF NOT EXISTS idx_grc_vendors_project ON grc_vendors(project_id, status);
CREATE INDEX IF NOT EXISTS idx_grc_approvals_status ON grc_approvals(status, project_id);
CREATE INDEX IF NOT EXISTS idx_grc_runs_project ON grc_assessment_runs(project_id, started_at DESC);
