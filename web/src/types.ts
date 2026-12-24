export type Screen = "home" | "projects" | "results" | "settings";

export interface AuthState {
  needs_setup: boolean;
  authenticated: boolean;
  sandbox_mode: string;
  egress_mode: string;
  boundary_frame?: boolean;
  beginner_mode: boolean;
  username?: string;
  role?: string;
  llm_ready?: boolean;
  llm_provider_label?: string;
}

export interface Project {
  id: string;
  name: string;
  kind: "website" | "local_repo";
  target: string;
  excluded_paths: string[];
  owner_name: string;
  permission_note: string;
  permission_recorded_by?: string;
  permission_recorded_at?: string;
  permission_expires_at?: string;
  verification_method: "dns_txt" | "file_upload" | "local_repo";
  verification_token: string;
  verification_status: "pending" | "verified" | "failed" | "revoked";
  verification_error?: string;
  verified_at?: string;
  last_checked_at?: string;
  created_at: string;
  updated_at: string;
}

export interface GlossaryTerm {
  term: string;
  definition: string;
}

export interface AssistantProposal {
  id: string;
  conversation_id?: string;
  project_id?: string;
  finding_id?: string;
  action_kind: "safe_website_check" | "safe_code_review" | "safe_retest" | string;
  title: string;
  what: string;
  why: string;
  risk: "safe" | "low" | string;
  risk_note: string;
  glossary: GlossaryTerm[];
  scope: string[];
  goal: string;
  status: "pending" | "approved" | "cancelled" | "executed";
  decided_by?: string;
  decided_at?: string;
  task_id?: string;
  created_at: string;
}

export interface ChatMessage {
  id: string;
  conversation_id: string;
  role: "user" | "assistant" | string;
  agent_id?: string;
  content: string;
  created_at: string;
}

export interface TaskItem {
  id: string;
  project_id?: string;
  title: string;
  goal: string;
  status: string;
  phase: string;
  scope: string[];
  workflow?: string;
  beginner_mode?: boolean;
  summary?: string;
  created_at: string;
  updated_at: string;
}

export interface FindingItem {
  id: string;
  task_id: string;
  title: string;
  severity: string;
  status: string;
  tested_route: string;
  preconditions?: string;
  outcome: string;
  measured_impact?: string;
  counterevidence?: string;
  confidence_rationale?: string;
  test_bounds?: string;
  proof_basis?: string;
  remediation: string;
  evidence_ids: string[];
  traffic_ids: string[];
  verification_tier?: string;
  retest_status?: string;
  created_at: string;
  updated_at: string;
}

export interface ActivityEvent {
  seq?: number;
  id: string;
  task_id?: string;
  agent_id?: string;
  kind: string;
  message: string;
  created_at?: string;
}
