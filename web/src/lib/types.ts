export type PageId =
  | "dashboard"
  | "assistant"
  | "tasks"
  | "assets"
  | "graph"
  | "findings"
  | "reports"
  | "grc"
  | "traffic"
  | "soc"
  | "siem"
  | "packets"
  | "ml"
  | "red_team"
  | "blue_team"
  | "reverse_eng"
  | "agents"
  | "tools"
  | "skills"
  | "memory"
  | "automation"
  | "llm"
  | "logs"
  | "security"
  | "settings"
  | "help";

export interface NavItem {
  id: PageId;
  path: string;
  label: string;
  icon: string;
  group: string;
  accent?: "blue" | "red";
  hint: string;
}

export const NAV_ITEMS: NavItem[] = [
  // Start
  { id: "dashboard", path: "/", label: "Home / Dashboard", icon: "dashboard", group: "Start", hint: "Overview, quick actions, and system health" },
  { id: "assistant", path: "/assistant", label: "Personal Assistant", icon: "assistant", group: "Start", hint: "One assistant for English or Malayalam requests" },
  // Work
  { id: "tasks", path: "/tasks", label: "Tasks", icon: "tasks", group: "Work", hint: "Run assessments and view per-task transcripts" },
  { id: "assets", path: "/assets", label: "Assets", icon: "assets", group: "Work", hint: "Domains, IPs, services, repos, and imports" },
  { id: "graph", path: "/graph", label: "Exploration Graph", icon: "graph", group: "Work", hint: "Visual map of goals, intents, facts, and findings" },
  { id: "findings", path: "/findings", label: "Findings", icon: "findings", group: "Work", hint: "Evidence-backed issues with verification tiers" },
  { id: "reports", path: "/reports", label: "Reports & Evidence", icon: "reports", group: "Work", hint: "Export MD/JSON/CSV reports and inspect proof" },
  { id: "grc", path: "/grc", label: "Security & Compliance", icon: "shield", group: "Work", hint: "Risks, controls, policies, treatments, vendors, and audit evidence" },
  { id: "traffic", path: "/traffic", label: "Traffic", icon: "traffic", group: "Work", hint: "Hash-chained HTTP receipts and scoped replay" },
  // Defense (SOC, SIEM & Packet Analysis)
  { id: "soc", path: "/soc", label: "SOC & Alerts", icon: "soc", group: "Defense", accent: "blue", hint: "Real-time alert triage, MITRE ATT&CK, and incidents" },
  { id: "siem", path: "/siem", label: "SIEM & Logs", icon: "siem", group: "Defense", accent: "blue", hint: "Ingest syslog/EVE/CEF, search events, and test rules" },
  { id: "packets", path: "/packets", label: "Packet Analyzer", icon: "packet", group: "Defense", accent: "blue", hint: "Wireshark-style PCAP/PCAPNG & live packet inspection" },
  { id: "ml", path: "/ml", label: "AI / ML Models", icon: "ml", group: "Defense", accent: "blue", hint: "Pure-Go neural anomaly & threat models + local Ollama" },
  // Teams
  { id: "red_team", path: "/teams/red", label: "Red Team", icon: "red_team", group: "Teams", accent: "red", hint: "Authorized offensive playbooks and recon checks" },
  { id: "blue_team", path: "/teams/blue", label: "Blue Team", icon: "blue_team", group: "Teams", accent: "blue", hint: "Defensive log analysis, detections, and response" },
  { id: "reverse_eng", path: "/teams/reverse", label: "Reverse Engineering", icon: "reverse", group: "Teams", hint: "Static analysis of authorized local artifacts" },
  // Automation
  { id: "agents", path: "/agents", label: "Agents", icon: "agents", group: "Automation", hint: "Manage the 20 specialized agent roles and prompts" },
  { id: "tools", path: "/tools", label: "Tools & MCP", icon: "tools", group: "Automation", hint: "Built-in tools and Model Context Protocol servers" },
  { id: "skills", path: "/skills", label: "Skills", icon: "skills", group: "Automation", hint: "Local skill guides and capability gaps" },
  { id: "memory", path: "/memory", label: "Memory", icon: "memory", group: "Automation", hint: "Shadow lessons, facts, and saved conversations" },
  { id: "automation", path: "/automation", label: "Schedules & Triggers", icon: "schedule", group: "Automation", hint: "Recurring tasks and manual/event triggers" },
  // System
  { id: "llm", path: "/llm", label: "LLM Models", icon: "llm", group: "System", hint: "AI providers, connection tests, and circuit breakers" },
  { id: "logs", path: "/logs", label: "Logs", icon: "logs", group: "System", hint: "Live activity stream and tool audit records" },
  { id: "security", path: "/security", label: "Scope & Approvals", icon: "shield", group: "System", hint: "Verified targets, SCOPE.md, rules, and approvals" },
  { id: "settings", path: "/settings", label: "Settings", icon: "settings", group: "System", hint: "Safe mode, sandbox posture, and control gate" },
  { id: "help", path: "/help", label: "Help", icon: "help", group: "System", hint: "Quickstart, plain-English glossary, and status" },
];

export const NAV_GROUPS = ["Start", "Work", "Defense", "Teams", "Automation", "System"] as const;

export function pageFromPath(pathname: string): PageId {
  const clean = pathname.replace(/\/+$/, "") || "/";
  const match = NAV_ITEMS.find((n) => n.path === clean);
  return match ? match.id : "dashboard";
}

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
  action_kind: string;
  title: string;
  what: string;
  why: string;
  risk: string;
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
