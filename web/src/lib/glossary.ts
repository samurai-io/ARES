export interface GlossaryItem {
  term: string;
  short: string;
}

export const TERMS: Record<string, string> = {
  intent: "A single small step the planner assigns to an agent during a task.",
  "asset graph": "A map of your websites, IPs, services, code repos, and how they connect.",
  mcp: "Model Context Protocol — a standard plugin connection that gives agents extra tools.",
  scope: "The exact list of websites, IPs, or folders ARES is allowed to touch.",
  "verification tier": "How strongly a finding was proven (from unverified up to operator confirmed).",
  "circuit breaker": "An automatic pause button that stops calling a broken AI provider for a short cooldown.",
  sandbox: "An isolated container box where tools run so they cannot harm your main machine.",
  egress: "Outgoing network protection that blocks unsafe or private internal addresses.",
  evidence: "Saved proof (headers, command output, or files) tied to a finding with a checksum.",
  "traffic receipt": "A saved HTTP request/response summary chained with SHA-256 hashes to spot tampering.",
  "hash chain": "Each record includes the fingerprint of the one before it, proving logs were not altered.",
  "control gate": "Policy rules that allow, deny, or pause commands for human approval before running.",
  "deferred tool": "A higher-risk tool hidden by default until explicitly unlocked for one task.",
  "shadow lesson": "A proposed improvement saved for human review — ARES never auto-applies changes.",
  "beginner mode": "Safe default that allows code review and gentle non-destructive checks only.",
  "ownership proof": "A DNS record, uploaded file, or local repo token proving you control the target.",
  soc: "Security Operations Center — triage alerts, manage incidents, and send containment proposals for human approval.",
  siem: "Security Information & Event Management — normalizes logs so deterministic rules detect suspicious patterns.",
  mitre: "MITRE ATT&CK — standard catalog of attacker tactics and techniques (e.g., T1110 brute force, T1046 port scan).",
  sigma: "Deterministic detection rule format that matches suspicious log fields or thresholds without relying on AI.",
  pcap: "Packet capture file (.pcap / .pcapng) storing recorded network frames for Wireshark-style inspection.",
  "display filter": "Wireshark-style filter (e.g., dns, ip.src == 192.0.2.10, port == 443 and syn) to narrow visible packets.",
  "bpf filter": "Capture-time filter (e.g., tcp port 443) limiting which frames are collected during authorized live capture.",
  sni: "Server Name Indication — hostname sent in a TLS Client Hello handshake so defenders see the target domain.",
};

export const GLOSSARY_LIST: GlossaryItem[] = Object.entries(TERMS).map(([term, short]) => ({
  term: term === "mcp" ? "MCP" : term.replace(/\b\w/g, (c) => c.toUpperCase()),
  short,
}));

export const TASK_TEMPLATES = [
  {
    id: "safe_code_review",
    title: "Code review",
    summary: "Read-only review of your local repository for bugs, missing auth checks, and hardcoded secrets.",
    workflow: "safe_code_review",
    goal: "Review the verified local repository for access control gaps, injection risks, hardcoded secrets, and error-handling leaks. Report file paths, plain-English explanations, and numbered fixes.",
    kind: "local_repo" as const,
  },
  {
    id: "log_analysis",
    title: "Log analysis",
    summary: "Review supplied authentication or application logs for suspicious patterns and coverage gaps.",
    workflow: "safe_code_review",
    goal: "Analyze supplied logs and repository telemetry configuration for failed sign-ins, denied access, missing audit fields, and detection gaps. Summarize facts without guessing.",
    kind: "local_repo" as const,
  },
  {
    id: "safe_website_check",
    title: "Web check of my own app",
    summary: "Gentle, non-destructive check of HTTPS, security headers, cookie flags, and exposed public files.",
    workflow: "safe_website_check",
    goal: "Run a safe, non-destructive check on the verified website covering HTTPS posture, security headers, cookie flags, and publicly exposed files. Record evidence and plain-English fix steps.",
    kind: "website" as const,
  },
];

export const NOT_AVAILABLE_YET = [
  { feature: "Voice input & speech output", reason: "No audio/voice backend endpoint exists in this build." },
  { feature: "Calendar & reminders", reason: "No calendar integration endpoint or credentials flow exists yet." },
  { feature: "Binary / firmware browser upload", reason: "No upload API exists yet; place authorized artifacts in ARES_WORKSPACE_ROOT." },
  { feature: "Delete Schedules, Triggers, Assets, Findings, Lessons", reason: "No DELETE endpoints exist for these records in server/server.go." },
  { feature: "Unified global Memory / vector search", reason: "No /api/memory API exists yet; Memory displays real Lessons, Conversations, and per-task Facts." },
  { feature: "Live inline multi-agent streaming in one chat bubble", reason: "Chat creates a confirmed task; open that task to watch which specialized agent is working." },
  { feature: "Standalone defense/ workbench integration", reason: "defense/ runs as its own separate server and is not mounted under cmd/ares." },
];
