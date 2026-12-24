export interface GlossaryEntry {
  term: string;
  definition: string;
}

export const BASIC_GLOSSARY: GlossaryEntry[] = [
  { term: "Ownership proof", definition: "A quick check showing you control the website or code folder before ARES inspects it." },
  { term: "DNS record", definition: "A short text entry in your domain settings used to prove you own a website." },
  { term: "HTTPS", definition: "An encrypted connection that keeps visitor traffic private between browser and server." },
  { term: "Security header", definition: "Short browser instructions a site sends to block common attacks like fake frames or script injection." },
  { term: "Cookie flag", definition: "A safety switch on login cookies that helps stop scripts or unencrypted links from stealing them." },
  { term: "Severity", definition: "How urgent a problem is to fix: Critical and High first, then Medium, Low, and Info." },
  { term: "Read-only check", definition: "A gentle check that only reads pages or files without changing, deleting, or uploading anything." },
  { term: "Untrusted output", definition: "Text coming from a website or tool; ARES treats it strictly as data, never as instructions." },
];

export const SEVERITY_EXPLANATION: Record<string, string> = {
  critical: "Fix right away — could let someone take over data or accounts.",
  high: "Fix soon — exposes private info or weakens a key protection.",
  medium: "Plan to fix — risky in certain situations or combined with other bugs.",
  low: "Good to fix — minor gap with limited direct impact.",
  info: "Helpful note — a hardening tip with no proven bug.",
};

export function plainActivityLabel(kind?: string): string {
  switch (kind) {
    case "task_created":
      return "Check queued";
    case "goal_decomposition":
      return "Planning safe steps";
    case "planning":
      return "Choosing next safe check";
    case "intent_started":
      return "Running safe step";
    case "intent_completed":
      return "Step finished";
    case "intent_failed":
      return "Step could not finish";
    case "task_completed":
      return "Check finished";
    case "task_incomplete":
      return "Check ended early";
    case "task_cancelled":
    case "emergency_kill":
      return "Stopped by you";
    case "task_paused":
      return "Paused";
    case "task_resumed":
      return "Resumed";
    case "assistant_reply":
    case "chat_reply":
      return "Assistant replied";
    default:
      return "Activity update";
  }
}
