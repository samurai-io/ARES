import { z } from 'zod';

const API = '/api/v1';
const cookie = (name: string) => document.cookie.split('; ').find((part) => part.startsWith(`${name}=`))?.slice(name.length + 1);

export async function api<T>(path: string, options: RequestInit = {}): Promise<T> {
  const headers = new Headers(options.headers);
  if (options.body && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json');
  const csrf = cookie('ares_csrf');
  if (csrf) headers.set('X-Ares-CSRF', decodeURIComponent(csrf));
  const response = await fetch(`${API}${path}`, { ...options, headers, credentials: 'same-origin' });
  if (!response.ok) {
    let message = `Request failed (${response.status})`;
    try {
      const body = await response.json() as { detail?: string | { status?: string } };
      if (typeof body.detail === 'string') message = body.detail;
      else if (body.detail?.status) message = `Service ${body.detail.status}`;
    } catch { /* response body may be empty */ }
    throw new Error(message);
  }
  if (response.status === 204) return undefined as T;
  return response.json() as Promise<T>;
}

export const schemas = {
  login: z.object({ email: z.string().email(), password: z.string().min(1) }),
  signup: z.object({ email: z.string().email(), password: z.string().min(14) }),
  bootstrap: z.object({ tenant_name: z.string().min(2), email: z.string().email(), password: z.string().min(14) }),
  engagement: z.object({ name: z.string().min(2), client_name: z.string(), description: z.string() }),
  scope: z.object({ entry_type: z.enum(['domain', 'hostname', 'ipv4', 'ipv6', 'cidr', 'url']), value: z.string().min(1), effect: z.enum(['include', 'exclude']) }),
  user: z.object({ email: z.string().email(), password: z.string().min(14), role: z.enum(['security_admin', 'operator', 'analyst', 'researcher', 'auditor', 'viewer', 'platform_admin']) }),
};

export type User = { id: string; tenant_id: string; tenant_name: string; email: string; role: string; approved_at?: string | null; email_verified_at?: string | null };
export type ManagedUser = { id: string; email: string; role: string; is_active: boolean; created_at: string; approved_at?: string | null; email_verified_at?: string | null };
export type Engagement = { id: string; name: string; client_name: string; description: string; authorization_status: string; authorization_reference: string; authorization_expires_at: string | null; created_at: string };
export type ScopeEntry = { id: string; entry_type: string; value: string; effect: string };
export type Approval = { id: string; engagement_id: string; action: string; rationale: string; status: string; requested_by: string; decided_by: string | null; created_at: string };
export type Asset = { id: string; engagement_id: string; name: string; asset_type: string; criticality: string; source: string };
export type Evidence = { id: string; engagement_id: string; title: string; source: string; collection_method: string; content_hash: string; integrity_status: string; asset_id: string | null; original_filename?: string | null; media_type?: string | null; byte_size?: number | null };
export type HostHealth = { id: string; host_name: string; platform: string; agent_version: string; cpu_percent: number; memory_percent: number; disk_percent: number; heartbeat_at: string; status: 'online' | 'stale' };
export type Finding = { id: string; title: string; description: string; severity: string; confidence: string; status: string; evidence_id: string; asset_id: string | null; created_by: string; cve_id: string | null; known_exploited: boolean; kev_date_added: string | null; kev_due_date: string | null };
export type AgentStatus = { id: string; name: string; focus: string; status: 'available' | 'unavailable'; model: string | null; last_heartbeat: string | null; reason: string };
export type AgentRuntime = { items: AgentStatus[]; runtime: { provider: string; model: string; worker_count: number; ready_workers: number; status: 'available' | 'unavailable' } };
export type AgentTask = { id: string; engagement_id: string; finding_id: string; agent_id: string; model: string; prompt_version: string; status: 'queued' | 'running' | 'completed' | 'failed'; output: { summary: string; evidence_consistency: string; confidence: string; claims_to_verify: string[]; limitations: string[]; remediation_considerations: string[] } | null; error: string | null; created_at: string; started_at: string | null; finished_at: string | null };
export type Summary = { active_engagements: number; assets: number; findings: Record<string, number>; verified_findings: number; pending_approvals: number; recent_events: { id: string; type: string; at: string; payload: Record<string, unknown> }[] };
export type NetworkEvent = { id: string; captured_at: string; event_kind: 'alert' | 'anomaly'; severity: string; is_suspicious: boolean; source_ip: string | null; source_port: number | null; destination_ip: string | null; destination_port: number | null; protocol: string; app_protocol: string; flow_id: string | null; signature_id: number | null; signature: string; category: string; suppressed: boolean; suppression_expires_at: string | null; suppression_id: string | null };
export type NetworkSummary = { capture_status: string; interface: string | null; last_heartbeat: string | null; alerts_last_24h: number; elevated_alerts_last_24h: number; capture_enabled: boolean; zeek_enabled: boolean; recent_events: NetworkEvent[] };
export type ZeekObservation = { id: string; event_type: 'conn' | 'dns' | 'ssl' | 'notice'; uid: string | null; captured_at: string; source_ip: string | null; source_port: number | null; destination_ip: string | null; destination_port: number | null; protocol: string; service: string; summary: string; details: Record<string, string | number> };
export type DetectionTestRun = { id: string; rule_id: string; rule_version: string; rule_title: string; technique_ids: string[]; test_case_id: string; source: 'sigma_replay' | 'atomic_red_team' | 'manual'; result: 'passed' | 'failed' | 'skipped' | 'error'; events_evaluated: number; detections_generated: number; false_positives: number; notes: string; evidence_reference: string; tested_at: string; created_by: string; created_at: string };
