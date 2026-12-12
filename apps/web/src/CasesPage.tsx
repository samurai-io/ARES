import { useState, type FormEvent } from 'react';
import { Activity, Check, Clock3, Download, MessageSquare, Plus, ShieldAlert, UserRoundCheck } from 'lucide-react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, type User } from './api';

type CaseItem = {
  id: string; network_event_id: string | null; finding_id: string | null; evidence_id: string | null;
  title: string; description: string; external_provider: string | null; external_id: string | null; external_url: string | null; external_updated_at: string | null;
  severity: string; status: string; assigned_to_id: string | null;
  created_by: string; confirmed_by: string | null; created_at: string; updated_at: string;
};
type Capture = {
  id: string; network_event_id: string; requested_by: string; approved_by: string | null; status: string;
  duration_seconds: number; byte_limit: number; reason: string; expires_at: string; created_at: string;
  completed_at: string | null; analysis_status: string; packet_count: number; analysis_protocols: string[];
  analysis_summary: string | null;
};
type Comment = { id: string; case_id: string; user_id: string; content: string; created_at: string };
type Suppression = { id: string; signature_id: number | null; source_ip: string | null; reason: string; expires_at: string };
type Telemetry = { id: string; host_name: string; event_id: number; observed_at: string; summary: string; details: Record<string, string> };
type ZeekObservation = { id: string; event_type: string; captured_at: string; source_ip: string | null; source_port: number | null; destination_ip: string | null; destination_port: number | null; protocol: string; service: string; summary: string; details: Record<string, string | number> };

const STATUS = ['new', 'acknowledged', 'investigating', 'false_positive', 'confirmed', 'closed'];
const REVIEW_ROLES = ['platform_admin', 'security_admin', 'analyst', 'auditor'];

function shortId(value: string | null) { return value ? value.slice(0, 8) : '—'; }

function CaseCard({ item, user }: { item: CaseItem; user: User }) {
  const client = useQueryClient();
  const [showComments, setShowComments] = useState(false);
  const [comment, setComment] = useState('');
  const comments = useQuery({ queryKey: ['case-comments', item.id], queryFn: () => api<Comment[]>(`/cases/${item.id}/comments`), enabled: showComments });
  const update = useMutation({
    mutationFn: (body: unknown) => api<CaseItem>(`/cases/${item.id}`, { method: 'PATCH', body: JSON.stringify(body) }),
    onSuccess: () => { void client.invalidateQueries({ queryKey: ['cases'] }); },
  });
  const addComment = useMutation({
    mutationFn: () => api<Comment>(`/cases/${item.id}/comments`, { method: 'POST', body: JSON.stringify({ content: comment }) }),
    onSuccess: () => { setComment(''); void client.invalidateQueries({ queryKey: ['case-comments', item.id] }); },
  });
  const decisionAllowed = REVIEW_ROLES.includes(user.role) && item.created_by !== user.id;
  function submitComment(event: FormEvent) { event.preventDefault(); if (comment.trim()) addComment.mutate(); }

  return <article className={`case-card ${item.severity}`}>
    <div className="case-card-main">
      <span className={`severity-dot ${item.severity}`}/>
      <div className="case-card-copy"><div className="case-card-title"><strong>{item.title}</strong><span className={`status-pill ${item.status === 'confirmed' ? 'rejected' : item.status === 'false_positive' || item.status === 'closed' ? 'neutral' : 'pending'}`}>{item.status.replaceAll('_', ' ')}</span></div>
        <p>{item.description || 'No analyst notes yet.'}</p>
        <div className="case-links">{item.external_provider && <span className="external-case-source">{item.external_provider === 'defender_xdr' ? 'Microsoft Defender XDR' : item.external_provider}</span>}{item.external_id && <span>External {item.external_id}</span>}{item.external_updated_at && <span>Source updated {new Date(item.external_updated_at).toLocaleString()}</span>}<span>Network {shortId(item.network_event_id)}</span><span>Finding {shortId(item.finding_id)}</span><span>Evidence {shortId(item.evidence_id)}</span><span>Updated {new Date(item.updated_at).toLocaleString()}</span>{item.external_url && <a href={item.external_url} target="_blank" rel="noreferrer">Open source incident</a>}</div>
      </div>
    </div>
    <div className="case-actions">
      {!item.assigned_to_id && <button className="button secondary small" disabled={update.isPending} onClick={() => update.mutate({ assigned_to_id: user.id })}><UserRoundCheck size={13}/> Assign to me</button>}
      <select aria-label="Case status" value={item.status} disabled={update.isPending || item.status === 'closed'} onChange={event => update.mutate({ status: event.target.value })}>
        {STATUS.filter(status => status === item.status || (status === 'acknowledged' || status === 'investigating' || status === 'closed' || decisionAllowed)).map(status => <option key={status} value={status}>{status.replaceAll('_', ' ')}</option>)}
      </select>
      <button className="text-button" onClick={() => setShowComments(value => !value)}><MessageSquare size={13}/> {showComments ? 'Hide activity' : 'Comments'}</button>
    </div>
    {update.isError && <div className="form-error">{(update.error as Error).message}</div>}
    {showComments && <div className="case-comments">
      {comments.isLoading ? <div className="inline-loading"><span className="spinner"/>Loading comments</div> : comments.data?.map(entry => <div className="case-comment" key={entry.id}><p>{entry.content}</p><small>{entry.user_id === user.id ? 'You' : shortId(entry.user_id)} · {new Date(entry.created_at).toLocaleString()}</small></div>)}
      <form className="case-comment-form" onSubmit={submitComment}><input value={comment} onChange={event => setComment(event.target.value)} maxLength={2000} placeholder="Add an investigation note"/><button className="button secondary" disabled={!comment.trim() || addComment.isPending}><Plus size={13}/> Add note</button></form>
      {addComment.isError && <div className="form-error">{(addComment.error as Error).message}</div>}
    </div>}
  </article>;
}

function CaptureQueue({ user, items }: { user: User; items?: Capture[] }) {
  const client = useQueryClient();
  const decision = useMutation({
    mutationFn: ({ id, value }: { id: string; value: 'approved' | 'rejected' }) => api<Capture>(`/captures/${id}/decision`, { method: 'POST', body: JSON.stringify({ decision: value }) }),
    onSuccess: () => { void client.invalidateQueries({ queryKey: ['captures'] }); },
  });
  return <section className="panel operations-section">
    <div className="panel-heading"><div><div className="eyebrow">BOUNDED PACKET REVIEW</div><h2>Capture approvals</h2></div><span className="mini-count">{items?.filter(item => item.status === 'pending').length ?? 0}</span></div>
    <p className="operations-copy">A second analyst must approve each request. Approved requests run for at most 60 seconds and 10 MiB, capture only the alert’s endpoint tuple, encrypt the file, and delete it after the configured retention period.</p>
    {items?.length ? items.map(item => <article className="capture-row" key={item.id}>
      <div><strong>Event {shortId(item.network_event_id)}</strong><small>{item.duration_seconds}s · {(item.byte_limit / 1024 / 1024).toFixed(1)} MiB · {item.reason}</small></div>
      <span className={`status-pill ${item.status === 'completed' ? 'approved' : item.status === 'rejected' || item.status === 'failed' ? 'rejected' : 'pending'}`}>{item.status === 'approved' ? 'Awaiting sensor' : item.status}</span>
      {item.status === 'pending' && item.requested_by !== user.id && REVIEW_ROLES.includes(user.role) && <div className="capture-approval-actions"><button className="button danger-outline" disabled={decision.isPending} onClick={() => decision.mutate({ id: item.id, value: 'rejected' })}>Decline</button><button className="button primary" disabled={decision.isPending} onClick={() => decision.mutate({ id: item.id, value: 'approved' })}><Check size={13}/> Approve</button></div>}
      {item.status === 'completed' && <div className="capture-analysis">
        <span className={`status-pill ${item.analysis_status === 'completed' ? 'approved' : item.analysis_status === 'failed' ? 'rejected' : 'pending'}`}>{item.analysis_status === 'completed' ? `Analyzed · ${item.packet_count} packets` : item.analysis_status.replaceAll('_', ' ')}</span>
        {item.analysis_status === 'completed' && <>
          <div className="capture-protocols">{item.analysis_protocols.map(protocol => <span key={protocol}>{protocol}</span>)}</div>
          <details className="capture-summary"><summary>Inspect packet summary</summary><pre>{item.analysis_summary || 'No packet summary was produced.'}</pre></details>
        </>}
        <a className="button secondary small" href={`/api/v1/captures/${item.id}/artifact`}><Download size={13}/> Download PCAPNG</a>
      </div>}
      {item.status === 'pending' && <small className="capture-expiry"><Clock3 size={11}/> Expires {new Date(item.expires_at).toLocaleTimeString()}</small>}
    </article>) : <div className="quiet-empty">No packet capture requests. Captures are never started automatically.</div>}
    {decision.isError && <div className="form-error">{(decision.error as Error).message}</div>}
    <div className="inline-notice"><ShieldAlert size={14}/> Captures are sensitive evidence. The isolated analyzer summarizes at most 100 packets; packet contents do not automatically declare an attacker. Download PCAPNG only for authorized analysis on an isolated workstation.</div>
  </section>;
}

export function CasesPage({ user }: { user: User }) {
  const client = useQueryClient();
  const cases = useQuery({ queryKey: ['cases'], queryFn: () => api<CaseItem[]>('/cases'), refetchInterval: 10_000 });
  const captures = useQuery({ queryKey: ['captures'], queryFn: () => api<Capture[]>('/captures'), refetchInterval: 8_000 });
  const kev = useQuery({ queryKey: ['kev-status'], queryFn: () => api<{ catalog_version: string | null; synced_at: string | null; entries_count: number }>('/integrations/kev/status') });
  const suppressions = useQuery({ queryKey: ['suppressions'], queryFn: () => api<Suppression[]>('/network/suppressions') });
  const telemetry = useQuery({ queryKey: ['sysmon-events'], queryFn: () => api<Telemetry[]>('/telemetry/sysmon?limit=12') });
  const zeek = useQuery({ queryKey: ['zeek-events'], queryFn: () => api<ZeekObservation[]>('/telemetry/zeek?limit=12') });
  const defender = useQuery({ queryKey: ['defender-xdr-status'], queryFn: () => api<{ enabled: boolean; imported_cases: number; last_import_at: string | null; last_sync_at: string | null; last_error_at: string | null; last_error_code: string | null; sync_interval_seconds: number }>('/integrations/defender-xdr'), refetchInterval: 30_000 });
  const [message, setMessage] = useState('');
  const create = useMutation({ mutationFn: (body: unknown) => api<CaseItem>('/cases', { method: 'POST', body: JSON.stringify(body) }), onSuccess: () => { setMessage('Case saved for analyst review.'); void client.invalidateQueries({ queryKey: ['cases'] }); }, onError: error => setMessage((error as Error).message) });
  const active = cases.data?.filter(item => !['closed', 'false_positive'].includes(item.status)) ?? [];
  const defenderSync = useMutation({
    mutationFn: () => api<{ incidents_received: number; alerts_received: number; cases_created: number; cases_updated: number; cases_already_present: number }>('/integrations/defender-xdr/sync', { method: 'POST', body: JSON.stringify({}) }),
    onSuccess: result => { setMessage(`Defender XDR: ${result.cases_created} new cases, ${result.cases_updated} refreshed, ${result.cases_already_present} already current.`); void client.invalidateQueries({ queryKey: ['cases'] }); void client.invalidateQueries({ queryKey: ['defender-xdr-status'] }); },
    onError: error => setMessage((error as Error).message),
  });

  return <>
    <div className="page-heading"><div><div className="eyebrow">INCIDENT RESPONSE / ANALYST REVIEW</div><h1>Cases & investigations</h1><p>Track network alerts, evidence, and human-reviewed outcomes in one place.</p></div></div>
    <div className="metric-grid case-metrics"><div className="metric-card"><div className="metric-label">Open cases</div><div className="metric-value">{active.length}</div><div className="metric-hint">Analyst action needed</div></div><div className="metric-card"><div className="metric-label">Confirmed</div><div className="metric-value">{cases.data?.filter(item => item.status === 'confirmed').length ?? 0}</div><div className="metric-hint">Independent review recorded</div></div><div className="metric-card"><div className="metric-label">Capture queue</div><div className="metric-value">{captures.data?.filter(item => ['pending', 'approved', 'running'].includes(item.status)).length ?? '—'}</div><div className="metric-hint">See approved and pending requests below</div></div><div className="metric-card"><div className="metric-label">CISA KEV data</div><div className="metric-value">{kev.data?.entries_count.toLocaleString() ?? '—'}</div><div className="metric-hint">{kev.data?.synced_at ? `Updated ${new Date(kev.data.synced_at).toLocaleDateString()}` : 'Import the catalog on the server'}</div></div></div>
    <section className="panel defender-integration"><div className="panel-heading"><div><div className="eyebrow">READ-ONLY EXTERNAL INTELLIGENCE</div><h2>Microsoft Defender XDR</h2></div><span className={`status-pill ${defender.data?.enabled ? 'approved' : 'neutral'}`}><i/>{defender.data?.enabled ? 'Connected' : 'Not configured'}</span></div>{defender.data?.enabled ? <><p className="operations-copy">ARES syncs Defender incidents and ungrouped alerts every {Math.round(defender.data.sync_interval_seconds / 60)} minutes with an overlapping update window. Case review and confirmation remain analyst controlled.</p><div className="defender-row"><span>{defender.data.imported_cases} imported cases{defender.data.last_sync_at ? ` · synced ${new Date(defender.data.last_sync_at).toLocaleString()}` : ' · first sync pending'}{defender.data.last_import_at ? ` · latest source update ${new Date(defender.data.last_import_at).toLocaleString()}` : ''}</span>{['platform_admin', 'security_admin'].includes(user.role) && <button className="button secondary small" disabled={defenderSync.isPending} onClick={() => defenderSync.mutate()}><Activity size={13}/>{defenderSync.isPending ? 'Syncing…' : 'Sync now'}</button>}</div>{defender.data.last_error_code && <div className="form-error">Latest sync error: {defender.data.last_error_code}{defender.data.last_error_at ? ` · ${new Date(defender.data.last_error_at).toLocaleString()}` : ''}</div>}{defenderSync.isError && <div className="form-error">{(defenderSync.error as Error).message}</div>}</> : <p className="operations-copy">Enable with a dedicated Microsoft Entra app registration and the least-privileged application permissions `SecurityIncident.Read.All` and `SecurityAlert.Read.All`. The integration remains off until configured.</p>}</section>
    {cases.isError ? <div className="panel error-panel"><ShieldAlert size={17}/><div><strong>Cases are unavailable</strong><p>{(cases.error as Error).message}</p></div></div> : <section className="panel operations-section">
      <div className="panel-heading"><div><div className="eyebrow">CASE REGISTER</div><h2>Investigation queue</h2></div><span className="mini-count">{cases.data?.length ?? 0}</span></div>
      {active.map(item => <CaseCard key={item.id} item={item} user={user}/>)}
      {cases.data?.filter(item => ['closed', 'false_positive'].includes(item.status)).map(item => <CaseCard key={item.id} item={item} user={user}/>)}
      {!cases.isLoading && !cases.data?.length && <div className="quiet-empty">No cases yet. Create one from a suspicious event in Network Watch.</div>}
      {message && <div className="form-hint">{message}</div>}
      {['platform_admin', 'security_admin', 'operator', 'analyst'].includes(user.role) && <form className="case-create-form" onSubmit={event => { event.preventDefault(); const form = event.currentTarget; const data = new FormData(form); create.mutate({ title: data.get('title'), description: data.get('description'), severity: data.get('severity') }); form.reset(); }}><div className="eyebrow">MANUAL CASE</div><div className="case-create-fields"><input name="title" required minLength={3} maxLength={180} placeholder="Case title"/><select name="severity"><option value="medium">Medium</option><option value="high">High</option><option value="critical">Critical</option><option value="low">Low</option><option value="info">Info</option></select><textarea name="description" maxLength={1800} placeholder="Context or evidence summary"/><button className="button primary" disabled={create.isPending}><Plus size={14}/> Create case</button></div></form>}
    </section>}
    <CaptureQueue user={user} items={captures.data}/>
    <section className="detail-grid operations-detail">
      <div className="panel operations-section"><div className="panel-heading"><div><div className="eyebrow">TEMPORARY EXCEPTIONS</div><h2>Alert suppressions</h2></div><span className="mini-count">{suppressions.data?.length ?? 0}</span></div>{suppressions.data?.map(item => <div className="suppression-row" key={item.id}><strong>{item.signature_id ? `Signature ${item.signature_id}` : item.source_ip}</strong><small>{item.reason}</small><span>Expires {new Date(item.expires_at).toLocaleString()}</span></div>)}{!suppressions.data?.length && <div className="quiet-empty">No active suppressions.</div>}</div>
      <div className="panel operations-section"><div className="panel-heading"><div><div className="eyebrow">WINDOWS EVENT FORWARDING</div><h2>Sysmon observations</h2></div><span className="mini-count">{telemetry.data?.length ?? 0}</span></div>{telemetry.data?.map(event => <div className="telemetry-row" key={event.id}><strong>{event.summary}</strong><small>{event.host_name} · Event {event.event_id} · {new Date(event.observed_at).toLocaleString()}</small></div>)}{!telemetry.data?.length && <div className="quiet-empty">Connect the Sysmon forwarder to see Windows events here.</div>}</div>
      <div className="panel operations-section"><div className="panel-heading"><div><div className="eyebrow">PASSIVE NETWORK METADATA</div><h2>Zeek observations</h2></div><span className="mini-count">{zeek.data?.length ?? 0}</span></div>{zeek.data?.map(event => <div className="telemetry-row" key={event.id}><strong>{event.summary}</strong><small>{event.event_type.toUpperCase()} · {event.source_ip ?? '?'}:{event.source_port ?? '—'} → {event.destination_ip ?? '?'}:{event.destination_port ?? '—'} · {new Date(event.captured_at).toLocaleString()}</small></div>)}{!zeek.data?.length && <div className="quiet-empty">Enable the optional Zeek profile to add connection, DNS, TLS, and notice context.</div>}</div>
    </section>
    <div className="operations-foot">Known exploited vulnerability flags come from the imported CISA KEV catalog. A match raises remediation priority; it does not prove exploitation of your asset.</div>
  </>;
}

