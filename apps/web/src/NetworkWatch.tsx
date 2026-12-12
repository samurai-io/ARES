import { Activity, ArrowDownRight, ArrowUpRight, Clock3, FilePlus2, Network, ScanSearch, ShieldAlert, ShieldCheck, VolumeX } from 'lucide-react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { Link } from 'react-router-dom';
import { api, type NetworkSummary, type User } from './api';

const REVIEW_ROLES = ['platform_admin', 'security_admin', 'analyst', 'auditor'];

function statusLabel(status: string) {
  return ({
    active: 'Live monitoring',
    offline: 'Sensor offline',
    waiting: 'Starting',
    disabled: 'Capture disabled',
    unassigned: 'Workspace not assigned',
    not_assigned: 'Not assigned to this workspace',
    unconfigured: 'Interface not configured',
  } as Record<string, string>)[status] ?? 'Status unavailable';
}

function statusTone(status: string) {
  if (status === 'active') return 'approved';
  if (status === 'offline') return 'rejected';
  if (status === 'waiting' || status === 'unconfigured' || status === 'unassigned') return 'pending';
  return 'neutral';
}

function endpoint(ip: string | null, port: number | null) {
  if (!ip) return 'Unknown address';
  return `${ip}${port === null ? '' : `:${port}`}`;
}

function TrafficEvent({ event, user }: { event: NetworkSummary['recent_events'][number]; user: User }) {
  const client = useQueryClient();
  const [message, setMessage] = useState('');
  const allowed = ['platform_admin', 'security_admin', 'operator', 'analyst'].includes(user.role);
  const createCase = useMutation({
    mutationFn: () => api('/cases', { method: 'POST', body: JSON.stringify({ title: event.signature, description: `${event.protocol} ${endpoint(event.source_ip, event.source_port)} to ${endpoint(event.destination_ip, event.destination_port)} · ${event.category || 'Uncategorized'}`, severity: event.severity, network_event_id: event.id }) }),
    onSuccess: () => { setMessage('Case opened for review.'); void client.invalidateQueries({ queryKey: ['cases'] }); },
    onError: error => setMessage((error as Error).message),
  });
  const requestCapture = useMutation({
    mutationFn: () => api('/captures', { method: 'POST', body: JSON.stringify({ network_event_id: event.id, reason: `Preserve bounded packet evidence for ${event.signature}`.slice(0, 500), duration_seconds: 15, byte_limit: 1_048_576 }) }),
    onSuccess: () => { setMessage('Capture request sent for independent approval.'); void client.invalidateQueries({ queryKey: ['captures'] }); },
    onError: error => setMessage((error as Error).message),
  });
  const suppress = useMutation({
    mutationFn: () => api('/network/suppressions', { method: 'POST', body: JSON.stringify({ signature_id: event.signature_id, source_ip: event.source_ip, reason: `Temporary suppression for reviewed alert ${event.signature}`.slice(0, 500), expires_in_hours: 24 }) }),
    onSuccess: () => { setMessage('24-hour suppression added.'); void client.invalidateQueries({ queryKey: ['network-summary'] }); void client.invalidateQueries({ queryKey: ['suppressions'] }); },
    onError: error => setMessage((error as Error).message),
  });
  return <article className={`network-event ${event.suppressed ? 'suppressed' : ''}`}>
    <div className="network-event-mark"><ShieldAlert size={15}/></div>
    <div className="network-event-main">
      <div className="network-event-title">
        <strong>{event.signature}</strong>
        <span className={`network-threat-label ${event.suppressed ? 'muted' : ''}`}>{event.suppressed ? 'Suppressed' : event.severity}</span>
      </div>
      <div className="network-route" title={`${endpoint(event.source_ip, event.source_port)} to ${endpoint(event.destination_ip, event.destination_port)}`}>
        <span>{endpoint(event.source_ip, event.source_port)}</span><ArrowDownRight size={13}/><span>{endpoint(event.destination_ip, event.destination_port)}</span>
      </div>
      <div className="network-event-meta">
        <span>{event.category || 'Uncategorized'}</span><span>{event.protocol}{event.app_protocol !== 'unknown' ? ` · ${event.app_protocol}` : ''}</span>
        <time><Clock3 size={11}/>{new Date(event.captured_at).toLocaleString()}</time>
      </div>
      <details className="network-event-details">
        <summary>Inspection details</summary>
        <dl>
          <div><dt>Detection</dt><dd>{event.event_kind === 'anomaly' ? 'Traffic anomaly' : 'IDS signature match'}</dd></div>
          <div><dt>Signature ID</dt><dd>{event.signature_id ?? 'Not supplied'}</dd></div>
          <div><dt>Severity</dt><dd>{event.severity}</dd></div>
          <div><dt>Flow ID</dt><dd>{event.flow_id ?? 'Not supplied'}</dd></div>
        </dl>
        <p>The signature identifies a pattern for human review. It does not confirm an attacker or show a complete packet.</p>
        {event.suppressed && event.suppression_expires_at && <p>Suppression expires {new Date(event.suppression_expires_at).toLocaleString()}.</p>}
      </details>
      {allowed && <div className="network-event-actions"><button className="text-button" disabled={createCase.isPending} onClick={() => { setMessage(''); createCase.mutate(); }}><FilePlus2 size={12}/> Open case</button><button className="text-button" disabled={requestCapture.isPending || !event.source_ip || !event.destination_ip} onClick={() => { setMessage(''); requestCapture.mutate(); }}><ScanSearch size={12}/> Request capture</button>{!event.suppressed && <button className="text-button" disabled={suppress.isPending || (!event.signature_id && !event.source_ip)} onClick={() => { setMessage(''); suppress.mutate(); }}><VolumeX size={12}/> Suppress 24h</button>}</div>}
      {message && <small className="network-action-message" role="status">{message}</small>}
    </div>
  </article>;
}

export function NetworkWatch({ user }: { user: User }) {
  const canReview = REVIEW_ROLES.includes(user.role);
  const query = useQuery({
    queryKey: ['network-summary', user.tenant_id],
    queryFn: () => api<NetworkSummary>('/network/summary'),
    enabled: canReview,
    refetchInterval: 5_000,
    retry: false,
  });

  if (!canReview) return null;
  const data = query.data;
  const active = data?.capture_status === 'active';
  const needsConfiguration = ['disabled', 'unassigned', 'unconfigured', 'waiting'].includes(data?.capture_status ?? '');

  return <section className={`panel network-watch ${data?.alerts_last_24h ? 'has-alerts' : ''}`}>
    <div className="panel-heading">
      <div><div className="eyebrow">PASSIVE NETWORK MONITORING</div><h2>Network watch</h2></div>
      <Link to="/network" className="subtle-link">Open traffic tracker <ArrowUpRight size={13}/></Link>
      {data && <span className={`status-pill ${statusTone(data.capture_status)}`}><i/>{statusLabel(data.capture_status)}</span>}
    </div>
    <div className="network-watch-summary">
      <div className="network-watch-stat"><span className={`network-watch-stat-icon ${data?.alerts_last_24h ? 'alert' : ''}`}>
        {data?.alerts_last_24h ? <ShieldAlert size={16}/> : <ShieldCheck size={16}/>}</span>
        <div><strong>{(data?.alerts_last_24h ?? 0).toLocaleString()}</strong><small>Suspicious detections · 24 hours</small></div>
      </div>
      <div className="network-watch-stat"><span className="network-watch-stat-icon"><Activity size={16}/></span>
        <div><strong>{(data?.elevated_alerts_last_24h ?? 0).toLocaleString()}</strong><small>Medium+ severity · 24 hours</small></div>
      </div>
      <div className="network-watch-stat interface-stat"><span className="network-watch-stat-icon"><Network size={16}/></span>
        <div><strong>{data?.interface ?? '—'}</strong><small>{active && data.last_heartbeat ? `Heartbeat ${new Date(data.last_heartbeat).toLocaleTimeString()}` : active ? 'Monitored interface' : 'Configured interface'}</small></div>
      </div>
    </div>
    {query.isLoading && <div className="inline-loading"><span className="spinner"/>Connecting to the network sensor</div>}
    {query.isError && <div className="network-watch-notice">Network monitoring status could not be loaded. Check the API connection and your review permissions.</div>}
    {needsConfiguration && <div className="network-watch-notice">To enable this panel, configure <code>ARES_SENSOR_ENABLED</code>, <code>ARES_SENSOR_TENANT_ID</code>, and <code>ARES_SENSOR_INTERFACE</code> on the authorized Linux server.</div>}
    {data?.capture_status === 'offline' && <div className="network-watch-notice alert-notice">The sensor heartbeat is missing. New traffic detections may not be arriving.</div>}
    <div className="network-event-list">
      {data?.recent_events.map(event => <TrafficEvent key={event.id} event={event} user={user}/>)}
      {!query.isLoading && !query.isError && !data?.recent_events.length && <div className="network-empty">
        <Network size={17}/><strong>{active ? 'No signatures matched in the recent window' : 'No network detections recorded'}</strong>
        <span>No alerts is not proof of clean traffic. The sensor only sees traffic visible on its configured interface.</span>
      </div>}
    </div>
    <div className="network-watch-foot">Suricata detections are highlighted for review; alert metadata alone does not prove an attacker. Optional packet captures require separate approval, use a narrow endpoint filter, are encrypted at rest, and expire automatically.</div>
  </section>;
}
