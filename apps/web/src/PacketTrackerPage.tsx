import { useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Activity, ArrowDownRight, ArrowUpRight, Download, FilePlus2, Filter, Network, Radio, Search, ShieldAlert, ShieldCheck, Wifi } from 'lucide-react';
import { Link } from 'react-router-dom';
import { api, type NetworkEvent, type NetworkSummary, type User, type ZeekObservation } from './api';

type TimeWindow = '15m' | '1h' | '24h' | '7d';
type TrackerRecord = {
  id: string;
  captured_at: string;
  source: 'Suricata' | 'Zeek';
  kind: string;
  severity: string;
  summary: string;
  source_ip: string | null;
  source_port: number | null;
  destination_ip: string | null;
  destination_port: number | null;
  protocol: string;
  service: string;
  packets: number | null;
  bytes: number | null;
  details: Record<string, string | number>;
  suppressed: boolean;
  network_event?: NetworkEvent;
  zeek_observation?: ZeekObservation;
};

const windows: Record<TimeWindow, number> = { '15m': 15 * 60_000, '1h': 60 * 60_000, '24h': 24 * 60 * 60_000, '7d': 7 * 24 * 60 * 60_000 };
const REVIEW_ROLES = ['platform_admin', 'security_admin', 'analyst', 'auditor'];
const CASE_ROLES = ['platform_admin', 'security_admin', 'operator', 'analyst'];

function endpoint(ip: string | null, port: number | null) {
  return ip ? `${ip}${port === null ? '' : `:${port}`}` : 'Unknown';
}

function byteLabel(value: number) {
  if (value < 1_000) return `${value} B`;
  const unit = value < 1_000_000 ? 'KB' : 'MB';
  return `${(value / (unit === 'KB' ? 1_000 : 1_000_000)).toFixed(1)} ${unit}`;
}

function severityTone(value: string) {
  if (value === 'critical' || value === 'high') return 'critical';
  if (value === 'medium' || value === 'notice') return 'warning';
  if (value === 'low') return 'low';
  return 'neutral';
}

function sumFields(details: Record<string, string | number>, first: string, second: string): number | null {
  const left = details[first];
  const right = details[second];
  if (left === undefined && right === undefined) return null;
  return Number(left ?? 0) + Number(right ?? 0);
}

function asTrackerRecords(alerts: NetworkEvent[], observations: ZeekObservation[]): TrackerRecord[] {
  const fromAlerts: TrackerRecord[] = alerts.map(event => ({
    id: `alert-${event.id}`,
    captured_at: event.captured_at,
    source: 'Suricata',
    kind: 'Detection',
    severity: event.severity,
    summary: event.signature,
    source_ip: event.source_ip,
    source_port: event.source_port,
    destination_ip: event.destination_ip,
    destination_port: event.destination_port,
    protocol: event.protocol,
    service: event.app_protocol,
    packets: null,
    bytes: null,
    details: { category: event.category || 'Uncategorized', signature_id: event.signature_id ?? 'Not supplied', flow_id: event.flow_id ?? 'Not supplied' },
    suppressed: event.suppressed,
    network_event: event,
  }));
  const fromZeek: TrackerRecord[] = observations.map(event => ({
    id: `zeek-${event.id}`,
    captured_at: event.captured_at,
    source: 'Zeek',
    kind: event.event_type,
    severity: event.event_type === 'notice' ? 'notice' : 'metadata',
    summary: event.summary,
    source_ip: event.source_ip,
    source_port: event.source_port,
    destination_ip: event.destination_ip,
    destination_port: event.destination_port,
    protocol: event.protocol,
    service: event.service,
    packets: event.event_type === 'conn' ? sumFields(event.details, 'originator_packets', 'responder_packets') : null,
    bytes: event.event_type === 'conn' ? sumFields(event.details, 'originator_bytes', 'responder_bytes') : null,
    details: event.details,
    suppressed: false,
    zeek_observation: event,
  }));
  return [...fromAlerts, ...fromZeek].sort((left, right) => Date.parse(right.captured_at) - Date.parse(left.captured_at));
}

function exportCsv(records: TrackerRecord[]) {
  const quote = (value: string) => {
    const spreadsheetSafe = /^[\u0000-\u0020]*[=+@-]/.test(value) ? `'${value}` : value;
    return `"${spreadsheetSafe.replaceAll('"', '""')}"`;
  };
  const rows = [
    ['Time (UTC)', 'Source', 'Type', 'Severity', 'Source endpoint', 'Destination endpoint', 'Protocol', 'Service', 'Summary'],
    ...records.map(record => [record.captured_at, record.source, record.kind, record.severity, endpoint(record.source_ip, record.source_port), endpoint(record.destination_ip, record.destination_port), record.protocol, record.service, record.summary]),
  ];
  const csv = rows.map(row => row.map(value => quote(String(value))).join(',')).join('\r\n');
  const url = URL.createObjectURL(new Blob([csv], { type: 'text/csv;charset=utf-8' }));
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = `ares-network-observations-${new Date().toISOString().replaceAll(':', '-')}.csv`;
  anchor.click();
  URL.revokeObjectURL(url);
}

export function PacketTrackerPage({ user }: { user: User }) {
  const canReview = REVIEW_ROLES.includes(user.role);
  const client = useQueryClient();
  const [windowKey, setWindowKey] = useState<TimeWindow>('1h');
  const [sourceFilter, setSourceFilter] = useState('all');
  const [kindFilter, setKindFilter] = useState('all');
  const [severityFilter, setSeverityFilter] = useState('all');
  const [search, setSearch] = useState('');
  const [expanded, setExpanded] = useState<string | null>(null);
  const [actionMessage, setActionMessage] = useState('');

  const network = useQuery({
    queryKey: ['network-summary', user.tenant_id, 'tracker'],
    queryFn: () => api<NetworkSummary>('/network/summary?limit=200'),
    enabled: canReview,
    refetchInterval: 3_000,
    retry: false,
  });
  const zeek = useQuery({
    queryKey: ['zeek-events', user.tenant_id, 'tracker'],
    queryFn: () => api<ZeekObservation[]>('/telemetry/zeek?limit=200'),
    enabled: canReview,
    refetchInterval: 3_000,
    retry: false,
  });

  const records = useMemo(() => asTrackerRecords(network.data?.recent_events ?? [], zeek.data ?? []), [network.data?.recent_events, zeek.data]);
  const visibleRecords = useMemo(() => {
    const cutoff = Date.now() - windows[windowKey];
    const query = search.trim().toLowerCase();
    return records.filter(record => {
      if (Date.parse(record.captured_at) < cutoff) return false;
      if (sourceFilter !== 'all' && record.source.toLowerCase() !== sourceFilter) return false;
      if (kindFilter !== 'all' && record.kind.toLowerCase() !== kindFilter) return false;
      if (severityFilter !== 'all' && record.severity !== severityFilter) return false;
      if (query && ![record.summary, record.source_ip, record.destination_ip, record.protocol, record.service, record.kind].some(value => value?.toLowerCase().includes(query))) return false;
      return true;
    });
  }, [records, windowKey, sourceFilter, kindFilter, severityFilter, search]);

  const talkers = useMemo(() => {
    const totals = new Map<string, number>();
    for (const event of zeek.data ?? []) {
      if (event.event_type !== 'conn') continue;
      const originBytes = Number(event.details.originator_bytes ?? 0);
      const responseBytes = Number(event.details.responder_bytes ?? 0);
      if (event.source_ip) totals.set(event.source_ip, (totals.get(event.source_ip) ?? 0) + originBytes);
      if (event.destination_ip) totals.set(event.destination_ip, (totals.get(event.destination_ip) ?? 0) + responseBytes);
    }
    return [...totals.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5);
  }, [zeek.data]);

  const elevated = visibleRecords.filter(record => ['critical', 'high'].includes(record.severity) && !record.suppressed).length;
  const active = network.data?.capture_status === 'active';
  const caseMutation = useMutation({
    mutationFn: (record: TrackerRecord) => api('/cases', { method: 'POST', body: JSON.stringify({ title: record.summary.slice(0, 180), description: `${record.source} ${record.kind} · ${new Date(record.captured_at).toISOString()} · ${record.protocol} · ${endpoint(record.source_ip, record.source_port)} → ${endpoint(record.destination_ip, record.destination_port)} · ${record.service} · ${record.summary}${record.zeek_observation?.id ? ` · Observation ${record.zeek_observation.id}` : ''}${record.zeek_observation?.uid ? ` · Zeek UID ${record.zeek_observation.uid}` : ''}`.slice(0, 1800), severity: record.severity === 'metadata' || record.severity === 'notice' ? 'low' : record.severity, network_event_id: record.network_event?.id ?? null }) }),
    onSuccess: () => { setActionMessage('Case opened for analyst review.'); void client.invalidateQueries({ queryKey: ['cases'] }); },
    onError: error => setActionMessage((error as Error).message),
  });
  const captureMutation = useMutation({
    mutationFn: (record: TrackerRecord) => api('/captures', { method: 'POST', body: JSON.stringify({ network_event_id: record.network_event?.id, reason: `Preserve bounded packet evidence for ${record.summary}`.slice(0, 500), duration_seconds: 15, byte_limit: 1_048_576 }) }),
    onSuccess: () => { setActionMessage('Capture request sent for independent approval.'); void client.invalidateQueries({ queryKey: ['captures'] }); },
    onError: error => setActionMessage((error as Error).message),
  });

  if (!canReview) return <div className="panel tracker-restricted"><ShieldCheck size={22}/><strong>Network visibility requires a review role</strong><span>Ask a workspace administrator for analyst, auditor, or security administrator access.</span></div>;

  return <div className="tracker-page">
    <div className="page-heading">
      <div><div className="eyebrow">PASSIVE SENSOR / LIVE INVESTIGATION</div><h1>Network traffic tracker</h1><p>Flow timeline, IDS alerts, and executive risk context from approved sensors.</p></div>
      <div className="tracker-heading-actions"><span className={`status-pill ${active ? 'approved' : network.data?.capture_status === 'offline' ? 'rejected' : 'neutral'}`}><i/>{active ? 'Sensor live' : network.data?.capture_status === 'offline' ? 'Sensor offline' : 'Sensor not active'}</span><Link to="/cases" className="button secondary">Open cases <ArrowUpRight size={14}/></Link></div>
    </div>

    <div className="tracker-disclaimer"><ShieldCheck size={16}/><span><strong>Passive view.</strong> ARES displays Zeek flow metadata and Suricata detections; it does not continuously save packet payloads. A bounded packet capture remains opt-in and requires separate analyst approval.</span></div>

    <section className="tracker-metrics">
      <div className="tracker-metric"><span className="tracker-icon green"><Radio size={16}/></span><div><small>Sensor state</small><strong>{active ? 'Receiving events' : network.data ? network.data.capture_status.replaceAll('_', ' ') : 'Connecting'}</strong><em>{network.data?.interface ? `Interface ${network.data.interface}` : 'Configured interface unavailable'}</em></div></div>
      <div className="tracker-metric"><span className={`tracker-icon ${network.data?.alerts_last_24h ? 'red' : 'green'}`}><ShieldAlert size={16}/></span><div><small>IDS detections · 24h</small><strong>{network.data?.alerts_last_24h.toLocaleString() ?? '—'}</strong><em>{network.data?.elevated_alerts_last_24h.toLocaleString() ?? '—'} medium or higher</em></div></div>
      <div className="tracker-metric"><span className="tracker-icon cyan"><Network size={16}/></span><div><small>Visible observations</small><strong>{visibleRecords.length.toLocaleString()}</strong><em>Latest sensor records matching filters</em></div></div>
      <div className="tracker-metric"><span className={`tracker-icon ${elevated ? 'red' : 'amber'}`}><Activity size={16}/></span><div><small>High / critical in view</small><strong>{elevated.toLocaleString()}</strong><em>Signals for analyst review; not incident verdicts</em></div></div>
    </section>

    <div className="tracker-layout">
      <section className="panel tracker-explorer">
        <div className="panel-heading tracker-explorer-heading"><div><div className="eyebrow">TRAFFIC EXPLORER</div><h2>Live event timeline</h2></div><span className="tracker-live"><i/> Refreshes every 3 seconds</span></div>
        <div className="tracker-filters">
          <label className="tracker-search"><Search size={15}/><input aria-label="Search traffic observations" value={search} onChange={event => setSearch(event.target.value)} placeholder="Search IP, service, or alert"/></label>
          <label><span>Window</span><select value={windowKey} onChange={event => setWindowKey(event.target.value as TimeWindow)}><option value="15m">15 minutes</option><option value="1h">1 hour</option><option value="24h">24 hours</option><option value="7d">7 days</option></select></label>
          <label><span>Sensor</span><select value={sourceFilter} onChange={event => setSourceFilter(event.target.value)}><option value="all">All sources</option><option value="suricata">Suricata IDS</option><option value="zeek">Zeek metadata</option></select></label>
          <label><span>Record type</span><select value={kindFilter} onChange={event => setKindFilter(event.target.value)}><option value="all">All types</option><option value="detection">Detections</option><option value="conn">Connections</option><option value="dns">DNS</option><option value="ssl">TLS</option><option value="notice">Zeek notices</option></select></label>
          <label><span>Severity</span><select value={severityFilter} onChange={event => setSeverityFilter(event.target.value)}><option value="all">All levels</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option><option value="info">Info</option><option value="notice">Zeek notice</option><option value="metadata">Flow metadata</option></select></label>
          <button className="button secondary tracker-export" onClick={() => exportCsv(visibleRecords)} disabled={!visibleRecords.length}><Download size={14}/> Export CSV</button>
        </div>

        {network.isLoading && zeek.isLoading && <div className="inline-loading"><span className="spinner"/>Connecting to network sensors</div>}
        {(network.isError || zeek.isError) && <div className="tracker-error"><ShieldAlert size={15}/>{network.isError ? 'Network detections could not be loaded.' : 'Zeek observations could not be loaded.'} Check the API connection and your workspace access.</div>}
        <div className="tracker-table-wrap">
          <div className="tracker-table-head"><span>TIME / SENSOR</span><span>OBSERVATION</span><span>ENDPOINTS</span><span>PROTO / SERVICE</span><span>PACKETS / BYTES</span><span>RISK</span></div>
          {visibleRecords.map(record => <div className="tracker-record-wrap" key={record.id}>
            <button className={`tracker-record ${record.source === 'Suricata' ? 'is-alert' : record.kind === 'notice' ? 'is-notice' : ''}`} aria-expanded={expanded === record.id} onClick={() => { setExpanded(expanded === record.id ? null : record.id); setActionMessage(''); }}>
              <span className="tracker-time"><strong>{new Date(record.captured_at).toLocaleTimeString()}</strong><small>{new Date(record.captured_at).toLocaleDateString()} · {record.source}</small></span>
              <span className="tracker-observation"><strong>{record.summary}</strong><small>{record.kind.toUpperCase()}{record.suppressed ? ' · SUPPRESSED' : ''}</small></span>
              <span className="tracker-endpoints"><code>{endpoint(record.source_ip, record.source_port)}</code><ArrowDownRight size={12}/><code>{endpoint(record.destination_ip, record.destination_port)}</code></span>
              <span className="tracker-protocol"><strong>{record.protocol}</strong><small>{record.service}</small></span>
              <span className="tracker-volume"><strong>{record.packets === null ? '—' : `${record.packets.toLocaleString()} pkts`}</strong><small>{record.bytes === null ? 'No counters' : byteLabel(record.bytes)}</small></span>
              <span className={`tracker-risk ${severityTone(record.severity)}`}>{record.severity === 'metadata' ? 'Context' : record.severity}</span>
            </button>
            {expanded === record.id && <div className="tracker-record-details">
              <div className="tracker-detail-grid">
                <div><small>Source</small><strong>{record.source} · {record.kind}</strong></div>
                <div><small>Flow / event ID</small><strong>{record.zeek_observation?.uid ?? record.network_event?.flow_id ?? record.network_event?.signature_id ?? 'Not supplied'}</strong></div>
                <div><small>Captured at</small><strong>{new Date(record.captured_at).toLocaleString()}</strong></div>
                <div><small>Ports</small><strong>{record.source_port ?? '—'} → {record.destination_port ?? '—'}</strong></div>
              </div>
              {Object.keys(record.details).length > 0 && <div className="tracker-fields"><div className="eyebrow">OBSERVED FIELDS</div>{Object.entries(record.details).map(([key, value]) => <div key={key}><span>{key.replaceAll('_', ' ')}</span><code>{String(value)}</code></div>)}</div>}
              <p className="tracker-human-review">{record.source === 'Suricata' ? 'An IDS signature or anomaly is a lead for review. It does not establish attacker identity or compromise.' : 'Zeek records connection metadata, not packet contents. This observation alone does not indicate malicious activity.'}</p>
              <div className="tracker-actions">
                {CASE_ROLES.includes(user.role) && <button className="button secondary small" disabled={caseMutation.isPending} onClick={() => { setActionMessage(''); caseMutation.mutate(record); }}><FilePlus2 size={13}/> Open case</button>}
                {record.network_event && network.data?.capture_enabled && CASE_ROLES.includes(user.role) && <button className="button danger-outline small" disabled={captureMutation.isPending || !record.source_ip || !record.destination_ip} onClick={() => { setActionMessage(''); captureMutation.mutate(record); }}><Wifi size={13}/> Request approved capture</button>}
                {record.network_event && !network.data?.capture_enabled && <span className="tracker-capture-note">Bounded capture is disabled on this deployment.</span>}
                {record.zeek_observation && <span className="tracker-capture-note">To inspect payload, start a separate, approved capture from a linked IDS alert.</span>}
              </div>
              {actionMessage && <small className="tracker-action-message" role="status">{actionMessage}</small>}
            </div>}
          </div>)}
          {!network.isLoading && !zeek.isLoading && !visibleRecords.length && <div className="tracker-empty"><Filter size={18}/><strong>No observations match these filters</strong><span>Try a wider time window or clear the search. A quiet feed does not prove traffic is safe.</span></div>}
        </div>
        <div className="tracker-table-foot">Showing up to 200 recent Suricata alerts and 200 recent Zeek metadata records. Event ingestion and this view can lag behind the wire.</div>
      </section>

      <aside className="tracker-aside">
        <section className="panel tracker-risk-panel"><div className="panel-heading"><div><div className="eyebrow">CISO / OPERATIONS SNAPSHOT</div><h2>Network posture</h2></div><ShieldCheck size={16} className="muted-icon"/></div>
          <div className="tracker-posture-row"><span className={`tracker-posture-dot ${active ? 'green' : 'amber'}`}/><div><strong>{active ? 'Passive IDS heartbeat is current' : network.data?.capture_status === 'offline' ? 'Sensor heartbeat is stale' : 'Passive IDS is not active'}</strong><small>{network.data?.last_heartbeat ? `Last heartbeat ${new Date(network.data.last_heartbeat).toLocaleString()}` : 'No recent sensor heartbeat'}</small></div></div>
          <div className="tracker-posture-row"><span className={`tracker-posture-dot ${network.data?.zeek_enabled ? 'green' : 'amber'}`}/><div><strong>{network.data?.zeek_enabled ? 'Zeek metadata enabled' : 'Zeek metadata not configured'}</strong><small>{zeek.data?.length ? `${zeek.data.length} recent observations available` : 'Flow, DNS, and TLS context may be unavailable'}</small></div></div>
          <div className="tracker-risk-callout"><ShieldAlert size={15}/><span>{elevated ? `${elevated} high or critical signal${elevated === 1 ? '' : 's'} in this view need analyst review.` : 'No high or critical IDS signals in the current view.'} ARES does not automatically label an endpoint as an attacker.</span></div>
        </section>

        <section className="panel tracker-talker-panel"><div className="panel-heading"><div><div className="eyebrow">ZEEK CONNECTION LOGS</div><h2>Top observed endpoints</h2></div><Activity size={15} className="muted-icon"/></div>
          {talkers.map(([ip, bytes], index) => <div className="tracker-talker" key={ip}><span>{String(index + 1).padStart(2, '0')}</span><code>{ip}</code><strong>{byteLabel(bytes)}</strong></div>)}
          {!talkers.length && <div className="quiet-empty">Connection byte counts appear when Zeek connection logs are available.</div>}
          <div className="tracker-table-foot">Calculated from the latest loaded Zeek connection rows; not a complete network-wide byte counter.</div>
        </section>

        <section className="panel tracker-capture-panel"><div className="panel-heading"><div><div className="eyebrow">EVIDENCE CAPTURE</div><h2>Packet review workflow</h2></div><Wifi size={15} className="muted-icon"/></div>
          <p>Continuous view uses metadata. For a suspicious IDS event, request a short, narrow capture; another analyst must approve it before collection.</p>
          <Link to="/cases" className="text-button">Review capture queue <ArrowUpRight size={13}/></Link>
        </section>
      </aside>
    </div>
  </div>;
}
