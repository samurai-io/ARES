import { useState, type FormEvent } from 'react';
import { Activity, Check, Plus, ShieldAlert, Target } from 'lucide-react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, type DetectionTestRun, type User } from './api';

const writableRoles = ['platform_admin', 'security_admin', 'operator', 'analyst'];
const localDateTime = () => { const now = new Date(); now.setMinutes(now.getMinutes() - now.getTimezoneOffset()); return now.toISOString().slice(0, 16); };

function ResultPill({ value }: { value: string }) {
  const tone = value === 'passed' ? 'approved' : value === 'failed' || value === 'error' ? 'rejected' : 'neutral';
  return <span className={`status-pill ${tone}`}><i/>{value.replaceAll('_', ' ')}</span>;
}

export function DetectionCoveragePage({ user }: { user: User }) {
  const client = useQueryClient();
  const query = useQuery({ queryKey: ['detection-test-runs'], queryFn: () => api<DetectionTestRun[]>('/detection-tests/runs') });
  const [message, setMessage] = useState('');
  const create = useMutation({
    mutationFn: (body: unknown) => api<DetectionTestRun>('/detection-tests/runs', { method: 'POST', body: JSON.stringify(body) }),
    onSuccess: () => { setMessage('Lab result recorded for this workspace.'); void client.invalidateQueries({ queryKey: ['detection-test-runs'] }); },
    onError: error => setMessage((error as Error).message),
  });
  const runs = query.data ?? [];
  const ruleCount = new Set(runs.map(run => run.rule_id)).size;
  const completed = runs.filter(run => run.result === 'passed' || run.result === 'failed');
  const passRate = completed.length ? Math.round(completed.filter(run => run.result === 'passed').length / completed.length * 100) : 0;
  const falsePositives = runs.reduce((total, run) => total + run.false_positives, 0);
  const canWrite = writableRoles.includes(user.role);

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const submittedAt = String(data.get('tested_at'));
    create.mutate({
      rule_id: data.get('rule_id'), rule_version: data.get('rule_version'), rule_title: data.get('rule_title'),
      technique_ids: String(data.get('technique_ids')).split(',').map(value => value.trim()).filter(Boolean),
      test_case_id: data.get('test_case_id'), source: data.get('source'), result: data.get('result'),
      events_evaluated: Number(data.get('events_evaluated')), detections_generated: Number(data.get('detections_generated')),
      false_positives: Number(data.get('false_positives')), notes: data.get('notes'), evidence_reference: data.get('evidence_reference'),
      tested_at: new Date(submittedAt).toISOString(),
    });
  }

  return <>
    <div className="page-heading"><div><div className="eyebrow">DETECTION ENGINEERING / ATT&CK COVERAGE</div><h1>Detection coverage</h1><p>Track versioned Sigma tests, isolated lab results, and false-positive observations.</p></div></div>
    <div className="metric-grid case-metrics">
      <div className="metric-card"><div className="metric-label">Rules tested</div><div className="metric-value">{ruleCount}</div><div className="metric-hint">Unique Sigma rule IDs</div></div>
      <div className="metric-card"><div className="metric-label">Recorded runs</div><div className="metric-value">{runs.length}</div><div className="metric-hint">Tenant-scoped history</div></div>
      <div className="metric-card"><div className="metric-label">Passing rate</div><div className="metric-value">{completed.length ? `${passRate}%` : '—'}</div><div className="metric-hint">Among passed or failed runs</div></div>
      <div className="metric-card"><div className="metric-label">False positives</div><div className="metric-value">{falsePositives.toLocaleString()}</div><div className="metric-hint">Reported across test runs</div></div>
    </div>
    {query.isError && <div className="panel error-panel"><ShieldAlert size={17}/><div><strong>Detection runs are unavailable</strong><p>{(query.error as Error).message}</p></div></div>}
    <section className="panel operations-section">
      <div className="panel-heading"><div><div className="eyebrow">VERSIONED TEST HISTORY</div><h2>Rule validation runs</h2></div><span className="mini-count">{runs.length}</span></div>
      <div className="inline-notice detection-disclaimer"><ShieldAlert size={14}/> These results are reported by the analyst who ran the lab test. ARES records the evidence and ATT&CK mapping; it does not execute Atomic Red Team or independently verify a detection.</div>
      {runs.length ? <div className="detection-run-list">{runs.map(run => <article className="detection-run" key={run.id}>
        <div className="detection-run-icon"><Activity size={15}/></div>
        <div className="detection-run-main"><div className="detection-run-title"><strong>{run.rule_title}</strong><ResultPill value={run.result}/></div>
          <code>{run.rule_id}</code><span className="detection-version">Rule version {run.rule_version}</span><div className="detection-techniques">{run.technique_ids.length ? run.technique_ids.map(id => <span key={id}><Target size={11}/>{id}</span>) : <small>No ATT&CK techniques mapped</small>}</div>
          <div className="detection-run-meta"><span>{run.test_case_id}</span><span>{run.source.replaceAll('_', ' ')}</span><span>{run.events_evaluated} events</span><span>{run.detections_generated} detections</span><span>{run.false_positives} false positives</span><span>{new Date(run.tested_at).toLocaleString()}</span></div>
          {run.notes && <p className="detection-run-notes">{run.notes}</p>}{run.evidence_reference && <a className="text-button" href={run.evidence_reference} target="_blank" rel="noreferrer">Open lab evidence</a>}
        </div>
      </article>)}</div> : !query.isLoading && <div className="quiet-empty">No lab runs have been recorded yet.</div>}
    </section>
    {canWrite && <section className="panel operations-section detection-record-panel">
      <div className="panel-heading"><div><div className="eyebrow">ANALYST ENTRY</div><h2>Record an isolated lab result</h2></div><Check size={17} className="muted-icon"/></div>
      <form className="detection-run-form" onSubmit={submit}>
        <label>Sigma rule ID<input name="rule_id" required maxLength={64} placeholder="UUID from the versioned rule"/></label>
        <label>Rule version or commit<input name="rule_version" required maxLength={64} placeholder="Git commit or release tag"/></label>
        <label>Rule title<input name="rule_title" required minLength={3} maxLength={180} placeholder="PowerShell encoded command"/></label>
        <label>ATT&CK technique IDs<input name="technique_ids" placeholder="T1059.001, T1059"/></label>
        <label>Test case or Atomic ID<input name="test_case_id" required maxLength={160} placeholder="Lab run reference"/></label>
        <label>Test source<select name="source"><option value="atomic_red_team">Atomic Red Team</option><option value="sigma_replay">Sigma replay</option><option value="manual">Manual validation</option></select></label>
        <label>Result<select name="result"><option value="passed">Passed</option><option value="failed">Failed</option><option value="skipped">Skipped</option><option value="error">Error</option></select></label>
        <label>Events evaluated<input name="events_evaluated" type="number" min="0" defaultValue="0"/></label>
        <label>Detections generated<input name="detections_generated" type="number" min="0" defaultValue="0"/></label>
        <label>False positives<input name="false_positives" type="number" min="0" defaultValue="0"/></label>
        <label>Tested at<input name="tested_at" type="datetime-local" required defaultValue={localDateTime()}/></label>
        <label className="detection-span-2">Evidence reference<input name="evidence_reference" type="url" maxLength={500} placeholder="Approved lab report or evidence link"/></label>
        <label className="detection-span-2">Analyst notes<textarea name="notes" maxLength={1200} rows={2} placeholder="Dataset, sensor version, tuning notes, and scope"/></label>
        <div className="detection-span-2 detection-submit">{message && <span className={create.isError ? 'form-error' : 'form-hint'}>{message}</span>}<button className="button primary" disabled={create.isPending}><Plus size={14}/> Record run</button></div>
      </form>
    </section>}
  </>;
}
