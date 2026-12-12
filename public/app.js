const app = document.querySelector('#app');
const modal = document.querySelector('#modal');
const toastNode = document.querySelector('#toast');
const eventTypes = ['engagement.created','scope.updated','approval.requested','approval.approved','approval.rejected','asset.recorded','evidence.created','finding.created','task.completed','task.failed'];
const pages = {
  overview: ['Overview', 'A live view of your authorized workspaces and evidence.'],
  engagements: ['Engagements', 'Track authorization, scope, approvals, and assessment records.'],
  assets: ['Attack surface', 'Operator-entered assets within explicitly included scope.'],
  findings: ['Findings', 'Evidence-linked issues with honest verification status.'],
  evidence: ['Evidence center', 'Artifacts are hashed on receipt and checked when accessed.'],
  approvals: ['Approvals', 'Review authorization and operation-class requests.'],
  agents: ['Agent control room', 'Specialist roles are listed with their actual runtime state.'],
  integrations: ['Integrations', 'Connection and installation checks for local services and tools.'],
  users: ['Users & access', 'Workspace users and assigned platform roles.'],
  audit: ['Audit log', 'A tenant-scoped record of important operator actions.'],
  settings: ['Settings', 'Local model configuration and session information.']
};
const navGroups = [
  { label: 'Command', items: [['overview','Overview','OV']], },
  { label: 'Assessment', items: [['engagements','Engagements','EN'],['assets','Attack surface','AS'],['findings','Findings','FI']] },
  { label: 'Trust & evidence', items: [['evidence','Evidence center','EV'],['approvals','Approvals','AP'],['agents','Agent control room','AI']] },
  { label: 'Administration', items: [['integrations','Integrations','IN'],['users','Users & access','US'],['audit','Audit log','AU'],['settings','Settings','SE']] }
];
const state = { user: null, page: 'overview', detailId: null, busy: false, toastTimer: null, eventSource: null, eventOpen: false, refreshTimer: null, models: null };

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, char => ({ '&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;' })[char]);
}
function date(value, withTime = false) {
  if (!value) return '—';
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return '—';
  return new Intl.DateTimeFormat(undefined, withTime ? { dateStyle: 'medium', timeStyle: 'short' } : { dateStyle: 'medium' }).format(parsed);
}
function relative(value) {
  if (!value) return 'No activity yet';
  const elapsed = Math.max(0, Date.now() - Date.parse(value));
  if (elapsed < 60_000) return 'Just now';
  if (elapsed < 3_600_000) return `${Math.floor(elapsed / 60_000)} min ago`;
  if (elapsed < 86_400_000) return `${Math.floor(elapsed / 3_600_000)} hr ago`;
  return date(value);
}
function badge(label, tone = 'neutral') { return `<span class="badge badge-${esc(tone)}">${esc(label)}</span>`; }
function statusBadge(status) {
  const tone = ({ approved:'green', confirmed:'green', valid:'green', connected:'green', completed:'green', pending:'amber', running:'cyan', unverified:'amber', installed_unverified:'cyan', rejected:'red', expired:'red', changed:'red', failed:'red', unavailable:'muted', not_authorized:'muted' })[status] ?? 'neutral';
  return badge(String(status ?? 'unknown').replaceAll('_',' '), tone);
}
function initials(email) { return (email || 'U').split('@')[0].split(/[._-]/).map(v => v[0]).join('').slice(0,2).toUpperCase(); }
function canWrite() { return ['platform_admin','security_admin','operator','analyst'].includes(state.user?.role); }
function canApprove() { return ['platform_admin','security_admin'].includes(state.user?.role); }
function toast(message, kind = 'info') {
  toastNode.textContent = message;
  toastNode.dataset.kind = kind;
  toastNode.classList.add('visible');
  clearTimeout(state.toastTimer);
  state.toastTimer = setTimeout(() => toastNode.classList.remove('visible'), 3400);
}
async function api(path, options = {}) {
  const method = options.method ?? 'GET';
  const headers = { ...(options.body !== undefined ? { 'content-type':'application/json' } : {}), ...(options.headers ?? {}) };
  if (!['GET','HEAD'].includes(method.toUpperCase()) && !['/api/v1/auth/login','/api/v1/auth/bootstrap'].includes(path)) headers['x-ares-intent'] = 'operator-action';
  const response = await fetch(path, { ...options, method, headers, credentials:'same-origin', ...(options.body !== undefined ? { body: JSON.stringify(options.body) } : {}) });
  const contentType = response.headers.get('content-type') ?? '';
  const data = contentType.includes('application/json') ? await response.json() : await response.text();
  if (!response.ok) {
    const problem = data?.error ?? {};
    const exception = new Error(problem.message ?? `Request failed (${response.status}).`);
    exception.status = response.status; exception.code = problem.code; exception.details = problem.details;
    throw exception;
  }
  return data;
}
function link(page, label, className = '') { return `<a class="${className}" href="#/${page}">${esc(label)}</a>`; }
function currentRoute() {
  const match = location.hash.match(/^#\/engagement\/([0-9a-f-]+)$/i);
  if (match) { state.page = 'engagement-detail'; state.detailId = match[1]; return; }
  const page = location.hash.match(/^#\/([a-z-]+)$/)?.[1];
  state.page = pages[page] ? page : 'overview';
  state.detailId = null;
}
function shell(content = '') {
  const displayPage = state.page === 'engagement-detail' ? 'engagements' : state.page;
  const current = pages[displayPage] ?? pages.overview;
  const nav = navGroups.map(group => `<section class="nav-group"><div class="nav-label">${group.label}</div>${group.items.map(([id,label,icon]) => `<a class="nav-link ${displayPage === id ? 'active':''}" href="#/${id}" ${id === 'users' && state.user.role !== 'platform_admin' ? 'title="Platform administrator access required"':''}><span class="nav-icon">${icon}</span><span>${label}</span></a>`).join('')}</section>`).join('');
  app.innerHTML = `<div class="app-shell">
    <aside class="sidebar">
      <a class="brand" href="#/overview" aria-label="ARES X home"><span class="brand-mark">A</span><span class="brand-copy"><strong>ARES <i>X</i></strong><small>SECURITY INTELLIGENCE</small></span></a>
      <div class="workspace-picker"><span class="workspace-symbol">⌘</span><span><small>WORKSPACE</small><strong>Local environment</strong></span><span class="chevron">⌄</span></div>
      <nav class="primary-nav">${nav}</nav>
      <div class="sidebar-bottom"><div class="local-note"><span class="local-dot"></span><div><b>Local deployment</b><small>Data stays on this machine</small></div></div><button class="profile-button" type="button" data-action="logout"><span class="avatar">${initials(state.user.email)}</span><span class="profile-copy"><b>${esc(state.user.email)}</b><small>${esc(state.user.role.replaceAll('_',' '))}</small></span><span class="profile-menu">···</span></button></div>
    </aside>
    <main class="main-shell">
      <header class="topbar"><div class="crumb"><span>ARES X</span><span class="slash">/</span><b>${esc(current[0])}</b></div><div class="top-actions"><label class="search-box"><span>⌕</span><input id="globalSearch" type="search" placeholder="Search this view" autocomplete="off" /><kbd>Ctrl K</kbd></label><span class="top-divider"></span><div class="stream-state" id="streamState"><span class="status-dot amber"></span><span>Connecting</span></div><button class="top-avatar" aria-label="Current user">${initials(state.user.email)}</button></div></header>
      <div class="page-wrap"><div class="page-heading"><div><div class="eyebrow">ARES X <span class="heading-separator">/</span> ${esc(displayPage.replaceAll('-',' ').toUpperCase())}</div><h1>${esc(current[0])}</h1><p>${esc(current[1])}</p></div><div class="heading-actions" id="headingActions"></div></div><section id="pageContent" class="page-content">${content || '<div class="loading-line"><span></span>Loading workspace data…</div>'}</section></div>
      <footer class="statusbar"><span class="footer-brand"><span class="footer-mark">A</span> ARES X <span class="version">v0.1 · local prototype</span></span><span class="status-sep"></span><span id="apiState"><span class="status-dot green"></span> API connected</span><span class="status-sep"></span><span id="eventCount">Events stream initializing</span><span class="status-spacer"></span><span>Evidence first <span class="footer-glyph">◆</span></span></footer>
    </main>
  </div>`;
  document.title = `${current[0]} — ARES X`;
  bindShell();
  syncStreamState();
}
function syncStreamState() {
  const label = document.querySelector('#streamState');
  const count = document.querySelector('#eventCount');
  if (!label) return;
  if (state.eventOpen) {
    label.innerHTML = '<span class="status-dot green"></span><span>Event stream live</span>';
    if (count) count.textContent = 'Live updates enabled';
  } else {
    label.innerHTML = '<span class="status-dot amber"></span><span>Reconnecting</span>';
    if (count) count.textContent = 'Event stream reconnecting';
  }
}
function bindShell() {
  app.querySelectorAll('[data-action="logout"]').forEach(button => button.addEventListener('click', logout));
  const search = app.querySelector('#globalSearch');
  search?.addEventListener('input', () => {
    const needle = search.value.toLowerCase().trim();
    document.querySelectorAll('[data-filter-text]').forEach(row => { row.hidden = Boolean(needle && !row.dataset.filterText.toLowerCase().includes(needle)); });
  });
}
function keyboardSearch(event) {
  if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') { event.preventDefault(); document.querySelector('#globalSearch')?.focus(); }
}
document.addEventListener('keydown', keyboardSearch);
function setContent(markup, actions = '') {
  const slot = document.querySelector('#pageContent');
  const actionSlot = document.querySelector('#headingActions');
  if (slot) slot.innerHTML = markup;
  if (actionSlot) actionSlot.innerHTML = actions;
}
async function loadCurrentContent() {
  if (!state.user) return;
  const renderers = {
    overview: renderOverview, engagements: renderEngagements, 'engagement-detail': renderEngagementDetail,
    assets: renderAssets, findings: renderFindings, evidence: renderEvidence,
    approvals: renderApprovals, agents: renderAgents, integrations: renderIntegrations,
    users: renderUsers, audit: renderAudit, settings: renderSettings
  };
  try { await (renderers[state.page] ?? renderOverview)(); }
  catch (caught) {
    setContent(`<div class="error-panel"><span class="error-mark">!</span><div><b>Couldn’t load this view</b><p>${esc(caught.message)}</p><button class="button button-secondary" data-retry>Try again</button></div></div>`);
    document.querySelector('[data-retry]')?.addEventListener('click', loadCurrentContent);
  }
}
function table(headers, rows, emptyTitle, emptyCopy) {
  if (!rows.length) return `<div class="empty-state"><span class="empty-icon">⌁</span><h3>${esc(emptyTitle)}</h3><p>${esc(emptyCopy)}</p></div>`;
  return `<div class="table-wrap"><table><thead><tr>${headers.map(h => `<th>${esc(h)}</th>`).join('')}</tr></thead><tbody>${rows.join('')}</tbody></table></div>`;
}
function engagementLink(id, name) { return `<a class="text-link" href="#/engagement/${esc(id)}">${esc(name)}</a>`; }
function severityTone(value) { return ({ critical:'red', high:'red', medium:'amber', low:'cyan', info:'muted' })[value] ?? 'neutral'; }

async function renderOverview() {
  setContent('<div class="loading-line"><span></span>Updating metrics…</div>');
  const [summary, engagements, agents, integrations] = await Promise.all([
    api('/api/v1/summary'), api('/api/v1/engagements'), api('/api/v1/agents'), api('/api/v1/integrations')
  ]);
  const pending = summary.open_approvals;
  const severeCounts = Object.fromEntries(summary.severity.map(entry => [entry.severity, entry.count]));
  const bars = ['critical','high','medium','low','info'].map(level => {
    const count = severeCounts[level] ?? 0;
    const total = summary.findings || 1;
    const width = Math.min(100, Math.round((count / total * 100) / 10) * 10);
    return `<div class="severity-row"><span class="severity-dot ${level}"></span><span class="severity-name">${level}</span><div class="bar-track"><div class="bar-fill ${level} width-${width}"></div></div><b>${count}</b></div>`;
  }).join('');
  const latest = summary.recent_events.length ? summary.recent_events.map(item => `<div class="activity-row"><span class="activity-icon">${eventIcon(item.event_type)}</span><div><b>${esc(eventLabel(item.event_type))}</b><small>${item.engagement_id ? engagementLink(item.engagement_id, findEngagementName(engagements.items, item.engagement_id)) : 'Workspace activity'}</small></div><time>${relative(item.created_at)}</time></div>`).join('') : '<div class="quiet-empty">No activity recorded yet. New records will appear here.</div>';
  const integrationReady = integrations.items.filter(item => item.state === 'connected').length;
  const agentConfigured = agents.items.filter(item => item.state === 'online').length;
  setContent(`<section class="welcome-strip"><div class="welcome-copy"><span class="welcome-icon">✳</span><div><span class="eyebrow">CONTROL PLANE · ${date(new Date())}</span><h2>Make every assessment accountable.</h2><p>Keep scope, approvals, evidence, and verification connected from the first step.</p></div></div>${canWrite() ? '<button class="button button-primary" data-open-form="engagement"><span>＋</span> New engagement</button>' : '<span class="quiet-label">Read-only role</span>'}</section>
    <div class="metric-grid">
      ${metric('Active engagements', summary.active_engagements, `${summary.engagements} total workspaces`, '↗', 'green')}
      ${metric('Assets recorded', summary.assets, 'Operator-entered, scope checked', '⌖', 'cyan')}
      ${metric('Findings', summary.findings, `${summary.verified_findings} independently confirmed`, '◇', 'amber')}
      ${metric('Evidence artifacts', summary.evidence, 'SHA-256 integrity checks', '◈', 'violet')}
    </div>
    <div class="dashboard-grid"><section class="panel panel-span-two"><div class="panel-heading"><div><span class="eyebrow">WORKSPACES</span><h2>Recent engagements</h2></div>${link('engagements','View all →','subtle-link')}</div>
      ${engagements.items.length ? `<div class="engagement-list">${engagements.items.slice(0,4).map(item => engagementRow(item)).join('')}</div>` : emptyCallout('Your workspace is ready','Create an engagement to define scope, record authorization, and begin building an evidence trail.','Create engagement','engagement')}
    </section><section class="panel"><div class="panel-heading"><div><span class="eyebrow">SEVERITY</span><h2>Findings overview</h2></div><span class="quiet-label">${summary.findings} total</span></div><div class="severity-list">${bars}</div><div class="panel-footnote">Only persisted, evidence-linked findings are counted.</div></section>
      <section class="panel"><div class="panel-heading"><div><span class="eyebrow">PLATFORM HEALTH</span><h2>Services & tools</h2></div>${link('integrations','Details →','subtle-link')}</div><div class="health-summary"><div class="health-number">${integrationReady}<span> / ${integrations.items.length}</span></div><div><b>Connected services</b><small>Agent runtimes: ${agentConfigured ? `${agentConfigured} online` : 'not configured'}</small></div></div><div class="health-foot"><span class="status-dot ${integrationReady ? 'green':'amber'}"></span>${integrationReady ? 'Local service detected' : 'No tool connection verified'}</div></section>
      <section class="panel panel-span-two"><div class="panel-heading"><div><span class="eyebrow">AUDIT TRAIL</span><h2>Recent activity</h2></div>${link('audit','Open audit log →','subtle-link')}</div><div class="activity-list">${latest}</div></section>
      <section class="panel approval-callout"><div class="approval-orbit">${pending}</div><div><span class="eyebrow">REVIEW QUEUE</span><h2>${pending ? `${pending} request${pending === 1 ? '' : 's'} awaiting review` : 'No pending approvals'}</h2><p>Authorization decisions require a different reviewer from the requester.</p>${link('approvals','Review approvals →','subtle-link')}</div></section>
    </div>`, `<span class="data-freshness"><span class="status-dot green"></span> Live data <span class="vertical-separator"></span> ${date(new Date(), true)}</span>`);
  bindPageActions();
}
function metric(label, value, note, icon, tone) {
  return `<article class="metric-card"><div class="metric-top"><span>${esc(label)}</span><span class="metric-icon ${tone}">${icon}</span></div><div class="metric-value">${Number(value).toLocaleString()}</div><div class="metric-note"><span class="note-mark ${tone}">●</span>${esc(note)}</div></article>`;
}
function engagementRow(item) {
  return `<div class="engagement-row" data-filter-text="${esc(`${item.name} ${item.client_name} ${item.authorization_status}`)}"><div class="engagement-avatar">${esc((item.name[0] ?? 'E').toUpperCase())}</div><div class="engagement-name"><b>${engagementLink(item.id,item.name)}</b><small>${esc(item.client_name || 'No client label')} · ${date(item.created_at)}</small></div><div class="engagement-count"><b>${item.assets_count}</b><small>assets</small></div><div class="engagement-count"><b>${item.findings_count}</b><small>findings</small></div><div>${statusBadge(item.authorization_status)}</div><a class="row-arrow" href="#/engagement/${esc(item.id)}" aria-label="Open engagement">↗</a></div>`;
}
function findEngagementName(items, id) { return items.find(item => item.id === id)?.name ?? 'Engagement'; }
function eventIcon(type) { return ({ 'engagement.created':'＋', 'scope.updated':'⌖', 'approval.requested':'◷', 'approval.approved':'✓', 'approval.rejected':'×', 'asset.recorded':'⌖', 'evidence.created':'◈', 'finding.created':'◇' })[type] ?? '·'; }
function eventLabel(type) { return ({ 'engagement.created':'Engagement created', 'scope.updated':'Scope updated', 'approval.requested':'Approval requested', 'approval.approved':'Approval granted', 'approval.rejected':'Approval rejected', 'asset.recorded':'Asset recorded', 'evidence.created':'Evidence captured', 'finding.created':'Finding recorded' })[type] ?? type; }
function emptyCallout(title, copy, buttonLabel, kind) {
  const action = kind === 'engagements' ? link('engagements',buttonLabel,'button button-secondary') : canWrite() ? `<button class="button button-secondary" data-open-form="${kind}">${esc(buttonLabel)}</button>` : '<span class="quiet-label">Read-only access</span>';
  return `<div class="empty-callout"><span class="empty-icon">⌁</span><div><h3>${esc(title)}</h3><p>${esc(copy)}</p></div>${action}</div>`;
}

async function renderEngagements() {
  const { items } = await api('/api/v1/engagements');
  const rows = items.map(item => engagementRow(item));
  setContent(`<div class="panel panel-table"><div class="panel-heading"><div><span class="eyebrow">${items.length} WORKSPACE${items.length === 1 ? '' : 'S'}</span><h2>Engagement register</h2></div><div class="table-tools"><span class="quiet-label">Authorization stays explicit</span></div></div>${rows.length ? `<div class="engagement-list">${rows.join('')}</div>` : emptyCallout('No engagements yet','Create a workspace, define explicit scope, and submit authorization for a second-person review.','Create engagement','engagement')}</div>`, canWrite() ? `<button class="button button-primary" data-open-form="engagement">＋ New engagement</button>` : '');
  bindPageActions();
}
async function renderEngagementDetail() {
  const item = await api(`/api/v1/engagements/${state.detailId}`);
  const mayApprove = canApprove();
  const mayWrite = canWrite();
  const scope = item.scope.map(entry => `<div class="scope-entry ${entry.effect}"><span class="scope-effect">${entry.effect === 'include' ? '＋' : '−'}</span><div><b>${esc(entry.value)}</b><small>${esc(entry.entry_type)} · ${entry.effect === 'include' ? 'Included in scope' : 'Excluded from scope'}</small></div><span class="scope-rule">${entry.effect.toUpperCase()}</span></div>`).join('');
  const approvals = item.approvals.slice(0,4).map(approval => `<div class="approval-row"><div class="approval-symbol">${approval.status === 'approved' ? '✓' : approval.status === 'rejected' ? '×' : '◷'}</div><div class="approval-copy"><b>${esc(approval.action.replaceAll('_',' '))}</b><small>${esc(approval.rationale)} · ${date(approval.created_at,true)}</small></div>${statusBadge(approval.status)}${approval.status === 'pending' && approval.requested_by === state.user.id ? '<span class="quiet-label">Second reviewer</span>' : approval.status === 'pending' && mayApprove ? `<button class="button button-mini" data-decision="approved" data-engagement="${esc(item.id)}" data-approval="${esc(approval.id)}">Review</button>` : approval.status === 'pending' ? '<span class="quiet-label">Reviewer role required</span>' : ''}</div>`).join('');
  const findings = item.findings.slice(0,4).map(finding => `<div class="finding-row"><span class="severity-dot ${esc(finding.severity)}"></span><div><b>${esc(finding.title)}</b><small>${esc(finding.severity)} · ${date(finding.created_at)}</small></div>${statusBadge(finding.status)}${mayWrite ? `<button class="text-button" data-analyze-finding="${esc(finding.id)}" data-engagement="${esc(item.id)}">Ask local model</button>` : ''}</div>`).join('');
  const evidence = item.evidence.slice(0,4).map(record => `<div class="evidence-row"><span class="evidence-icon">◈</span><div><b>${esc(record.title)}</b><small>${esc(record.source)} · SHA-256 ${esc(record.content_hash.slice(0,16))}…</small></div>${statusBadge(record.integrity_status)}<a class="small-action" href="/api/v1/evidence/${esc(record.id)}/download">↓</a></div>`).join('');
  const assets = item.assets.slice(0,4).map(asset => `<div class="asset-row"><span class="asset-glyph">⌖</span><div><b>${esc(asset.name)}</b><small>${esc(asset.asset_type)} · ${esc(asset.criticality)} criticality</small></div>${badge(asset.source.replaceAll('_',' '),'cyan')}</div>`).join('');
  const actions = `<a class="button button-secondary" href="/api/v1/engagements/${esc(item.id)}/report">Export JSON report</a>${mayWrite ? `<button class="button button-primary" data-open-form="scope" data-engagement="${esc(item.id)}">＋ Add scope</button>` : ''}`;
  setContent(`<a href="#/engagements" class="back-link">← All engagements</a><div class="detail-hero"><div class="detail-symbol">${esc(item.name[0]?.toUpperCase() ?? 'E')}</div><div class="detail-title"><div class="title-and-badge"><h2>${esc(item.name)}</h2>${statusBadge(item.authorization_status)}</div><p>${esc(item.client_name || 'No client name')} ${item.description ? `· ${esc(item.description)}`:''}</p><div class="detail-meta"><span>Created ${date(item.created_at)}</span><span>·</span><span>Reference ${esc(item.authorization_reference || 'not recorded')}</span>${item.authorization_expires_at ? `<span>·</span><span>Expires ${date(item.authorization_expires_at)}</span>`:''}</div></div><div class="detail-stats"><div><b>${item.assets_count}</b><small>ASSETS</small></div><div><b>${item.findings_count}</b><small>FINDINGS</small></div><div><b>${item.evidence_count}</b><small>EVIDENCE</small></div></div></div>
    <div class="notice-banner ${item.authorization_status === 'approved' ? 'notice-green' : 'notice-amber'}"><span class="notice-icon">${item.authorization_status === 'approved' ? '✓' : '!'}</span><div><b>${item.authorization_status === 'approved' ? 'Authorization approved' : 'No assessment execution is authorized'}</b><p>${item.authorization_status === 'approved' ? 'Approval is recorded for this workspace. Tool execution remains unavailable in this prototype.' : 'Register the authorization reference and expiry, then have a different administrator review it. No scanning or traffic is sent by this workspace.'}</p></div>${mayWrite && ['not_authorized','rejected','expired'].includes(item.authorization_status) ? `<button class="button button-secondary" data-open-form="authorization" data-engagement="${esc(item.id)}">Record authorization</button>` : ''}</div>
    <div class="detail-grid"><section class="panel"><div class="panel-heading"><div><span class="eyebrow">AUTHORIZED BOUNDARY</span><h2>Scope & exclusions</h2></div>${mayWrite ? `<button class="text-button" data-open-form="scope" data-engagement="${esc(item.id)}">＋ Add entry</button>` : ''}</div><p class="section-hint">Assets can only be recorded when they match an include entry and no exclusion.</p>${scope ? `<div class="scope-list">${scope}</div>` : '<div class="sub-empty">No scope entries. Define both intended assets and exclusions before requesting an assessment.</div>'}</section>
    <section class="panel"><div class="panel-heading"><div><span class="eyebrow">ACCESS CONTROL</span><h2>Approval history</h2></div>${mayWrite ? `<button class="text-button" data-open-form="approval" data-engagement="${esc(item.id)}">＋ Request review</button>` : ''}</div>${approvals ? `<div class="approval-list">${approvals}</div>` : '<div class="sub-empty">No approvals have been requested for this engagement.</div>'}</section>
    <section class="panel"><div class="panel-heading"><div><span class="eyebrow">INVENTORY</span><h2>Assets</h2></div>${mayWrite ? `<button class="text-button" data-open-form="asset" data-engagement="${esc(item.id)}">＋ Add asset</button>` : ''}</div>${assets ? `<div class="compact-list">${assets}</div>` : '<div class="sub-empty">No assets recorded. Add only assets that match the explicit included scope.</div>'}</section>
    <section class="panel"><div class="panel-heading"><div><span class="eyebrow">EVIDENCE FIRST</span><h2>Evidence & findings</h2><p class="section-hint">Local model analysis is advisory; it does not verify findings.</p></div>${mayWrite ? `<div><button class="text-button" data-open-form="evidence" data-engagement="${esc(item.id)}">＋ Evidence</button><button class="text-button" data-open-form="finding" data-engagement="${esc(item.id)}">＋ Finding</button></div>` : ''}</div><div class="compact-list">${evidence || '<div class="sub-empty">No evidence captured. Supplied artifacts are hashed at receipt.</div>'}${findings || '<div class="sub-empty">No findings recorded. A finding must link to evidence and remains unverified.</div>'}</div></section></div>`, actions);
  bindPageActions();
}
async function renderAssets() {
  const { items } = await api('/api/v1/assets');
  const rows = items.map(item => `<tr data-filter-text="${esc(`${item.name} ${item.asset_type} ${item.engagement_name}`)}"><td class="strong-cell">${esc(item.name)}</td><td>${esc(item.asset_type)}</td><td>${badge(item.criticality,severityTone(item.criticality))}</td><td>${engagementLink(item.engagement_id,item.engagement_name)}</td><td>${badge(item.source.replaceAll('_',' '),'cyan')}</td><td>${date(item.created_at)}</td></tr>`);
  setContent(`<div class="panel panel-table"><div class="panel-heading"><div><span class="eyebrow">${items.length} ASSET${items.length === 1 ? '' : 'S'}</span><h2>Asset inventory</h2></div><span class="quiet-label">No discovery scans have been run</span></div>${table(['Asset','Type','Criticality','Engagement','Source','Added'],rows,'No assets in scope','Add scope to an engagement, then record an asset that matches the inclusion boundary.')}</div>`);
  bindPageActions();
}
async function renderFindings() {
  const { items } = await api('/api/v1/findings');
  const rows = items.map(item => `<tr data-filter-text="${esc(`${item.title} ${item.engagement_name} ${item.severity}`)}"><td><b>${esc(item.title)}</b><small class="table-subline">${esc(item.description)}</small></td><td>${badge(item.severity,severityTone(item.severity))}</td><td>${statusBadge(item.status)}</td><td>${engagementLink(item.engagement_id,item.engagement_name)}</td><td>${item.asset_name ? esc(item.asset_name) : '—'}</td><td><span title="Evidence ${esc(item.evidence_id)}">${esc(item.evidence_id.slice(0,8))}…</span></td><td>${date(item.created_at)}</td></tr>`);
  setContent(`<div class="notice-banner notice-cyan compact-notice"><span class="notice-icon">i</span><div><b>Verification is intentionally conservative</b><p>Every finding requires linked evidence and is labeled unverified until an independent review exists.</p></div></div><div class="panel panel-table"><div class="panel-heading"><div><span class="eyebrow">${items.length} RECORD${items.length === 1 ? '' : 'S'}</span><h2>Findings register</h2></div></div>${table(['Finding','Severity','Status','Engagement','Asset','Evidence','Created'],rows,'No findings recorded','Create a finding from an engagement and attach an evidence artifact first.')}</div>`);
  bindPageActions();
}
async function renderEvidence() {
  const { items } = await api('/api/v1/evidence');
  const rows = items.map(item => `<tr data-filter-text="${esc(`${item.title} ${item.source} ${item.engagement_name}`)}"><td><b>${esc(item.title)}</b><small class="table-subline">SHA-256 <span class="mono">${esc(item.content_hash)}</span></small></td><td>${esc(item.source)}</td><td>${badge(item.collection_method.replaceAll('_',' '),'cyan')}</td><td>${engagementLink(item.engagement_id,item.engagement_name)}</td><td>${statusBadge(item.integrity_status)}</td><td>${date(item.collected_at,true)}</td><td><a class="small-action" href="/api/v1/evidence/${esc(item.id)}/download" aria-label="Download evidence">↓</a></td></tr>`);
  setContent(`<div class="notice-banner notice-cyan compact-notice"><span class="notice-icon">◈</span><div><b>Provenance is visible</b><p>Prototype artifacts are operator supplied. Tool output is never fabricated or labeled as collected by a scanner.</p></div></div><div class="panel panel-table"><div class="panel-heading"><div><span class="eyebrow">${items.length} ARTIFACT${items.length === 1 ? '' : 'S'}</span><h2>Evidence register</h2></div><span class="quiet-label">Integrity checked on access</span></div>${table(['Artifact','Source','Method','Engagement','Integrity','Collected',''],rows,'Evidence has not been added','Open an engagement and capture evidence with its source and collection context.')}</div>`);
  bindPageActions();
}
async function renderApprovals() {
  const { items } = await api('/api/v1/approvals');
  const canApprove = ['platform_admin','security_admin'].includes(state.user.role);
  const cards = items.map(item => `<article class="approval-card" data-filter-text="${esc(`${item.action} ${item.engagement_name} ${item.status} ${item.requester_email}`)}"><div class="approval-card-top"><div><span class="eyebrow">${esc(item.action.replaceAll('_',' ').toUpperCase())}</span><h3>${engagementLink(item.engagement_id,item.engagement_name)}</h3></div>${statusBadge(item.status)}</div><p>${esc(item.rationale)}</p><div class="approval-card-foot"><span>Requested by <b>${esc(item.requester_email)}</b> · ${date(item.created_at,true)}</span>${item.status === 'pending' ? item.requested_by === state.user.id ? '<span class="quiet-label">Awaiting a different reviewer</span>' : canApprove ? `<div class="button-pair"><button class="button button-mini button-positive" data-decision="approved" data-engagement="${esc(item.engagement_id)}" data-approval="${esc(item.id)}">Approve</button><button class="button button-mini button-negative" data-decision="rejected" data-engagement="${esc(item.engagement_id)}" data-approval="${esc(item.id)}">Reject</button></div>` : '<span class="quiet-label">Reviewer role required</span>' : `<span class="decision-note">${esc(item.decision_note || `Decided by ${item.decider_email ?? 'reviewer'}`)}</span>`}</div></article>`).join('');
  setContent(items.length ? `<div class="approval-intro"><span class="approval-orbit small-orbit">${items.filter(i => i.status === 'pending').length}</span><div><h2>Review with context.</h2><p>Authorization decisions require a second person. Approvals record intent; this prototype does not execute security tools.</p></div></div><div class="approval-card-list">${cards}</div>` : emptyCallout('No approval requests','Submit an authorization reference or operation-class request from an engagement.','Open engagements','engagements'));
  bindPageActions();
}
async function renderAgents() {
  const [{ items }, tasks] = await Promise.all([api('/api/v1/agents'), api('/api/v1/agents/tasks')]);
  const taskRows = tasks.items.map(task => `<article class="task-card" data-filter-text="${esc(`${task.finding_title} ${task.agent_id} ${task.status} ${task.model}`)}"><div class="task-card-head"><div><span class="eyebrow">${esc(task.agent_id.replaceAll('-',' ').toUpperCase())} · ${esc(task.model)}</span><h3>${esc(task.finding_title)}</h3></div>${statusBadge(task.status)}</div>${task.output ? `<p>${esc(task.output.summary)}</p><div class="task-meta">Evidence consistency ${badge(task.output.evidence_consistency.replaceAll('_',' '),'cyan')} · AI confidence ${badge(task.output.confidence,'amber')}</div><small>Advisory output · ${date(task.finished_at,true)}</small>` : `<p>${esc(task.error || 'Analysis is running.')}</p><small>${esc(task.prompt_version)} · ${date(task.created_at,true)}</small>`}</article>`).join('');
  setContent(`<div class="notice-banner notice-amber compact-notice"><span class="notice-icon">!</span><div><b>Specialist runtimes are not initialized</b><p>Roles remain unavailable until real worker heartbeats exist. You can request a bounded local model analysis from a finding; its output is advisory and never marks a finding verified.</p></div></div><div class="agent-grid">${items.map((agent,index) => `<article class="agent-card" data-filter-text="${esc(`${agent.name} ${agent.focus}`)}"><div class="agent-card-top"><span class="agent-emblem">${String(index + 1).padStart(2,'0')}</span>${statusBadge(agent.state)}</div><h3>${esc(agent.name)}</h3><p>${esc(agent.focus)}</p><div class="agent-meta"><span>MODEL</span><b>Not configured</b></div><div class="agent-card-foot"><span class="status-dot muted"></span> ${esc(agent.reason)}</div></article>`).join('')}</div><section class="task-history"><div class="panel-heading"><div><span class="eyebrow">PERSISTED MODEL TASKS</span><h2>Analysis history</h2></div><span class="quiet-label">${tasks.items.length} task${tasks.items.length === 1 ? '' : 's'}</span></div>${taskRows || '<div class="sub-empty">No model tasks have been requested. An available local Ollama endpoint is required.</div>'}</section>`);
  bindPageActions();
}
async function renderIntegrations() {
  const { items } = await api('/api/v1/integrations');
  const summaries = { connected:'Connected', installed_unverified:'Installed · unverified', unavailable:'Unavailable' };
  setContent(`<div class="integration-banner"><div><span class="eyebrow">INTEGRATION HEALTH</span><h2>Capabilities are reported as observed.</h2><p>An executable found on PATH is not the same as a tested integration. A connected model endpoint does not imply that agent workflows are active.</p></div><button class="button button-secondary" data-refresh>↻ Refresh checks</button></div><div class="integration-grid">${items.map(item => `<article class="integration-card" data-filter-text="${esc(`${item.name} ${item.detail}`)}"><div class="integration-head"><div class="integration-logo">${esc(item.name.split(/[ /]/)[0].slice(0,2).toUpperCase())}</div>${statusBadge(item.state)}</div><h3>${esc(item.name)}</h3><p>${esc(item.detail)}</p>${item.models?.length ? `<div class="model-list">${item.models.map(model => badge(model,'neutral')).join('')}</div>`:''}<div class="integration-foot"><span>${esc(summaries[item.state] ?? item.state)}</span><span class="integration-info">i</span></div></article>`).join('')}</div><div class="integration-note"><span class="status-dot amber"></span> Tool execution adapters are not enabled. No scan traffic has been generated by ARES X.</div>`);
  document.querySelector('[data-refresh]')?.addEventListener('click', renderIntegrations);
  bindPageActions();
}
async function renderUsers() {
  if (state.user.role !== 'platform_admin') { setContent('<div class="error-panel"><span class="error-mark">!</span><div><b>Administrator access required</b><p>User administration is limited to the platform administrator.</p></div></div>'); return; }
  const { items } = await api('/api/v1/users');
  const rows = items.map(user => `<tr data-filter-text="${esc(`${user.email} ${user.role}`)}"><td><span class="user-row-avatar">${initials(user.email)}</span><b>${esc(user.email)}</b></td><td>${badge(user.role.replaceAll('_',' '),'cyan')}</td><td>${date(user.created_at)}</td></tr>`);
  setContent(`<div class="panel panel-table"><div class="panel-heading"><div><span class="eyebrow">${items.length} ACCOUNTS</span><h2>Workspace users</h2></div><span class="quiet-label">Passwords are stored as scrypt hashes</span></div>${table(['User','Role','Added'],rows,'No users','Create an account for a second reviewer to support the approval workflow.')}</div>`, `<button class="button button-primary" data-open-form="user">＋ Add user</button>`);
  bindPageActions();
}
async function renderAudit() {
  const { items } = await api('/api/v1/audit?limit=100');
  const rows = items.map(item => `<tr data-filter-text="${esc(`${item.action} ${item.actor} ${item.resource_type}`)}"><td><b>${esc(item.action.replaceAll('.',' · '))}</b></td><td>${esc(item.actor ?? 'System')}</td><td>${esc(item.resource_type)}${item.resource_id ? `<small class="table-subline mono">${esc(item.resource_id)}</small>`:''}</td><td><span class="mono detail-text">${esc(JSON.stringify(item.detail))}</span></td><td>${date(item.created_at,true)}</td></tr>`);
  setContent(`<div class="panel panel-table"><div class="panel-heading"><div><span class="eyebrow">${items.length} EVENTS</span><h2>Audit history</h2></div><span class="quiet-label">Tenant scoped · append-only records</span></div>${table(['Action','Actor','Resource','Context','Time'],rows,'No audit events','Important workspace actions will be recorded here.')}</div>`);
  bindPageActions();
}
async function renderSettings() {
  const [model, health] = await Promise.all([api('/api/v1/models'), api('/api/v1/health')]);
  setContent(`<div class="settings-grid"><section class="panel settings-panel"><div class="panel-heading"><div><span class="eyebrow">MODEL PROVIDER</span><h2>Local inference</h2></div>${statusBadge(model.state)}</div><div class="setting-line"><span>Provider</span><b>Ollama</b></div><div class="setting-line"><span>Endpoint</span><b class="mono">${esc(model.endpoint)}</b></div><div class="setting-line"><span>Configured model</span><b class="mono">${esc(model.configured_model)}</b></div><div class="setting-line"><span>Detected models</span><b>${model.models?.length ? model.models.map(esc).join(', ') : 'None reported'}</b></div><div class="setting-footnote">Finding analysis is user-triggered and advisory. There is no multi-agent workflow. Configure the local endpoint and model with environment variables.</div><a class="button button-secondary" href="#/integrations">View integration health</a></section>
    <section class="panel settings-panel"><div class="panel-heading"><div><span class="eyebrow">IDENTITY</span><h2>Current session</h2></div><span class="metric-icon cyan">◉</span></div><div class="setting-line"><span>Signed in as</span><b>${esc(state.user.email)}</b></div><div class="setting-line"><span>Role</span><b>${esc(state.user.role.replaceAll('_',' '))}</b></div><div class="setting-line"><span>Workspace ID</span><b class="mono">${esc(state.user.tenant_id)}</b></div><div class="setting-line"><span>Session handling</span><b>HttpOnly cookie · 12 hour default</b></div><form class="password-change-form" id="passwordChangeForm"><label>Current password<input name="current_password" type="password" required autocomplete="current-password" /></label><label>New password<input name="new_password" type="password" required minlength="14" maxlength="256" autocomplete="new-password" /></label><button class="button button-secondary" type="submit">Change password</button></form></section>
    <section class="panel settings-panel"><div class="panel-heading"><div><span class="eyebrow">STORAGE</span><h2>Local persistence</h2></div><span class="metric-icon violet">◈</span></div><div class="setting-line"><span>Database</span><b>${esc(health.database)} · SQLite</b></div><div class="setting-line"><span>Evidence</span><b>Local files · SHA-256</b></div><div class="setting-footnote">Keep the data folder in your backup plan. Database and artifacts are stored locally and are not encrypted at rest in this prototype.</div></section>
    <section class="panel settings-panel"><div class="panel-heading"><div><span class="eyebrow">CAPABILITY BOUNDARY</span><h2>Execution controls</h2></div><span class="metric-icon amber">⊘</span></div><p class="settings-copy">ARES X currently records scope, authorization references, approvals, operator-entered assets, evidence, and findings. It does not run scans, send proxy requests, collect packets, or launch research samples.</p><div class="setting-line"><span>Authorized execution</span><b>${badge('Disabled','muted')}</b></div></section></div>`);
  bindPageActions();
}

function bindPageActions() {
  document.querySelectorAll('[data-open-form]').forEach(button => button.addEventListener('click', () => openForm(button.dataset.openForm, button.dataset.engagement ?? null)));
  document.querySelectorAll('[data-decision]').forEach(button => button.addEventListener('click', () => decideApproval(button.dataset.engagement, button.dataset.approval, button.dataset.decision)));
  document.querySelectorAll('[data-analyze-finding]').forEach(button => button.addEventListener('click', () => openAnalysis(button.dataset.engagement, button.dataset.analyzeFinding)));
  document.querySelectorAll('[data-retry]').forEach(button => button.addEventListener('click', loadCurrentContent));
  document.querySelector('#passwordChangeForm')?.addEventListener('submit', changePassword);
}
function modalMarkup(kind, engagementId) {
  const itemId = esc(engagementId ?? '');
  if (kind === 'engagement') return ['NEW WORKSPACE','Create engagement',`<form class="form-stack" data-kind="engagement"><label>Engagement name<input name="name" required maxlength="160" placeholder="e.g. Q4 application assessment" autofocus /></label><label>Client or business unit<input name="client_name" maxlength="160" placeholder="Optional label" /></label><label>Description<textarea name="description" maxlength="1200" rows="3" placeholder="Purpose and context"></textarea></label><div class="form-note"><span>!</span> New engagements start as <b>not authorized</b>. You can record scope and a reference, then request a second-person review.</div><div class="form-actions"><button class="button button-secondary" type="button" data-close-modal>Cancel</button><button class="button button-primary" type="submit">Create workspace</button></div></form>`];
  if (kind === 'scope') return ['SCOPE BOUNDARY','Add scope entry',`<form class="form-stack" data-kind="scope" data-engagement="${itemId}"><label>Entry type<select name="entry_type"><option value="domain">Domain</option><option value="ip">IPv4 address</option><option value="cidr">IPv4 CIDR</option><option value="url">Web URL</option><option value="repository">Repository URL</option></select></label><label>Value<input name="value" required maxlength="400" placeholder="example.org or https://example.org" /></label><label>Boundary<select name="effect"><option value="include">Include — explicitly in scope</option><option value="exclude">Exclude — explicitly out of scope</option></select></label><div class="form-note"><span>i</span> Defining scope does not authorize a scan. A separate authorization record and review are required.</div><div class="form-actions"><button class="button button-secondary" type="button" data-close-modal>Cancel</button><button class="button button-primary" type="submit">Save scope</button></div></form>`];
  if (kind === 'asset') return ['ASSET INVENTORY','Record asset',`<form class="form-stack" data-kind="asset" data-engagement="${itemId}"><label>Asset name<input name="name" required maxlength="253" placeholder="api.example.org" /></label><label>Type<select name="asset_type"><option value="domain">Domain</option><option value="host">Host</option><option value="ip">IP address</option><option value="repository">Repository</option><option value="application">Application</option><option value="other">Other</option></select></label><label>Business criticality<select name="criticality"><option value="low">Low</option><option value="medium" selected>Medium</option><option value="high">High</option><option value="critical">Critical</option></select></label><div class="form-note"><span>⌖</span> The API checks that the asset matches an included entry and no exclusion. This is operator-entered inventory, not scan output.</div><div class="form-actions"><button class="button button-secondary" type="button" data-close-modal>Cancel</button><button class="button button-primary" type="submit">Record asset</button></div></form>`];
  if (kind === 'authorization') return ['AUTHORIZATION RECORD','Submit for review',`<form class="form-stack" data-kind="authorization" data-engagement="${itemId}"><label>Authorization reference<input name="authorization_reference" required maxlength="300" placeholder="Ticket, contract, or approval reference" /></label><label>Valid until<input name="authorization_expires_at" type="datetime-local" required /></label><div class="form-note"><span>!</span> This records a reference you supply. A second workspace administrator must review it. It does not verify the underlying document.</div><div class="form-actions"><button class="button button-secondary" type="button" data-close-modal>Cancel</button><button class="button button-primary" type="submit">Request authorization review</button></div></form>`];
  if (kind === 'evidence') return ['EVIDENCE CAPTURE','Add operator-supplied artifact',`<form class="form-stack" data-kind="evidence" data-engagement="${itemId}"><label>Title<input name="title" required maxlength="180" placeholder="What does this artifact show?" /></label><label>Source<input name="source" required maxlength="120" placeholder="Operator note, imported log, tool output…" /></label><label>Associated asset<select name="asset_id"><option value="">No specific asset</option></select></label><label>Artifact content<textarea name="content" required maxlength="1500000" rows="8" placeholder="Paste text evidence or notes. This content will be stored locally and hashed on receipt."></textarea></label><div class="form-note"><span>◈</span> Content is treated as untrusted. It will not be executed. The source label is operator supplied.</div><div class="form-actions"><button class="button button-secondary" type="button" data-close-modal>Cancel</button><button class="button button-primary" type="submit">Hash and save evidence</button></div></form>`];
  if (kind === 'finding') return ['FINDING RECORD','Link a finding to evidence',`<form class="form-stack" data-kind="finding" data-engagement="${itemId}"><label>Finding title<input name="title" required maxlength="180" placeholder="Concise issue summary" /></label><label>Severity<select name="severity"><option value="info">Informational</option><option value="low">Low</option><option value="medium">Medium</option><option value="high">High</option><option value="critical">Critical</option></select></label><label>Evidence<select name="evidence_id" required><option value="">Choose evidence…</option></select></label><label>Related asset<select name="asset_id"><option value="">No specific asset</option></select></label><label>Description<textarea name="description" required maxlength="1800" rows="4" placeholder="Describe the observed evidence and its limits."></textarea></label><label>Remediation<textarea name="remediation" maxlength="1200" rows="3" placeholder="Optional recommended action"></textarea></label><div class="form-note"><span>!</span> Findings are always created as unverified. The record needs evidence from this engagement.</div><div class="form-actions"><button class="button button-secondary" type="button" data-close-modal>Cancel</button><button class="button button-primary" type="submit">Save unverified finding</button></div></form>`];
  if (kind === 'approval') return ['OPERATION REVIEW','Request approval',`<form class="form-stack" data-kind="approval" data-engagement="${itemId}"><label>Operation class<select name="action"><option value="passive_review">Passive review</option><option value="safe_discovery">Safe discovery</option><option value="intrusive_testing">Intrusive testing</option><option value="research_job">Isolated research job</option></select></label><label>Reason and intended outcome<textarea name="rationale" required maxlength="800" rows="4" placeholder="Describe what is requested and what it is intended to establish."></textarea></label><div class="form-note"><span>i</span> Approval records intent only. This prototype cannot execute the requested operation.</div><div class="form-actions"><button class="button button-secondary" type="button" data-close-modal>Cancel</button><button class="button button-primary" type="submit">Request review</button></div></form>`];
  if (kind === 'user') return ['WORKSPACE ACCESS','Add user',`<form class="form-stack" data-kind="user"><label>Email<input name="email" type="email" required maxlength="254" placeholder="analyst@example.com" /></label><label>Initial password<input name="password" type="password" required minlength="14" maxlength="256" autocomplete="new-password" placeholder="At least 14 characters" /></label><label>Role<select name="role"><option value="security_admin">Security administrator</option><option value="operator">Red team operator</option><option value="analyst">Blue team analyst</option><option value="auditor">Auditor</option><option value="viewer">Read-only viewer</option><option value="platform_admin">Platform administrator</option></select></label><div class="form-note"><span>i</span> The user can change this password after signing in from Settings.</div><div class="form-actions"><button class="button button-secondary" type="button" data-close-modal>Cancel</button><button class="button button-primary" type="submit">Create account</button></div></form>`];
  return null;
}
async function openForm(kind, engagementId = null) {
  if (kind === 'engagements') { location.hash = '#/engagements'; return; }
  const spec = modalMarkup(kind, engagementId);
  if (!spec) { toast('That action is not available.','error'); return; }
  document.querySelector('#modalKicker').textContent = spec[0];
  document.querySelector('#modalTitle').textContent = spec[1];
  document.querySelector('#modalBody').innerHTML = spec[2];
  document.querySelector('#modalBody form')?.addEventListener('submit', submitForm);
  modal.showModal();
  const form = document.querySelector('#modalBody form');
  if (kind === 'authorization') {
    const dateInput = form.elements.authorization_expires_at;
    const expiry = new Date(Date.now() + 30 * 86_400_000);
    dateInput.value = new Date(expiry.getTime() - expiry.getTimezoneOffset() * 60_000).toISOString().slice(0,16);
    dateInput.min = new Date(Date.now() - new Date().getTimezoneOffset() * 60_000).toISOString().slice(0,16);
  }
  if (['asset','evidence','finding'].includes(kind)) await fillEngagementChoices(form, engagementId, kind);
  form.querySelector('input,select,textarea')?.focus();
}
async function fillEngagementChoices(form, engagementId, kind) {
  try {
    const detail = await api(`/api/v1/engagements/${engagementId}`);
    const assetSelect = form.elements.asset_id;
    if (assetSelect) assetSelect.innerHTML = `<option value="">No specific asset</option>${detail.assets.map(asset => `<option value="${esc(asset.id)}">${esc(asset.name)}</option>`).join('')}`;
    const evidenceSelect = form.elements.evidence_id;
    if (evidenceSelect) evidenceSelect.innerHTML = `<option value="">Choose evidence…</option>${detail.evidence.map(record => `<option value="${esc(record.id)}">${esc(record.title)} · ${esc(record.content_hash.slice(0,12))}…</option>`).join('')}`;
    if (kind === 'finding' && !detail.evidence.length) toast('Add an evidence artifact before creating a finding.','error');
  } catch (caught) { closeModal(); toast(caught.message,'error'); }
}
function closeModal() { if (modal.open) modal.close(); }
async function submitForm(event) {
  event.preventDefault();
  const form = event.currentTarget;
  if (state.busy) return;
  const values = Object.fromEntries(new FormData(form).entries());
  state.busy = true;
  const submit = form.querySelector('[type="submit"]');
  if (submit) { submit.disabled = true; submit.dataset.original = submit.textContent; submit.textContent = 'Saving…'; }
  try {
    const kind = form.dataset.kind;
    const engagementId = form.dataset.engagement;
    let result;
    if (kind === 'engagement') result = await api('/api/v1/engagements',{method:'POST',body:values});
    if (kind === 'scope') result = await api(`/api/v1/engagements/${engagementId}/scope`,{method:'POST',body:values});
    if (kind === 'asset') result = await api(`/api/v1/engagements/${engagementId}/assets`,{method:'POST',body:values});
    if (kind === 'authorization') { values.authorization_expires_at = new Date(values.authorization_expires_at).toISOString(); result = await api(`/api/v1/engagements/${engagementId}/authorization`,{method:'POST',body:values}); }
    if (kind === 'evidence') result = await api(`/api/v1/engagements/${engagementId}/evidence`,{method:'POST',body:values});
    if (kind === 'finding') result = await api(`/api/v1/engagements/${engagementId}/findings`,{method:'POST',body:values});
    if (kind === 'approval') result = await api(`/api/v1/engagements/${engagementId}/approvals`,{method:'POST',body:values});
    if (kind === 'user') result = await api('/api/v1/users',{method:'POST',body:values});
    closeModal();
    if (kind === 'engagement') location.hash = `#/engagement/${result.id}`;
    else if (kind === 'user') { toast('User account created.','success'); await loadCurrentContent(); }
    else { toast(kind === 'finding' ? 'Finding saved as unverified.' : 'Record saved.','success'); await loadCurrentContent(); }
  } catch (caught) { toast(caught.message,'error'); if (submit) { submit.disabled = false; submit.textContent = submit.dataset.original || 'Save'; } }
  finally { state.busy = false; }
}
async function decideApproval(engagementId, approvalId, decision) {
  const humanDecision = decision === 'approved' ? 'approve' : 'reject';
  if (!confirm(`${humanDecision === 'approve' ? 'Approve' : 'Reject'} this request? This records a review decision; it does not run a security operation.`)) return;
  try {
    await api(`/api/v1/engagements/${engagementId}/approvals/${approvalId}`,{method:'POST',body:{ decision:humanDecision, decision_note:'' }});
    toast(`Request ${decision}.`,'success');
    await loadCurrentContent();
  } catch (caught) { toast(caught.message,'error'); }
}
function openAnalysis(engagementId, findingId) {
  document.querySelector('#modalKicker').textContent = 'LOCAL MODEL · ADVISORY ONLY';
  document.querySelector('#modalTitle').textContent = 'Analyze finding evidence';
  document.querySelector('#modalBody').innerHTML = `<div class="model-confirm"><span class="model-confirm-icon">✳</span><p>The finding and its linked evidence will be sent to the configured local Ollama endpoint. The result is an advisory review, will be recorded with model metadata, and cannot change the finding’s verification status.</p><div class="form-note"><span>!</span> The analysis will fail clearly if Ollama is unavailable or its response does not match the required schema. Evidence integrity is checked before sending.</div><div class="form-actions"><button class="button button-secondary" type="button" data-close-modal>Cancel</button><button class="button button-primary" id="runLocalAnalysis" data-engagement="${esc(engagementId)}" data-finding="${esc(findingId)}">Send to local model</button></div></div>`;
  document.querySelector('#runLocalAnalysis').addEventListener('click', runLocalAnalysis);
  modal.showModal();
}
async function runLocalAnalysis(event) {
  const button = event.currentTarget;
  button.disabled = true; button.textContent = 'Analyzing…';
  const engagementId = button.dataset.engagement; const findingId = button.dataset.finding;
  try {
    const task = await api('/api/v1/agents/analyze',{method:'POST',body:{engagement_id:engagementId,finding_id:findingId}});
    const output = task.output;
    const list = values => values.length ? `<ul>${values.map(value => `<li>${esc(value)}</li>`).join('')}</ul>` : '<p class="analysis-none">None reported.</p>';
    document.querySelector('#modalKicker').textContent = `ADVISORY ANALYSIS · ${esc(task.model)}`;
    document.querySelector('#modalTitle').textContent = 'Model review complete';
    document.querySelector('#modalBody').innerHTML = `<div class="analysis-result"><div class="analysis-labels">${badge(output.evidence_consistency.replaceAll('_',' '),'cyan')}${badge(`AI confidence: ${output.confidence}`,'amber')}${badge('Finding remains unverified','muted')}</div><p class="analysis-summary">${esc(output.summary)}</p><h3>Claims to verify independently</h3>${list(output.claims_to_verify)}<h3>Limitations</h3>${list(output.limitations)}<h3>Remediation considerations</h3>${list(output.remediation_considerations)}<div class="analysis-foot">Task ${esc(task.id)} · Prompt ${esc(task.prompt_version)} · ${date(task.finished_at,true)}</div><div class="form-actions"><button class="button button-secondary" type="button" data-close-modal>Close</button></div></div>`;
    toast('Model analysis stored as advisory output.','success');
    await loadCurrentContent();
  } catch (caught) {
    const taskId = caught.details?.task_id ? ` Task ${caught.details.task_id} was recorded as failed.` : '';
    document.querySelector('#modalTitle').textContent = 'Model analysis unavailable';
    document.querySelector('#modalBody').innerHTML = `<div class="analysis-failure"><span class="error-mark">!</span><div><b>${esc(caught.message)}</b><p>${esc(taskId || 'No analysis was completed.')}</p><button class="button button-secondary" type="button" data-close-modal>Close</button></div></div>`;
    toast(caught.message,'error');
  }
}
async function changePassword(event) {
  event.preventDefault();
  const form = event.currentTarget;
  const button = form.querySelector('button'); button.disabled = true;
  try {
    await api('/api/v1/auth/password',{method:'POST',body:Object.fromEntries(new FormData(form).entries())});
    form.reset(); toast('Password changed. Other sessions have been signed out.','success');
  } catch (caught) { toast(caught.message,'error'); }
  finally { button.disabled = false; }
}
async function logout() {
  try { await api('/api/v1/auth/logout',{method:'POST',body:{}}); } catch {}
  state.eventSource?.close(); state.eventSource = null; state.eventOpen = false; state.user = null; renderAuth(false);
}

function renderAuth(bootstrap) {
  app.innerHTML = `<main class="auth-screen"><div class="auth-backdrop"></div><div class="auth-side"><a class="brand auth-brand" href="/" aria-label="ARES X"><span class="brand-mark">A</span><span class="brand-copy"><strong>ARES <i>X</i></strong><small>SECURITY INTELLIGENCE</small></span></a><div class="auth-manifesto"><span class="eyebrow">EVIDENCE-DRIVEN SECURITY OPERATIONS</span><h1>Most scanners detect.<br /><span>ARES proves.</span></h1><p>One workspace for authorized assessment, evidence integrity, and accountable security decisions.</p><div class="auth-principles"><span><i>01</i> Explicit scope</span><span><i>02</i> Human approval</span><span><i>03</i> Verifiable evidence</span></div></div><div class="auth-side-foot">LOCAL-FIRST SECURITY INTELLIGENCE <span>·</span> ${new Date().getFullYear()}</div></div><section class="auth-form-side"><div class="auth-card"><div class="auth-kicker"><span class="status-dot green"></span>${bootstrap ? 'INITIAL WORKSPACE SETUP' : 'SECURE LOCAL ACCESS'}</div><h2>${bootstrap ? 'Set up your workspace' : 'Welcome back'}</h2><p class="auth-subtitle">${bootstrap ? 'Create the first administrator account. This setup screen closes after the account is created.' : 'Sign in to continue to your ARES X workspace.'}</p><form id="authForm" class="form-stack"><label>Email address<input name="email" type="email" required maxlength="254" autocomplete="username" placeholder="you@company.com" autofocus /></label>${bootstrap ? '<label>Workspace name<input name="organization" maxlength="120" placeholder="ARES Local Workspace" /></label>':''}<label>Password<input name="password" type="password" required minlength="${bootstrap ? 14 : 1}" maxlength="256" autocomplete="${bootstrap ? 'new-password' : 'current-password'}" placeholder="${bootstrap ? 'At least 14 characters' : 'Enter your password'}" /></label>${bootstrap ? '<div class="form-note"><span>◈</span> The password is stored as a scrypt hash. It cannot be recovered from the database.</div>':''}<div id="authError" class="form-error" hidden></div><button class="button button-primary auth-submit" type="submit">${bootstrap ? 'Create administrator' : 'Sign in'} <span>→</span></button></form><div class="auth-assurance"><span class="assurance-lock">▣</span><span>Local session · HttpOnly cookie · Role checked by API</span></div></div><div class="auth-form-foot">ARES X <span>v0.1 local prototype</span></div></section></main>`;
  document.querySelector('#authForm').addEventListener('submit', async event => {
    event.preventDefault();
    const form = event.currentTarget; const button = form.querySelector('button[type="submit"]');
    button.disabled = true; button.textContent = bootstrap ? 'Creating…' : 'Signing in…';
    const values = Object.fromEntries(new FormData(form).entries());
    try {
      await api(bootstrap ? '/api/v1/auth/bootstrap' : '/api/v1/auth/login',{method:'POST',body:values});
      await initialize();
    } catch (caught) {
      const errorSlot = document.querySelector('#authError'); errorSlot.textContent = caught.message; errorSlot.hidden = false;
      button.disabled = false; button.innerHTML = `${bootstrap ? 'Create administrator' : 'Sign in'} <span>→</span>`;
    }
  });
}
function connectEvents() {
  if (state.eventSource) state.eventSource.close();
  const stream = new EventSource('/api/v1/events/stream');
  state.eventSource = stream;
  stream.onopen = () => {
    state.eventOpen = true;
    syncStreamState();
  };
  stream.onerror = () => {
    state.eventOpen = false;
    syncStreamState();
  };
  for (const type of eventTypes) stream.addEventListener(type, event => {
    const data = JSON.parse(event.data);
    const countNode = document.querySelector('#eventCount');
    if (countNode) countNode.textContent = `Last event: ${eventLabel(data.type)} · ${relative(data.created_at)}`;
    clearTimeout(state.refreshTimer);
    state.refreshTimer = setTimeout(loadCurrentContent, 500);
  });
}
async function initialize() {
  try {
    const { user } = await api('/api/v1/auth/me');
    state.user = user;
    currentRoute(); shell(); connectEvents(); await loadCurrentContent();
  } catch {
    const status = await api('/api/v1/auth/bootstrap-status');
    renderAuth(status.bootstrap_required);
  }
}
window.addEventListener('hashchange', async () => { currentRoute(); if (state.user) { shell(); await loadCurrentContent(); } });
document.body.addEventListener('click', event => {
  const close = event.target.closest('[data-close-modal]');
  if (close) closeModal();
});
initialize().catch(() => { app.innerHTML = '<main class="startup-error"><div class="brand-mark">A</div><h1>ARES X could not start</h1><p>Check that the local API is available, then refresh this page.</p></main>'; });
