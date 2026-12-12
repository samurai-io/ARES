import { lazy, Suspense, useEffect, useState, type FormEvent, type ReactNode } from 'react';
import { Link, NavLink, Route, Routes, useLocation, useNavigate, useParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Activity, ArrowLeft, ArrowUpRight, Bot, BookOpen, Check, ChevronRight, CircleHelp, Clock3, Download, FileCheck2, Fingerprint, Globe2, LayoutDashboard, Link2, ListChecks, LogOut, Plus, Plug, Radio, ScrollText, Server, Settings, Shield, ShieldAlert, ShieldCheck, Target, Users, X } from 'lucide-react';
import { api, schemas, type AgentRuntime, type AgentTask, type Approval, type Asset, type Engagement, type Evidence, type Finding, type HostHealth, type ManagedUser, type ScopeEntry, type Summary, type User } from './api';
import { HelpMenu } from './HelpMenu';

const PracticeLab = lazy(() => import('./PracticeLab').then(module => ({ default: module.PracticeLab })));
const NetworkWatch = lazy(() => import('./NetworkWatch').then(module => ({ default: module.NetworkWatch })));
const CasesPage = lazy(() => import('./CasesPage').then(module => ({ default: module.CasesPage })));
const DetectionCoveragePage = lazy(() => import('./DetectionCoveragePage').then(module => ({ default: module.DetectionCoveragePage })));
const PacketTrackerPage = lazy(() => import('./PacketTrackerPage').then(module => ({ default: module.PacketTrackerPage })));

function AuthGate({ children }: { children: ReactNode }) {
  const client = useQueryClient();
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);
  const query = useQuery({ queryKey: ['auth'], queryFn: () => api<User>('/auth/me'), retry: false });
  const boot = useQuery({ queryKey: ['bootstrap'], queryFn: () => api<{ required: boolean }>('/auth/bootstrap-status'), retry: false });
  useEffect(() => {
    if (query.isSuccess) { setUser(query.data); setLoading(false); }
    else if (query.isError && boot.isFetched) setLoading(false);
  }, [query.isSuccess, query.isError, query.data, boot.isFetched]);
  if (loading || boot.isLoading) return <div className="screen-center"><span className="spinner"/><span>Connecting to ARES services</span></div>;
  if (!user) return <AuthPage bootstrap={Boolean(boot.data?.required)} onSignedIn={(next) => { setUser(next); client.setQueryData(['auth'], next); void query.refetch(); }} />;
  if (user.approved_at == null) return <PendingApproval email={user.email} onSignOut={async () => {
    try { await api<void>('/auth/logout', { method: 'POST' }); } catch { /* clear local state even if the API is offline */ }
    await client.clear();
    window.location.reload();
  }} />;
  return <>{children}</>;
}

function PendingApproval({ email, onSignOut }: { email: string; onSignOut: () => void }) {
  return <main className="approval-pending-screen">
    <section className="approval-pending-card">
      <div className="brand-emblem"><Shield size={23}/></div>
      <div className="eyebrow">ACCOUNT REVIEW</div>
      <h1>Your account is waiting for approval</h1>
      <p>We verified <strong>{email}</strong>. An ARES administrator must approve access before you can view company assessments, evidence, or security records.</p>
      <div className="approval-pending-next"><ShieldCheck size={18}/><span>There is nothing else you need to do. Ask your company administrator if you need help.</span></div>
      <button type="button" className="button secondary full" onClick={() => void onSignOut()}>Sign out</button>
    </section>
  </main>;
}

function AuthPage({ bootstrap, onSignedIn }: { bootstrap: boolean; onSignedIn: (user: User) => void }) {
  const [message, setMessage] = useState('');
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [challenge, setChallenge] = useState<{ id: string; purpose: 'login' | 'signup' } | null>(null);
  const [code, setCode] = useState('');
  const authOptions = useQuery({ queryKey: ['auth-options'], queryFn: () => api<{ entra_enabled: boolean; local_login_enabled: boolean; email_otp_enabled: boolean; signup_enabled: boolean }>('/auth/options'), retry: false });
  const mutation = useMutation({
    mutationFn: async (data: Record<string, string>) => {
      if (challenge) {
        const path = challenge.purpose === 'signup' ? '/auth/register/verify' : '/auth/login/verify';
        return api<User>(path, { method: 'POST', body: JSON.stringify({ challenge_id: challenge.id, code }) });
      }
      const path = bootstrap ? '/auth/bootstrap' : mode === 'register' ? '/auth/register' : '/auth/login';
      return api<User | { challenge_id: string; expires_in: number; mfa_required?: boolean }>(path, { method: 'POST', body: JSON.stringify(data) });
    },
    onSuccess: (result) => {
      if ('challenge_id' in result) {
        setChallenge({ id: result.challenge_id, purpose: mode === 'register' ? 'signup' : 'login' });
        setCode('');
        setMessage('');
        return;
      }
      onSignedIn(result as User);
    },
    onError: (e) => setMessage((e as Error).message),
  });
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); setMessage('');
    const raw = Object.fromEntries(new FormData(event.currentTarget).entries()) as Record<string, string>;
    if (challenge) {
      if (!/^\d{6}$/.test(code)) { setMessage('Enter the six-digit code from your email.'); return; }
      mutation.mutate(raw);
      return;
    }
    const parsed = (bootstrap ? schemas.bootstrap : mode === 'register' ? schemas.signup : schemas.login).safeParse(raw);
    if (!parsed.success) { setMessage(parsed.error.issues[0]?.message ?? 'Check the form details'); return; }
    if (mode === 'register' && raw.password !== raw.confirm_password) { setMessage('The passwords do not match.'); return; }
    mutation.mutate(parsed.data as Record<string, string>);
  }
  const signup = !bootstrap && mode === 'register';
  const verifying = Boolean(challenge);
  return <main className="auth-page">
    <div className="auth-glow" />
    <div className="auth-brand"><div className="brand-emblem"><Shield size={23}/></div><div><strong>ARES <span>X</span></strong><small>SECURITY INTELLIGENCE</small></div></div>
    <section className="auth-card">
      <div className="eyebrow"><span className="live-dot"/> CONTROL PLANE</div>
      <h1>{bootstrap ? 'Create your workspace' : verifying ? 'Check your email' : signup ? 'Create your account' : 'Welcome back'}</h1>
      <p>{bootstrap ? 'Set up the first administrator. A second administrator will review authorization requests.' : verifying ? `Enter the six-digit code sent to ${challenge?.purpose === 'signup' ? 'verify your email' : 'complete sign-in'}. The code expires in 10 minutes.` : signup ? 'Verify your email to create a read-only account. An administrator can approve operator access later.' : 'Sign in to your security operations workspace.'}</p>
      {!bootstrap && !signup && !verifying && authOptions.data?.entra_enabled && <a href="/api/v1/auth/entra/start" className="button secondary full entra-button">Continue with Microsoft <ChevronRight size={16}/></a>}
      {!bootstrap && !signup && !verifying && authOptions.data?.local_login_enabled === false ? <div className="inline-notice entra-notice"><Fingerprint size={15}/> Microsoft sign-in is required. Require multi-factor authentication for this app in your Entra Conditional Access policy.</div> : <form onSubmit={submit} className="form-stack">
        {bootstrap && <label>Workspace name<input name="tenant_name" required minLength={2} placeholder="Security Operations"/></label>}
        {!verifying && <label>Email address<input name="email" type="email" autoComplete="username" required placeholder="you@company.com" readOnly={Boolean(challenge)}/></label>}
        {verifying ? <label>Email verification code<input name="code" inputMode="numeric" autoComplete="one-time-code" maxLength={6} required value={code} onChange={event => setCode(event.target.value.replace(/\D/g, ''))} placeholder="000000" autoFocus/></label> : <>
          <label>Password<input name="password" type="password" autoComplete={bootstrap || signup ? 'new-password' : 'current-password'} required minLength={bootstrap || signup ? 14 : 1} placeholder={bootstrap || signup ? 'At least 14 characters' : 'Your password'}/></label>
          {signup && <label>Confirm password<input name="confirm_password" type="password" autoComplete="new-password" required minLength={14} placeholder="Enter the password again"/></label>}
        </>}
        {message && <div className="form-error"><ShieldAlert size={15}/>{message}</div>}
        <button className="button primary full" disabled={mutation.isPending}>{mutation.isPending ? 'Please wait…' : bootstrap ? 'Create administrator' : verifying ? 'Verify email and continue' : signup ? 'Send verification code' : 'Sign in'}<ChevronRight size={16}/></button>
        {!bootstrap && !verifying && authOptions.data?.signup_enabled && <button type="button" className="button secondary full" onClick={() => { setMode(signup ? 'login' : 'register'); setMessage(''); }}>{signup ? 'Back to sign in' : 'Create account'}</button>}
        {verifying && <button type="button" className="button secondary full" onClick={() => { setChallenge(null); setCode(''); setMessage(''); }}>{'Back'}</button>}
      </form>}
      <div className="auth-foot"><LockIcon/> Encrypted session · role controlled access</div>
    </section>
    <div className="auth-caption">MOST SCANNERS DETECT. ARES PROVES.</div>
  </main>;
}

function LockIcon() { return <Fingerprint size={14}/>; }

const nav = [
  { to: '/overview', label: 'Assessment', icon: LayoutDashboard, end: true },
  { to: '/engagements', label: 'Engagements', icon: Target },
  { to: '/assets', label: 'Attack surface', icon: Globe2 },
  { to: '/findings', label: 'Findings', icon: ListChecks },
  { to: '/practice', label: 'Practice lab', icon: BookOpen },
  { to: '/network', label: 'Network monitoring', icon: Radio },
];

const trustNav = [
  { to: '/evidence', label: 'Digital forensics', icon: FileCheck2 },
  { to: '/approvals', label: 'Approvals', icon: ShieldCheck },
  { to: '/agents', label: 'Agent control room', icon: Bot },
];

const adminNav = [
  { to: '/servers', label: 'Server monitoring', icon: Server },
  { to: '/integrations', label: 'Integrations', icon: Plug },
  { to: '/users', label: 'Users & access', icon: Users },
  { to: '/audit', label: 'Audit log', icon: ScrollText },
  { to: '/settings', label: 'Settings', icon: Settings },
];

function useCanWrite(role: string) { return ['platform_admin', 'security_admin', 'operator'].includes(role); }

function Shell({ user }: { user: User }) {
  const client = useQueryClient();
  const navigate = useNavigate();
  const logout = useMutation({ mutationFn: () => api<void>('/auth/logout', { method: 'POST' }), onSettled: () => { void client.clear(); navigate('/overview'); window.location.reload(); } });
  useEffect(() => {
    const events = new EventSource('/api/v1/events/stream');
    events.onmessage = () => void client.invalidateQueries();
    events.addEventListener('engagement.created', () => void client.invalidateQueries());
    events.addEventListener('approval.requested', () => void client.invalidateQueries());
    events.addEventListener('evidence.created', () => void client.invalidateQueries());
    events.addEventListener('finding.created', () => void client.invalidateQueries());
    return () => events.close();
  }, [client]);
  return <div className="app-shell">
    <aside className="sidebar">
      <Link to="/overview" className="brand"><div className="brand-emblem"><Shield size={19}/></div><div><strong>ARES <span>X</span></strong><small>SECURITY INTELLIGENCE</small></div></Link>
      <div className="workspace-switch"><span className="workspace-icon">{user.tenant_name.slice(0, 1).toUpperCase()}</span><div><strong>{user.tenant_name}</strong><small>Workspace</small></div><ChevronRight size={14}/></div>
      <div className="nav-section-label">ASSESSMENT</div>
      <nav className="primary-nav">{nav.map(({ to, label, icon: Icon }) => <NavLink key={to} to={to} end={to === '/overview'} className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}><Icon size={17}/><span>{label}</span></NavLink>)}</nav>
      <div className="nav-section-label">TRUST &amp; EVIDENCE</div>
      <nav className="primary-nav">{trustNav.map(({ to, label, icon: Icon }) => <NavLink key={to} to={to} className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}><Icon size={17}/><span>{label}</span>{label === 'Approvals' && <ApprovalCount/>}</NavLink>)}</nav>
      <div className="nav-section-label">ADMINISTRATION</div>
      <nav className="primary-nav">{adminNav.filter(item => item.label !== 'Users & access' || ['platform_admin', 'security_admin'].includes(user.role)).filter(item => item.label !== 'Audit log' || ['platform_admin', 'security_admin', 'auditor'].includes(user.role)).map(({ to, label, icon: Icon }) => <NavLink key={to} to={to} className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}><Icon size={17}/><span>{label}</span></NavLink>)}</nav>
      <div className="sidebar-note"><div className="note-icon"><CircleHelp size={15}/></div><div><strong>New to security?</strong><p>Try the Practice lab. It uses a made-up example and cannot change your data.</p></div></div>
      <div className="sidebar-bottom"><ReadinessState compact/><div className="profile"><div className="avatar">{user.email.slice(0,1).toUpperCase()}</div><div className="profile-copy"><strong>{user.email}</strong><small>{user.role.replaceAll('_', ' ')}</small></div><button className="icon-button" title="Sign out" onClick={() => logout.mutate()}><LogOut size={16}/></button></div></div>
    </aside>
    <main className="main-area"><header className="topbar"><div className="breadcrumb">ARES X <span>/</span> <strong>Operations</strong></div><div className="topbar-right"><HelpMenu/><ReadinessState/><span className="divider"/><span className="date-label">{new Intl.DateTimeFormat(undefined, { dateStyle: 'medium' }).format(new Date())}</span></div></header>{user.approved_at == null && <div className="approval-banner" role="status">Your email is verified. You have read-only access until an administrator approves operator access.</div>}<div className="page-wrap"><Suspense fallback={<Loading/>}><Routes><Route path="/" element={<Overview user={user}/>}/><Route path="/overview" element={<Overview user={user}/>}/><Route path="/engagements" element={<Engagements user={user}/>}/><Route path="/engagements/:id" element={<EngagementWorkspace user={user}/>}/><Route path="/engagement/:id" element={<EngagementWorkspace user={user}/>}/><Route path="/assets" element={<AssetsPage/>}/><Route path="/findings" element={<FindingsPage user={user}/>}/><Route path="/evidence" element={<EvidencePage/>}/><Route path="/servers" element={<ServerMonitoringPage/>}/><Route path="/integrations" element={<IntegrationsPage user={user}/>}/><Route path="/audit" element={<AuditPage/>}/><Route path="/settings" element={<SettingsPage user={user}/>}/><Route path="/practice" element={<PracticeLab/>}/><Route path="/approvals" element={<Approvals user={user}/>}/><Route path="/cases" element={<CasesPage user={user}/>}/><Route path="/network" element={<PacketTrackerPage user={user}/>}/><Route path="/detections" element={<DetectionCoveragePage user={user}/>}/><Route path="/agents" element={<AgentControl/>}/><Route path="/users" element={<UsersPage user={user}/>}/><Route path="*" element={<Overview user={user}/>}/></Routes></Suspense></div></main>
  </div>;
}

function ReadinessState({ compact = false }: { compact?: boolean }) {
  const query = useQuery({ queryKey: ['readiness'], queryFn: () => api<{ status: string }>('/ready'), refetchInterval: 30_000, retry: false });
  const ready = query.data?.status === 'ready';
  return compact ? <div className="connection"><span className={ready ? 'live-dot' : 'offline-dot'}/>{ready ? 'API services' : 'API services'}<span className={`connection-state ${ready ? '' : 'off'}`}>{query.isLoading ? 'Checking' : ready ? 'Ready' : 'Degraded'}</span></div> : <span className={`system-state ${ready ? '' : 'degraded'}`}><i/>{query.isLoading ? 'CHECKING SERVICES' : ready ? 'SYSTEM OPERATIONAL' : 'SYSTEM DEGRADED'}</span>;
}

function ApprovalCount() {
  const query = useQuery({ queryKey: ['summary'], queryFn: () => api<Summary>('/summary'), refetchInterval: 30_000 });
  return query.data?.pending_approvals ? <span className="nav-count">{query.data.pending_approvals}</span> : null;
}

function Header({ eyebrow, title, description, action }: { eyebrow: string; title: string; description: string; action?: ReactNode }) {
  return <div className="page-heading"><div><div className="eyebrow">{eyebrow}</div><h1>{title}</h1><p>{description}</p></div>{action}</div>;
}

function Overview({ user }: { user: User }) {
  const query = useQuery({ queryKey: ['summary'], queryFn: () => api<Summary>('/summary') });
  if (query.isLoading) return <Loading/>
  if (query.isError) return <ErrorPanel error={query.error}/>
  const data = query.data!;
  const total = Object.values(data.findings).reduce((sum, value) => sum + value, 0);
  return <>
    <Header eyebrow="YOUR WORKSPACE" title="Welcome to ARES" description="A simple place to organize security checks, keep notes, and review what you find." action={<Link to="/engagements" className="button primary"><Plus size={16}/> Start an assessment</Link>}/>
    <BeginnerGuide user={user}/>
    <Link to="/practice" className="practice-promo"><span className="promo-icon"><BookOpen size={18}/></span><span className="promo-copy"><strong>Want to learn before you begin?</strong><small>Try a fictional security situation in the Practice Lab. It will not touch your devices or data.</small></span><span className="promo-action">Try a practice scenario <ChevronRight size={14}/></span></Link>
    <section className="panel" aria-label="Monitoring and forensics shortcuts"><div className="panel-heading"><div><div className="eyebrow">MONITOR &amp; INVESTIGATE</div><h2>Security operations</h2></div></div><div className="approval-actions"><Link className="button secondary" to="/network"><Radio size={15}/> Network monitoring</Link><Link className="button secondary" to="/servers"><Server size={15}/> Server monitoring</Link><Link className="button secondary" to="/evidence"><FileCheck2 size={15}/> Digital forensics</Link></div></section>
    <section className="metric-grid">
      <Metric icon={<Target size={17}/>} label="Authorized engagements" value={data.active_engagements} hint="Current authorization" tone="green"/>
      <Metric icon={<Radio size={17}/>} label="Registered assets" value={data.assets} hint="Operator entered" tone="cyan"/>
      <Metric icon={<ShieldAlert size={17}/>} label="Open findings" value={total} hint={`${data.verified_findings} independently reviewed`} tone="amber"/>
      <Metric icon={<FileCheck2 size={17}/>} label="Pending approvals" value={data.pending_approvals} hint="Two person review" tone="violet"/>
    </section>
    <div className="overview-grid">
      <section className="panel engagement-panel"><div className="panel-heading"><div><div className="eyebrow">ACTIVE WORK</div><h2>Engagements</h2></div><Link className="subtle-link" to="/engagements">View all <ArrowUpRight size={14}/></Link></div><EngagementPreview/></section>
      <section className="panel"><div className="panel-heading"><div><div className="eyebrow">FINDINGS</div><h2>Severity overview</h2></div><ShieldCheck size={17} className="muted-icon"/></div><SeverityBreakdown values={data.findings}/><div className="panel-foot">Only saved findings are shown. No scan data has been generated.</div></section>
      <section className="panel event-panel"><div className="panel-heading"><div><div className="eyebrow">AUDITABLE ACTIVITY</div><h2>Recent events</h2></div><Activity size={17} className="muted-icon"/></div>{data.recent_events.length ? <div className="event-list">{data.recent_events.map(event => <div className="event-row" key={event.id}><div className="event-mark"><span/></div><div className="event-text"><strong>{event.type.replaceAll('.', ' ')}</strong><small>{new Date(event.at).toLocaleString()}</small></div></div>)}</div> : <EmptyState icon={<Activity/>} title="No activity yet" text="Workspace changes will appear here."/>}</section>
      <section className="panel health-panel"><div className="panel-heading"><div><div className="eyebrow">RUNTIME</div><h2>Service status</h2></div><span className="status-pill ready"><i/> API ready</span></div><div className="service-row"><span className="service-icon"><Shield size={15}/></span><div><strong>Control plane</strong><small>Authentication and records</small></div><span className="state-text">Connected</span></div><div className="service-row"><span className="service-icon amber"><Bot size={15}/></span><div><strong>Agent runtime</strong><small>Not configured</small></div><span className="state-text off">Unavailable</span></div><div className="service-row"><span className="service-icon amber"><Target size={15}/></span><div><strong>Security tools</strong><small>No tool runner registered</small></div><span className="state-text off">Unavailable</span></div></section>
      <NetworkWatch user={user}/>
    </div>
  </>;
}

type GuideProgress = {
  scope: ScopeEntry[];
  assets: Asset[];
  evidence: Evidence[];
  findings: Finding[];
};

function BeginnerGuide({ user }: { user: User }) {
  const [hidden, setHidden] = useState(false);
  const storageKey = `ares-beginner-guide-hidden:${user.id}`;
  const engagements = useQuery({ queryKey: ['engagements'], queryFn: () => api<Engagement[]>('/engagements') });
  const engagement = [...(engagements.data ?? [])].sort(
    (left, right) => Date.parse(right.created_at) - Date.parse(left.created_at),
  )[0];
  const progress = useQuery({
    queryKey: ['beginner-guide-progress', engagement?.id],
    enabled: Boolean(engagement),
    queryFn: async (): Promise<GuideProgress> => {
      const [scope, assets, evidence, findings] = await Promise.all([
        api<ScopeEntry[]>(`/engagements/${engagement!.id}/scope`),
        api<Asset[]>(`/engagements/${engagement!.id}/assets`),
        api<Evidence[]>(`/engagements/${engagement!.id}/evidence`),
        api<Finding[]>(`/engagements/${engagement!.id}/findings`),
      ]);
      return { scope, assets, evidence, findings };
    },
  });

  useEffect(() => {
    setHidden(window.localStorage.getItem(storageKey) === 'hidden');
  }, [storageKey]);

  function hideGuide() {
    window.localStorage.setItem(storageKey, 'hidden');
    setHidden(true);
  }

  function showGuide() {
    window.localStorage.removeItem(storageKey);
    setHidden(false);
  }

  if (hidden) {
    return <section className="beginner-guide-restore">
      <span>Need a hand getting started?</span>
      <button type="button" className="text-button" onClick={showGuide}>Show the step-by-step guide</button>
    </section>;
  }

  const recorded = progress.data;
  const hasIncludedScope = Boolean(recorded?.scope.some(entry => entry.effect === 'include'));
  const hasAuthorizationRequest = Boolean(engagement?.authorization_reference);
  const authorizationApproved = Boolean(
    engagement && effectiveAuthorization(engagement) === 'approved',
  );
  const findingReviewed = Boolean(recorded?.findings.some(finding => finding.status === 'confirmed'));
  const steps = [
    {
      title: 'Create a place for your work',
      description: 'Name the assessment so your notes and records stay together.',
      complete: Boolean(engagement),
      href: '/engagements',
    },
    {
      title: 'Write down what you have permission to review',
      description: 'List only systems you own or have permission to check, then record the written permission.',
      complete: hasIncludedScope && hasAuthorizationRequest,
      href: engagement ? `/engagements/${engagement.id}#scope` : '/engagements',
    },
    {
      title: 'Get a second person to approve it',
      description: 'A different administrator must approve the request before you can add devices or websites.',
      complete: authorizationApproved,
      href: '/approvals',
    },
    {
      title: 'Add a device or website and save your notes',
      description: 'After approval, add something you are responsible for and save the information you collected.',
      complete: Boolean(recorded?.assets.length && recorded.evidence.length),
      href: engagement ? `/engagements/${engagement.id}#assets` : '/engagements',
    },
    {
      title: 'Describe what you noticed and ask someone to check it',
      description: 'Link your note to saved information. Another person checks it before ARES marks it confirmed.',
      complete: findingReviewed,
      href: engagement ? `/engagements/${engagement.id}#findings` : '/engagements',
    },
  ];
  const nextStep = steps.findIndex(step => !step.complete);
  const completedSteps = steps.filter(step => step.complete).length;
  const guideError = engagements.isError ? engagements.error : progress.isError ? progress.error : null;

  return <section className="panel beginner-guide" aria-labelledby="beginner-guide-title">
    <div className="beginner-guide-heading">
      <div>
        <div className="eyebrow">A FRIENDLY WALK-THROUGH</div>
        <h2 id="beginner-guide-title">Your next steps</h2>
        <p>{engagement ? `Follow one step at a time for “${engagement.name}”.` : 'Follow one step at a time. ARES saves your progress as you work.'}</p>
      </div>
      <div className="beginner-guide-controls">
        <span className="beginner-guide-progress" role="progressbar" aria-label="Getting started progress" aria-valuemin={0} aria-valuemax={steps.length} aria-valuenow={completedSteps}>{completedSteps} of {steps.length} complete</span>
        <button type="button" className="text-button" onClick={hideGuide}>Hide guide</button>
      </div>
    </div>
    {guideError ? <div className="beginner-guide-error" role="alert">
      <span>We could not load your progress: {(guideError as Error).message}</span>
      <button type="button" className="text-button" onClick={() => {
        void engagements.refetch();
        void progress.refetch();
      }}>Try again</button>
    </div> : null}
    <ol className="beginner-guide-steps" aria-label="Getting started steps">
      {steps.map((step, index) => {
        const current = index === nextStep;
        return <li className={`beginner-guide-step ${step.complete ? 'complete' : ''} ${current ? 'current' : ''}`} key={step.title} aria-current={current ? 'step' : undefined}>
          <span className="beginner-guide-number" aria-hidden="true">{step.complete ? <Check size={14}/> : index + 1}</span>
          <div className="beginner-guide-copy">
            <strong>{step.title}</strong>
            <p>{step.description}</p>
          </div>
          {current && user.approved_at != null
            ? <Link className="button secondary beginner-guide-action" to={step.href}>Continue <ChevronRight size={14}/></Link>
            : step.complete
              ? <span className="beginner-guide-status">Done</span>
              : current
                ? <span className="beginner-guide-status">Ask an administrator for access</span>
                : null}
        </li>;
      })}
    </ol>
    <div className="beginner-guide-safety"><ShieldCheck size={15}/><span><strong>Stay in control.</strong> Only enter systems you own or have clear permission to review. ARES does not start scans automatically.</span></div>
    <div className="beginner-guide-footer">
      {nextStep === -1
        ? <span>All steps are complete. You can continue adding records whenever you need.</span>
        : <span>{progress.isLoading && engagement ? 'Checking saved progress…' : `Next up: ${steps[nextStep]?.title}`}</span>}
      <Link to="/practice" className="text-button">Practice with a made-up example <ArrowUpRight size={13}/></Link>
    </div>
  </section>;
}

function Metric({ icon, label, value, hint, tone }: { icon: ReactNode; label: string; value: number; hint: string; tone: string }) {
  return <div className="metric-card"><div className={`metric-icon ${tone}`}>{icon}</div><div className="metric-label">{label}</div><div className="metric-value">{value.toLocaleString()}</div><div className="metric-hint">{hint}</div></div>;
}

function SeverityBreakdown({ values }: { values: Summary['findings'] }) {
  const colors: Record<string, string> = { critical: 'critical', high: 'high', medium: 'medium', low: 'low', info: 'info' };
  const total = Math.max(1, Object.values(values).reduce((sum, value) => sum + value, 0));
  return <div className="severity-list">{Object.entries(values).map(([key, count]) => <div className="severity-row" key={key}><span className={`severity-dot ${colors[key]}`}/><span className="severity-label">{key}</span><div className="severity-track"><i className={colors[key]} style={{ width: `${(count / total) * 100}%` }}/></div><strong>{count}</strong></div>)}</div>;
}

function EngagementPreview() {
  const query = useQuery({ queryKey: ['engagements'], queryFn: () => api<Engagement[]>('/engagements') });
  if (query.isLoading) return <div className="inline-loading"><span className="spinner"/> Loading engagements</div>;
  if (!query.data?.length) return <EmptyState icon={<Target/>} title="Start with authorized scope" text="Create a workspace for a security assessment, then record its written authorization and target boundaries." action={<Link to="/engagements" className="text-button">Create engagement <ArrowUpRight size={14}/></Link>}/>;
  return <div className="engagement-list compact">{query.data.slice(0, 4).map(item => <Link className="engagement-row" key={item.id} to={`/engagements/${item.id}`}><div className="engagement-symbol"><Target size={16}/></div><div className="engagement-copy"><strong>{item.name}</strong><small>{item.client_name || 'No client specified'}</small></div><AuthStatus status={effectiveAuthorization(item)}/><ChevronRight size={15} className="row-chevron"/></Link>)}</div>;
}

function Engagements({ user }: { user: User }) {
  const canWrite = useCanWrite(user.role);
  const [open, setOpen] = useState(false);
  const query = useQuery({ queryKey: ['engagements'], queryFn: () => api<Engagement[]>('/engagements') });
  const client = useQueryClient();
  const create = useMutation({ mutationFn: (data: unknown) => api<Engagement>('/engagements', { method: 'POST', body: JSON.stringify(data) }), onSuccess: () => { void client.invalidateQueries({ queryKey: ['engagements'] }); setOpen(false); } });
  function submit(event: FormEvent<HTMLFormElement>) { event.preventDefault(); const form = Object.fromEntries(new FormData(event.currentTarget).entries()) as Record<string, string>; const parsed = schemas.engagement.safeParse(form); if (parsed.success) create.mutate(parsed.data); }
  return <>
    <Header eyebrow="YOUR WORK / STEP 1 OF 3" title="Assessments" description="An assessment is a folder for one security check. Start with a name, then record what you have permission to review." action={canWrite ? <button className="button primary" onClick={() => setOpen(value => !value)}><Plus size={16}/> New assessment</button> : undefined}/>
    {open && <section className="panel create-panel"><div className="panel-heading"><div><div className="eyebrow">STEP 1 / CREATE A FOLDER</div><h2>New assessment</h2></div><button className="icon-button" onClick={() => setOpen(false)}><X size={16}/></button></div><form className="form-grid" onSubmit={submit}><label>What should we call it?<input name="name" required minLength={2} placeholder="My home network review"/></label><label>Who is this for? <span className="field-help">(optional)</span><input name="client_name" placeholder="Your name or organization"/></label><label className="span-2">What are you trying to understand? <span className="field-help">(optional)</span><textarea name="description" rows={2} placeholder="For example: keep track of devices on my home Wi-Fi"/></label><div className="form-actions span-2">{create.isError && <div className="form-error">{(create.error as Error).message}</div>}<button className="button primary" disabled={create.isPending}>{create.isPending ? 'Creating…' : 'Create my assessment'}</button></div></form></section>}
    {query.isLoading ? <Loading/> : query.isError ? <ErrorPanel error={query.error}/> : query.data?.length ? <section className="panel list-panel"><div className="table-head"><span>ENGAGEMENT</span><span>AUTHORIZATION</span><span>EXPIRES</span><span>CREATED</span><span/></div>{query.data.map(item => <Link to={`/engagements/${item.id}`} className="table-row" key={item.id}><div className="table-main"><span className="engagement-symbol"><Target size={16}/></span><span><strong>{item.name}</strong><small>{item.client_name || item.description || 'No description'}</small></span></div><div><AuthStatus status={effectiveAuthorization(item)}/></div><div className="table-secondary">{item.authorization_expires_at ? new Date(item.authorization_expires_at).toLocaleDateString() : '—'}</div><div className="table-secondary">{new Date(item.created_at).toLocaleDateString()}</div><ChevronRight size={16} className="row-chevron"/></Link>)}</section> : <section className="panel empty-panel"><EmptyState icon={<Target/>} title="No engagements yet" text="Create a record, add explicit include and exclude scope, and submit written authorization for a second administrator to review." action={canWrite ? <button className="text-button" onClick={() => setOpen(true)}>Create the first engagement <ArrowUpRight size={14}/></button> : undefined}/></section>}
  </>;
}

function AuthStatus({ status }: { status: string }) {
  const state = status === 'approved' ? 'approved' : status === 'pending' ? 'pending' : status === 'rejected' || status === 'expired' ? 'rejected' : 'neutral';
  return <span className={`status-pill ${state}`}><i/>{status.replaceAll('_', ' ')}</span>;
}

function effectiveAuthorization(item: Engagement) {
  return item.authorization_status === 'approved' && (!item.authorization_expires_at || new Date(item.authorization_expires_at) <= new Date()) ? 'expired' : item.authorization_status;
}

function escapeReportText(value: string | null | undefined): string {
  return (value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function renderAssessmentReport(
  engagement: Engagement,
  scope: ScopeEntry[],
  assets: Asset[],
  evidence: Evidence[],
  findings: Finding[],
): string {
  const rows = (items: string[], columns: number) => items.length ? items.join('') : `<tr><td colspan="${columns}">None recorded</td></tr>`;
  const evidenceById = new Map(evidence.map(item => [item.id, item.title]));
  const assetById = new Map(assets.map(item => [item.id, item.name]));
  const scopeRows = rows(scope.map(item => `<tr><td>${escapeReportText(item.effect)}</td><td>${escapeReportText(item.entry_type)}</td><td>${escapeReportText(item.value)}</td></tr>`), 3);
  const assetRows = rows(assets.map(item => `<tr><td>${escapeReportText(item.name)}</td><td>${escapeReportText(item.asset_type)}</td><td>${escapeReportText(item.criticality)}</td></tr>`), 3);
  const evidenceRows = rows(evidence.map(item => `<tr><td>${escapeReportText(item.title)}</td><td>${escapeReportText(item.source)}</td><td>${escapeReportText(item.integrity_status)}</td><td><code>${escapeReportText(item.content_hash)}</code></td></tr>`), 4);
  const findingRows = rows(findings.map(item => `<tr><td>${escapeReportText(item.title)}</td><td>${escapeReportText(item.severity)}</td><td>${escapeReportText(item.status)}</td><td>${escapeReportText(item.asset_id ? assetById.get(item.asset_id) : 'Not linked')}</td><td>${escapeReportText(evidenceById.get(item.evidence_id) ?? 'Evidence unavailable')}</td><td>${escapeReportText(item.description)}</td></tr>`), 6);
  const generatedAt = new Date().toLocaleString();
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${escapeReportText(engagement.name)} — ARES report</title>
<style>
body{font:15px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif;color:#172126;max-width:1000px;margin:40px auto;padding:0 24px}
h1,h2{color:#102d25}h1{font-size:30px;margin-bottom:4px}h2{font-size:20px;margin-top:30px;border-bottom:1px solid #d5dfda;padding-bottom:7px}
p,dd{overflow-wrap:anywhere}.meta{color:#53635d;font-size:13px}.notice{padding:12px 14px;background:#f3f7f4;border-left:4px solid #35815c}
table{width:100%;border-collapse:collapse;margin:12px 0 20px;font-size:13px}th,td{text-align:left;vertical-align:top;padding:8px;border:1px solid #d5dfda;overflow-wrap:anywhere}th{background:#edf3ef}
dt{font-weight:700}dd{margin:2px 0 12px}code{font-size:11px;word-break:break-all}.footer{margin-top:32px;padding-top:12px;border-top:1px solid #d5dfda;color:#53635d;font-size:12px}
@media print{body{margin:0 auto;padding:0 10mm}h2{break-after:avoid}tr{break-inside:avoid}.notice{print-color-adjust:exact}}
</style></head><body>
<header><p class="meta">ARES · ASSESSMENT REPORT · Generated ${escapeReportText(generatedAt)}</p><h1>${escapeReportText(engagement.name)}</h1>
<p>${escapeReportText(engagement.description || 'No description provided.')}</p>
<p class="meta">${escapeReportText(engagement.client_name || 'No organization specified')}</p></header>
<section><h2>Authorization</h2><dl><dt>Status</dt><dd>${escapeReportText(effectiveAuthorization(engagement).replaceAll('_', ' '))}</dd>
<dt>Reference</dt><dd>${escapeReportText(engagement.authorization_reference || 'None recorded')}</dd>
<dt>Expires</dt><dd>${escapeReportText(engagement.authorization_expires_at ? new Date(engagement.authorization_expires_at).toLocaleString() : 'Not recorded')}</dd></dl></section>
<section><h2>Recorded scope boundaries</h2><table><thead><tr><th>Include or exclude</th><th>Type</th><th>Website or system</th></tr></thead><tbody>${scopeRows}</tbody></table></section>
<section><h2>Recorded devices and websites</h2><table><thead><tr><th>Name</th><th>Type</th><th>Importance</th></tr></thead><tbody>${assetRows}</tbody></table></section>
<section><h2>Evidence index</h2><p>Evidence contents are not included. Use ARES to review the source material and verify its integrity.</p>
<table><thead><tr><th>Title</th><th>Source</th><th>Integrity</th><th>SHA-256</th></tr></thead><tbody>${evidenceRows}</tbody></table></section>
<section><h2>Findings for review</h2><div class="notice">Findings are operator-recorded observations. A finding is not independently verified unless its status says confirmed. Severity is a recorded assessment, not proof of impact.</div>
<table><thead><tr><th>Finding</th><th>Severity</th><th>Status</th><th>Related system</th><th>Evidence</th><th>Description</th></tr></thead><tbody>${findingRows}</tbody></table></section>
<p class="footer">This report reflects records available in ARES when it was generated. It does not perform a scan, prove that a system is safe, or replace a human review.</p>
</body></html>`;
}

function EngagementWorkspace({ user }: { user: User }) {
  const canWrite = useCanWrite(user.role);
  const { id = '' } = useParams();
  const location = useLocation();
  const queryClient = useQueryClient();
  const detail = useQuery({ queryKey: ['engagement', id], queryFn: () => api<Engagement>(`/engagements/${id}`) });
  const scope = useQuery({ queryKey: ['scope', id], queryFn: () => api<ScopeEntry[]>(`/engagements/${id}/scope`), enabled: detail.isSuccess });
  const assets = useQuery({ queryKey: ['assets', id], queryFn: () => api<Asset[]>(`/engagements/${id}/assets`), enabled: detail.isSuccess });
  const evidence = useQuery({ queryKey: ['evidence', id], queryFn: () => api<Evidence[]>(`/engagements/${id}/evidence`), enabled: detail.isSuccess });
  const findings = useQuery({ queryKey: ['findings', id], queryFn: () => api<Finding[]>(`/engagements/${id}/findings`), enabled: detail.isSuccess });
  const [reportMessage, setReportMessage] = useState('');
  const reportQueries = [scope, assets, evidence, findings];
  const reportReady = reportQueries.every(query => query.isSuccess);
  const failedReportQuery = reportQueries.find(query => query.isError);
  useEffect(() => {
    if (!detail.isSuccess || !location.hash) return;
    const targetId = decodeURIComponent(location.hash.slice(1));
    const frame = window.requestAnimationFrame(() => {
      const target = document.getElementById(targetId);
      const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
      target?.scrollIntoView({ behavior: reducedMotion ? 'auto' : 'smooth', block: 'center' });
      target?.focus({ preventScroll: true });
    });
    return () => window.cancelAnimationFrame(frame);
  }, [detail.isSuccess, id, location.hash, location.key]);
  const [message, setMessage] = useState('');
  const refresh = () => { void queryClient.invalidateQueries(); setMessage(''); };
  const addScope = useMutation({ mutationFn: (body: unknown) => api(`/engagements/${id}/scope`, { method: 'POST', body: JSON.stringify(body) }), onSuccess: refresh, onError: e => setMessage((e as Error).message) });
  const authorize = useMutation({ mutationFn: (body: unknown) => api(`/engagements/${id}/authorization-request`, { method: 'POST', body: JSON.stringify(body) }), onSuccess: refresh, onError: e => setMessage((e as Error).message) });
  const addAsset = useMutation({ mutationFn: (body: unknown) => api(`/engagements/${id}/assets`, { method: 'POST', body: JSON.stringify(body) }), onSuccess: refresh, onError: e => setMessage((e as Error).message) });
  const addEvidence = useMutation({ mutationFn: (body: unknown) => api(`/engagements/${id}/evidence`, { method: 'POST', body: JSON.stringify(body) }), onSuccess: refresh, onError: e => setMessage((e as Error).message) });
  const uploadArtifact = useMutation({ mutationFn: async (file: File) => api(`/engagements/${id}/evidence/artifact?title=${encodeURIComponent(file.name)}&source=operator_supplied`, { method: 'POST', headers: { 'Content-Type': file.type || 'application/octet-stream', 'X-Artifact-Filename': file.name }, body: file }), onSuccess: refresh, onError: e => setMessage((e as Error).message) });
  const addFinding = useMutation({ mutationFn: (body: unknown) => api(`/engagements/${id}/findings`, { method: 'POST', body: JSON.stringify(body) }), onSuccess: refresh, onError: e => setMessage((e as Error).message) });
  function downloadReport() {
    if (!detail.data || !scope.data || !assets.data || !evidence.data || !findings.data) {
      setReportMessage('The report is not ready because some assessment records are still loading.');
      return;
    }
    const report = renderAssessmentReport(detail.data, scope.data, assets.data, evidence.data, findings.data);
    const file = new Blob([report], { type: 'text/html;charset=utf-8' });
    const url = window.URL.createObjectURL(file);
    const link = document.createElement('a');
    const safeName = detail.data.name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'assessment';
    link.href = url;
    link.download = `ares-${safeName}-report-${new Date().toISOString().slice(0, 10)}.html`;
    link.hidden = true;
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.setTimeout(() => window.URL.revokeObjectURL(url), 1000);
    setReportMessage('Report downloaded. Open it in a browser and choose Print > Save as PDF if you need a PDF copy.');
  }
  if (detail.isLoading) return <Loading/>;
  if (detail.isError) return <ErrorPanel error={detail.error}/>;
  const item = detail.data!;
  function handle(event: FormEvent<HTMLFormElement>, mutate: (value: unknown) => void, read: (data: FormData) => unknown) { event.preventDefault(); setMessage(''); mutate(read(new FormData(event.currentTarget))); event.currentTarget.reset(); }
  return <>
    <Link to="/engagements" className="back-link"><ArrowLeft size={14}/> Engagements</Link>
    <Header eyebrow="ENGAGEMENT / SCOPE & EVIDENCE" title={item.name} description={item.client_name || item.description || 'No description provided.'} action={<div className="engagement-header-actions"><button type="button" className="button secondary" onClick={downloadReport} disabled={!reportReady}><Download size={14}/> Download report</button><AuthStatus status={effectiveAuthorization(item)}/></div>}/>
    <div className="workflow-intro"><CircleHelp size={17}/><p><strong>Work through the sections in order.</strong> First write down what you are allowed to review and ask for approval. Add devices, notes, and findings only for work you are authorized to do. ARES stores records; it does not scan targets.</p></div>
    {!reportReady && <div className="report-feedback" role={failedReportQuery ? 'alert' : 'status'}>{failedReportQuery ? `The report cannot be created because some records failed to load: ${failedReportQuery.error.message}` : 'Loading assessment records for the report…'}</div>}
    {reportMessage && <div className="report-feedback" role="status">{reportMessage}</div>}
    {message && <div className="notice error"><ShieldAlert size={16}/>{message}<button onClick={() => setMessage('')}><X size={14}/></button></div>}
    <div className="detail-grid">
      <section className="panel workflow-panel" id="scope" tabIndex={-1}><div className="panel-heading"><div><div className="eyebrow">STEP 1 · WHAT IS ALLOWED</div><h2>Scope</h2></div><span className="mini-count">{scope.data?.length ?? 0}</span></div>
        <p className="workflow-help">Scope is the exact list of websites or systems you have permission to review. Add only targets covered by written permission.</p>
        {canWrite && <form className="inline-form" onSubmit={event => handle(event, addScope.mutate, data => ({ entry_type: data.get('entry_type'), value: data.get('value'), effect: data.get('effect') }))}><select name="effect" aria-label="Include or exclude"><option value="include">Include</option><option value="exclude">Exclude</option></select><select name="entry_type" aria-label="Type of website or system"><option value="domain">Domain</option><option value="hostname">Hostname</option><option value="ipv4">IPv4</option><option value="cidr">CIDR</option><option value="url">URL</option></select><input name="value" required aria-label="Website or system covered by your permission" placeholder="example.com or 192.0.2.10"/><button className="button small" aria-label="Add allowed or excluded target"><Plus size={14}/></button></form>}
        {scope.data?.length ? <div className="scope-list">{scope.data.map(entry => <div className="scope-row" key={entry.id}><span className={`scope-bullet ${entry.effect}`}/><code>{entry.value}</code><small>{entry.entry_type}</small><span className={`scope-effect ${entry.effect}`}>{entry.effect}</span></div>)}</div> : <EmptyState compact icon={<Target/>} title="No scope recorded" text="Add explicit included and excluded targets before requesting approval."/>}
      </section>
      <section className="panel workflow-panel" id="authorization" tabIndex={-1}><div className="panel-heading"><div><div className="eyebrow">STEP 2 · WRITTEN PERMISSION</div><h2>Authorization</h2></div><ShieldCheck size={17} className="muted-icon"/></div>
        <p className="workflow-help">Record where the permission is documented and when it expires. A different administrator must approve it.</p>
        <div className="auth-state-block"><AuthStatus status={effectiveAuthorization(item)}/><p>{item.authorization_reference ? `Reference: ${item.authorization_reference}` : 'No written authorization has been recorded.'}</p>{item.authorization_expires_at && <small>Expires {new Date(item.authorization_expires_at).toLocaleString()}</small>}</div>
        {canWrite && <form className="form-stack compact-form" onSubmit={event => handle(event, authorize.mutate, data => ({ reference: data.get('reference'), expires_at: new Date(String(data.get('expires_at'))).toISOString() }))}><label>Authorization reference<input name="reference" required minLength={4} placeholder="Contract, ticket, or letter reference"/></label><label>Valid through<input name="expires_at" type="datetime-local" required min={new Date().toISOString().slice(0,16)}/></label><button className="button secondary full" disabled={!scope.data?.some(entry => entry.effect === 'include') || item.authorization_status === 'pending'}><FileCheck2 size={14}/> {item.authorization_status === 'pending' ? 'Approval already requested' : 'Request second-person approval'}</button><small className="form-hint">The person requesting approval cannot approve it. No target activity is performed.</small></form>}
        {item.authorization_status === 'pending' && <Link className="text-button" to="/approvals" style={{ marginTop: 10 }}>Open approvals <ArrowUpRight size={13}/></Link>}
      </section>
      <section className="panel workflow-panel" id="assets" tabIndex={-1}><div className="panel-heading"><div><div className="eyebrow">STEP 3 · WHAT YOU ARE RESPONSIBLE FOR</div><h2>Devices and websites</h2></div><span className="mini-count">{assets.data?.length ?? 0}</span></div>
        <p className="workflow-help">Add an asset only after written permission is approved. An asset is a device, website, or other system in this assessment.</p>
        {canWrite && (item.authorization_status === 'approved' && item.authorization_expires_at && new Date(item.authorization_expires_at) > new Date() ? <form className="inline-form asset-form" onSubmit={event => handle(event, addAsset.mutate, data => ({ name: data.get('name'), asset_type: data.get('asset_type'), criticality: data.get('criticality') }))}><input name="name" required aria-label="Name of the approved device or website" placeholder="Name, e.g. portal.example.com"/><select name="asset_type" aria-label="Type of device or website"><option value="hostname">Hostname</option><option value="domain">Domain</option><option value="ipv4">IPv4</option><option value="url">URL</option><option value="repository">Repository</option><option value="other">Other</option></select><select name="criticality" aria-label="Importance of this asset"><option value="medium">Medium</option><option value="low">Low</option><option value="high">High</option><option value="critical">Critical</option></select><button className="button small" aria-label="Add device or website"><Plus size={14}/></button></form> : <div className="inline-notice"><Shield size={15}/> Asset registration unlocks after current written authorization is approved.</div>)}
        <div className="data-list">{assets.data?.map(asset => <div className="data-row" key={asset.id}><Target size={15}/><strong>{asset.name}</strong><span>{asset.criticality}</span><small>Operator entered</small></div>)}{!assets.data?.length && <div className="quiet-empty">No devices or websites added yet</div>}</div>
      </section>
      <section className="panel workflow-panel" id="evidence" tabIndex={-1}><div className="panel-heading"><div><div className="eyebrow">STEP 4 · YOUR SOURCE MATERIAL</div><h2>Notes and evidence</h2></div><span className="mini-count">{evidence.data?.length ?? 0}</span></div>
        <p className="workflow-help">Evidence is the source information behind your notes—such as a log excerpt, configuration detail, or your own observation. ARES records where it came from and checks if it changes.</p>
        {canWrite && <form className="form-stack compact-form" onSubmit={event => handle(event, addEvidence.mutate, data => ({ title: data.get('title'), source: data.get('source'), collection_method: 'operator_supplied', content: data.get('content'), asset_id: data.get('asset_id') || null }))}><div className="form-row"><label>Short name for this note<input name="title" required minLength={2} placeholder="For example: login settings"/></label><label>Where did this come from?<input name="source" required placeholder="For example: settings page or system log"/></label></div><label>What information did you collect?<textarea name="content" required rows={3} placeholder="Paste the source information or describe what you observed."/></label><select name="asset_id" aria-label="Connect this note to a device or website"><option value="">Not connected to a device or website</option>{assets.data?.map(a => <option value={a.id} key={a.id}>{a.name}</option>)}</select><button className="button secondary"><Plus size={14}/> Save my note</button></form>}
        {canWrite && <form className="form-row" onSubmit={event => { event.preventDefault(); const file = (new FormData(event.currentTarget).get('artifact') as File | null); if (file && file.size) uploadArtifact.mutate(file); }}><label>Add a forensic file (10 MB maximum)<input aria-label="Choose a forensic evidence file" name="artifact" type="file" required/></label><button className="button secondary" disabled={uploadArtifact.isPending}><Plus size={14}/>{uploadArtifact.isPending ? 'Saving…' : 'Save file evidence'}</button></form>}
        {uploadArtifact.isError && <div className="form-error">{(uploadArtifact.error as Error).message}</div>}
        <div className="data-list">{evidence.data?.map(record => <div className="data-row" key={record.id}><FileCheck2 size={15}/><strong>{record.title}</strong><code title={record.content_hash}>SHA-256 {record.content_hash.slice(0, 12)}…</code>{record.original_filename && <a className="text-button" href={`/api/v1/evidence/${record.id}/artifact`} download><Download size={14}/> Download</a>}<span className={`status-pill ${record.integrity_status === 'valid' ? 'approved' : 'rejected'}`}><i/> {record.integrity_status}</span></div>)}{!evidence.data?.length && <div className="quiet-empty">No evidence recorded</div>}</div>
      </section>
      <section className="panel span-two workflow-panel" id="findings" tabIndex={-1}><div className="panel-heading"><div><div className="eyebrow">STEP 5 · WHAT YOU OBSERVED</div><h2>Findings</h2></div><span className="mini-count">{findings.data?.length ?? 0}</span></div>
        <p className="workflow-help">A finding is something you believe needs attention. Link it to evidence, describe what you observed, and let someone else review it. ARES does not automatically label findings as confirmed.</p>
        {canWrite && (evidence.data?.length ? <form className="finding-form" onSubmit={event => handle(event, addFinding.mutate, data => ({ title: data.get('title'), description: data.get('description'), severity: data.get('severity'), evidence_id: data.get('evidence_id'), asset_id: data.get('asset_id') || null, remediation: data.get('remediation'), cve_id: data.get('cve_id') || null }))}><input name="title" aria-label="Short title for what you noticed" required minLength={3} placeholder="What did you notice?"/><select name="severity" aria-label="How serious does it seem?"><option value="medium">Medium — needs attention</option><option value="low">Low — minor concern</option><option value="high">High — important concern</option><option value="critical">Critical — urgent concern</option><option value="info">Information only</option></select><select name="evidence_id" aria-label="Choose the note that supports this finding" required><option value="">Choose supporting information</option>{evidence.data.filter(e => !e.original_filename).map(e => <option key={e.id} value={e.id}>{e.title}</option>)}</select><select name="asset_id" aria-label="Choose the related device or website"><option value="">No device or website selected</option>{assets.data?.map(a => <option key={a.id} value={a.id}>{a.name}</option>)}</select><input name="cve_id" aria-label="CVE identifier, if known" placeholder="CVE number (optional)" pattern="CVE-[0-9]{4}-[0-9]{4,}"/><textarea name="description" aria-label="Describe what you observed" required minLength={5} placeholder="What did you see, and why might it matter?"/><textarea name="remediation" aria-label="Suggested next step, if known" placeholder="Possible next step (optional)"/><button className="button secondary"><Plus size={14}/> Save for review</button></form> : <div className="inline-notice"><FileCheck2 size={15}/> Save the information that supports your concern first. Your finding starts unconfirmed and needs a different person to review it.</div>)}
        <div className="finding-list">{findings.data?.map(finding => <div className="finding-row" key={finding.id}><span className={`severity-dot ${finding.severity}`}/><div><strong>{finding.title}{finding.known_exploited && <span className="kev-badge">Known exploited · CISA KEV</span>}</strong><small>{finding.cve_id ? `${finding.cve_id} · ` : ''}{finding.description}</small></div><span className={`severity-label ${finding.severity}`}>{finding.severity}</span><span className={`status-pill ${finding.status === 'confirmed' ? 'approved' : 'pending'}`}>{finding.status}</span><FindingAnalysis finding={finding} canWrite={canWrite}/><FindingReview finding={finding} user={user}/></div>)}{!findings.data?.length && <div className="quiet-empty">No findings have been entered</div>}</div>
      </section>
    </div>
  </>;
}

function FindingReview({ finding, user }: { finding: Finding; user: User }) {
  const [open, setOpen] = useState(false);
  const [note, setNote] = useState('');
  const client = useQueryClient();
  const allowed = ['platform_admin', 'security_admin', 'analyst', 'auditor'].includes(user.role) && user.id !== finding.created_by && finding.status === 'unverified';
  const evidence = useQuery({ queryKey: ['evidence-content', finding.evidence_id], queryFn: () => api<{ content: string; content_hash: string; integrity_status: string }>(`/evidence/${finding.evidence_id}/content`), enabled: open });
  const mutation = useMutation({ mutationFn: (decision: 'approved' | 'rejected') => api(`/findings/${finding.id}/verify`, { method: 'POST', body: JSON.stringify({ decision, note }) }), onSuccess: () => { setOpen(false); void client.invalidateQueries(); } });
  if (!allowed) return null;
  return <><button className="text-button review-button" onClick={() => setOpen(true)}>Review evidence</button>{open && <div className="modal-backdrop" role="presentation" onMouseDown={event => { if (event.target === event.currentTarget) setOpen(false); }}><section className="review-modal" role="dialog" aria-modal="true" aria-labelledby={`review-${finding.id}`}><div className="panel-heading"><div><div className="eyebrow">INDEPENDENT HUMAN REVIEW</div><h2 id={`review-${finding.id}`}>{finding.title}</h2></div><button className="icon-button" onClick={() => setOpen(false)} aria-label="Close"><X size={17}/></button></div><p className="review-description">{finding.description}</p>{evidence.isLoading ? <div className="inline-loading"><span className="spinner"/> Checking evidence integrity</div> : evidence.isError ? <div className="form-error">{(evidence.error as Error).message}</div> : <><div className="review-hash"><FileCheck2 size={14}/> SHA-256 {evidence.data?.content_hash}<span>{evidence.data?.integrity_status}</span></div><pre className="evidence-preview">{evidence.data?.content}</pre><label className="review-note">Review note<textarea value={note} onChange={event => setNote(event.target.value)} rows={3} placeholder="Record what you checked and any limitations"/></label><div className="approval-actions"><button className="button danger-outline" disabled={mutation.isPending || note.trim().length < 5} onClick={() => mutation.mutate('rejected')}><X size={14}/> Reject finding</button><button className="button primary" disabled={mutation.isPending || note.trim().length < 5 || evidence.data?.integrity_status !== 'valid'} onClick={() => mutation.mutate('approved')}><Check size={14}/> Confirm finding</button></div>{mutation.isError && <div className="form-error">{(mutation.error as Error).message}</div>}</>}</section></div>}</>;
}

function Approvals({ user }: { user: User }) {
  const query = useQuery({ queryKey: ['approvals'], queryFn: () => api<Approval[]>('/approvals') });
  const client = useQueryClient();
  const [error, setError] = useState('');
  const decide = useMutation({ mutationFn: ({ id, decision }: { id: string; decision: 'approved' | 'rejected' }) => api(`/approvals/${id}/decision`, { method: 'POST', body: JSON.stringify({ decision }) }), onSuccess: () => { setError(''); void client.invalidateQueries(); }, onError: e => setError((e as Error).message) });
  const allowed = ['platform_admin', 'security_admin'].includes(user.role);
  return <><Header eyebrow="CONTROL PLANE / HUMAN AUTHORIZATION" title="Approvals" description="Review written authorization requests with two-person control."/>{error && <div className="notice error">{error}</div>}{query.isLoading ? <Loading/> : query.isError ? <ErrorPanel error={query.error}/> : query.data?.length ? <section className="approval-list">{query.data.map(item => <ApprovalCard key={item.id} item={item} user={user} allowed={allowed} deciding={decide.isPending} onDecision={decision => decide.mutate({ id: item.id, decision })}/>)}</section> : <section className="panel empty-panel"><EmptyState icon={<FileCheck2/>} title="No requests to review" text="Authorization requests from this workspace will appear here."/></section>}</>;
}

function ApprovalCard({ item, user, allowed, deciding, onDecision }: { item: Approval; user: User; allowed: boolean; deciding: boolean; onDecision: (decision: 'approved' | 'rejected') => void }) {
  const engagement = useQuery({ queryKey: ['engagement', item.engagement_id], queryFn: () => api<Engagement>(`/engagements/${item.engagement_id}`) });
  const canDecide = allowed && item.status === 'pending' && item.requested_by !== user.id;
  return <article className="panel approval-card"><div className="approval-icon"><FileCheck2 size={18}/></div><div className="approval-body"><div className="approval-top"><div><div className="eyebrow">{item.action.replaceAll('_', ' ')}</div><h2>{engagement.data?.name ?? 'Engagement authorization'}</h2></div><AuthStatus status={item.status}/></div><p>{item.rationale}</p><div className="approval-meta"><span><Clock3 size={13}/> Requested {new Date(item.created_at).toLocaleString()}</span><span><Users size={13}/> {item.requested_by === user.id ? 'Requested by you' : 'Requested by another operator'}</span></div>{item.status === 'pending' && item.requested_by === user.id && <div className="inline-notice"><Shield size={15}/> Another administrator must review this request.</div>}{canDecide && <div className="approval-actions"><button className="button danger-outline" disabled={deciding} onClick={() => onDecision('rejected')}><X size={14}/> Reject</button><button className="button primary" disabled={deciding} onClick={() => onDecision('approved')}><Check size={14}/> Approve request</button></div>}</div></article>;
}

function FindingAnalysis({ finding, canWrite }: { finding: Finding; canWrite: boolean }) {
  const client = useQueryClient();
  const runtime = useQuery({ queryKey: ['agents'], queryFn: () => api<AgentRuntime>('/agents'), refetchInterval: 10000 });
  const available = runtime.data?.items.filter(agent => agent.status === 'available') ?? [];
  const [agentId, setAgentId] = useState('');
  const selected = available.find(agent => agent.id === agentId) ?? available[0];
  const [message, setMessage] = useState('');
  const mutation = useMutation({
    mutationFn: () => api<AgentTask>('/agents/analyze', { method: 'POST', body: JSON.stringify({ finding_id: finding.id, agent_id: selected?.id }) }),
    onSuccess: task => { setMessage(`Queued ${task.agent_id.replaceAll('_', ' ')} review`); void client.invalidateQueries({ queryKey: ['agent-tasks'] }); },
    onError: error => setMessage((error as Error).message),
  });
  if (!canWrite) return null;
  return <div className="finding-agent-action"><select aria-label={`Choose an advisor for ${finding.title}`} value={selected?.id ?? agentId} onChange={event => setAgentId(event.target.value)} disabled={!available.length || mutation.isPending}><option value="">{available.length ? 'Choose advisor' : 'Runtime offline'}</option>{available.map(agent => <option key={agent.id} value={agent.id}>{agent.name}</option>)}</select><button className="text-button review-button" disabled={!selected || mutation.isPending} onClick={() => { setMessage(''); mutation.mutate(); }}>{mutation.isPending ? 'Queueing…' : 'Ask advisor'}</button>{message && <small role="status">{message}</small>}</div>;
}

function AgentControl() {
  const query = useQuery({ queryKey: ['agents'], queryFn: () => api<AgentRuntime>('/agents'), refetchInterval: 10000 });
  const tasks = useQuery({ queryKey: ['agent-tasks'], queryFn: () => api<AgentTask[]>('/agents/tasks'), refetchInterval: data => data.state.data?.some(task => task.status === 'queued' || task.status === 'running') ? 3000 : 15000 });
  const available = query.data?.items.filter(agent => agent.status === 'available').length ?? 0;
  const runtimeReady = query.data?.runtime.status === 'available';
  return <><Header eyebrow="INTELLIGENCE / RUNTIME STATUS" title="Agent control" description="Ten specialist roles share the registered worker and configured model. Status follows live heartbeats."/><section className="agent-banner"><div className="agent-banner-icon"><Bot size={20}/></div><div><strong>{runtimeReady ? `Shared advisory runtime online · ${available}/10 roles ready` : 'No agent runtime connected'}</strong><p>{runtimeReady ? `Ollama · ${query.data?.runtime.model}. Reviews use stored finding evidence only; agents cannot run tools or verify findings.` : query.data?.items[0]?.reason ?? 'Waiting for worker and model status.'}</p></div><span className={`status-pill ${runtimeReady ? 'approved' : 'rejected'}`}><i/>{runtimeReady ? 'Online' : 'Offline'}</span></section>{query.isLoading ? <Loading/> : query.isError ? <ErrorPanel error={query.error}/> : <div className="agent-grid">{query.data?.items.map(agent => <div className="panel agent-card" key={agent.id}><div className="agent-card-icon"><Bot size={18}/></div><span className={`status-pill ${agent.status === 'available' ? 'approved' : 'neutral'}`}>{agent.status === 'available' ? 'Available' : 'Unavailable'}</span><h3>{agent.name}</h3><p>{agent.focus}. {agent.reason}</p><small>{agent.id}{agent.last_heartbeat ? ` · ${new Date(agent.last_heartbeat).toLocaleTimeString()}` : ''}</small></div>)}</div>}<section className="panel agent-history"><div className="panel-heading"><div><div className="eyebrow">PERSISTED MODEL TASKS</div><h2>Analysis history</h2></div><span className="mini-count">{tasks.data?.length ?? 0}</span></div>{tasks.isLoading ? <div className="inline-loading"><span className="spinner"/>Loading analysis history</div> : tasks.isError ? <div className="form-error">{(tasks.error as Error).message}</div> : tasks.data?.length ? <div className="agent-task-list">{tasks.data.map(task => <article className="agent-task-card" key={task.id}><div className="agent-task-top"><strong>{task.agent_id.replaceAll('_', ' ')}</strong><span className={`status-pill ${task.status === 'completed' ? 'approved' : task.status === 'failed' ? 'rejected' : 'pending'}`}>{task.status}</span></div><p>{task.output?.summary ?? task.error ?? 'Waiting for the worker to process this task.'}</p>{task.output && <div className="agent-task-meta"><span>Evidence {task.output.evidence_consistency.replaceAll('_', ' ')}</span><span>Confidence {task.output.confidence}</span><span>Model {task.model}</span></div>}</article>)}</div> : <div className="quiet-empty">No model tasks have been requested. Start an advisory review from a saved finding when a worker and Ollama model are online.</div>}</section></>;
}

function UsersPage({ user }: { user: User }) {
  const client = useQueryClient();
  const query = useQuery({ queryKey: ['users'], queryFn: () => api<ManagedUser[]>('/users'), enabled: ['platform_admin', 'security_admin'].includes(user.role) });
  const [message, setMessage] = useState('');
  const create = useMutation({ mutationFn: (body: unknown) => api<ManagedUser>('/users', { method: 'POST', body: JSON.stringify(body) }), onSuccess: () => { setMessage('User added. Share their initial password securely.'); void client.invalidateQueries({ queryKey: ['users'] }); }, onError: e => setMessage((e as Error).message) });
  const promote = useMutation({ mutationFn: (id: string) => api<ManagedUser>(`/users/${id}/role`, { method: 'PATCH', body: JSON.stringify({ role: 'operator' }) }), onSuccess: () => { setMessage('Operator access approved.'); void client.invalidateQueries({ queryKey: ['users'] }); }, onError: e => setMessage((e as Error).message) });
  function submit(event: FormEvent<HTMLFormElement>) { event.preventDefault(); const data = Object.fromEntries(new FormData(event.currentTarget).entries()) as Record<string, string>; const parsed = schemas.user.safeParse(data); if (!parsed.success) { setMessage(parsed.error.issues[0]?.message ?? 'Check the user details'); return; } create.mutate(parsed.data); event.currentTarget.reset(); }
  if (!['platform_admin', 'security_admin'].includes(user.role)) return <ErrorPanel error={new Error('Insufficient permissions')}/>;
  return <><Header eyebrow="ADMINISTRATION / IDENTITY" title="Users & access" description="New email-verified accounts start as read-only viewers. Promote an account after reviewing its access request."/><section className="detail-grid"><div className="panel"><div className="panel-heading"><div><div className="eyebrow">ADD ACCOUNT</div><h2>Invite a workspace user</h2></div><Users size={17} className="muted-icon"/></div><form className="form-stack compact-form" onSubmit={submit}><label>Email<input name="email" type="email" required placeholder="reviewer@company.com"/></label><label>Temporary password<input name="password" type="password" minLength={14} required placeholder="14+ characters, upper/lowercase, number and symbol"/></label><label>Role<select name="role"><option value="security_admin">Security administrator</option><option value="operator">Red team operator</option><option value="analyst">Blue team analyst</option><option value="researcher">Security researcher</option><option value="auditor">Auditor</option><option value="viewer">Read only viewer</option>{user.role === 'platform_admin' && <option value="platform_admin">Platform administrator</option>}</select></label>{message && <div className="form-hint">{message}</div>}<button className="button primary" disabled={create.isPending}><Plus size={14}/>{create.isPending ? 'Adding…' : 'Add user'}</button><small className="form-hint">Passwords are stored as Argon2 hashes. Local users complete email-code verification when SMTP is configured.</small></form></div><div className="panel"><div className="panel-heading"><div><div className="eyebrow">WORKSPACE MEMBERS</div><h2>Accounts</h2></div><span className="mini-count">{query.data?.length ?? 0}</span></div>{query.isLoading ? <div className="inline-loading"><span className="spinner"/> Loading users</div> : query.data?.map(member => <div className="data-row" key={member.id}><span className="avatar">{member.email.slice(0,1).toUpperCase()}</span><strong>{member.email}</strong><span>{member.role.replaceAll('_',' ')}</span><small>{!member.email_verified_at ? 'Email not verified' : !member.approved_at ? 'Awaiting approval' : member.is_active ? 'Active' : 'Disabled'}</small>{member.approved_at === null && member.email_verified_at && <button className="button secondary" disabled={promote.isPending} onClick={() => promote.mutate(member.id)}>Approve operator access</button>}</div>)}</div></section></>;
}

function AssetsPage() {
  const query = useQuery({
    queryKey: ['all-assets'],
    queryFn: async () => {
      const engagements = await api<Engagement[]>('/engagements');
      const groups = await Promise.all(engagements.map(async engagement => ({
        engagement,
        assets: await api<Asset[]>(`/engagements/${engagement.id}/assets`),
      })));
      return groups.flatMap(group => group.assets.map(asset => ({ ...asset, engagement_name: group.engagement.name })));
    },
  });
  return <>
    <Header eyebrow="ASSESSMENT / ATTACK SURFACE" title="Attack surface" description="Devices and websites registered by operators within authorized assessments."/>
    {query.isLoading ? <Loading/> : query.isError ? <ErrorPanel error={query.error}/> : query.data?.length ? <section className="panel list-panel"><div className="table-head"><span>ASSET</span><span>TYPE</span><span>IMPORTANCE</span><span>ASSESSMENT</span><span/></div>{query.data.map(asset => <Link className="table-row" to={`/engagements/${asset.engagement_id}`} key={asset.id}><div className="table-main"><span className="engagement-symbol"><Globe2 size={16}/></span><span><strong>{asset.name}</strong><small>{asset.source.replaceAll('_', ' ')}</small></span></div><div className="table-secondary">{asset.asset_type}</div><div><span className={`status-pill ${asset.criticality === 'critical' || asset.criticality === 'high' ? 'pending' : 'neutral'}`}><i/>{asset.criticality}</span></div><div className="table-secondary">{asset.engagement_name}</div><ChevronRight size={16} className="row-chevron"/></Link>)}</section> : <section className="panel empty-panel"><EmptyState icon={<Globe2/>} title="No assets registered" text="Add a device or website from an assessment after authorization has been approved." action={<Link className="text-button" to="/engagements">Open assessments <ArrowUpRight size={14}/></Link>}/></section>}
  </>;
}

function FindingsPage({ user }: { user: User }) {
  const query = useQuery({
    queryKey: ['all-findings'],
    queryFn: async () => {
      const engagements = await api<Engagement[]>('/engagements');
      const groups = await Promise.all(engagements.map(async engagement => ({
        engagement,
        findings: await api<Finding[]>(`/engagements/${engagement.id}/findings`),
      })));
      return groups.flatMap(group => group.findings.map(finding => ({ ...finding, engagement_name: group.engagement.name })));
    },
  });
  const canWrite = useCanWrite(user.role);
  return <>
    <Header eyebrow="ASSESSMENT / REVIEWED OBSERVATIONS" title="Findings" description="Operator-recorded observations linked to saved evidence."/>
    {query.isLoading ? <Loading/> : query.isError ? <ErrorPanel error={query.error}/> : query.data?.length ? <section className="approval-list">{query.data.map(finding => <article className="panel approval-card" key={finding.id}><div className={`approval-icon ${finding.severity === 'critical' || finding.severity === 'high' ? 'high' : ''}`}><ShieldAlert size={18}/></div><div className="approval-body"><div className="approval-top"><div><div className="eyebrow">{finding.engagement_name}</div><h2>{finding.title}</h2></div><span className={`status-pill ${finding.status === 'confirmed' ? 'approved' : finding.status === 'rejected' ? 'rejected' : 'pending'}`}><i/>{finding.status}</span></div><p>{finding.description}</p><div className="approval-meta"><span>Severity: {finding.severity}</span><span>Confidence: {finding.confidence}</span>{finding.cve_id && <span>CVE: {finding.cve_id}</span>}</div><div className="approval-actions"><FindingReview finding={finding} user={user}/><FindingAnalysis finding={finding} canWrite={canWrite}/></div></div></article>)}</section> : <section className="panel empty-panel"><EmptyState icon={<ShieldAlert/>} title="No findings recorded" text="Findings are created inside an assessment and must be linked to saved evidence." action={<Link className="text-button" to="/engagements">Open assessments <ArrowUpRight size={14}/></Link>}/></section>}
  </>;
}

function EvidencePage() {
  const query = useQuery({
    queryKey: ['all-evidence'],
    queryFn: async () => {
      const engagements = await api<Engagement[]>('/engagements');
      const groups = await Promise.all(engagements.map(async engagement => ({
        engagement,
        evidence: await api<Evidence[]>(`/engagements/${engagement.id}/evidence`),
      })));
      return groups.flatMap(group => group.evidence.map(item => ({ ...item, engagement_name: group.engagement.name })));
    },
  });
  return <>
    <Header eyebrow="TRUST & EVIDENCE / INTEGRITY" title="Digital forensics" description="Review collected notes and files, verify their SHA-256 integrity, and preserve a record of evidence access."/>
    {query.isLoading ? <Loading/> : query.isError ? <ErrorPanel error={query.error}/> : query.data?.length ? <section className="panel list-panel"><div className="table-head"><span>EVIDENCE</span><span>SOURCE</span><span>INTEGRITY</span><span>ASSESSMENT</span><span/></div>{query.data.map(item => <div className="table-row" key={item.id}><Link className="table-main" to={`/engagements/${item.engagement_id}`}><span className="engagement-symbol"><FileCheck2 size={16}/></span><span><strong>{item.title}</strong><small>{item.original_filename ?? item.collection_method.replaceAll('_', ' ')}</small></span></Link><div className="table-secondary">{item.source}</div><div><span className={`status-pill ${item.integrity_status === 'valid' ? 'approved' : item.integrity_status === 'tampered' ? 'rejected' : 'pending'}`}><i/>{item.integrity_status}</span></div><div className="table-secondary">{item.engagement_name}</div>{item.original_filename ? <a className="text-button" href={`/api/v1/evidence/${item.id}/artifact`} download title={`Download ${item.original_filename}`}><Download size={15}/></a> : <Link to={`/engagements/${item.engagement_id}`}><ChevronRight size={16} className="row-chevron"/></Link>}</div>)}</section> : <section className="panel empty-panel"><EmptyState icon={<FileCheck2/>} title="No evidence saved" text="Evidence is stored inside authorized assessments and recorded with a SHA-256 hash." action={<Link className="text-button" to="/engagements">Open assessments <ArrowUpRight size={14}/></Link>}/></section>}
  </>;
}

function ServerMonitoringPage() {
  const query = useQuery({ queryKey: ['host-health'], queryFn: () => api<HostHealth[]>('/telemetry/hosts'), refetchInterval: 30000 });
  return <><Header eyebrow="OPERATIONS / HOST HEALTH" title="Server monitoring" description="Health signals from enrolled Linux servers. A stale heartbeat means ARES has not heard from that host recently."/>
    {query.isLoading ? <Loading/> : query.isError ? <ErrorPanel error={query.error}/> : query.data?.length ? <section className="agent-grid">{query.data.map(host => <article className="panel agent-card" key={host.id}><div className="agent-card-icon"><Server size={18}/></div><span className={`status-pill ${host.status === 'online' ? 'approved' : 'rejected'}`}><i/>{host.status}</span><h3>{host.host_name}</h3><p>{host.platform} · agent {host.agent_version}</p><div className="data-list"><div className="data-row"><strong>CPU</strong><span>{host.cpu_percent.toFixed(1)}%</span></div><div className="data-row"><strong>Memory</strong><span>{host.memory_percent.toFixed(1)}%</span></div><div className="data-row"><strong>Disk</strong><span>{host.disk_percent.toFixed(1)}%</span></div></div><small>Last heartbeat {new Date(host.heartbeat_at).toLocaleString()}</small></article>)}</section> : <section className="panel empty-panel"><EmptyState icon={<Server/>} title="No servers enrolled" text="Set ARES_HOST_MONITOR_TENANT_ID and a unique ARES_HOST_MONITOR_INGEST_KEY, then install ops/host-monitor/ares_host_agent.py on each Linux server using a dedicated low-privilege service account."/></section>}
  </>;
}

function IntegrationsPage({ user }: { user: User }) {
  const kev = useQuery({ queryKey: ['integration-kev'], queryFn: () => api<{ catalog_version: string | null; synced_at: string | null; entries_count: number }>('/integrations/kev/status') });
  const defender = useQuery({ queryKey: ['integration-defender'], queryFn: () => api<{ enabled: boolean; imported_cases: number; last_import_at: string | null; last_sync_at: string | null; last_error_at: string | null; last_error_code: string | null; sync_interval_seconds: number }>('/integrations/defender-xdr') });
  const wazuh = useQuery({ queryKey: ['integration-wazuh'], queryFn: () => api<{ configured: boolean; imported_alerts: number; latest_alert_at: string | null }>('/integrations/wazuh/status') });
  const client = useQueryClient();
  const sync = useMutation({
    mutationFn: () => api<unknown>('/integrations/defender-xdr/sync', { method: 'POST' }),
    onSuccess: () => void client.invalidateQueries({ queryKey: ['integration-defender'] }),
  });
  const canSync = ['platform_admin', 'security_admin'].includes(user.role);
  return <>
    <Header eyebrow="ADMINISTRATION / EXTERNAL SERVICES" title="Integrations" description="View live integration status. Synchronization never changes authorization or bypasses human review."/>
    <section className="agent-grid">
      <article className="panel agent-card"><div className="agent-card-icon"><ShieldCheck size={18}/></div><span className={`status-pill ${kev.data?.entries_count ? 'approved' : 'neutral'}`}><i/>{kev.data?.entries_count ? 'Synced' : 'No catalog'}</span><h3>Known Exploited Vulnerabilities</h3><p>{kev.data?.entries_count ? `${kev.data.entries_count.toLocaleString()} catalog entries` : 'No KEV catalog entries are currently loaded.'}</p><small>{kev.data?.synced_at ? `Synced ${new Date(kev.data.synced_at).toLocaleString()}` : 'Waiting for synchronization'}</small></article>
      <article className="panel agent-card"><div className="agent-card-icon"><Link2 size={18}/></div><span className={`status-pill ${defender.data?.enabled ? 'approved' : 'neutral'}`}><i/>{defender.data?.enabled ? 'Enabled' : 'Disabled'}</span><h3>Microsoft Defender XDR</h3><p>{defender.data ? `${defender.data.imported_cases} imported cases · every ${defender.data.sync_interval_seconds}s` : 'Checking status…'}</p><small>{defender.data?.last_sync_at ? `Last sync ${new Date(defender.data.last_sync_at).toLocaleString()}` : defender.data?.last_error_code ?? 'Not synchronized'}</small>{defender.data?.enabled && canSync && <button type="button" className="button secondary" disabled={sync.isPending} onClick={() => sync.mutate()} style={{ marginTop: 12 }}>{sync.isPending ? 'Synchronizing…' : 'Sync now'}</button>}{sync.isError && <div className="form-error" style={{ marginTop: 8 }}>{(sync.error as Error).message}</div>}</article>
      <article className="panel agent-card"><div className="agent-card-icon"><Activity size={18}/></div><span className={`status-pill ${wazuh.data?.configured ? 'approved' : 'neutral'}`}><i/>{wazuh.isError ? 'Status unavailable' : wazuh.data?.configured ? 'Receiver configured' : 'Not configured'}</span><h3>Wazuh Linux alerts</h3><p>{wazuh.data?.configured ? `${wazuh.data.imported_alerts.toLocaleString()} alerts imported as cases` : 'Forward selected Wazuh alerts to ARES for analyst review.'}</p><small>{wazuh.data?.latest_alert_at ? `Latest alert ${new Date(wazuh.data.latest_alert_at).toLocaleString()}` : 'No alert receipt recorded yet'}</small>{wazuh.isError && <div className="form-error" style={{ marginTop: 8 }}>{(wazuh.error as Error).message}</div>}<p>Configured does not confirm the Wazuh manager is forwarding. ARES does not run commands or block activity.</p><Link className="text-button" to="/cases">Review cases <ArrowUpRight size={13}/></Link></article>
    </section>
  </>;
}

function AuditPage() {
  const query = useQuery({ queryKey: ['audit-log'], queryFn: () => api<Array<{ id: string; user_id: string | null; action: string; resource_type: string; resource_id: string | null; detail: Record<string, unknown>; created_at: string }>>('/audit') });
  return <>
    <Header eyebrow="ADMINISTRATION / ACTIVITY" title="Audit log" description="A tamper-auditable record of workspace actions."/>
    {query.isLoading ? <Loading/> : query.isError ? <ErrorPanel error={query.error}/> : query.data?.length ? <section className="panel list-panel"><div className="table-head"><span>ACTION</span><span>RESOURCE</span><span>ACTOR</span><span>TIME</span><span/></div>{query.data.map(item => <div className="table-row" key={item.id}><div className="table-main"><span className="engagement-symbol"><ScrollText size={16}/></span><span><strong>{item.action.replaceAll('_', ' ')}</strong><small>{Object.keys(item.detail ?? {}).length ? JSON.stringify(item.detail) : 'No additional detail'}</small></span></div><div className="table-secondary">{item.resource_type}{item.resource_id ? ` · ${item.resource_id.slice(0, 8)}` : ''}</div><code className="table-secondary">{item.user_id ? item.user_id.slice(0, 8) : 'system'}</code><div className="table-secondary">{new Date(item.created_at).toLocaleString()}</div><span/></div>)}</section> : <section className="panel empty-panel"><EmptyState icon={<ScrollText/>} title="No audit events" text="Workspace actions will be recorded here."/></section>}
  </>;
}

function SettingsPage({ user }: { user: User }) {
  const readiness = useQuery({ queryKey: ['readiness'], queryFn: () => api<{ status: string }>('/ready') });
  return <>
    <Header eyebrow="ADMINISTRATION / WORKSPACE" title="Settings" description="Workspace identity and service information."/>
    <section className="detail-grid">
      <article className="panel"><div className="panel-heading"><div><div className="eyebrow">WORKSPACE</div><h2>{user.tenant_name}</h2></div><Settings size={17} className="muted-icon"/></div><div className="data-list"><div className="data-row"><strong>Signed-in account</strong><span>{user.email}</span></div><div className="data-row"><strong>Role</strong><span>{user.role.replaceAll('_', ' ')}</span></div><div className="data-row"><strong>Email verification</strong><span>{user.email_verified_at ? 'Verified' : 'Not verified'}</span></div><div className="data-row"><strong>Operator access</strong><span>{user.approved_at ? 'Approved' : 'Pending'}</span></div></div></article>
      <article className="panel"><div className="panel-heading"><div><div className="eyebrow">SERVICE</div><h2>Control plane</h2></div><ShieldCheck size={17} className="muted-icon"/></div><div className="data-list"><div className="data-row"><strong>API status</strong><span>{readiness.isLoading ? 'Checking' : readiness.data?.status === 'ready' ? 'Ready' : 'Degraded'}</span></div><div className="data-row"><strong>Routing</strong><span>Hash routes enabled</span></div><div className="data-row"><strong>Automated scans</strong><span>Disabled</span></div></div></article>
    </section>
  </>;
}

function EmptyState({ icon, title, text, action, compact = false }: { icon: ReactNode; title: string; text: string; action?: ReactNode; compact?: boolean }) {
  return <div className={`empty-state ${compact ? 'compact' : ''}`}><div className="empty-icon">{icon}</div><strong>{title}</strong><p>{text}</p>{action}</div>;
}

function Loading() { return <div className="panel loading-panel"><span className="spinner"/> Loading workspace data</div>; }
function ErrorPanel({ error }: { error: Error | null }) { return <div className="panel error-panel"><ShieldAlert size={18}/><div><strong>Could not load this workspace</strong><p>{error?.message ?? 'Please try again in a moment.'}</p></div></div>; }

export default function App() {
  const query = useQuery({ queryKey: ['auth'], queryFn: () => api<User>('/auth/me'), retry: false });
  return <AuthGate><Shell user={query.data!}/></AuthGate>;
}
