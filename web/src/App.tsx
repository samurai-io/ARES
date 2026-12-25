import React, { useCallback, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { api, setToken } from "./api";
import { Shell } from "./layout/Shell";
import { AuthState, NAV_ITEMS, pageFromPath, PageId, Project } from "./lib/types";
import { AssistantChat, useAssistantState } from "./pages/AssistantPage";
import { AgentsPage, AutomationPage, MemoryPage, SkillsPage, ToolsMcpPage } from "./pages/AutomationPages";
import { DashboardPage } from "./pages/DashboardPage";
import { PacketsPage, SIEMPage, SOCPage } from "./pages/DefensePages";
import { MLPage } from "./pages/MLPage";
import { HelpPage, LlmModelsPage, LogsPage, SecurityPage, SettingsPage } from "./pages/SystemPages";
import { BlueTeamPage, RedTeamPage, ReverseEngPage } from "./pages/TeamsPages";
import { FirstRunWizard } from "./pages/Wizard";
import { AssetsPage, FindingsPage, GraphPage, ReportsEvidencePage, TasksPage, TrafficPage } from "./pages/WorkPages";
import { GRCPage } from "./pages/GRCPage";
import { Icon } from "./ui/icons";
import { Badge, Btn, ErrorState, inputCls, LoadingState } from "./ui/primitives";

interface AppNotice {
  text: string;
  err: boolean;
}

interface WorkspaceData {
  dashboard: any;
  projects: Project[];
  tasks: any[];
  assetGraph: any;
  findings: any[];
  evidence: any[];
  traffic: any[];
  agents: any[];
  profiles: any[];
  bindings: Record<string, string>;
  llmHealth: any[];
  llmUsage: any;
  mcpServers: any[];
  tools: any[];
  toolUnlocks: any[];
  skills: any[];
  skillGaps: any[];
  rules: any[];
  approvals: any[];
  lessons: any[];
  activity: any[];
  audit: any[];
  triggers: any[];
  schedules: any[];
  settingsData: any;
  socSummary: any;
  socAlerts: any[];
  socIncidents: any[];
  siemEvents: any[];
  siemRules: any[];
  packetCaptures: any[];
  packetStatus: any;
}

const EMPTY_DATA: WorkspaceData = {
  dashboard: null,
  projects: [],
  tasks: [],
  assetGraph: { assets: [], edges: [] },
  findings: [],
  evidence: [],
  traffic: [],
  agents: [],
  profiles: [],
  bindings: {},
  llmHealth: [],
  llmUsage: null,
  mcpServers: [],
  tools: [],
  toolUnlocks: [],
  skills: [],
  skillGaps: [],
  rules: [],
  approvals: [],
  lessons: [],
  activity: [],
  audit: [],
  triggers: [],
  schedules: [],
  settingsData: null,
  socSummary: null,
  socAlerts: [],
  socIncidents: [],
  siemEvents: [],
  siemRules: [],
  packetCaptures: [],
  packetStatus: null,
};

function readBoolPref(key: string, fallback: boolean): boolean {
  try {
    const v = localStorage.getItem(key);
    if (v === "true") return true;
    if (v === "false") return false;
  } catch {
    // Ignore storage errors.
  }
  return fallback;
}

function AuthenticatedApp({
  authState,
  onAuthChange,
  onLogout,
  wizardOpen,
  setWizardOpen,
}: {
  authState: AuthState;
  onAuthChange: (s: AuthState) => void;
  onLogout: () => void;
  wizardOpen: boolean;
  setWizardOpen: (v: boolean) => void;
}) {
  const [page, setPage] = useState<PageId>(() => pageFromPath(window.location.pathname));
  const [collapsed, setCollapsed] = useState<boolean>(() => readBoolPref("ares_sidebar_collapsed", false));
  const [mobileOpen, setMobileOpen] = useState(false);
  const [advanced, setAdvanced] = useState<boolean>(() => readBoolPref("ares_advanced_mode", false));
  const [assistantOpen, setAssistantOpen] = useState(false);
  const [initialTaskId, setInitialTaskId] = useState<string | undefined>(undefined);

  const [data, setData] = useState<WorkspaceData>(EMPTY_DATA);
  const [loadingData, setLoadingData] = useState(true);
  const [loadError, setLoadError] = useState("");
  const [sseLive, setSseLive] = useState(false);
  const [stopping, setStopping] = useState(false);
  const [notice, setNotice] = useState<AppNotice | null>(null);
  const [livePacket, setLivePacket] = useState<any | null>(null);

  const notify = useCallback((text: string, err = false) => {
    setNotice({ text, err });
    window.setTimeout(() => {
      setNotice((cur) => (cur?.text === text ? null : cur));
    }, 5500);
  }, []);

  const navigate = useCallback((next: PageId) => {
    const item = NAV_ITEMS.find((n) => n.id === next) || NAV_ITEMS[0];
    setPage(next);
    if (window.location.pathname !== item.path) {
      window.history.pushState({ page: next }, "", item.path);
    }
    if (next === "assistant") {
      setAssistantOpen(false);
    }
    window.scrollTo({ top: 0, behavior: "auto" });
  }, []);

  useEffect(() => {
    const onPop = () => setPage(pageFromPath(window.location.pathname));
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);

  useEffect(() => {
    try {
      localStorage.setItem("ares_sidebar_collapsed", String(collapsed));
    } catch {
      // Ignore storage errors.
    }
  }, [collapsed]);

  useEffect(() => {
    try {
      localStorage.setItem("ares_advanced_mode", String(advanced));
    } catch {
      // Ignore storage errors.
    }
  }, [advanced]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && assistantOpen) {
        setAssistantOpen(false);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [assistantOpen]);

  const refreshAll = useCallback(async () => {
    setLoadError("");
    try {
      const [
        status,
        dashboard,
        projects,
        tasks,
        assetGraph,
        findings,
        evidence,
        traffic,
        agents,
        profiles,
        bindings,
        llmHealth,
        llmUsage,
        mcpServers,
        tools,
        toolUnlocks,
        skills,
        skillGaps,
        rules,
        approvals,
        lessons,
        activity,
        audit,
        triggers,
        schedules,
        settingsData,
        socSummary,
        socAlerts,
        socIncidents,
        siemEvents,
        siemRules,
        packetCaptures,
        packetStatus,
      ] = await Promise.all([
        api<AuthState>("/api/auth/status"),
        api("/api/dashboard"),
        api<Project[]>("/api/projects"),
        api<any[]>("/api/tasks"),
        api("/api/assets/graph"),
        api<any[]>("/api/findings"),
        api<any[]>("/api/evidence"),
        api<any[]>("/api/traffic"),
        api<any[]>("/api/agents"),
        api<any[]>("/api/llm/profiles"),
        api<Record<string, string>>("/api/llm/bindings"),
        api<any[]>("/api/llm/health"),
        api("/api/llm/usage"),
        api<any[]>("/api/mcp/servers"),
        api<any[]>("/api/tools"),
        api<any[]>("/api/tools/unlocks"),
        api<any[]>("/api/skills"),
        api<any[]>("/api/skills/gaps"),
        api<any[]>("/api/targets/rules"),
        api<any[]>("/api/approvals"),
        api<any[]>("/api/lessons"),
        api<any[]>("/api/activity?limit=100"),
        api<any[]>("/api/audit?limit=200"),
        api<any[]>("/api/triggers"),
        api<any[]>("/api/schedules"),
        api("/api/settings"),
        api("/api/soc/summary"),
        api<any[]>("/api/soc/alerts?limit=200"),
        api<any[]>("/api/soc/incidents"),
        api<any[]>("/api/siem/events?limit=200"),
        api<any[]>("/api/siem/rules"),
        api<any[]>("/api/packets/captures"),
        api("/api/packets/status"),
      ]);
      onAuthChange(status);
      setData({
        dashboard,
        projects: projects || [],
        tasks: tasks || [],
        assetGraph: assetGraph || { assets: [], edges: [] },
        findings: findings || [],
        evidence: evidence || [],
        traffic: traffic || [],
        agents: agents || [],
        profiles: profiles || [],
        bindings: bindings || {},
        llmHealth: llmHealth || [],
        llmUsage,
        mcpServers: mcpServers || [],
        tools: tools || [],
        toolUnlocks: toolUnlocks || [],
        skills: skills || [],
        skillGaps: skillGaps || [],
        rules: rules || [],
        approvals: approvals || [],
        lessons: lessons || [],
        activity: activity || [],
        audit: audit || [],
        triggers: triggers || [],
        schedules: schedules || [],
        settingsData,
        socSummary,
        socAlerts: socAlerts || [],
        socIncidents: socIncidents || [],
        siemEvents: siemEvents || [],
        siemRules: siemRules || [],
        packetCaptures: packetCaptures || [],
        packetStatus,
      });
    } catch (e: any) {
      const msg = e?.message || "Could not load workspace data from the backend.";
      setLoadError(msg);
      notify(msg, true);
    } finally {
      setLoadingData(false);
    }
  }, [notify, onAuthChange]);

  useEffect(() => {
    refreshAll();
  }, [refreshAll]);

  // Single shared Personal Assistant conversation used by both /assistant and floating drawer.
  const assistant = useAssistantState(refreshAll);

  useEffect(() => {
    const es = new EventSource("/api/events");
    es.onopen = () => setSseLive(true);
    es.onerror = () => setSseLive(false);
    es.addEventListener("activity", (ev: MessageEvent) => {
      try {
        const item = JSON.parse(ev.data);
        if (item?.kind === "packet_captured") {
          if (item?.metadata?.packet) setLivePacket(item.metadata.packet);
          return;
        }
        setData((prev) => ({ ...prev, activity: [...prev.activity.slice(-149), item] }));
        if (["task_completed", "task_cancelled", "task_incomplete", "emergency_kill"].includes(item?.kind)) {
          api<any[]>("/api/tasks").then((tasks) => setData((prev) => ({ ...prev, tasks: tasks || [] }))).catch(() => {});
          api<any[]>("/api/findings").then((findings) => setData((prev) => ({ ...prev, findings: findings || [] }))).catch(() => {});
          api("/api/dashboard").then((dashboard) => setData((prev) => ({ ...prev, dashboard }))).catch(() => {});
        }
        if (["soc_alert", "capture_finished"].includes(item?.kind)) {
          api("/api/soc/summary").then((socSummary) => setData((prev) => ({ ...prev, socSummary }))).catch(() => {});
          api<any[]>("/api/soc/alerts?limit=200").then((socAlerts) => setData((prev) => ({ ...prev, socAlerts: socAlerts || [] }))).catch(() => {});
          api<any[]>("/api/packets/captures").then((packetCaptures) => setData((prev) => ({ ...prev, packetCaptures: packetCaptures || [] }))).catch(() => {});
          api<any[]>("/api/siem/events?limit=200").then((siemEvents) => setData((prev) => ({ ...prev, siemEvents: siemEvents || [] }))).catch(() => {});
        }
      } catch {
        // Ignore malformed event payloads safely.
      }
    });
    return () => es.close();
  }, []);

  async function handleStopAll() {
    setStopping(true);
    try {
      const res = await api<{ stopped: number }>("/api/stop", { method: "POST", body: JSON.stringify({}) });
      notify(res.stopped > 0 ? `Stopped ${res.stopped} active task(s).` : "Nothing is running right now.");
      await refreshAll();
    } catch (e: any) {
      notify(e?.message || "Could not stop active tasks.", true);
    } finally {
      setStopping(false);
    }
  }

  function openTasks(taskId?: string) {
    setInitialTaskId(taskId);
    setAssistantOpen(false);
    navigate("tasks");
  }

  const activeTasks = data.tasks.filter((t) => ["queued", "running", "paused"].includes(t.status));
  const pendingApprovals = data.approvals.filter((a) => a.status === "pending").length;

  return (
    <Shell
      authState={authState}
      page={page}
      navigate={navigate}
      collapsed={collapsed}
      setCollapsed={setCollapsed}
      mobileOpen={mobileOpen}
      setMobileOpen={setMobileOpen}
      advanced={advanced}
      setAdvanced={setAdvanced}
      sseLive={sseLive}
      activeTaskCount={activeTasks.length}
      pendingApprovals={pendingApprovals}
      openAlerts={data.socSummary?.open_alerts || 0}
      stopping={stopping}
      onStopAll={handleStopAll}
      onLogout={onLogout}
      onOpenAssistant={() => setAssistantOpen(true)}
      assistantOpen={assistantOpen}
      notice={notice}
      onDismissNotice={() => setNotice(null)}
    >
      {loadingData ? (
        <LoadingState label="Loading ARES X workspace…" />
      ) : (
        <div className="space-y-5">
          {loadError && <ErrorState message={loadError} onRetry={refreshAll} />}

          {page === "dashboard" && (
            <DashboardPage
              dashboard={data.dashboard}
              tasks={data.tasks}
              findings={data.findings}
              projects={data.projects}
              llmHealth={data.llmHealth}
              activity={data.activity}
              advanced={advanced}
              navigate={navigate}
              onOpenWizard={() => setWizardOpen(true)}
            />
          )}

          {page === "assistant" && (
            <AssistantChat
              state={assistant}
              projects={data.projects}
              activeTasks={activeTasks}
              activity={data.activity}
              onOpenTasks={openTasks}
              onOpenSecurity={() => navigate("security")}
            />
          )}

          {page === "tasks" && (
            <TasksPage
              tasks={data.tasks}
              projects={data.projects}
              profiles={data.profiles}
              agents={data.agents}
              findings={data.findings}
              advanced={advanced}
              initialTaskId={initialTaskId}
              refresh={refreshAll}
              notify={notify}
              navigate={navigate}
            />
          )}

          {page === "assets" && <AssetsPage assetGraph={data.assetGraph} refresh={refreshAll} notify={notify} />}

          {page === "graph" && <GraphPage tasks={data.tasks} assetGraph={data.assetGraph} notify={notify} />}

          {page === "findings" && (
            <FindingsPage
              findings={data.findings}
              tasks={data.tasks}
              evidence={data.evidence}
              traffic={data.traffic}
              refresh={refreshAll}
              notify={notify}
            />
          )}

          {page === "reports" && (
            <ReportsEvidencePage tasks={data.tasks} evidence={data.evidence} refresh={refreshAll} notify={notify} />
          )}

          {page === "grc" && (
            <GRCPage
              projects={data.projects}
              role={authState.role}
              beginnerMode={authState.beginner_mode}
              notify={notify}
            />
          )}

          {page === "traffic" && (
            <TrafficPage
              traffic={data.traffic}
              tasks={data.tasks}
              beginnerMode={authState.beginner_mode}
              refresh={refreshAll}
              notify={notify}
            />
          )}

          {page === "soc" && (
            <SOCPage
              summary={data.socSummary}
              alerts={data.socAlerts}
              incidents={data.socIncidents}
              refresh={refreshAll}
              notify={notify}
              navigate={navigate}
            />
          )}

          {page === "siem" && (
            <SIEMPage
              events={data.siemEvents}
              rules={data.siemRules}
              refresh={refreshAll}
              notify={notify}
            />
          )}

          {page === "packets" && (
            <PacketsPage
              captures={data.packetCaptures}
              liveStatus={data.packetStatus}
              livePacket={livePacket}
              refresh={refreshAll}
              notify={notify}
            />
          )}

          {page === "ml" && (
            <MLPage
              captures={data.packetCaptures}
              refresh={refreshAll}
              notify={notify}
              navigate={navigate}
            />
          )}

          {page === "red_team" && (
            <RedTeamPage
              beginnerMode={authState.beginner_mode}
              projects={data.projects}
              tasks={data.tasks}
              agents={data.agents}
              refresh={refreshAll}
              notify={notify}
              navigate={navigate}
            />
          )}

          {page === "blue_team" && (
            <BlueTeamPage
              beginnerMode={authState.beginner_mode}
              projects={data.projects}
              tasks={data.tasks}
              agents={data.agents}
              refresh={refreshAll}
              notify={notify}
              navigate={navigate}
            />
          )}

          {page === "reverse_eng" && (
            <ReverseEngPage
              beginnerMode={authState.beginner_mode}
              projects={data.projects}
              tasks={data.tasks}
              agents={data.agents}
              refresh={refreshAll}
              notify={notify}
              navigate={navigate}
            />
          )}

          {page === "agents" && (
            <AgentsPage
              agents={data.agents}
              tools={data.tools}
              mcpServers={data.mcpServers}
              profiles={data.profiles}
              refresh={refreshAll}
              notify={notify}
              navigate={navigate}
            />
          )}

          {page === "tools" && (
            <ToolsMcpPage
              tools={data.tools}
              mcpServers={data.mcpServers}
              agents={data.agents}
              toolUnlocks={data.toolUnlocks}
              beginnerMode={authState.beginner_mode}
              refresh={refreshAll}
              notify={notify}
            />
          )}

          {page === "skills" && (
            <SkillsPage skills={data.skills} gaps={data.skillGaps} refresh={refreshAll} notify={notify} />
          )}

          {page === "memory" && (
            <MemoryPage lessons={data.lessons} tasks={data.tasks} refresh={refreshAll} notify={notify} />
          )}

          {page === "automation" && (
            <AutomationPage schedules={data.schedules} triggers={data.triggers} refresh={refreshAll} notify={notify} />
          )}

          {page === "llm" && (
            <LlmModelsPage
              profiles={data.profiles}
              bindings={data.bindings}
              llmHealth={data.llmHealth}
              advanced={advanced}
              refresh={refreshAll}
              notify={notify}
            />
          )}

          {page === "logs" && <LogsPage activity={data.activity} audit={data.audit} advanced={advanced} />}

          {page === "security" && (
            <SecurityPage
              projects={data.projects}
              rules={data.rules}
              approvals={data.approvals}
              refresh={refreshAll}
              notify={notify}
            />
          )}

          {page === "settings" && (
            <SettingsPage
              authState={authState}
              settingsData={data.settingsData}
              advanced={advanced}
              refresh={refreshAll}
              notify={notify}
            />
          )}

          {page === "help" && <HelpPage onOpenWizard={() => setWizardOpen(true)} />}
        </div>
      )}

      {/* Floating drawer sharing the exact same Personal Assistant conversation */}
      {assistantOpen && page !== "assistant" && (
        <div className="fixed inset-0 z-40 flex justify-end bg-black/60 backdrop-blur-[1px]">
          <button
            type="button"
            aria-label="Close Personal Assistant drawer"
            className="flex-1 cursor-default"
            onClick={() => setAssistantOpen(false)}
          />
          <aside
            role="dialog"
            aria-modal="true"
            aria-label="Personal Assistant"
            className="flex h-full w-full max-w-lg flex-col border-l border-[#262D3D] bg-[#0B0D12] p-4 shadow-2xl"
          >
            <div className="mb-3 flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Icon name="assistant" className="h-4 w-4 text-[#60A5FA]" />
                <span className="text-sm font-semibold text-[#F2F4F8]">Personal Assistant (same conversation)</span>
              </div>
              <div className="flex items-center gap-1.5">
                <Btn variant="ghost" size="sm" onClick={() => navigate("assistant")}>
                  Full page
                </Btn>
                <button
                  type="button"
                  aria-label="Close assistant"
                  onClick={() => setAssistantOpen(false)}
                  className="flex h-8 w-8 items-center justify-center rounded-lg text-[#9AA3B2] hover:bg-[#1B212E] hover:text-[#F2F4F8]"
                >
                  <Icon name="x" className="h-4 w-4" />
                </button>
              </div>
            </div>
            <div className="min-h-0 flex-1 overflow-y-auto">
              <AssistantChat
                state={assistant}
                projects={data.projects}
                activeTasks={activeTasks}
                activity={data.activity}
                onOpenTasks={openTasks}
                onOpenSecurity={() => {
                  setAssistantOpen(false);
                  navigate("security");
                }}
                compact
              />
            </div>
          </aside>
        </div>
      )}

      <FirstRunWizard
        open={wizardOpen}
        authState={authState}
        onClose={() => setWizardOpen(false)}
        onComplete={refreshAll}
      />
    </Shell>
  );
}

function App() {
  const [authState, setAuthState] = useState<AuthState | null>(null);
  const [wizardOpen, setWizardOpen] = useState(false);

  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [authBusy, setAuthBusy] = useState(false);
  const [authError, setAuthError] = useState("");

  const refreshAuth = useCallback(async () => {
    try {
      const status = await api<AuthState>("/api/auth/status");
      setAuthState(status);
      if (status.needs_setup) {
        setWizardOpen(true);
      }
    } catch {
      setAuthState({
        needs_setup: false,
        authenticated: false,
        sandbox_mode: "unknown",
        egress_mode: "unknown",
        beginner_mode: true,
      });
    }
  }, []);

  useEffect(() => {
    refreshAuth();
  }, [refreshAuth]);

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    setAuthBusy(true);
    setAuthError("");
    try {
      const res = await api<{ token: string }>("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({ username, password }),
      });
      setToken(res.token);
      setPassword("");
      await refreshAuth();
    } catch (err: any) {
      setAuthError(err?.message || "Sign in failed. Check your username and password.");
    } finally {
      setAuthBusy(false);
    }
  }

  async function handleLogout() {
    try {
      await api("/api/auth/logout", { method: "POST" });
    } catch {
      // Clear local token even if request fails.
    }
    setToken("");
    setWizardOpen(false);
    setAuthState((s) => (s ? { ...s, authenticated: false } : s));
  }

  if (!authState) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#0B0D12] px-4 text-sm text-[#9AA3B2]">
        <LoadingState label="Connecting to ARES X…" />
      </div>
    );
  }

  if (!authState.authenticated) {
    const sandboxOff = authState.sandbox_mode !== "required";
    return (
      <div className="flex min-h-screen flex-col bg-[#0B0D12] text-[#F2F4F8]">
        {sandboxOff && authState.sandbox_mode !== "unknown" && (
          <div
            role="alert"
            className="flex flex-wrap items-center justify-center gap-2 border-b border-[#EF4444]/60 bg-[#7F1D1D] px-4 py-2 text-xs font-medium text-[#FEE2E2]"
          >
            <Icon name="alert" className="h-4 w-4 shrink-0 text-[#FCA5A5]" />
            <span>
              <strong>Sandbox is OFF ({authState.sandbox_mode}).</strong> Set{" "}
              <code className="rounded bg-black/30 px-1 font-mono">ARES_SANDBOX=required</code> for normal use.
            </span>
          </div>
        )}

        <main className="flex flex-1 items-center justify-center px-4 py-10">
          <div className="w-full max-w-md rounded-2xl border border-[#262D3D] bg-[#141821] p-7 shadow-2xl sm:p-8">
            <div className="flex items-center gap-3">
              <span className="flex h-10 w-10 items-center justify-center rounded-xl bg-[#2563EB] text-base font-bold text-white shadow">
                A
              </span>
              <div>
                <div className="text-base font-semibold tracking-tight text-[#F2F4F8]">ARES X</div>
                <div className="text-xs text-[#9AA3B2]">Beginner-Friendly Security Console</div>
              </div>
            </div>

            <div className="mt-4 flex flex-wrap gap-2">
              <Badge tone={authState.beginner_mode ? "emerald" : "amber"} icon={authState.beginner_mode ? "shield" : "alert"}>
                {authState.beginner_mode ? "Safe Beginner Mode" : "Advanced Mode"}
              </Badge>
              <Badge tone={authState.sandbox_mode === "required" ? "blue" : "red"} icon="lock">
                Sandbox: {authState.sandbox_mode}
              </Badge>
            </div>

            {authState.needs_setup ? (
              <div className="mt-6 space-y-4">
                <h1 className="text-xl font-semibold text-[#F2F4F8]">Welcome to ARES X</h1>
                <p className="text-sm leading-relaxed text-[#9AA3B2]">
                  Let&apos;s finish your first-run setup in four short steps: admin account, AI model (with connection test),
                  authorized target, and your first safe task.
                </p>
                <Btn variant="primary" className="w-full" onClick={() => setWizardOpen(true)}>
                  <Icon name="shield" className="h-4 w-4" />
                  Launch first-run wizard
                </Btn>
              </div>
            ) : (
              <form onSubmit={handleLogin} className="mt-6 space-y-4">
                <h1 className="text-xl font-semibold text-[#F2F4F8]">Sign in</h1>
                <div>
                  <label htmlFor="login-user" className="mb-1 block text-xs font-medium text-[#F2F4F8]">
                    Username
                  </label>
                  <input
                    id="login-user"
                    autoComplete="username"
                    className={inputCls}
                    required
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                  />
                </div>
                <div>
                  <label htmlFor="login-pass" className="mb-1 block text-xs font-medium text-[#F2F4F8]">
                    Password
                  </label>
                  <input
                    id="login-pass"
                    type="password"
                    autoComplete="current-password"
                    className={inputCls}
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                  />
                </div>
                {authError && <ErrorState message={authError} />}
                <Btn variant="primary" type="submit" disabled={authBusy} className="w-full">
                  {authBusy ? "Signing in…" : "Sign in"}
                </Btn>
              </form>
            )}
          </div>
        </main>

        <FirstRunWizard
          open={wizardOpen}
          authState={authState}
          onClose={() => setWizardOpen(false)}
          onComplete={refreshAuth}
        />
      </div>
    );
  }

  return (
    <AuthenticatedApp
      authState={authState}
      onAuthChange={setAuthState}
      onLogout={handleLogout}
      wizardOpen={wizardOpen}
      setWizardOpen={setWizardOpen}
    />
  );
}

createRoot(document.getElementById("root")!).render(<App />);
