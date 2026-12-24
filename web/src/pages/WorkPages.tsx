import React, { useEffect, useState } from "react";
import { api, downloadReport } from "../api";
import { TASK_TEMPLATES } from "../lib/glossary";
import { PageId, Project } from "../lib/types";
import { Icon } from "../ui/icons";
import { Badge, Btn, Card, EmptyState, ErrorState, GraphSVG, inputCls, statusBadge, TermHint } from "../ui/primitives";

/* ─────────────────────────── 3. TASKS ─────────────────────────── */
export function TasksPage({
  tasks,
  projects,
  profiles,
  agents,
  findings,
  advanced,
  initialTaskId,
  refresh,
  notify,
  navigate,
}: {
  tasks: any[];
  projects: Project[];
  profiles: any[];
  agents: any[];
  findings: any[];
  advanced: boolean;
  initialTaskId?: string;
  refresh: () => Promise<void>;
  notify: (m: string, e?: boolean) => void;
  navigate: (p: PageId) => void;
}) {
  const verified = projects.filter((p) => p.verification_status === "verified" && p.permission_recorded_at);
  const [showNew, setShowNew] = useState(tasks.length === 0);
  const [projectId, setProjectId] = useState(verified[0]?.id || "");
  const [title, setTitle] = useState(TASK_TEMPLATES[0].title);
  const [goal, setGoal] = useState(TASK_TEMPLATES[0].goal);
  const [workflow, setWorkflow] = useState(TASK_TEMPLATES[0].workflow);
  const [concurrency, setConcurrency] = useState(2);
  const [tokenBudget, setTokenBudget] = useState(0);
  const [chain, setChain] = useState<string[]>([]);
  const [selected, setSelected] = useState<any | null>(null);
  const [transcript, setTranscript] = useState<any[]>([]);
  const [agentFilter, setAgentFilter] = useState("");
  const [steerNote, setSteerNote] = useState("");
  const [search, setSearch] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!projectId && verified.length) setProjectId(verified[0].id);
  }, [verified.length, projectId]);

  useEffect(() => {
    if (initialTaskId) inspect(initialTaskId);
  }, [initialTaskId]);

  async function inspect(id: string) {
    try {
      const [g, tr] = await Promise.all([
        api(`/api/tasks/${id}/graph`),
        api(`/api/tasks/${id}/transcript${agentFilter ? `?agent_id=${encodeURIComponent(agentFilter)}` : ""}`),
      ]);
      setSelected(g);
      setTranscript(tr || []);
    } catch (e: any) {
      notify(e.message, true);
    }
  }

  async function loadTranscript(id: string, ag: string) {
    try {
      const tr = await api(`/api/tasks/${id}/transcript${ag ? `?agent_id=${encodeURIComponent(ag)}` : ""}`);
      setTranscript(tr || []);
    } catch (e: any) {
      notify(e.message, true);
    }
  }

  function applyTemplate(tplId: string) {
    const t = TASK_TEMPLATES.find((x) => x.id === tplId);
    if (!t) return;
    setTitle(t.title);
    setGoal(t.goal);
    setWorkflow(t.workflow);
    const matching = verified.find((p) => p.kind === t.kind);
    if (matching) setProjectId(matching.id);
  }

  async function createTask(e: React.FormEvent) {
    e.preventDefault();
    const proj = verified.find((p) => p.id === projectId);
    if (!proj) {
      notify("Verify a project under Scope & Approvals before launching a task.", true);
      return;
    }
    setBusy(true);
    try {
      const scope = [proj.kind === "local_repo" ? `workspace://${proj.target}` : proj.target];
      const created = await api("/api/tasks", {
        method: "POST",
        body: JSON.stringify({
          project_id: proj.id,
          title,
          goal,
          scope,
          workflow,
          concurrency,
          token_budget: advanced ? tokenBudget : 0,
          provider_chain: advanced ? chain : [],
          rotate_providers: true,
        }),
      });
      await refresh();
      setShowNew(false);
      await inspect(created.id);
      notify(`Task "${created.title}" queued.`);
    } catch (err: any) {
      notify(err.message, true);
    } finally {
      setBusy(false);
    }
  }

  const q = search.trim().toLowerCase();
  const filtered = tasks.filter((t) => !q || `${t.title} ${t.goal} ${t.id}`.toLowerCase().includes(q));

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="relative min-w-[220px] flex-1 max-w-sm">
          <Icon name="search" className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[#9AA3B2]" />
          <input className={`${inputCls} pl-9`} placeholder="Search tasks…" value={search} onChange={(e) => setSearch(e.target.value)} />
        </div>
        <Btn variant="primary" onClick={() => setShowNew((v) => !v)}>
          <Icon name={showNew ? "x" : "plus"} className="h-4 w-4" />
          {showNew ? "Hide form" : "New task"}
        </Btn>
      </div>

      {showNew && (
        <Card title="Create a new task" subtitle="Start with a safe template. Only verified targets with recorded permission can run.">
          {verified.length === 0 ? (
            <EmptyState
              icon="shield"
              title="No verified target yet"
              description="Add a website or local repo and prove ownership before starting a task."
              action={<Btn variant="primary" size="sm" onClick={() => navigate("security")}>Go to Scope & Approvals</Btn>}
            />
          ) : (
            <form onSubmit={createTask} className="space-y-4">
              <div>
                <div className="mb-2 text-xs font-medium text-[#9AA3B2]">Safe starter templates</div>
                <div className="grid gap-2.5 sm:grid-cols-3">
                  {TASK_TEMPLATES.map((tpl) => (
                    <button
                      key={tpl.id}
                      type="button"
                      onClick={() => applyTemplate(tpl.id)}
                      className={`rounded-xl border p-3 text-left transition ${
                        workflow === tpl.workflow && title.toLowerCase().includes(tpl.title.split(" ")[0].toLowerCase())
                          ? "border-[#3B82F6] bg-[#3B82F6]/15"
                          : "border-[#262D3D] bg-[#0B0D12] hover:border-[#374157]"
                      }`}
                    >
                      <div className="text-sm font-semibold text-[#F2F4F8]">{tpl.title}</div>
                      <div className="mt-0.5 text-xs text-[#9AA3B2]">{tpl.summary}</div>
                    </button>
                  ))}
                </div>
              </div>
              <div className="grid gap-3 md:grid-cols-2">
                <div>
                  <label htmlFor="task-proj" className="mb-1 block text-xs font-medium text-[#F2F4F8]">
                    Verified target <TermHint term="scope" />
                  </label>
                  <select id="task-proj" className={inputCls} value={projectId} onChange={(e) => setProjectId(e.target.value)} required>
                    {verified.map((p) => (
                      <option key={p.id} value={p.id}>{p.name} ({p.target})</option>
                    ))}
                  </select>
                </div>
                <div>
                  <label htmlFor="task-title" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Task title</label>
                  <input id="task-title" className={inputCls} required value={title} onChange={(e) => setTitle(e.target.value)} />
                </div>
              </div>
              <div>
                <label htmlFor="task-goal" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Goal</label>
                <textarea id="task-goal" rows={3} className={inputCls} required value={goal} onChange={(e) => setGoal(e.target.value)} />
              </div>

              {advanced && (
                <div className="grid gap-3 rounded-xl border border-[#262D3D] bg-[#0B0D12] p-4 md:grid-cols-2">
                  <div>
                    <label htmlFor="task-lanes" className="mb-1 block text-xs font-medium text-[#9AA3B2]">Worker lanes (1–8)</label>
                    <input id="task-lanes" type="number" min={1} max={8} className={inputCls} value={concurrency} onChange={(e) => setConcurrency(Number(e.target.value))} />
                  </div>
                  <div>
                    <label htmlFor="task-budget" className="mb-1 block text-xs font-medium text-[#9AA3B2]">Token budget (0 = policy default)</label>
                    <input id="task-budget" type="number" min={0} className={inputCls} value={tokenBudget} onChange={(e) => setTokenBudget(Number(e.target.value))} />
                  </div>
                  <div className="md:col-span-2">
                    <div className="mb-1 text-xs font-medium text-[#9AA3B2]">LLM provider chain</div>
                    <div className="flex flex-wrap gap-1.5">
                      {profiles.length === 0 ? <span className="text-xs text-[#9AA3B2]">No profiles configured.</span> : profiles.map((p) => {
                        const on = chain.includes(p.id);
                        return (
                          <button
                            key={p.id}
                            type="button"
                            onClick={() => setChain(on ? chain.filter((x) => x !== p.id) : [...chain, p.id])}
                            className={`rounded-lg border px-2.5 py-1 text-xs ${on ? "border-[#3B82F6] bg-[#3B82F6]/20 text-[#BFDBFE]" : "border-[#374157] text-[#9AA3B2]"}`}
                          >
                            {p.name}
                          </button>
                        );
                      })}
                    </div>
                  </div>
                </div>
              )}

              <Btn variant="primary" type="submit" disabled={busy}>
                <Icon name="tasks" className="h-4 w-4" />
                {busy ? "Starting…" : "Start task"}
              </Btn>
            </form>
          )}
        </Card>
      )}

      <Card title={`Tasks (${filtered.length})`} subtitle="Click a task to inspect its status, controls, and agent transcript.">
        {!filtered.length ? (
          <EmptyState
            icon="tasks"
            title="No tasks found"
            description="Create a task using one of the safe templates above."
            action={<Btn variant="primary" size="sm" onClick={() => setShowNew(true)}>New task</Btn>}
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[600px] text-left text-sm">
              <thead className="border-b border-[#262D3D] text-xs text-[#9AA3B2]">
                <tr>
                  <th className="pb-2 pr-3 font-medium">Task</th>
                  <th className="pb-2 pr-3 font-medium">Status</th>
                  <th className="pb-2 pr-3 font-medium">Findings</th>
                  {advanced && <th className="pb-2 pr-3 font-medium">Usage</th>}
                  <th className="pb-2 font-medium">Updated</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#262D3D]">
                {filtered.map((t) => {
                  const st = statusBadge(t.status);
                  const fCount = findings.filter((f) => f.task_id === t.id).length;
                  return (
                    <tr
                      key={t.id}
                      onClick={() => inspect(t.id)}
                      className={`cursor-pointer transition hover:bg-[#1B212E] ${selected?.task?.id === t.id ? "bg-[#1B212E]" : ""}`}
                    >
                      <td className="py-3 pr-3">
                        <div className="font-medium text-[#F2F4F8]">{t.title}</div>
                        <div className="line-clamp-1 text-xs text-[#9AA3B2]">{t.goal}</div>
                      </td>
                      <td className="py-3 pr-3"><Badge tone={st.tone} icon={st.icon}>{t.status}</Badge></td>
                      <td className="py-3 pr-3 text-xs tabular-nums text-[#F2F4F8]">{fCount}</td>
                      {advanced && <td className="py-3 pr-3 text-xs tabular-nums text-[#9AA3B2]">{t.tokens_used} tok · {t.turns_used} turns</td>}
                      <td className="py-3 text-xs text-[#9AA3B2]">{t.updated_at ? new Date(t.updated_at).toLocaleString() : "—"}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      {selected && (
        <Card
          title={selected.task.title}
          subtitle={`Scope: ${(selected.task.scope || []).join(", ") || "none"} · Phase: ${selected.task.phase}`}
          action={
            <div className="flex flex-wrap gap-1.5">
              <Btn size="sm" onClick={() => api(`/api/tasks/${selected.task.id}/pause`, { method: "POST" }).then(() => inspect(selected.task.id)).catch((e) => notify(e.message, true))}>Pause</Btn>
              <Btn size="sm" onClick={() => api(`/api/tasks/${selected.task.id}/resume`, { method: "POST" }).then(() => inspect(selected.task.id)).catch((e) => notify(e.message, true))}>Resume</Btn>
              <Btn variant="danger" size="sm" onClick={() => api(`/api/tasks/${selected.task.id}/cancel`, { method: "POST" }).then(() => inspect(selected.task.id)).catch((e) => notify(e.message, true))}>Cancel</Btn>
              <Btn size="sm" onClick={() => downloadReport(selected.task.id, "md").catch((e) => notify(e.message, true))}><Icon name="download" className="h-3.5 w-3.5" />MD</Btn>
              <Btn size="sm" onClick={() => downloadReport(selected.task.id, "json").catch((e) => notify(e.message, true))}>JSON</Btn>
            </div>
          }
        >
          <div className="space-y-4">
            {selected.task.summary && <p className="rounded-lg border border-[#262D3D] bg-[#0B0D12] p-3 text-sm text-[#E2E6EE]">{selected.task.summary}</p>}
            <form
              className="flex flex-col gap-2 sm:flex-row"
              onSubmit={async (e) => {
                e.preventDefault();
                if (!steerNote.trim()) return;
                try {
                  await api(`/api/tasks/${selected.task.id}/steer`, { method: "POST", body: JSON.stringify({ note: steerNote }) });
                  setSteerNote("");
                  await inspect(selected.task.id);
                  notify("Guidance attached to task.");
                } catch (err: any) {
                  notify(err.message, true);
                }
              }}
            >
              <input className={inputCls} placeholder="Attach a steering note for this task…" value={steerNote} onChange={(e) => setSteerNote(e.target.value)} />
              <Btn variant="secondary" type="submit" className="shrink-0">Send note</Btn>
            </form>

            <div>
              <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-sm font-semibold text-[#F2F4F8]">
                  Task transcript <span className="text-xs font-normal text-[#9AA3B2]">(shows which specialized agent worked)</span>
                </h3>
                <select
                  aria-label="Filter transcript by agent"
                  className="min-h-[34px] rounded-lg border border-[#374157] bg-[#0B0D12] px-2.5 text-xs text-[#F2F4F8]"
                  value={agentFilter}
                  onChange={(e) => {
                    setAgentFilter(e.target.value);
                    loadTranscript(selected.task.id, e.target.value);
                  }}
                >
                  <option value="">All agents</option>
                  {agents.map((a) => (
                    <option key={a.id} value={a.id}>{a.name}</option>
                  ))}
                </select>
              </div>
              <div className="max-h-72 space-y-2 overflow-y-auto rounded-xl border border-[#262D3D] bg-[#0B0D12] p-3">
                {!transcript.length ? (
                  <p className="py-4 text-center text-xs text-[#9AA3B2]">No transcript events for this filter yet.</p>
                ) : (
                  transcript.slice().reverse().map((ev: any) => (
                    <div key={ev.id} className="border-b border-[#262D3D] pb-2 text-xs last:border-0 last:pb-0">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-[#60A5FA]">{ev.agent_id || "system"} <span className="font-normal text-[#9AA3B2]">[{ev.kind}]</span></span>
                        <span className="tabular-nums text-[#9AA3B2]">{ev.created_at ? new Date(ev.created_at).toLocaleTimeString() : ""}</span>
                      </div>
                      <p className="mt-0.5 text-[#F2F4F8]">{ev.message}</p>
                    </div>
                  ))
                )}
              </div>
            </div>
          </div>
        </Card>
      )}
    </div>
  );
}

/* ─────────────────────────── 4. ASSETS ─────────────────────────── */
export function AssetsPage({
  assetGraph,
  refresh,
  notify,
}: {
  assetGraph: any;
  refresh: () => Promise<void>;
  notify: (m: string, e?: boolean) => void;
}) {
  const [kind, setKind] = useState("domain");
  const [value, setValue] = useState("");
  const [owner, setOwner] = useState("");
  const [company, setCompany] = useState("");
  const [importText, setImportText] = useState("");
  const [busy, setBusy] = useState(false);

  const assets = assetGraph?.assets || [];
  const edges = assetGraph?.edges || [];

  return (
    <div className="space-y-5">
      <div className="grid gap-5 md:grid-cols-2">
        <Card title={<span>Add asset <TermHint term="asset graph" /></span>} subtitle="Record a domain, IP, service, endpoint, repo, or host.">
          <form
            className="space-y-3"
            onSubmit={async (e) => {
              e.preventDefault();
              try {
                await api("/api/assets", { method: "POST", body: JSON.stringify({ kind, value, owner }) });
                setValue("");
                await refresh();
                notify("Asset saved.");
              } catch (err: any) {
                notify(err.message, true);
              }
            }}
          >
            <div className="grid gap-2 sm:grid-cols-[140px_1fr]">
              <select className={inputCls} value={kind} onChange={(e) => setKind(e.target.value)} aria-label="Asset kind">
                {["domain", "ip", "service", "endpoint", "repo", "host"].map((k) => <option key={k}>{k}</option>)}
              </select>
              <input className={inputCls} required placeholder="api.example.org" value={value} onChange={(e) => setValue(e.target.value)} />
            </div>
            <input className={inputCls} placeholder="Owner / team" value={owner} onChange={(e) => setOwner(e.target.value)} />
            <Btn variant="primary" type="submit">Save asset</Btn>
          </form>
        </Card>

        <Card title="Register company / organization" subtitle="Group related assets under one organization.">
          <form
            className="space-y-3"
            onSubmit={async (e) => {
              e.preventDefault();
              try {
                await api("/api/companies", { method: "POST", body: JSON.stringify({ name: company }) });
                setCompany("");
                await refresh();
                notify("Company saved.");
              } catch (err: any) {
                notify(err.message, true);
              }
            }}
          >
            <input className={inputCls} required placeholder="Organization name" value={company} onChange={(e) => setCompany(e.target.value)} />
            <Btn variant="primary" type="submit">Add company</Btn>
          </form>
        </Card>
      </div>

      <Card title="Import assets" subtitle="Paste CSV, JSON array, or Nmap XML (-oX). Imported assets are recorded only; no scan runs.">
        <div className="space-y-3">
          <input
            type="file"
            accept=".csv,.json,.xml"
            aria-label="Choose asset import file"
            className="text-xs text-[#9AA3B2]"
            onChange={async (e) => {
              const f = e.target.files?.[0];
              if (f) setImportText(await f.text());
              e.target.value = "";
            }}
          />
          <textarea className={`${inputCls} font-mono text-xs`} rows={4} placeholder={"kind,value,owner\ndomain,app.example.org,platform"} value={importText} onChange={(e) => setImportText(e.target.value)} />
          <Btn
            variant="primary"
            disabled={busy || !importText.trim()}
            onClick={async () => {
              setBusy(true);
              try {
                const res = await api("/api/assets/import", { method: "POST", headers: { "Content-Type": "text/plain" }, body: importText });
                setImportText("");
                await refresh();
                notify(`Imported ${res.imported} asset(s).`);
              } catch (err: any) {
                notify(err.message, true);
              } finally {
                setBusy(false);
              }
            }}
          >
            <Icon name="upload" className="h-4 w-4" />
            {busy ? "Importing…" : "Import assets"}
          </Btn>
        </div>
      </Card>

      <Card title={`Assets (${assets.length})`} subtitle="Deleting individual assets is not available yet (no DELETE endpoint).">
        {!assets.length ? (
          <EmptyState icon="assets" title="No assets recorded yet" description="Add a domain or import CSV/JSON/Nmap XML above to build your asset inventory." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[460px] text-left text-sm">
              <thead className="border-b border-[#262D3D] text-xs text-[#9AA3B2]">
                <tr><th className="pb-2 pr-3">Kind</th><th className="pb-2 pr-3">Value</th><th className="pb-2">Owner</th></tr>
              </thead>
              <tbody className="divide-y divide-[#262D3D]">
                {assets.map((a: any) => (
                  <tr key={a.id}>
                    <td className="py-2.5 pr-3"><Badge tone="blue">{a.kind}</Badge></td>
                    <td className="py-2.5 pr-3 font-mono text-xs text-[#F2F4F8]">{a.value}</td>
                    <td className="py-2.5 text-xs text-[#9AA3B2]">{a.owner || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <Card title={<span>Asset Graph <TermHint term="asset graph" /></span>}>
        <GraphSVG
          nodes={assets.map((a: any) => ({ id: a.id, label: `${a.kind}: ${a.value}`, group: a.kind }))}
          edges={edges.map((e: any) => ({ from: e.from_asset_id, to: e.to_asset_id, label: e.relation }))}
        />
      </Card>
    </div>
  );
}

/* ─────────────────────────── 5. EXPLORATION GRAPH ─────────────────────────── */
export function GraphPage({
  tasks,
  assetGraph,
  notify,
}: {
  tasks: any[];
  assetGraph: any;
  notify: (m: string, e?: boolean) => void;
}) {
  const [taskId, setTaskId] = useState(tasks[0]?.id || "");
  const [graph, setGraph] = useState<any | null>(null);
  const [err, setErr] = useState("");

  useEffect(() => {
    if (!taskId) {
      setGraph(null);
      return;
    }
    setErr("");
    api(`/api/tasks/${taskId}/graph`)
      .then((g) => setGraph(g))
      .catch((e: any) => {
        setErr(e.message);
        notify(e.message, true);
      });
  }, [taskId]);

  const nodes = graph
    ? [
        { id: graph.task.id, label: graph.task.title, group: "task" },
        ...(graph.goals || []).map((g: any) => ({ id: g.id, label: g.title, group: "goal" })),
        ...(graph.intents || []).map((i: any) => ({ id: i.id, label: i.title || i.agent_id, group: "intent" })),
        ...(graph.facts || []).map((f: any) => ({ id: f.id, label: f.statement, group: "fact" })),
        ...(graph.findings || []).map((f: any) => ({ id: f.id, label: f.title, group: "finding" })),
      ]
    : (assetGraph?.assets || []).map((a: any) => ({ id: a.id, label: `${a.kind}: ${a.value}`, group: a.kind }));

  const edges = graph
    ? [
        ...(graph.goals || []).map((g: any) => ({ from: graph.task.id, to: g.id, label: "goal" })),
        ...(graph.intents || []).map((i: any) => ({ from: i.goal_id || graph.task.id, to: i.id, label: "intent" })),
        ...(graph.facts || []).map((f: any) => ({ from: f.intent_id || f.goal_id || graph.task.id, to: f.id, label: "fact" })),
        ...(graph.findings || []).map((f: any) => ({ from: graph.task.id, to: f.id, label: "finding" })),
      ]
    : (assetGraph?.edges || []).map((e: any) => ({ from: e.from_asset_id, to: e.to_asset_id, label: e.relation }));

  return (
    <div className="space-y-5">
      <Card
        title={<span>Exploration Graph <TermHint term="intent" /></span>}
        subtitle="See how a task breaks into goals, intents, facts, and findings — or view the Asset Graph."
        action={
          <select aria-label="Choose task graph" className="min-h-[36px] rounded-lg border border-[#374157] bg-[#0B0D12] px-3 text-xs text-[#F2F4F8]" value={taskId} onChange={(e) => setTaskId(e.target.value)}>
            <option value="">Asset Graph (overview)</option>
            {tasks.map((t) => <option key={t.id} value={t.id}>Task: {t.title}</option>)}
          </select>
        }
      >
        {err && <div className="mb-3"><ErrorState message={err} /></div>}
        <GraphSVG nodes={nodes} edges={edges} />
      </Card>
    </div>
  );
}

/* ─────────────────────────── 6. FINDINGS ─────────────────────────── */
export function FindingsPage({
  findings,
  tasks,
  evidence,
  traffic,
  refresh,
  notify,
}: {
  findings: any[];
  tasks: any[];
  evidence: any[];
  traffic: any[];
  refresh: () => Promise<void>;
  notify: (m: string, e?: boolean) => void;
}) {
  const [sevFilter, setSevFilter] = useState("");
  const [search, setSearch] = useState("");
  const [showAdd, setShowAdd] = useState(false);
  const [expanded, setExpanded] = useState<string | null>(null);
  const [tier, setTier] = useState("");
  const [form, setForm] = useState({
    task_id: "", title: "", severity: "medium", tested_route: "", preconditions: "",
    outcome: "", measured_impact: "", counterevidence: "", confidence_rationale: "",
    test_bounds: "", remediation: "", evidence_ids: [] as string[], traffic_ids: [] as string[],
  });

  const filtered = findings.filter((f) => {
    const okSev = !sevFilter || (f.severity || "").toLowerCase() === sevFilter;
    const okQ = !search.trim() || `${f.title} ${f.outcome} ${f.tested_route}`.toLowerCase().includes(search.toLowerCase());
    return okSev && okQ;
  });

  async function decide(id: string, status: "verified" | "refuted") {
    try {
      await api(`/api/findings/${id}/verify`, {
        method: "POST",
        body: JSON.stringify({
          status,
          retest_status: status,
          counterevidence: "Reviewed by operator",
          confidence_rationale: "Operator review",
          ...(tier ? { verification_tier: tier } : {}),
        }),
      });
      await refresh();
      notify(`Finding marked ${status}.`);
    } catch (e: any) {
      notify(e.message, true);
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative min-w-[200px] flex-1 max-w-sm">
          <Icon name="search" className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[#9AA3B2]" />
          <input className={`${inputCls} pl-9`} placeholder="Search findings…" value={search} onChange={(e) => setSearch(e.target.value)} />
        </div>
        <select aria-label="Filter by severity" className="min-h-[40px] rounded-lg border border-[#374157] bg-[#141821] px-3 text-xs text-[#F2F4F8]" value={sevFilter} onChange={(e) => setSevFilter(e.target.value)}>
          <option value="">All severities</option>
          {["critical", "high", "medium", "low", "info"].map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
        <div className="ml-auto">
          <Btn variant="primary" onClick={() => setShowAdd((v) => !v)}>
            <Icon name={showAdd ? "x" : "plus"} className="h-4 w-4" />
            {showAdd ? "Close form" : "Add finding"}
          </Btn>
        </div>
      </div>

      {showAdd && (
        <Card title="Record evidence-backed finding" subtitle="Every finding requires proof fields and at least one linked evidence or traffic receipt.">
          <form
            className="grid gap-3 md:grid-cols-2"
            onSubmit={async (e) => {
              e.preventDefault();
              try {
                await api("/api/findings", { method: "POST", body: JSON.stringify({ ...form, task_id: form.task_id || tasks[0]?.id }) });
                setShowAdd(false);
                await refresh();
                notify("Candidate finding recorded.");
              } catch (err: any) {
                notify(err.message, true);
              }
            }}
          >
            <select className={inputCls} required value={form.task_id || tasks[0]?.id || ""} onChange={(e) => setForm({ ...form, task_id: e.target.value })}>
              <option value="">Select task</option>
              {tasks.map((t) => <option key={t.id} value={t.id}>{t.title}</option>)}
            </select>
            <select className={inputCls} value={form.severity} onChange={(e) => setForm({ ...form, severity: e.target.value })}>
              {["critical", "high", "medium", "low", "info"].map((s) => <option key={s}>{s}</option>)}
            </select>
            {(
              [
                ["title", "Title"], ["tested_route", "Tested route"], ["preconditions", "Preconditions"],
                ["outcome", "Observable outcome"], ["measured_impact", "Measured impact"],
                ["counterevidence", "Counterevidence"], ["confidence_rationale", "Confidence rationale"],
                ["test_bounds", "Test bounds"], ["remediation", "How to fix"],
              ] as const
            ).map(([k, lbl]) => (
              <input key={k} className={inputCls} required placeholder={lbl} value={(form as any)[k]} onChange={(e) => setForm({ ...form, [k]: e.target.value })} />
            ))}
            <div className="md:col-span-2 flex flex-wrap gap-1.5 rounded-lg border border-[#262D3D] bg-[#0B0D12] p-2.5 text-xs">
              {evidence.map((ev) => {
                const on = form.evidence_ids.includes(ev.id);
                return (
                  <button key={ev.id} type="button" onClick={() => setForm({ ...form, evidence_ids: on ? form.evidence_ids.filter((x) => x !== ev.id) : [...form.evidence_ids, ev.id] })} className={`rounded border px-2 py-1 ${on ? "border-[#3B82F6] bg-[#3B82F6]/20 text-[#BFDBFE]" : "border-[#374157] text-[#9AA3B2]"}`}>
                    ev: {ev.title}
                  </button>
                );
              })}
              {traffic.map((tr) => {
                const on = form.traffic_ids.includes(tr.id);
                return (
                  <button key={tr.id} type="button" onClick={() => setForm({ ...form, traffic_ids: on ? form.traffic_ids.filter((x) => x !== tr.id) : [...form.traffic_ids, tr.id] })} className={`rounded border px-2 py-1 ${on ? "border-[#10B981] bg-[#10B981]/20 text-[#6EE7B7]" : "border-[#374157] text-[#9AA3B2]"}`}>
                    tr: {tr.method} {tr.target}
                  </button>
                );
              })}
              {!evidence.length && !traffic.length && <span className="text-[#9AA3B2]">Add evidence under Reports & Evidence first.</span>}
            </div>
            <div><Btn variant="primary" type="submit">Save finding</Btn></div>
          </form>
        </Card>
      )}

      <Card title={<span>Findings ({filtered.length}) <TermHint term="verification tier" /></span>} subtitle="Zero confirmed findings is a valid, honest outcome.">
        {!filtered.length ? (
          <EmptyState icon="findings" title="Zero confirmed findings" description="No issues match your filter yet. Run a task or add an evidence-backed candidate." />
        ) : (
          <div className="divide-y divide-[#262D3D]">
            {filtered.map((f) => {
              const sev = statusBadge(f.severity);
              const st = statusBadge(f.status);
              const open = expanded === f.id;
              return (
                <div key={f.id} className="py-3.5 first:pt-0 last:pb-0">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge tone={sev.tone} icon={sev.icon}>{(f.severity || "info").toUpperCase()}</Badge>
                        <button type="button" onClick={() => setExpanded(open ? null : f.id)} className="text-left text-sm font-semibold text-[#F2F4F8] hover:text-[#60A5FA]">
                          {f.title}
                        </button>
                        <Badge tone={st.tone} icon={st.icon}>{f.status}</Badge>
                        {f.verification_tier && f.verification_tier !== "unverified" && (
                          <Badge tone="blue">{String(f.verification_tier).replace(/_/g, " ")}</Badge>
                        )}
                      </div>
                      <p className="mt-1 text-xs text-[#9AA3B2]">{f.outcome || f.proof_basis || "Awaiting evidence"}</p>
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <select aria-label="Verification tier" className="min-h-[34px] rounded-lg border border-[#374157] bg-[#0B0D12] px-2 text-xs text-[#F2F4F8]" value={tier} onChange={(e) => setTier(e.target.value)}>
                        <option value="">Default tier</option>
                        <option value="evidence_linked">evidence linked</option>
                        <option value="reproduced">reproduced</option>
                        <option value="independently_verified">independently verified</option>
                        <option value="operator_confirmed">operator confirmed</option>
                      </select>
                      <Btn size="sm" onClick={() => decide(f.id, "verified")}>Verify</Btn>
                      <Btn variant="danger" size="sm" onClick={() => decide(f.id, "refuted")}>Refute</Btn>
                    </div>
                  </div>
                  {open && (
                    <div className="mt-3 grid gap-2 rounded-xl border border-[#262D3D] bg-[#0B0D12] p-3 text-xs text-[#CBD2DF] md:grid-cols-2">
                      <div><strong className="text-[#F2F4F8]">Route:</strong> {f.tested_route || "—"}</div>
                      <div><strong className="text-[#F2F4F8]">Preconditions:</strong> {f.preconditions || "—"}</div>
                      <div><strong className="text-[#F2F4F8]">Impact:</strong> {f.measured_impact || "—"}</div>
                      <div><strong className="text-[#F2F4F8]">Confidence rationale:</strong> {f.confidence_rationale || "—"}</div>
                      <div><strong className="text-[#F2F4F8]">Counterevidence:</strong> {f.counterevidence || "—"}</div>
                      <div><strong className="text-[#F2F4F8]">Test bounds:</strong> {f.test_bounds || "—"}</div>
                      <div className="md:col-span-2"><strong className="text-[#F2F4F8]">How to fix:</strong> {f.remediation || "—"}</div>
                      <div className="md:col-span-2 text-[#9AA3B2]">Evidence IDs: {(f.evidence_ids || []).join(", ") || "none"} · Traffic IDs: {(f.traffic_ids || []).join(", ") || "none"}</div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </Card>
    </div>
  );
}

/* ─────────────────────────── 7. REPORTS & EVIDENCE ─────────────────────────── */
export function ReportsEvidencePage({
  tasks,
  evidence,
  refresh,
  notify,
}: {
  tasks: any[];
  evidence: any[];
  refresh: () => Promise<void>;
  notify: (m: string, e?: boolean) => void;
}) {
  const [title, setTitle] = useState("");
  const [kind, setKind] = useState("document");
  const [taskId, setTaskId] = useState("");
  const [content, setContent] = useState("");

  return (
    <div className="space-y-5">
      <Card title="Export reports" subtitle="Download proof-first reports linked to evidence and verification tiers.">
        {!tasks.length ? (
          <EmptyState icon="reports" title="No task reports yet" description="Complete or run a task to export Markdown, JSON, or CSV reports." />
        ) : (
          <div className="divide-y divide-[#262D3D]">
            {tasks.map((t) => (
              <div key={t.id} className="flex flex-wrap items-center justify-between gap-2 py-2.5 text-sm">
                <div>
                  <div className="font-medium text-[#F2F4F8]">{t.title}</div>
                  <div className="text-xs text-[#9AA3B2]">{t.status} · {(t.scope || []).join(", ") || "no scope"}</div>
                </div>
                <div className="flex gap-1.5">
                  {(["md", "json", "csv"] as const).map((fmt) => (
                    <Btn key={fmt} size="sm" onClick={() => downloadReport(t.id, fmt).catch((e) => notify(e.message, true))}>
                      <Icon name="download" className="h-3.5 w-3.5" />{fmt.toUpperCase()}
                    </Btn>
                  ))}
                </div>
              </div>
            ))}
          </div>
        )}
      </Card>

      <Card title={<span>Attach evidence <TermHint term="evidence" /></span>} subtitle="Content is SHA-256 digested for integrity and treated strictly as data.">
        <form
          className="grid gap-3 md:grid-cols-3"
          onSubmit={async (e) => {
            e.preventDefault();
            try {
              await api("/api/evidence", { method: "POST", body: JSON.stringify({ task_id: taskId, title, kind, content }) });
              setTitle(""); setContent("");
              await refresh();
              notify("Evidence artifact saved.");
            } catch (err: any) {
              notify(err.message, true);
            }
          }}
        >
          <input className={inputCls} required placeholder="Evidence title" value={title} onChange={(e) => setTitle(e.target.value)} />
          <select className={inputCls} value={kind} onChange={(e) => setKind(e.target.value)}>
            {["document", "http", "command", "log", "screenshot"].map((k) => <option key={k}>{k}</option>)}
          </select>
          <select className={inputCls} value={taskId} onChange={(e) => setTaskId(e.target.value)}>
            <option value="">Optional task link…</option>
            {tasks.map((t) => <option key={t.id} value={t.id}>{t.title}</option>)}
          </select>
          <textarea className={`${inputCls} md:col-span-3 font-mono text-xs`} rows={3} required placeholder="Paste bounded evidence output…" value={content} onChange={(e) => setContent(e.target.value)} />
          <div><Btn variant="primary" type="submit">Save evidence</Btn></div>
        </form>
      </Card>

      <Card title={`Evidence artifacts (${evidence.length})`}>
        {!evidence.length ? (
          <EmptyState icon="reports" title="No evidence attached" description="Evidence captured by checks or added above will appear here with SHA-256 checksums." />
        ) : (
          <div className="space-y-2.5">
            {evidence.map((ev: any) => (
              <div key={ev.id} className="rounded-xl border border-[#262D3D] bg-[#0B0D12] p-3 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <strong className="text-sm text-[#F2F4F8]">{ev.title}</strong>
                  <Badge tone="blue">{ev.kind}</Badge>
                </div>
                <div className="mt-1 truncate font-mono text-[#9AA3B2]">sha256: {ev.digest}</div>
              </div>
            ))}
          </div>
        )}
      </Card>
    </div>
  );
}

/* ─────────────────────────── 8. TRAFFIC ─────────────────────────── */
export function TrafficPage({
  traffic,
  tasks,
  beginnerMode,
  refresh,
  notify,
}: {
  traffic: any[];
  tasks: any[];
  beginnerMode: boolean;
  refresh: () => Promise<void>;
  notify: (m: string, e?: boolean) => void;
}) {
  const [chainMsg, setChainMsg] = useState("");
  const [replay, setReplay] = useState({ task_id: "", target: "", method: "GET", body: "" });
  const [receipt, setReceipt] = useState({ method: "GET", target: "https://example.org/health", status_code: 200, response_body: '{"ok":true}' });

  return (
    <div className="space-y-5">
      <Card
        title={<span>Scoped traffic replay <TermHint term="egress" /></span>}
        subtitle={beginnerMode ? "Beginner Mode restricts replay to read-only GET/HEAD requests on verified project targets." : "Replays strictly inside task scope and egress SSRF rules."}
      >
        <form
          className="grid gap-3 md:grid-cols-4"
          onSubmit={async (e) => {
            e.preventDefault();
            try {
              await api("/api/traffic/replay", { method: "POST", body: JSON.stringify(replay) });
              await refresh();
              notify("Replay completed and sealed.");
            } catch (err: any) {
              notify(err.message, true);
            }
          }}
        >
          <select className={`${inputCls} min-w-[190px]`} required value={replay.task_id} onChange={(e) => setReplay({ ...replay, task_id: e.target.value })}>
            <option value="">Select task…</option>
            {tasks.map((t) => <option key={t.id} value={t.id}>{t.title}</option>)}
          </select>
          <select className={inputCls} value={replay.method} onChange={(e) => setReplay({ ...replay, method: e.target.value })}>
            {(beginnerMode ? ["GET", "HEAD"] : ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]).map((m) => <option key={m}>{m}</option>)}
          </select>
          <input className={`${inputCls} md:col-span-2`} required placeholder="https://verified-target/path" value={replay.target} onChange={(e) => setReplay({ ...replay, target: e.target.value })} />
          <div><Btn variant="primary" type="submit">Replay in scope</Btn></div>
        </form>
      </Card>

      <Card
        title={<span>Traffic receipts ({traffic.length}) <TermHint term="hash chain" /></span>}
        subtitle="Automatically redacts auth headers and chains SHA-256 hashes."
        action={
          <Btn
            size="sm"
            onClick={async () => {
              const res = await api("/api/traffic/verify");
              setChainMsg(res.valid ? `Valid chain (${res.count} receipt(s))` : `Tamper detected at #${res.failing_index}: ${res.error}`);
            }}
          >
            <Icon name="check" className="h-3.5 w-3.5" />Verify hash chain
          </Btn>
        }
      >
        {chainMsg && <p className="mb-3 rounded-lg border border-[#3B82F6]/40 bg-[#3B82F6]/10 px-3 py-2 text-xs text-[#BFDBFE]">{chainMsg}</p>}
        <form
          className="mb-4 grid gap-2 md:grid-cols-4"
          onSubmit={async (e) => {
            e.preventDefault();
            try {
              await api("/api/traffic", { method: "POST", body: JSON.stringify({ protocol: "https", ...receipt }) });
              await refresh();
              notify("Receipt sealed into chain.");
            } catch (err: any) {
              notify(err.message, true);
            }
          }}
        >
          <select className={inputCls} value={receipt.method} onChange={(e) => setReceipt({ ...receipt, method: e.target.value })}>
            {["GET", "POST", "PUT", "HEAD"].map((m) => <option key={m}>{m}</option>)}
          </select>
          <input className={`${inputCls} md:col-span-2`} required value={receipt.target} onChange={(e) => setReceipt({ ...receipt, target: e.target.value })} />
          <input className={inputCls} type="number" value={receipt.status_code} onChange={(e) => setReceipt({ ...receipt, status_code: Number(e.target.value) })} />
          <textarea className={`${inputCls} md:col-span-4 font-mono text-xs`} rows={2} value={receipt.response_body} onChange={(e) => setReceipt({ ...receipt, response_body: e.target.value })} />
          <div><Btn variant="secondary" type="submit">Seal passive receipt</Btn></div>
        </form>
        {!traffic.length ? (
          <EmptyState icon="traffic" title="No traffic receipts yet" description="Run a scoped replay or record a passive receipt above." />
        ) : (
          <div className="space-y-2">
            {traffic.map((r: any) => (
              <div key={r.id} className="rounded-xl border border-[#262D3D] bg-[#0B0D12] p-3 font-mono text-xs">
                <div className="flex justify-between gap-2 text-[#F2F4F8]">
                  <span>{r.method} {r.target}</span>
                  <Badge tone={r.status_code >= 400 ? "red" : "emerald"}>{r.status_code}</Badge>
                </div>
                <div className="mt-1 truncate text-[#9AA3B2]">chain: {r.chain_hash}</div>
              </div>
            ))}
          </div>
        )}
      </Card>
    </div>
  );
}
