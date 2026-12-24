import React, { useState } from "react";
import { api, downloadReport } from "./api";
import { Badge, Button, Card, fieldCls, Icon, inputCls, SimpleGraphSVG, StatCard, statusTone } from "./components";

export function TasksView({
  tasks,
  findings = [],
  profiles,
  agents,
  activity,
  refresh,
  notify,
}: {
  tasks: any[];
  findings?: any[];
  profiles: any[];
  agents: any[];
  activity: any[];
  refresh: () => Promise<void>;
  notify: (msg: string, isErr?: boolean) => void;
}) {
  const [title, setTitle] = useState("");
  const [goal, setGoal] = useState("");
  const [scope, setScope] = useState("*.example.org");
  const [concurrency, setConcurrency] = useState(4);
  const [selectedChain, setSelectedChain] = useState<string[]>([]);
  const [selected, setSelected] = useState<any | null>(null);
  const [steerNote, setSteerNote] = useState("");
  const [transcript, setTranscript] = useState<any[]>([]);
  const [agentFilter, setAgentFilter] = useState("");
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [showCreate, setShowCreate] = useState(tasks.length === 0);
  const [detailTab, setDetailTab] = useState<"overview" | "graph" | "sessions">("overview");
  const [scopeTab, setScopeTab] = useState<"current" | "archived">(
    tasks.some((t) => ["queued", "running", "paused"].includes(t.status)) ? "current" : tasks.length ? "archived" : "current",
  );

  async function loadTranscript(id: string, agentId = agentFilter) {
    try {
      const q = agentId ? `?agent_id=${encodeURIComponent(agentId)}` : "";
      setTranscript((await api(`/api/tasks/${id}/transcript${q}`)) || []);
    } catch (e: any) {
      notify(e.message, true);
    }
  }

  async function inspect(id: string) {
    try {
      const g = await api(`/api/tasks/${id}/graph`);
      setSelected(g);
      setDetailTab("overview");
      await loadTranscript(id);
    } catch (e: any) {
      notify(e.message, true);
    }
  }

  async function create(e: React.FormEvent) {
    e.preventDefault();
    try {
      const t = await api("/api/tasks", {
        method: "POST",
        body: JSON.stringify({
          title,
          goal,
          scope: scope
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean),
          provider_chain: selectedChain,
          rotate_providers: true,
          concurrency,
        }),
      });
      setTitle("");
      setGoal("");
      setShowCreate(false);
      await refresh();
      await inspect(t.id);
      notify(`Task "${t.title}" queued`);
    } catch (err: any) {
      notify(err.message, true);
    }
  }

  const isCurrent = (t: any) => ["queued", "running", "paused"].includes(t.status);
  const currentTasks = tasks.filter(isCurrent);
  const archivedTasks = tasks.filter((t) => !isCurrent(t));
  const scopeTasks = scopeTab === "current" ? currentTasks : archivedTasks;

  const q = search.trim().toLowerCase();
  const filtered = scopeTasks.filter((t) => {
    const matchesText = !q || `${t.title || ""} ${t.goal || ""} ${t.id || ""}`.toLowerCase().includes(q);
    const matchesStatus = !statusFilter || t.status === statusFilter;
    return matchesText && matchesStatus;
  });
  const statuses = Array.from(new Set(scopeTasks.map((t) => t.status).filter(Boolean)));
  const findingCounts = (taskId: string) => {
    const list = findings.filter((f) => f.task_id === taskId);
    const c = list.filter((f) => (f.severity || "").toLowerCase() === "critical").length;
    const h = list.filter((f) => (f.severity || "").toLowerCase() === "high").length;
    const m = list.filter((f) => (f.severity || "").toLowerCase() === "medium").length;
    const l = list.filter((f) => ["low", "info"].includes((f.severity || "").toLowerCase())).length;
    return { c, h, m, l, total: list.length };
  };

  const graphNodes = selected
    ? [
        { id: selected.task.id, label: selected.task.title, group: "task" },
        ...(selected.goals || []).map((g: any) => ({ id: g.id, label: g.title, group: "goal" })),
        ...(selected.intents || []).map((i: any) => ({ id: i.id, label: i.agent_id, group: "intent" })),
        ...(selected.findings || []).map((f: any) => ({ id: f.id, label: f.title, group: "finding" })),
      ]
    : [];
  const graphEdges = selected
    ? [
        ...(selected.goals || []).map((g: any) => ({ from: selected.task.id, to: g.id, label: "goal" })),
        ...(selected.intents || []).map((i: any) => ({ from: i.goal_id || selected.task.id, to: i.id, label: "intent" })),
        ...(selected.findings || []).map((f: any) => ({ from: selected.task.id, to: f.id, label: "finding" })),
      ]
    : [];

  return (
    <div className="space-y-4">
      <div className="flex items-center gap-1 rounded-lg border border-[#e6e8eb] bg-white p-1 w-fit">
        {([
          ["current", "Current tasks", currentTasks.length],
          ["archived", "Archived", archivedTasks.length],
        ] as const).map(([id, label, count]) => (
          <button
            key={id}
            type="button"
            onClick={() => {
              setScopeTab(id);
              setStatusFilter("");
            }}
            className={`rounded-md px-3 py-1.5 text-xs font-medium transition ${
              scopeTab === id ? "bg-neutral-900 text-white" : "text-neutral-500 hover:bg-neutral-100 hover:text-neutral-800"
            }`}
          >
            {label} <span className={`ml-1 text-[10px] ${scopeTab === id ? "text-white/60" : "text-neutral-400"}`}>{count}</span>
          </button>
        ))}
      </div>
      <Card>
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative min-w-[220px] flex-1 md:max-w-sm">
            <Icon name="search" className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-neutral-400" />
            <input
              className={`${inputCls} pl-8`}
              placeholder="Search description / goal / ID"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          <select className={`${fieldCls} w-40`} value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
            <option value="">All statuses</option>
            {statuses.map((s) => (
              <option key={s} value={s}>{s}</option>
            ))}
          </select>
          <span className="text-xs text-neutral-500">{filtered.length}/{scopeTasks.length} tasks</span>
          <div className="ml-auto flex items-center gap-2">
            <Button variant="primary" onClick={() => setShowCreate((v) => !v)}>
              <Icon name={showCreate ? "stop" : "plus"} className="h-3.5 w-3.5" />
              {showCreate ? "Close form" : "New task"}
            </Button>
          </div>
        </div>
        {showCreate && (
          <form onSubmit={create} className="mt-4 grid gap-3 border-t border-[#eef0f2] pt-4 md:grid-cols-2">
            <label className="block text-[11px] font-medium text-neutral-500">
              Task title
              <input className={inputCls} placeholder="e.g. External web & admin assessment" value={title} onChange={(e) => setTitle(e.target.value)} />
            </label>
            <label className="block text-[11px] font-medium text-neutral-500">
              Authorized scope (comma-separated)
              <input className={inputCls} placeholder="*.example.org" value={scope} onChange={(e) => setScope(e.target.value)} />
            </label>
            <label className="block text-[11px] font-medium text-neutral-500 md:col-span-2">
              Goal
              <textarea
                className={inputCls}
                rows={2}
                required
                placeholder="Describe the defensive review, telemetry analysis, architecture audit, or research goal…"
                value={goal}
                onChange={(e) => setGoal(e.target.value)}
              />
            </label>
            <div className="flex flex-wrap items-center gap-2">
              <label className="text-[11px] font-medium text-neutral-500">Worker lanes</label>
              <input
                type="number"
                min={1}
                max={8}
                className={`${fieldCls} w-20`}
                value={concurrency}
                onChange={(e) => setConcurrency(Number(e.target.value))}
              />
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="mr-1 text-[11px] font-medium text-neutral-500">LLM provider chain</span>
              {profiles.length ? profiles.map((p) => {
                const active = selectedChain.includes(p.id);
                return (
                  <button
                    key={p.id}
                    type="button"
                    onClick={() => setSelectedChain(active ? selectedChain.filter((x) => x !== p.id) : [...selectedChain, p.id])}
                    className={`rounded-md border px-2 py-1 text-[11px] transition ${
                      active ? "border-neutral-900 bg-neutral-900 text-white" : "border-[#e2e5e9] bg-white text-neutral-600 hover:border-neutral-300"
                    }`}
                  >
                    {p.name}
                  </button>
                );
              }) : <span className="text-[11px] text-neutral-400">No profiles configured</span>}
            </div>
            <div className="md:col-span-2">
              <Button variant="primary" type="submit">Dispatch task</Button>
            </div>
          </form>
        )}
      </Card>

      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_330px]">
        <Card title={`${scopeTab === "current" ? "Current tasks" : "Archived tasks"} (${filtered.length})`} subtitle="Select a task to inspect its exploration graph and transcripts">
          <div className="overflow-x-auto">
            <table className="w-full min-w-[760px] text-left text-xs">
              <thead className="border-b border-[#eef0f2] text-[11px] uppercase tracking-wide text-neutral-400">
                <tr>
                  <th className="pb-2 pr-3 font-medium">ID</th>
                  <th className="pb-2 pr-3 font-medium">Name / goal</th>
                  <th className="pb-2 pr-3 font-medium">Status</th>
                  <th className="pb-2 pr-3 font-medium">Usage</th>
                  <th className="pb-2 pr-3 font-medium">Lanes</th>
                  <th className="pb-2 pr-3 font-medium">Findings C/H/M/L</th>
                  <th className="pb-2 font-medium" />
                </tr>
              </thead>
              <tbody className="divide-y divide-[#eef0f2]">
                {!filtered.length && (
                  <tr>
                    <td colSpan={7} className="py-8 text-center text-xs text-neutral-400">
                      {scopeTasks.length ? "No tasks match these filters." : scopeTab === "current" ? "No active tasks. Use New task to dispatch one." : "No archived tasks yet."}
                    </td>
                  </tr>
                )}
                {filtered.map((t) => (
                  <tr
                    key={t.id}
                    onClick={() => inspect(t.id)}
                    className={`cursor-pointer transition hover:bg-[#fafafa] ${selected?.task.id === t.id ? "bg-[#f7f8fa]" : ""}`}
                  >
                    <td className="whitespace-nowrap py-3 pr-3 font-mono text-[11px] text-neutral-400">{String(t.id).slice(0, 10)}</td>
                    <td className="py-3 pr-3">
                      <div className="font-medium text-neutral-900">{t.title}</div>
                      <div className="mt-0.5 line-clamp-1 max-w-md text-[11px] text-neutral-500">{t.goal}</div>
                    </td>
                    <td className="py-3 pr-3">
                      <div className="flex flex-col items-start gap-1">
                        <Badge tone={statusTone(t.status)}>{t.status}</Badge>
                        {t.workflow && <Badge tone="cyan">{t.workflow}</Badge>}
                      </div>
                    </td>
                    <td className="py-3 pr-3 text-[11px] text-neutral-500">
                      <div>{t.tokens_used} tokens</div>
                      <div>{t.turns_used} turns</div>
                    </td>
                    <td className="py-3 pr-3 text-[11px] text-neutral-500">{t.concurrency}</td>
                    <td className="py-3 pr-3 text-[11px] tabular-nums">
                      {findingCounts(t.id).total ? (
                        <span>
                          <span className="text-rose-600">{findingCounts(t.id).c}</span>
                          <span className="text-neutral-300">/</span>
                          <span className="text-amber-600">{findingCounts(t.id).h}</span>
                          <span className="text-neutral-300">/</span>
                          <span className="text-yellow-600">{findingCounts(t.id).m}</span>
                          <span className="text-neutral-300">/</span>
                          <span className="text-sky-600">{findingCounts(t.id).l}</span>
                        </span>
                      ) : (
                        <span className="text-neutral-300">0</span>
                      )}
                    </td>
                    <td className="py-3 text-right"><Icon name="chevron" className="ml-auto h-3.5 w-3.5 text-neutral-300" /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>

        <Card title="Live activity" subtitle="Streaming task and agent events">
          <div className="max-h-[360px] space-y-2 overflow-y-auto font-mono text-[11px]">
            {!activity.length && <p className="font-sans text-xs text-neutral-400">Waiting for task and agent events…</p>}
            {activity.slice(-40).reverse().map((ev) => (
              <div key={ev.id} className="border-b border-[#eef0f2] pb-2 last:border-0 last:pb-0">
                <div className="flex items-center gap-1.5">
                  <span className="text-sky-600">{ev.agent_id || "system"}</span>
                  <span className="text-neutral-400">[{ev.kind}]</span>
                </div>
                <div className="mt-0.5 break-words font-sans text-[11px] text-neutral-700">{ev.message}</div>
              </div>
            ))}
          </div>
        </Card>
      </div>

      {selected && (
        <Card
          title={selected.task.title}
          subtitle={selected.task.goal || "Task detail"}
          action={
            <div className="flex flex-wrap gap-1.5">
              <Button onClick={() => api(`/api/tasks/${selected.task.id}/pause`, { method: "POST" }).then(() => inspect(selected.task.id)).catch((e) => notify(e.message, true))}>Pause</Button>
              <Button onClick={() => api(`/api/tasks/${selected.task.id}/resume`, { method: "POST" }).then(() => inspect(selected.task.id)).catch((e) => notify(e.message, true))}>Resume</Button>
              <Button variant="danger" onClick={() => api(`/api/tasks/${selected.task.id}/cancel`, { method: "POST" }).then(() => inspect(selected.task.id)).catch((e) => notify(e.message, true))}>Cancel</Button>
              <Button onClick={() => downloadReport(selected.task.id, "md").catch((e) => notify(e.message, true))}>Export MD</Button>
              <Button onClick={() => downloadReport(selected.task.id, "json").catch((e) => notify(e.message, true))}>JSON</Button>
              <Button onClick={() => downloadReport(selected.task.id, "csv").catch((e) => notify(e.message, true))}>CSV</Button>
            </div>
          }
        >
          <div className="mb-4 flex flex-wrap items-center gap-2">
            <div className="flex rounded-lg border border-[#eef0f2] bg-[#fafafa] p-1">
              {([
                ["overview", "Overview"],
                ["graph", "Exploration graph"],
                ["sessions", "Sessions"],
              ] as const).map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  onClick={() => setDetailTab(id)}
                  className={`rounded-md px-2.5 py-1 text-[11px] font-medium transition ${
                    detailTab === id ? "bg-white text-neutral-900 shadow-sm" : "text-neutral-500 hover:text-neutral-800"
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
            <div className="ml-auto flex flex-wrap gap-1.5">
              <Badge tone={statusTone(selected.task.status)}>{selected.task.status}</Badge>
              <Badge tone="slate">{selected.task.tokens_used} tokens</Badge>
              <Badge tone="slate">{selected.task.turns_used} turns</Badge>
              <Badge tone="slate">{selected.task.concurrency} lanes</Badge>
              {selected.task.workflow && <Badge tone="cyan">workflow: {selected.task.workflow}</Badge>}
              {(selected.task.tool_policy || []).length > 0 && <Badge tone="slate">{(selected.task.tool_policy || []).length} tool policy</Badge>}
            </div>
          </div>

          {detailTab === "overview" && (
            <div className="space-y-4">
              {selected.task.summary && <p className="text-xs leading-5 text-neutral-700">{selected.task.summary}</p>}
              {selected.task.workflow && (
                <div className="rounded-lg border border-[#eef0f2] bg-[#fafafa] p-3 text-[11px] text-neutral-600">
                  <div className="font-medium text-neutral-800">Workflow: {selected.task.workflow}</div>
                  {(selected.task.tool_policy || []).length > 0 && (
                    <div className="mt-2 flex flex-wrap gap-1">
                      {(selected.task.tool_policy || []).map((name: string) => (
                        <span key={name} className="rounded border border-[#e2e5e9] bg-white px-1.5 py-0.5 font-mono text-[10px] text-neutral-600">{name}</span>
                      ))}
                    </div>
                  )}
                </div>
              )}
              <div className="grid gap-2 md:grid-cols-[minmax(0,1fr)_auto]">
                <input className={inputCls} placeholder="Attach steering guidance note…" value={steerNote} onChange={(e) => setSteerNote(e.target.value)} />
                <Button
                  onClick={async () => {
                    if (!steerNote.trim()) return;
                    await api(`/api/tasks/${selected.task.id}/steer`, { method: "POST", body: JSON.stringify({ note: steerNote }) });
                    setSteerNote("");
                    await inspect(selected.task.id);
                  }}
                >
                  Steer
                </Button>
              </div>
              {(selected.goals || []).length > 0 && (
                <div>
                  <h3 className="mb-2 text-xs font-semibold text-neutral-900">Goals</h3>
                  <div className="divide-y divide-[#eef0f2] rounded-lg border border-[#eef0f2]">
                    {selected.goals.map((g: any) => (
                      <div key={g.id} className="flex items-center justify-between gap-2 px-3 py-2 text-xs">
                        <span className="text-neutral-700">{g.title}</span>
                        <Badge tone={statusTone(g.status)}>{g.status}</Badge>
                      </div>
                    ))}
                  </div>
                </div>
              )}
              {(selected.facts || []).length > 0 && (
                <div>
                  <h3 className="mb-2 text-xs font-semibold text-neutral-900">Recorded facts</h3>
                  <div className="grid gap-2 md:grid-cols-2">
                    {(selected.facts || []).map((f: any) => (
                      <div key={f.id} className="rounded-lg border border-[#eef0f2] bg-[#fafafa] p-3 text-xs">
                        <div className="text-[11px] text-sky-600">{f.source}</div>
                        <p className="mt-1 text-neutral-700">{f.statement}</p>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          {detailTab === "graph" && <SimpleGraphSVG nodes={graphNodes} edges={graphEdges} />}

          {detailTab === "sessions" && (
            <div>
              <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-xs font-semibold text-neutral-900">Per-agent transcript</h3>
                <div className="flex items-center gap-2">
                  <select
                    className={`${fieldCls} w-48`}
                    value={agentFilter}
                    onChange={(e) => {
                      setAgentFilter(e.target.value);
                      loadTranscript(selected.task.id, e.target.value);
                    }}
                  >
                    <option value="">All agents</option>
                    {(agents || []).map((a: any) => (
                      <option key={a.id} value={a.id}>{a.name} ({a.id})</option>
                    ))}
                    {Array.from(new Set((selected.intents || []).map((i: any) => i.agent_id))).filter((id: any) => id && !(agents || []).some((a: any) => a.id === id)).map((id: any) => (
                      <option key={id} value={id}>{id}</option>
                    ))}
                  </select>
                  <Button onClick={() => loadTranscript(selected.task.id)}>Reload</Button>
                </div>
              </div>
              <div className="max-h-[320px] space-y-2 overflow-y-auto rounded-lg border border-[#eef0f2] bg-[#fafafa] p-3 font-mono text-[11px]">
                {!transcript.length && <p className="font-sans text-xs text-neutral-400">No transcript events for this filter yet.</p>}
                {transcript.slice().reverse().map((ev: any) => (
                  <div key={ev.id} className="border-b border-[#eef0f2] pb-2 last:border-0 last:pb-0">
                    <div className="flex items-center gap-1.5">
                      <span className="text-sky-600">{ev.agent_id || "system"}</span>
                      <span className="text-neutral-400">[{ev.kind}]</span>
                    </div>
                    <div className="mt-0.5 break-words font-sans text-[11px] text-neutral-700">{ev.message}</div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </Card>
      )}
    </div>
  );
}

export function AssetsView({ graph, refresh, notify }: { graph: any; refresh: () => Promise<void>; notify: (m: string, e?: boolean) => void }) {
  const [kind, setKind] = useState("domain");
  const [value, setValue] = useState("");
  const [owner, setOwner] = useState("");
  const [companyName, setCompanyName] = useState("");
  const [importText, setImportText] = useState("");
  const [importing, setImporting] = useState(false);

  async function runImport() {
    if (!importText.trim()) return;
    setImporting(true);
    try {
      const res = await api("/api/assets/import", {
        method: "POST",
        headers: { "Content-Type": "text/plain" },
        body: importText,
      });
      setImportText("");
      await refresh();
      notify(`Imported ${res.imported} asset(s), ${(res.edges || []).length} edge(s)`);
    } catch (err: any) {
      notify(err.message, true);
    } finally {
      setImporting(false);
    }
  }

  const nodes = (graph?.assets || []).map((a: any) => ({ id: a.id, label: `${a.kind}: ${a.value}`, group: a.kind }));
  const edges = (graph?.edges || []).map((e: any) => ({ from: e.from_asset_id, to: e.to_asset_id, label: e.relation }));

  return (
    <div className="space-y-4">
      <div className="grid gap-4 md:grid-cols-2">
        <Card title="Add asset">
          <form
            className="space-y-2"
            onSubmit={async (e) => {
              e.preventDefault();
              try {
                await api("/api/assets", { method: "POST", body: JSON.stringify({ kind, value, owner }) });
                setValue("");
                await refresh();
                notify("Asset recorded");
              } catch (err: any) {
                notify(err.message, true);
              }
            }}
          >
            <div className="flex gap-2">
              <select className={`${fieldCls} w-36`} value={kind} onChange={(e) => setKind(e.target.value)}>
                {["domain", "ip", "service", "endpoint", "repo", "host"].map((k) => (
                  <option key={k} value={k}>{k}</option>
                ))}
              </select>
              <input className={inputCls} required placeholder="api.example.org" value={value} onChange={(e) => setValue(e.target.value)} />
            </div>
            <input className={inputCls} placeholder="Owner / team" value={owner} onChange={(e) => setOwner(e.target.value)} />
            <Button variant="primary" type="submit">Save asset</Button>
          </form>
        </Card>
        <Card title="Register company">
          <form
            className="space-y-2"
            onSubmit={async (e) => {
              e.preventDefault();
              try {
                await api("/api/companies", { method: "POST", body: JSON.stringify({ name: companyName }) });
                setCompanyName("");
                await refresh();
                notify("Company added");
              } catch (err: any) {
                notify(err.message, true);
              }
            }}
          >
            <input className={inputCls} required placeholder="Organization name" value={companyName} onChange={(e) => setCompanyName(e.target.value)} />
            <Button variant="primary" type="submit">Add company</Button>
          </form>
        </Card>
      </div>
      <Card title="Import assets" subtitle="CSV (kind,value,owner,labels,metadata), JSON array / {assets:[...]}, or Nmap XML (-oX)">
        <div className="grid gap-2">
          <input
            type="file"
            accept=".csv,.json,.xml,text/csv,application/json,application/xml,text/xml"
            className="text-xs text-neutral-600"
            onChange={async (e) => {
              const file = e.target.files?.[0];
              if (!file) return;
              setImportText(await file.text());
              e.target.value = "";
            }}
          />
          <textarea
            className={`${inputCls} font-mono text-[11px]`}
            rows={4}
            placeholder={"kind,value,owner,labels,metadata\nservice,api.example.org:443,blue,external,env=prod\n... or paste Nmap XML / JSON"}
            value={importText}
            onChange={(e) => setImportText(e.target.value)}
          />
          <div className="flex items-center gap-2">
            <Button variant="primary" type="button" disabled={importing || !importText.trim()} onClick={runImport}>
              {importing ? "Importing…" : "Import assets"}
            </Button>
            <span className="text-[11px] text-neutral-500">Imported assets are recorded in the asset graph only; no scanning is triggered.</span>
          </div>
        </div>
      </Card>
      <Card title="Asset graph">
        <SimpleGraphSVG nodes={nodes} edges={edges} />
      </Card>
      <Card title={`Assets (${graph?.assets?.length || 0})`}>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-[#e6e8eb] text-neutral-500">
              <tr><th className="py-2">Kind</th><th>Value</th><th>Owner</th></tr>
            </thead>
            <tbody className="divide-y divide-[#eef0f2]">
              {(graph?.assets || []).map((a: any) => (
                <tr key={a.id}>
                  <td className="py-2"><Badge tone="cyan">{a.kind}</Badge></td>
                  <td className="font-mono text-neutral-800">{a.value}</td>
                  <td className="text-neutral-500">{a.owner || "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}

export function FindingsView({ findings, tasks, evidence, traffic, refresh, notify }: { findings: any[]; tasks: any[]; evidence: any[]; traffic: any[]; refresh: () => Promise<void>; notify: (m: string, e?: boolean) => void }) {
  const [taskId, setTaskId] = useState("");
  const [form, setForm] = useState({
    title: "", severity: "medium", tested_route: "", preconditions: "", outcome: "",
    measured_impact: "", counterevidence: "", confidence_rationale: "", test_bounds: "",
    proof_basis: "", remediation: "", evidence_ids: [] as string[], traffic_ids: [] as string[],
  });
  const [verifications, setVerifications] = useState<any[]>([]);
  const [showForm, setShowForm] = useState(false);
  const [search, setSearch] = useState("");
  const [sevFilter, setSevFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [taskFilter, setTaskFilter] = useState("");
  const [expanded, setExpanded] = useState<string | null>(null);
  const [verifyTier, setVerifyTier] = useState("");

  async function loadVerifications() {
    try {
      setVerifications((await api("/api/verifications")) || []);
    } catch {}
  }
  React.useEffect(() => { loadVerifications(); }, []);

  async function decide(id: string, status: string) {
    try {
      await api(`/api/findings/${id}/verify`, {
        method: "POST",
        body: JSON.stringify({
          status,
          retest_status: status,
          counterevidence: "Reviewed by operator",
          confidence_rationale: "Operator review",
          ...(verifyTier ? { verification_tier: verifyTier } : {}),
        }),
      });
      await refresh();
      await loadVerifications();
      notify(`Finding marked ${status}`);
    } catch (e: any) {
      notify(e.message, true);
    }
  }

  function toggleRef(key: "evidence_ids" | "traffic_ids", id: string) {
    setForm((f) => ({
      ...f,
      [key]: f[key].includes(id) ? f[key].filter((x) => x !== id) : [...f[key], id],
    }));
  }

  const field = (key: keyof typeof form, label: string, placeholder = "") => (
    <label className="text-[11px] text-neutral-500">
      {label}
      <input className={inputCls} required value={String(form[key] ?? "")} placeholder={placeholder} onChange={(e) => setForm({ ...form, [key]: e.target.value })} />
    </label>
  );

  const q = search.trim().toLowerCase();
  const filtered = findings.filter((f) => {
    const matchesText = !q || `${f.title || ""} ${f.outcome || ""} ${f.tested_route || ""} ${f.proof_basis || ""}`.toLowerCase().includes(q);
    const matchesSev = !sevFilter || (f.severity || "").toLowerCase() === sevFilter;
    const matchesStatus = !statusFilter || f.status === statusFilter;
    const matchesTask = !taskFilter || f.task_id === taskFilter;
    return matchesText && matchesSev && matchesStatus && matchesTask;
  });

  const sevCount = (s: string) => findings.filter((f) => (f.severity || "").toLowerCase() === s).length;
  const pending = findings.filter((f) => f.status !== "verified" && f.status !== "refuted").length;
  const sevTone = (sev: string): "rose" | "amber" | "cyan" | "slate" => {
    if (sev === "critical") return "rose";
    if (sev === "high" || sev === "medium") return "amber";
    if (sev === "low") return "cyan";
    return "slate";
  };
  const statuses = Array.from(new Set(findings.map((f) => f.status).filter(Boolean)));

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        <StatCard label="Total findings" value={findings.length} icon="bug" tone="slate" />
        <StatCard label="Pending" value={pending} icon="clock" tone="amber" />
        <StatCard label="Critical" value={sevCount("critical")} icon="alert" tone="rose" />
        <StatCard label="High" value={sevCount("high")} icon="alert" tone="amber" />
        <StatCard label="Medium" value={sevCount("medium")} icon="alert" tone="amber" />
        <StatCard label="Low" value={sevCount("low")} icon="alert" tone="cyan" />
      </div>

      <Card>
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative min-w-[220px] flex-1 md:max-w-sm">
            <Icon name="search" className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-neutral-400" />
            <input
              className={`${fieldCls} min-w-[180px] flex-1 pl-8`}
              placeholder="Search findings"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          <div className="flex overflow-hidden rounded-lg border border-[#e2e5e9] text-[11px]">
            {(["", "critical", "high", "medium", "low"] as const).map((s) => (
              <button
                key={s || "all"}
                type="button"
                onClick={() => setSevFilter(s)}
                className={`border-r border-[#eef0f2] px-2.5 py-1.5 font-medium last:border-0 transition ${
                  sevFilter === s ? "bg-neutral-900 text-white" : "bg-white text-neutral-600 hover:bg-neutral-50"
                }`}
              >
                {s ? s.charAt(0).toUpperCase() + s.slice(1) : "All"}
              </button>
            ))}
          </div>
          <select className={`${fieldCls} w-36`} value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
            <option value="">All statuses</option>
            {statuses.map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
          <select className={`${fieldCls} w-44`} value={taskFilter} onChange={(e) => setTaskFilter(e.target.value)}>
            <option value="">All tasks</option>
            {tasks.map((t) => <option key={t.id} value={t.id}>{t.title}</option>)}
          </select>
          <span className="text-xs text-neutral-500">{filtered.length}/{findings.length}</span>
          <div className="ml-auto">
            <Button variant="primary" onClick={() => setShowForm((v) => !v)}>
              <Icon name={showForm ? "stop" : "plus"} className="h-3.5 w-3.5" />
              {showForm ? "Close form" : "Add candidate"}
            </Button>
          </div>
        </div>
        {showForm && (
          <form
            className="mt-4 grid gap-3 border-t border-[#eef0f2] pt-4 md:grid-cols-2"
            onSubmit={async (e) => {
              e.preventDefault();
              try {
                await api("/api/findings", {
                  method: "POST",
                  body: JSON.stringify({ ...form, task_id: taskId || tasks[0]?.id }),
                });
                setForm({ ...form, title: "", tested_route: "", preconditions: "", outcome: "", measured_impact: "", counterevidence: "", confidence_rationale: "", test_bounds: "", proof_basis: "", remediation: "", evidence_ids: [], traffic_ids: [] });
                await refresh();
                notify("Candidate finding recorded");
              } catch (err: any) {
                notify(err.message, true);
              }
            }}
          >
            <p className="text-[11px] text-neutral-500 md:col-span-2">
              Every finding requires tested route, preconditions, live evidence ref, observable outcome, measured impact, counterevidence, confidence rationale, and test bounds. Zero confirmed findings is a valid result.
            </p>
            <select className={inputCls} value={taskId || tasks[0]?.id || ""} onChange={(e) => setTaskId(e.target.value)} required>
              <option value="">Select task</option>
              {tasks.map((t) => (<option key={t.id} value={t.id}>{t.title}</option>))}
            </select>
            <select className={inputCls} value={form.severity} onChange={(e) => setForm({ ...form, severity: e.target.value })}>
              {["info", "low", "medium", "high", "critical"].map((s) => (<option key={s} value={s}>{s}</option>))}
            </select>
            {field("title", "Finding title")}
            {field("tested_route", "Tested route / component")}
            {field("preconditions", "Preconditions")}
            {field("outcome", "Observable outcome")}
            {field("measured_impact", "Measured impact")}
            {field("counterevidence", "Counterevidence")}
            {field("confidence_rationale", "Confidence rationale")}
            {field("test_bounds", "Test bounds")}
            {field("proof_basis", "Proof basis")}
            {field("remediation", "Remediation")}
            <div className="md:col-span-2 rounded-lg border border-[#eef0f2] p-2">
              <div className="mb-1 text-[11px] text-neutral-500">Live evidence references (required: evidence and/or traffic)</div>
              <div className="flex flex-wrap gap-1.5">
                {evidence.map((ev) => (
                  <button type="button" key={ev.id} onClick={() => toggleRef("evidence_ids", ev.id)} className={`rounded border px-2 py-0.5 text-[10px] ${form.evidence_ids.includes(ev.id) ? "border-sky-400 bg-sky-50 text-sky-700" : "border-[#e2e5e9] text-neutral-500"}`}>
                    ev: {ev.title}
                  </button>
                ))}
                {traffic.map((tr) => (
                  <button type="button" key={tr.id} onClick={() => toggleRef("traffic_ids", tr.id)} className={`rounded border px-2 py-0.5 text-[10px] ${form.traffic_ids.includes(tr.id) ? "border-emerald-400 bg-emerald-50 text-emerald-700" : "border-[#e2e5e9] text-neutral-500"}`}>
                    tr: {tr.method} {tr.target}
                  </button>
                ))}
                {!evidence.length && !traffic.length && <span className="text-[11px] text-neutral-400">No evidence artifacts or traffic receipts recorded yet.</span>}
              </div>
            </div>
            <div><Button variant="primary" type="submit">Add candidate</Button></div>
          </form>
        )}
      </Card>

      <Card>
        {!findings.length && (
          <p className="py-8 text-center text-xs text-neutral-400">Zero confirmed findings recorded. Zero confirmed findings is a valid result.</p>
        )}
        {findings.length > 0 && !filtered.length && (
          <p className="py-8 text-center text-xs text-neutral-400">No findings match these filters.</p>
        )}
        <div className="divide-y divide-[#eef0f2]">
          {filtered.map((f) => {
            const open = expanded === f.id;
            return (
              <div key={f.id} className="py-3 first:pt-0 last:pb-0">
                <div className="flex flex-wrap items-start gap-3">
                  <button
                    type="button"
                    onClick={() => setExpanded(open ? null : f.id)}
                    className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded text-neutral-400 transition hover:bg-neutral-100 hover:text-neutral-700"
                    aria-label="Toggle finding details"
                  >
                    <Icon name="chevron" className={`h-3.5 w-3.5 transition ${open ? "rotate-90" : ""}`} />
                  </button>
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge tone={sevTone((f.severity || "").toLowerCase())}>{(f.severity || "info").toUpperCase()}</Badge>
                      <span className="text-[13px] font-medium text-neutral-900">{f.title}</span>
                      <Badge tone={statusTone(f.status)}>{f.status}</Badge>
                      {f.verification_tier && f.verification_tier !== "unverified" && (
                        <Badge tone="cyan">{String(f.verification_tier).replace(/_/g, " ")}</Badge>
                      )}
                    </div>
                    <p className="mt-1 line-clamp-1 text-[11px] text-neutral-500">{f.outcome || f.proof_basis || "Awaiting evidence attachment."}</p>
                    <div className="mt-1 flex flex-wrap gap-x-3 gap-y-1 text-[10px] text-neutral-400">
                      <span>route: {f.tested_route || "n/a"}</span>
                      <span>task: {tasks.find((t) => t.id === f.task_id)?.title || f.task_id || "—"}</span>
                      <span>evidence: {(f.evidence_ids || []).length + (f.traffic_ids || []).length}</span>
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <select className={`${fieldCls} w-36 text-[11px]`} value={verifyTier} onChange={(e) => setVerifyTier(e.target.value)} title="Verification tier recorded with the decision">
                      <option value="">Default tier</option>
                      <option value="evidence_linked">evidence linked</option>
                      <option value="reproduced">reproduced</option>
                      <option value="independently_verified">independently verified</option>
                      <option value="operator_confirmed">operator confirmed</option>
                    </select>
                    <Button onClick={() => decide(f.id, "verified")}>Verify</Button>
                    <Button variant="danger" onClick={() => decide(f.id, "refuted")}>Refute</Button>
                  </div>
                </div>
                {open && (
                  <div className="ml-8 mt-3 rounded-lg border border-[#eef0f2] bg-[#fafafa] p-3">
                    <p className="text-xs text-neutral-700">{f.proof_basis || f.outcome || "Awaiting evidence attachment."}</p>
                    <div className="mt-2 grid gap-1.5 text-[11px] text-neutral-500 md:grid-cols-2">
                      <div><span className="font-medium text-neutral-600">Preconditions:</span> {f.preconditions || "—"}</div>
                      <div><span className="font-medium text-neutral-600">Outcome:</span> {f.outcome || "—"}</div>
                      <div><span className="font-medium text-neutral-600">Measured impact:</span> {f.measured_impact || "—"}</div>
                      <div><span className="font-medium text-neutral-600">Counterevidence:</span> {f.counterevidence || "—"}</div>
                      <div><span className="font-medium text-neutral-600">Confidence:</span> {f.confidence_rationale || "—"}</div>
                      <div><span className="font-medium text-neutral-600">Test bounds:</span> {f.test_bounds || "—"}</div>
                      <div><span className="font-medium text-neutral-600">Evidence:</span> {(f.evidence_ids || []).join(", ") || "—"}</div>
                      <div><span className="font-medium text-neutral-600">Traffic:</span> {(f.traffic_ids || []).join(", ") || "—"}</div>
                      <div><span className="font-medium text-neutral-600">Verified by:</span> {f.verified_by || "pending"}</div>
                      <div><span className="font-medium text-neutral-600">Verification tier:</span> {f.verification_tier || "unverified"}</div>
                      <div><span className="font-medium text-neutral-600">Retest:</span> {f.retest_status || "—"}</div>
                      <div><span className="font-medium text-neutral-600">Remediation:</span> {f.remediation || "—"}</div>
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </Card>

      <Card title={`Independent verification records (${verifications.length})`}>
        {verifications.map((v) => (
          <div key={v.id} className="border-b border-[#eef0f2] py-2 text-xs last:border-0">
            <Badge tone={statusTone(v.result)}>{v.result}</Badge>{" "}
            <Badge tone="cyan">{v.tier || "unverified"}</Badge>{" "}
            <span className="text-neutral-700">{v.verifier} · {v.method}</span>{" "}
            <span className="text-neutral-400">finding={v.finding_id}</span>
            <p className="mt-1 text-neutral-500">{v.notes || v.counterevidence}</p>
          </div>
        ))}
        {!verifications.length && <p className="text-xs text-neutral-500">No verification records yet.</p>}
      </Card>
    </div>
  );
}

export function EvidenceTrafficView({
  evidence,
  traffic,
  refresh,
  notify,
}: {
  evidence: any[];
  traffic: any[];
  refresh: () => Promise<void>;
  notify: (m: string, e?: boolean) => void;
}) {
  const [target, setTarget] = useState("https://app.example.org/health");
  const [method, setMethod] = useState("GET");
  const [statusCode, setStatusCode] = useState(200);
  const [responseBody, setResponseBody] = useState('{"ok":true}');
  const [chainState, setChainState] = useState<string>("");
  const [replay, setReplay] = useState({ task_id: "", target: "https://app.example.org/health", method: "GET", body: "", headers: "{}" });
  const [replayResult, setReplayResult] = useState<any>(null);

  return (
    <div className="space-y-4">
      <Card title="Scoped traffic replay" subtitle="Replays an HTTP request only against a task-scoped target, through SSRF egress policy; result is sealed as a new receipt and audited">
        <form
          className="grid gap-2 md:grid-cols-4"
          onSubmit={async (e) => {
            e.preventDefault();
            try {
              let headers: Record<string, string> = {};
              try { headers = JSON.parse(replay.headers || "{}"); } catch { throw new Error("headers must be valid JSON object"); }
              const res = await api("/api/traffic/replay", { method: "POST", body: JSON.stringify({ ...replay, headers }) });
              setReplayResult(res);
              await refresh();
              notify("Replay completed and sealed");
            } catch (err: any) {
              notify(err.message, true);
            }
          }}
        >
          <input className={inputCls} required placeholder="Authorized task ID" value={replay.task_id} onChange={(e) => setReplay({ ...replay, task_id: e.target.value })} />
          <select className={inputCls} value={replay.method} onChange={(e) => setReplay({ ...replay, method: e.target.value })}>
            {["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"].map((m) => <option key={m}>{m}</option>)}
          </select>
          <input className={`${inputCls} md:col-span-2`} required placeholder="https://in-scope-target/path" value={replay.target} onChange={(e) => setReplay({ ...replay, target: e.target.value })} />
          <input className={`${inputCls} md:col-span-2`} placeholder='Headers JSON e.g. {"Accept":"application/json"}' value={replay.headers} onChange={(e) => setReplay({ ...replay, headers: e.target.value })} />
          <input className={`${inputCls} md:col-span-2`} placeholder="Request body" value={replay.body} onChange={(e) => setReplay({ ...replay, body: e.target.value })} />
          <div><Button variant="primary" type="submit">Replay in scope</Button></div>
        </form>
        {replayResult && <pre className="mt-3 max-h-40 overflow-auto rounded bg-[#fafafa] p-2 text-[10px] text-neutral-700">{JSON.stringify(replayResult, null, 2)}</pre>}
      </Card>
      <Card
        title="Import passive HTTP/TCP receipt"
        subtitle="Automatically redacts auth headers and chains SHA-256 digests for tamper-evidence"
        action={
          <Button
            onClick={async () => {
              const res = await api("/api/traffic/verify");
              setChainState(res.valid ? `Valid chain (${res.count} receipts)` : `Tamper detected at #${res.failing_index}: ${res.error}`);
            }}
          >
            Verify hash chain
          </Button>
        }
      >
        {chainState && <p className="mb-3 text-xs text-sky-700">{chainState}</p>}
        <form
          className="grid gap-2 md:grid-cols-4"
          onSubmit={async (e) => {
            e.preventDefault();
            try {
              await api("/api/traffic", {
                method: "POST",
                body: JSON.stringify({ protocol: "https", method, target, status_code: statusCode, response_body: responseBody }),
              });
              await refresh();
              notify("Receipt sealed into chain");
            } catch (err: any) {
              notify(err.message, true);
            }
          }}
        >
          <select className={inputCls} value={method} onChange={(e) => setMethod(e.target.value)}>
            {["GET", "POST", "PUT", "DELETE", "HEAD"].map((m) => <option key={m}>{m}</option>)}
          </select>
          <input className={`${inputCls} md:col-span-2`} required value={target} onChange={(e) => setTarget(e.target.value)} />
          <input type="number" className={inputCls} value={statusCode} onChange={(e) => setStatusCode(Number(e.target.value))} />
          <textarea className={`${inputCls} md:col-span-4`} rows={2} value={responseBody} onChange={(e) => setResponseBody(e.target.value)} />
          <div><Button variant="primary" type="submit">Seal receipt</Button></div>
        </form>
      </Card>
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title={`Traffic receipts (${traffic.length})`}>
          <div className="space-y-2 font-mono text-[11px]">
            {traffic.map((r) => (
              <div key={r.id} className="rounded border border-[#eef0f2] bg-[#fafafa] p-2.5">
                <div className="flex justify-between text-neutral-800">
                  <span>{r.method} {r.target}</span>
                  <span className="text-emerald-600">{r.status_code}</span>
                </div>
                <div className="mt-1 truncate text-neutral-400">chain: {r.chain_hash}</div>
              </div>
            ))}
          </div>
        </Card>
        <Card title={`Evidence artifacts (${evidence.length})`}>
          <div className="space-y-2 text-xs">
            {evidence.map((ev) => (
              <div key={ev.id} className="rounded border border-[#eef0f2] bg-[#fafafa] p-2.5">
                <div className="flex justify-between">
                  <strong className="text-neutral-800">{ev.title}</strong>
                  <Badge>{ev.kind}</Badge>
                </div>
                <div className="mt-1 truncate font-mono text-[10px] text-neutral-400">sha256: {ev.digest}</div>
              </div>
            ))}
          </div>
        </Card>
      </div>
    </div>
  );
}

export function AgentsCouncilView({ agents, tools, mcpServers, profiles, refresh, notify }: { agents: any[]; tools: any[]; mcpServers: any[]; profiles: any[]; refresh: () => Promise<void>; notify: (m: string, e?: boolean) => void }) {
  const [selected, setSelected] = useState<any | null>(null);
  const [promptEdit, setPromptEdit] = useState("");
  const [cfg, setCfg] = useState<any>({});
  const [promptHistory, setPromptHistory] = useState<any[]>([]);
  const [convId, setConvId] = useState("");
  const [messages, setMessages] = useState<any[]>([]);
  const [draft, setDraft] = useState("");

  const core = agents.filter((a) => a.category === "core");
  const spec = agents.filter((a) => a.category === "specialized");

  function selectAgent(a: any) {
    setSelected(a);
    setPromptEdit(a.system_prompt);
    setCfg({
      enabled: a.enabled !== false,
      web_search_enabled: !!a.web_search_enabled,
      shell_enabled: !!a.shell_enabled,
      bound_profile_role: a.bound_profile_role || "",
      allowed_tools: [...(a.allowed_tools || [])],
      allowed_mcp: [...(a.allowed_mcp || [])],
    });
    api(`/api/agents/${a.id}/prompts`).then((l) => setPromptHistory(l || [])).catch(() => setPromptHistory([]));
  }

  function toggleList(key: "allowed_tools" | "allowed_mcp", value: string) {
    setCfg((c: any) => ({
      ...c,
      [key]: (c[key] || []).includes(value) ? c[key].filter((x: string) => x !== value) : [...(c[key] || []), value],
    }));
  }

  async function saveConfig() {
    if (!selected) return;
    try {
      const saved = await api(`/api/agents/${selected.id}`, { method: "POST", body: JSON.stringify(cfg) });
      setSelected(saved);
      await refresh();
      notify(`Saved configuration for ${selected.name}`);
    } catch (e: any) {
      notify(e.message, true);
    }
  }

  async function openChat(agentIds: string[], title: string, mode: string) {
    const conv = await api("/api/conversations", {
      method: "POST",
      body: JSON.stringify({ title, mode, agent_ids: agentIds }),
    });
    setConvId(conv.id);
    setMessages([]);
  }

  async function send(e: React.FormEvent) {
    e.preventDefault();
    if (!convId || !draft.trim()) return;
    try {
      const added = await api(`/api/conversations/${convId}/messages`, {
        method: "POST",
        body: JSON.stringify({ content: draft, parallel: true }),
      });
      setMessages((prev) => [...prev, ...(added || [])]);
      setDraft("");
    } catch (err: any) {
      notify(err.message, true);
    }
  }

  const agentCard = (a: any, tone: "cyan" | "emerald") => (
    <button
      key={a.id}
      onClick={() => selectAgent(a)}
      className="rounded-lg border border-[#e6e8eb] bg-[#fafafa] p-2.5 text-left transition hover:border-neutral-300"
    >
      <div className="flex items-center justify-between gap-1">
        <strong className="text-xs text-neutral-900">{a.name}</strong>
        <div className="flex items-center gap-1">
          {a.enabled === false && <Badge tone="rose">disabled</Badge>}
          <Badge tone={tone}>v{a.prompt_version}</Badge>
        </div>
      </div>
      <p className="mt-1 line-clamp-2 text-[11px] text-neutral-500">{a.role_summary}</p>
    </button>
  );

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap justify-between gap-2">
        <div className="text-xs text-neutral-500">{core.length} core roles · {spec.length} specialized agents (total {agents.length})</div>
        <Button
          variant="primary"
          onClick={() => openChat(["orchestrator", "security_auditor", "blue_team", "independent_verification"], "Security Council", "council")}
        >
          Start 4-agent council chat
        </Button>
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title={`Core agents (${core.length})`}><div className="grid gap-2 sm:grid-cols-2">{core.map((a) => agentCard(a, "cyan"))}</div></Card>
        <Card title={`Specialized agents (${spec.length})`}><div className="grid gap-2 sm:grid-cols-2">{spec.map((a) => agentCard(a, "emerald"))}</div></Card>
      </div>
      {selected && (
        <Card
          title={`${selected.name} — prompt v${selected.prompt_version}`}
          action={<Button onClick={() => openChat([selected.id], selected.name, "individual")}>Open chat</Button>}
        >
          <div className="grid gap-3 md:grid-cols-2">
            <div className="space-y-2">
              <label className="block text-[11px] text-neutral-500">System prompt</label>
              <textarea className={`${inputCls} font-mono`} rows={7} value={promptEdit} onChange={(e) => setPromptEdit(e.target.value)} />
              <div className="flex gap-2">
                <Button
                  variant="primary"
                  onClick={async () => {
                    await api(`/api/agents/${selected.id}/prompts`, { method: "POST", body: JSON.stringify({ prompt: promptEdit, note: "UI update" }) });
                    await refresh();
                    notify("Saved new prompt version");
                  }}
                >
                  Save prompt version
                </Button>
              </div>
              {promptHistory.length > 0 && (
                <div className="max-h-28 overflow-y-auto rounded border border-[#eef0f2] p-2 text-[10px] text-neutral-500">
                  {promptHistory.map((pv: any) => (
                    <div key={pv.id} className="border-b border-[#eef0f2] py-1 last:border-0">
                      v{pv.version} · {pv.author} · {pv.note || "no note"} · {new Date(pv.created_at).toLocaleString()}
                    </div>
                  ))}
                </div>
              )}
            </div>
            <div className="space-y-2">
              <div className="grid grid-cols-2 gap-2">
                <label className="flex items-center gap-2 rounded border border-[#eef0f2] p-2 text-xs text-neutral-700">
                  <input type="checkbox" checked={!!cfg.enabled} onChange={(e) => setCfg({ ...cfg, enabled: e.target.checked })} /> Enabled
                </label>
                <label className="flex items-center gap-2 rounded border border-[#eef0f2] p-2 text-xs text-neutral-700">
                  <input type="checkbox" checked={!!cfg.web_search_enabled} onChange={(e) => setCfg({ ...cfg, web_search_enabled: e.target.checked })} /> Web search
                </label>
                <label className="flex items-center gap-2 rounded border border-[#eef0f2] p-2 text-xs text-neutral-700">
                  <input type="checkbox" checked={!!cfg.shell_enabled} onChange={(e) => setCfg({ ...cfg, shell_enabled: e.target.checked })} /> Shell / command execution
                </label>
                <select className={inputCls} value={cfg.bound_profile_role || ""} onChange={(e) => setCfg({ ...cfg, bound_profile_role: e.target.value })}>
                  <option value="">Profile binding: default</option>
                  {["planner", "worker", "main", "goals", "chat"].map((r) => <option key={r} value={r}>role: {r}</option>)}
                  {profiles.map((p) => <option key={p.id} value={p.id}>profile: {p.name}</option>)}
                </select>
              </div>
              <div>
                <div className="mb-1 text-[11px] text-neutral-500">Tool visibility ({cfg.allowed_tools?.length || 0})</div>
                <div className="flex max-h-28 flex-wrap gap-1 overflow-y-auto rounded border border-[#eef0f2] p-2">
                  {tools.map((t) => (
                    <button type="button" key={t.id} onClick={() => toggleList("allowed_tools", t.name)} className={`rounded border px-1.5 py-0.5 text-[10px] ${(cfg.allowed_tools || []).includes(t.name) ? "border-sky-400 bg-sky-50 text-sky-700" : "border-[#e2e5e9] text-neutral-400"}`}>
                      {t.name}
                    </button>
                  ))}
                </div>
              </div>
              <div>
                <div className="mb-1 text-[11px] text-neutral-500">MCP visibility ({cfg.allowed_mcp?.length || 0})</div>
                <div className="flex flex-wrap gap-1 rounded border border-[#eef0f2] p-2">
                  {mcpServers.length === 0 && <span className="text-[10px] text-neutral-400">No MCP servers registered</span>}
                  {mcpServers.map((m) => (
                    <button type="button" key={m.id} onClick={() => toggleList("allowed_mcp", m.name)} className={`rounded border px-1.5 py-0.5 text-[10px] ${(cfg.allowed_mcp || []).includes(m.name) ? "border-emerald-400 bg-emerald-50 text-emerald-700" : "border-[#e2e5e9] text-neutral-400"}`}>
                      {m.name}
                    </button>
                  ))}
                </div>
              </div>
              <Button variant="primary" onClick={saveConfig}>Save agent configuration</Button>
            </div>
          </div>
        </Card>
      )}
      {convId && (
        <Card title="Agent console">
          <div className="mb-3 max-h-[260px] space-y-2 overflow-y-auto">
            {messages.map((m) => (
              <div key={m.id} className={`rounded-lg border p-2.5 text-xs ${m.role === "user" ? "border-sky-200 bg-sky-50" : "border-[#e6e8eb] bg-[#fafafa]"}`}>
                <div className="mb-1 text-[10px] uppercase tracking-wider text-neutral-500">{m.role === "user" ? "Operator" : m.agent_id}</div>
                <p className="whitespace-pre-wrap text-neutral-800">{m.content}</p>
              </div>
            ))}
          </div>
          <form onSubmit={send} className="flex gap-2">
            <input className={inputCls} placeholder="Message the agent(s)… (English or മലയാളം)" value={draft} onChange={(e) => setDraft(e.target.value)} />
            <Button variant="primary" type="submit">Send</Button>
          </form>
        </Card>
      )}
    </div>
  );
}
