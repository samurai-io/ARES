import React, { useEffect, useState } from "react";
import { api } from "./api";
import { Badge, Button, Card, fieldCls, Icon, inputCls, StatCard, statusTone } from "./components";

const phaseVisual: Record<string, { icon: string; tone: "slate" | "cyan" | "emerald" | "amber" | "rose"; accent: string }> = {
  recon: { icon: "target", tone: "cyan", accent: "text-sky-600" },
  discovery: { icon: "bug", tone: "amber", accent: "text-amber-600" },
  exploitation: { icon: "zap", tone: "rose", accent: "text-rose-600" },
  verification: { icon: "shield", tone: "emerald", accent: "text-emerald-600" },
  reporting: { icon: "file", tone: "slate", accent: "text-neutral-600" },
};

export function OffensiveWorkflowView({
  tasks,
  findings,
  profiles,
  agents,
  tools,
  refresh,
  notify,
  onOpenTasks,
}: {
  tasks: any[];
  findings: any[];
  profiles: any[];
  agents: any[];
  tools: any[];
  refresh: () => Promise<void>;
  notify: (msg: string, isErr?: boolean) => void;
  onOpenTasks?: () => void;
}) {
  const [phases, setPhases] = useState<any[]>([]);
  const [presets, setPresets] = useState<any[]>([]);
  const [phaseFilter, setPhaseFilter] = useState("");
  const [selectedId, setSelectedId] = useState("");
  const [title, setTitle] = useState("");
  const [goal, setGoal] = useState("");
  const [scope, setScope] = useState("");
  const [concurrency, setConcurrency] = useState(2);
  const [selectedChain, setSelectedChain] = useState<string[]>([]);
  const [toolPolicy, setToolPolicy] = useState<string[]>([]);
  const [authorized, setAuthorized] = useState(false);
  const [dispatching, setDispatching] = useState(false);
  const [lastTaskId, setLastTaskId] = useState("");
  const [loading, setLoading] = useState(true);

  function choosePreset(p: any) {
    setSelectedId(p.id);
    setTitle(p.title_example || p.name || "");
    setGoal(p.goal || "");
    setScope((p.scope_example || []).join(", "));
    setToolPolicy([...(p.tool_policy || [])]);
    setAuthorized(false);
    setLastTaskId("");
  }

  useEffect(() => {
    let active = true;
    api("/api/workflows/presets")
      .then((res) => {
        if (!active) return;
        const nextPhases = res?.phases || [];
        const nextPresets = res?.presets || [];
        setPhases(nextPhases);
        setPresets(nextPresets);
        if (nextPresets[0]) choosePreset(nextPresets[0]);
      })
      .catch((e: any) => notify(e.message, true))
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const selected = presets.find((p) => p.id === selectedId) || null;
  const phaseById = Object.fromEntries(phases.map((p) => [p.id, p]));
  const presetPhase = Object.fromEntries(presets.map((p) => [p.id, p.phase]));
  const workflowTasks = tasks.filter((t) => !!t.workflow);
  const activeWorkflowTasks = workflowTasks.filter((t) => ["queued", "running", "paused"].includes(t.status));
  const gatedPresets = presets.filter((p) => p.requires_approval);
  const visiblePresets = phaseFilter ? presets.filter((p) => p.phase === phaseFilter) : presets;
  const phaseTaskCount = (phaseId: string) =>
    workflowTasks.filter((t) => presetPhase[t.workflow] === phaseId).length;
  const workflowTasksWithFindings = workflowTasks.filter((t) => findings.some((f) => f.task_id === t.id)).length;

  async function dispatch(e: React.FormEvent) {
    e.preventDefault();
    if (!selected) return;
    if (selected.requires_approval && !authorized) {
      notify("Confirm written authorization before dispatching this workflow.", true);
      return;
    }
    if (!toolPolicy.length) {
      notify("Select at least one tool from the preset tool policy.", true);
      return;
    }
    setDispatching(true);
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
          workflow: selected.id,
          tool_policy: toolPolicy,
          authorized: selected.requires_approval ? authorized : false,
          provider_chain: selectedChain,
          rotate_providers: true,
          concurrency,
        }),
      });
      setLastTaskId(t?.id || "");
      await refresh();
      notify(`Workflow "${selected.name}" dispatched as task ${String(t?.id || "").slice(0, 10)}`);
    } catch (err: any) {
      notify(err.message, true);
    } finally {
      setDispatching(false);
    }
  }

  function toggleTool(name: string) {
    setToolPolicy((prev) => (prev.includes(name) ? prev.filter((x) => x !== name) : [...prev, name]));
  }

  const selectedAgents = (selected?.agents || []).map((id: string) => agents.find((a) => a.id === id) || { id, name: id });
  const availableTools = tools.filter((t) => t.enabled !== false);
  const presetPolicy = new Set<string>(selected?.tool_policy || []);
  const policyTools = presetPolicy.size ? availableTools.filter((t) => presetPolicy.has(t.name)) : availableTools;

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <StatCard label="Workflow presets" value={presets.length} hint="One-click offensive playbooks" icon="zap" tone="rose" />
        <StatCard label="Workflow tasks" value={workflowTasks.length} hint={`${activeWorkflowTasks.length} active`} icon="target" tone="cyan" />
        <StatCard label="Operator-gated" value={gatedPresets.length} hint="Require authorization confirmation" icon="shield" tone="amber" />
        <StatCard label="With findings" value={workflowTasksWithFindings} hint="Workflow tasks linked to candidates" icon="bug" tone="slate" />
      </div>

      <Card
        title="Offensive kill chain"
        subtitle="Choose a phase to filter playbooks. Exploitation is operator-approved and bounded to a minimal proof with evidence capture."
      >
        <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-5">
          {phases.map((ph) => {
            const v = phaseVisual[ph.id] || phaseVisual.reporting;
            const active = phaseFilter === ph.id;
            const count = phaseTaskCount(ph.id);
            return (
              <button
                key={ph.id}
                type="button"
                onClick={() => setPhaseFilter(active ? "" : ph.id)}
                className={`rounded-xl border p-3 text-left transition ${
                  active ? "border-neutral-900 bg-[#f7f8fa] shadow-sm" : "border-[#e6e8eb] bg-white hover:border-neutral-300 hover:bg-[#fbfcfd]"
                }`}
              >
                <div className="flex items-center gap-2">
                  <span className={`flex h-7 w-7 items-center justify-center rounded-lg ${active ? "bg-neutral-900 text-white" : "bg-[#f3f4f6] " + v.accent}`}>
                    <Icon name={v.icon} className="h-3.5 w-3.5" />
                  </span>
                  <span className="text-[10px] font-medium uppercase tracking-wider text-neutral-400">Step {ph.order}</span>
                  <span className="ml-auto text-[10px] tabular-nums text-neutral-400">{count} task{count === 1 ? "" : "s"}</span>
                </div>
                <div className="mt-2 text-[13px] font-semibold text-neutral-900">{ph.name}</div>
                <p className="mt-1 line-clamp-2 text-[11px] leading-4 text-neutral-500">{ph.description}</p>
                <div className="mt-2 flex flex-wrap gap-1">
                  {(ph.tools || []).slice(0, 3).map((t: string) => (
                    <span key={t} className="rounded border border-[#eef0f2] bg-[#fafafa] px-1.5 py-0.5 font-mono text-[9px] text-neutral-500">{t}</span>
                  ))}
                  {(ph.tools || []).length > 3 && <span className="text-[9px] text-neutral-400">+{(ph.tools || []).length - 3}</span>}
                </div>
              </button>
            );
          })}
        </div>
        {phaseFilter && (
          <div className="mt-3 flex items-center gap-2 text-[11px] text-neutral-500">
            Filtering by <Badge tone={phaseVisual[phaseFilter]?.tone || "slate"}>{phaseById[phaseFilter]?.name || phaseFilter}</Badge>
            <button type="button" className="text-neutral-500 underline-offset-2 hover:text-neutral-900 hover:underline" onClick={() => setPhaseFilter("")}>
              Clear filter
            </button>
          </div>
        )}
      </Card>

      <div className="grid gap-4 xl:grid-cols-[minmax(0,0.95fr)_minmax(0,1.05fr)]">
        <div className="space-y-3">
          {loading && <Card><p className="py-8 text-center text-xs text-neutral-400">Loading workflow playbooks…</p></Card>}
          {!loading && !visiblePresets.length && (
            <Card><p className="py-8 text-center text-xs text-neutral-400">No workflow presets in this phase.</p></Card>
          )}
          {visiblePresets.map((p) => {
            const v = phaseVisual[p.phase] || phaseVisual.reporting;
            const active = p.id === selectedId;
            const taskCount = workflowTasks.filter((t) => t.workflow === p.id).length;
            return (
              <button
                key={p.id}
                type="button"
                onClick={() => choosePreset(p)}
                className={`w-full rounded-xl border p-4 text-left transition ${
                  active ? "border-neutral-900 bg-white shadow-[0_2px_10px_rgba(16,24,40,0.06)]" : "border-[#e6e8eb] bg-white hover:border-neutral-300"
                }`}
              >
                <div className="flex items-start gap-3">
                  <span className={`mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg ${p.requires_approval ? "bg-rose-50 text-rose-600" : "bg-[#f3f4f6] " + v.accent}`}>
                    <Icon name={p.requires_approval ? "zap" : v.icon} className="h-4 w-4" />
                  </span>
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="text-[13px] font-semibold text-neutral-900">{p.name}</span>
                      <Badge tone={v.tone}>{phaseById[p.phase]?.name || p.phase}</Badge>
                      {p.requires_approval && <Badge tone="rose">operator-gated</Badge>}
                    </div>
                    <p className="mt-1 text-[11px] leading-4 text-neutral-500">{p.summary}</p>
                    <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-[10px] text-neutral-400">
                      <span>{(p.steps || []).length} steps</span>
                      <span>{(p.tools || []).length} execution tools</span>
                      <span>{(p.agents || []).length} agents</span>
                      {taskCount > 0 && <span className="font-medium text-neutral-600">{taskCount} task{taskCount === 1 ? "" : "s"}</span>}
                    </div>
                    <div className="mt-2 flex flex-wrap gap-1">
                      {(p.tools || []).slice(0, 6).map((t: string) => (
                        <span key={t} className="rounded-md border border-[#eef0f2] bg-[#fafafa] px-1.5 py-0.5 font-mono text-[10px] text-neutral-600">{t}</span>
                      ))}
                      {(p.tools || []).length > 6 && <span className="px-1 text-[10px] text-neutral-400">+{(p.tools || []).length - 6} more</span>}
                    </div>
                  </div>
                  <Icon name="chevron" className={`mt-1 h-4 w-4 shrink-0 ${active ? "text-neutral-900" : "text-neutral-300"}`} />
                </div>
              </button>
            );
          })}
        </div>

        <div className="space-y-4">
          {selected ? (
            <>
              <Card
                title={selected.name}
                subtitle={selected.summary}
                action={<Badge tone={selected.requires_approval ? "rose" : "cyan"}>{selected.requires_approval ? "explicit authorization required" : "standard scope gates"}</Badge>}
              >
                <div className="grid gap-4 md:grid-cols-2">
                  <div>
                    <h3 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-neutral-400">Workflow steps</h3>
                    <ol className="space-y-2">
                      {(selected.steps || []).map((step: string, i: number) => (
                        <li key={i} className="flex gap-2.5 text-[11px] leading-4 text-neutral-700">
                          <span className="mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded-full bg-neutral-900 text-[9px] font-semibold text-white">{i + 1}</span>
                          <span>{step}</span>
                        </li>
                      ))}
                    </ol>
                  </div>
                  <div className="space-y-3">
                    <div>
                      <h3 className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-neutral-400">Guardrails</h3>
                      <ul className="space-y-1.5">
                        {(selected.guardrails || []).map((g: string, i: number) => (
                          <li key={i} className="flex gap-2 text-[11px] leading-4 text-neutral-600">
                            <Icon name="shield" className="mt-0.5 h-3 w-3 shrink-0 text-emerald-600" />
                            <span>{g}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                    <div>
                      <h3 className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-neutral-400">Evidence required</h3>
                      <ul className="space-y-1">
                        {(selected.evidence_required || []).map((e: string, i: number) => (
                          <li key={i} className="flex gap-2 text-[11px] leading-4 text-neutral-600">
                            <Icon name="check" className="mt-0.5 h-3 w-3 shrink-0 text-sky-600" />
                            <span>{e}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  </div>
                </div>
                <div className="mt-4 flex flex-wrap items-center gap-1.5 border-t border-[#eef0f2] pt-3">
                  <span className="mr-1 text-[10px] uppercase tracking-wider text-neutral-400">Agents</span>
                  {selectedAgents.map((a: any) => (
                    <Badge key={a.id} tone="slate">{a.name || a.id}</Badge>
                  ))}
                  <span className="ml-2 mr-1 text-[10px] uppercase tracking-wider text-neutral-400">Tools</span>
                  {(selected.tools || []).map((t: string) => (
                    <span key={t} className="rounded-md border border-[#e2e5e9] bg-[#fafafa] px-1.5 py-0.5 font-mono text-[10px] text-neutral-600">{t}</span>
                  ))}
                </div>
              </Card>

              <Card
                title="Dispatch workflow"
                subtitle="Pre-filled with the playbook goal, scope example, tool policy and approval requirements. Edit before dispatch if needed."
              >
                <form className="space-y-3" onSubmit={dispatch}>
                  <div className="grid gap-3 md:grid-cols-2">
                    <label className="block text-[11px] font-medium text-neutral-500">
                      Task title
                      <input className={inputCls} required value={title} onChange={(e) => setTitle(e.target.value)} />
                    </label>
                    <label className="block text-[11px] font-medium text-neutral-500">
                      Authorized scope (comma-separated targets)
                      <input className={inputCls} required placeholder={selected.scope_hint} value={scope} onChange={(e) => setScope(e.target.value)} />
                    </label>
                  </div>
                  <label className="block text-[11px] font-medium text-neutral-500">
                    Mission goal
                    <textarea className={inputCls} rows={5} required value={goal} onChange={(e) => setGoal(e.target.value)} />
                  </label>
                  <div className="flex flex-wrap items-center gap-3">
                    <label className="flex items-center gap-2 text-[11px] font-medium text-neutral-500">
                      Worker lanes
                      <input
                        type="number"
                        min={1}
                        max={8}
                        className={`${fieldCls} w-20`}
                        value={concurrency}
                        onChange={(e) => setConcurrency(Number(e.target.value))}
                      />
                    </label>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="text-[11px] font-medium text-neutral-500">LLM provider chain</span>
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
                  </div>
                  <div>
                    <div className="mb-1.5 flex items-center justify-between gap-2">
                      <span className="text-[11px] font-medium text-neutral-500">
                        Task tool policy ({toolPolicy.length}/{policyTools.length} preset tools)
                      </span>
                      <span className="text-[10px] text-neutral-400">Preset-scoped and enforced on every worker tool call</span>
                    </div>
                    <div className="flex max-h-32 flex-wrap gap-1 overflow-y-auto rounded-lg border border-[#eef0f2] bg-[#fafafa] p-2">
                      {policyTools.map((t) => {
                        const on = toolPolicy.includes(t.name);
                        return (
                          <button
                            key={t.id}
                            type="button"
                            title={t.description}
                            onClick={() => toggleTool(t.name)}
                            className={`rounded-md border px-1.5 py-0.5 font-mono text-[10px] transition ${
                              on ? "border-neutral-900 bg-neutral-900 text-white" : "border-[#e2e5e9] bg-white text-neutral-400 hover:text-neutral-700"
                            }`}
                          >
                            {t.name}
                          </button>
                        );
                      })}
                    </div>
                  </div>
                  {selected.requires_approval && (
                    <label className="flex items-start gap-2 rounded-lg border border-rose-200 bg-rose-50 p-3 text-[11px] leading-4 text-rose-800">
                      <input
                        type="checkbox"
                        className="mt-0.5"
                        checked={authorized}
                        onChange={(e) => setAuthorized(e.target.checked)}
                        required
                      />
                      <span>
                        I confirm this exploitation workflow is covered by written authorization and an approved scope / test window, that testing will remain bounded to the listed targets, and that no persistence, lateral movement, data exfiltration, destructive or denial-of-service payloads are authorized.
                      </span>
                    </label>
                  )}
                  <div className="flex flex-wrap items-center gap-2">
                    <Button variant="primary" type="submit" disabled={dispatching || (selected.requires_approval && !authorized)}>
                      <Icon name="zap" className="h-3.5 w-3.5" />
                      {dispatching ? "Dispatching…" : selected.requires_approval ? "Dispatch authorized workflow" : "Dispatch workflow"}
                    </Button>
                    {onOpenTasks && (
                      <Button type="button" onClick={onOpenTasks}>
                        Open Tasks
                      </Button>
                    )}
                    {lastTaskId && (
                      <span className="flex items-center gap-1.5 text-[11px] text-emerald-700">
                        <Icon name="check" className="h-3.5 w-3.5" />
                        Task {lastTaskId.slice(0, 10)} queued
                      </span>
                    )}
                  </div>
                </form>
              </Card>
            </>
          ) : (
            <Card>
              <p className="py-10 text-center text-xs text-neutral-400">Select a workflow preset to review its steps, guardrails and dispatch form.</p>
            </Card>
          )}
        </div>
      </div>

      <Card
        title="Workflow tasks"
        subtitle="Tasks dispatched from offensive playbooks, with their task-level workflow and tool policy"
        action={onOpenTasks ? <Button onClick={onOpenTasks}>All tasks</Button> : undefined}
      >
        {!workflowTasks.length ? (
          <p className="py-8 text-center text-xs text-neutral-400">
            No workflow tasks yet. Choose a preset above and dispatch it to start. Recon-only presets do not require exploitation authorization; exploitation and red-team presets are operator-gated.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[680px] text-left text-xs">
              <thead className="border-b border-[#eef0f2] text-[11px] uppercase tracking-wide text-neutral-400">
                <tr>
                  <th className="pb-2 pr-3 font-medium">Task</th>
                  <th className="pb-2 pr-3 font-medium">Workflow</th>
                  <th className="pb-2 pr-3 font-medium">Status</th>
                  <th className="pb-2 pr-3 font-medium">Tool policy</th>
                  <th className="pb-2 font-medium">Findings</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#eef0f2]">
                {workflowTasks.map((t) => {
                  const preset = presets.find((p) => p.id === t.workflow);
                  const v = phaseVisual[preset?.phase] || phaseVisual.reporting;
                  const count = findings.filter((f) => f.task_id === t.id).length;
                  return (
                    <tr key={t.id}>
                      <td className="py-2.5 pr-3">
                        <div className="font-medium text-neutral-900">{t.title}</div>
                        <div className="mt-0.5 line-clamp-1 max-w-md text-[11px] text-neutral-500">{t.goal}</div>
                      </td>
                      <td className="py-2.5 pr-3">
                        <div className="flex items-center gap-1.5">
                          <Icon name={preset?.requires_approval ? "zap" : v.icon} className={`h-3.5 w-3.5 ${v.accent}`} />
                          <span className="text-[11px] text-neutral-700">{preset?.name || t.workflow}</span>
                        </div>
                      </td>
                      <td className="py-2.5 pr-3"><Badge tone={statusTone(t.status)}>{t.status}</Badge></td>
                      <td className="py-2.5 pr-3 text-[11px] text-neutral-500">{(t.tool_policy || []).length} tools</td>
                      <td className="py-2.5 text-[11px] tabular-nums text-neutral-600">{count}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}
