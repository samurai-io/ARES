import React, { useState } from "react";
import { api } from "../api";
import { PageId } from "../lib/types";
import { Icon } from "../ui/icons";
import { Badge, Btn, Card, EmptyState, inputCls, Modal, statusBadge, TermHint } from "../ui/primitives";

/* ─────────────────────────── 12. AGENTS ─────────────────────────── */
export function AgentsPage({
  agents,
  tools,
  mcpServers,
  profiles,
  refresh,
  notify,
  navigate,
}: {
  agents: any[];
  tools: any[];
  mcpServers: any[];
  profiles: any[];
  refresh: () => Promise<void>;
  notify: (m: string, e?: boolean) => void;
  navigate: (p: PageId) => void;
}) {
  const [selected, setSelected] = useState<any | null>(null);
  const [prompt, setPrompt] = useState("");
  const [cfg, setCfg] = useState<any>({});
  const [history, setHistory] = useState<any[]>([]);

  function pick(a: any) {
    setSelected(a);
    setPrompt(a.system_prompt || "");
    setCfg({
      enabled: a.enabled !== false,
      web_search_enabled: !!a.web_search_enabled,
      shell_enabled: !!a.shell_enabled,
      bound_profile_role: a.bound_profile_role || "",
      allowed_tools: [...(a.allowed_tools || [])],
      allowed_mcp: [...(a.allowed_mcp || [])],
    });
    api(`/api/agents/${a.id}/prompts`).then((l) => setHistory(l || [])).catch(() => setHistory([]));
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-sm text-[#9AA3B2]">
          {agents.length} roles (core + specialized). To chat, use the single{" "}
          <button type="button" onClick={() => navigate("assistant")} className="font-medium text-[#60A5FA] underline underline-offset-2">
            Personal Assistant
          </button>
          .
        </p>
      </div>

      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4">
        {agents.map((a) => (
          <button
            key={a.id}
            type="button"
            onClick={() => pick(a)}
            className={`rounded-xl border p-4 text-left transition ${
              selected?.id === a.id ? "border-[#3B82F6] bg-[#3B82F6]/15" : "border-[#262D3D] bg-[#141821] hover:border-[#374157]"
            }`}
          >
            <div className="flex items-start justify-between gap-2">
              <strong className="line-clamp-2 text-sm leading-snug text-[#F2F4F8]">{a.name}</strong>
              <Badge className="shrink-0" tone={a.category === "core" ? "blue" : "neutral"}>{a.category}</Badge>
            </div>
            <p className="mt-1.5 line-clamp-2 text-xs text-[#9AA3B2]">{a.role_summary}</p>
            <div className="mt-2 flex gap-1.5">
              <Badge tone={a.enabled === false ? "red" : "emerald"}>{a.enabled === false ? "off" : "on"}</Badge>
              <Badge tone="neutral">v{a.prompt_version}</Badge>
            </div>
          </button>
        ))}
      </div>

      {selected && (
        <Card title={`Configure ${selected.name}`} subtitle="Prompt edits are versioned. Task transcripts stay inside each task.">
          <div className="grid gap-4 lg:grid-cols-2">
            <div className="space-y-3">
              <label htmlFor="ag-prompt" className="block text-xs font-medium text-[#9AA3B2]">System prompt</label>
              <textarea id="ag-prompt" rows={8} className={`${inputCls} font-mono text-xs`} value={prompt} onChange={(e) => setPrompt(e.target.value)} />
              <Btn
                variant="primary"
                size="sm"
                onClick={async () => {
                  try {
                    await api(`/api/agents/${selected.id}/prompts`, { method: "POST", body: JSON.stringify({ prompt, note: "UI update" }) });
                    await refresh();
                    notify("Prompt version saved.");
                  } catch (e: any) {
                    notify(e.message, true);
                  }
                }}
              >
                Save new prompt version
              </Btn>
              {history.length > 0 && (
                <div className="max-h-32 overflow-y-auto rounded-lg border border-[#262D3D] bg-[#0B0D12] p-2.5 text-xs text-[#9AA3B2]">
                  {history.map((pv: any) => (
                    <div key={pv.id} className="border-b border-[#262D3D] py-1 last:border-0">v{pv.version} · {pv.author} · {pv.note}</div>
                  ))}
                </div>
              )}
            </div>
            <div className="space-y-3">
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-3 text-xs">
                {[
                  ["enabled", "Enabled"],
                  ["web_search_enabled", "Web search"],
                  ["shell_enabled", "Shell access"],
                ].map(([k, lbl]) => (
                  <label key={k} className="flex items-center gap-2 rounded-lg border border-[#262D3D] bg-[#0B0D12] p-2.5 text-[#F2F4F8]">
                    <input type="checkbox" checked={!!cfg[k]} onChange={(e) => setCfg({ ...cfg, [k]: e.target.checked })} />
                    {lbl}
                  </label>
                ))}
              </div>
              <select aria-label="Bound LLM profile role" className={inputCls} value={cfg.bound_profile_role || ""} onChange={(e) => setCfg({ ...cfg, bound_profile_role: e.target.value })}>
                <option value="">Model binding: default</option>
                {["planner", "worker", "main", "goals", "chat"].map((r) => <option key={r} value={r}>Role: {r}</option>)}
                {profiles.map((p) => <option key={p.id} value={p.id}>Profile: {p.name}</option>)}
              </select>
              <div>
                <div className="mb-1 text-xs text-[#9AA3B2]">Allowed tools ({(cfg.allowed_tools || []).length})</div>
                <div className="flex max-h-28 flex-wrap gap-1 overflow-y-auto rounded-lg border border-[#262D3D] bg-[#0B0D12] p-2">
                  {tools.map((t) => {
                    const on = (cfg.allowed_tools || []).includes(t.name);
                    return (
                      <button key={t.id} type="button" onClick={() => setCfg({ ...cfg, allowed_tools: on ? cfg.allowed_tools.filter((x: string) => x !== t.name) : [...cfg.allowed_tools, t.name] })} className={`rounded border px-2 py-0.5 font-mono text-[11px] ${on ? "border-[#3B82F6] bg-[#3B82F6]/20 text-[#BFDBFE]" : "border-[#262D3D] text-[#9AA3B2]"}`}>
                        {t.name}
                      </button>
                    );
                  })}
                </div>
              </div>
              <div>
                <div className="mb-1 text-xs text-[#9AA3B2]">Allowed MCP servers ({(cfg.allowed_mcp || []).length})</div>
                <div className="flex flex-wrap gap-1 rounded-lg border border-[#262D3D] bg-[#0B0D12] p-2 text-xs">
                  {!mcpServers.length ? <span className="text-[#9AA3B2]">None registered.</span> : mcpServers.map((m) => {
                    const on = (cfg.allowed_mcp || []).includes(m.name);
                    return (
                      <button key={m.id} type="button" onClick={() => setCfg({ ...cfg, allowed_mcp: on ? cfg.allowed_mcp.filter((x: string) => x !== m.name) : [...cfg.allowed_mcp, m.name] })} className={`rounded border px-2 py-0.5 ${on ? "border-[#10B981] bg-[#10B981]/20 text-[#6EE7B7]" : "border-[#262D3D] text-[#9AA3B2]"}`}>
                        {m.name}
                      </button>
                    );
                  })}
                </div>
              </div>
              <Btn
                variant="primary"
                onClick={async () => {
                  try {
                    await api(`/api/agents/${selected.id}`, { method: "POST", body: JSON.stringify(cfg) });
                    await refresh();
                    notify(`Saved ${selected.name}.`);
                  } catch (e: any) {
                    notify(e.message, true);
                  }
                }}
              >
                Save configuration
              </Btn>
            </div>
          </div>
        </Card>
      )}
    </div>
  );
}

/* ─────────────────────────── 13. TOOLS & MCP ─────────────────────────── */
export function ToolsMcpPage({
  tools,
  mcpServers,
  agents,
  toolUnlocks,
  beginnerMode,
  refresh,
  notify,
}: {
  tools: any[];
  mcpServers: any[];
  agents: any[];
  toolUnlocks: any[];
  beginnerMode: boolean;
  refresh: () => Promise<void>;
  notify: (m: string, e?: boolean) => void;
}) {
  const [form, setForm] = useState({ name: "", transport: "http", endpoint: "", command: "", args: "", description: "" });
  const [unlockTarget, setUnlockTarget] = useState<any | null>(null);
  const [unlockAgent, setUnlockAgent] = useState("worker");

  return (
    <div className="space-y-5">
      <Card title={<span>Add MCP server <TermHint term="mcp" /></span>} subtitle="Connect HTTP, SSE, or sandboxed stdio tool servers.">
        <form
          className="grid gap-3 md:grid-cols-3"
          onSubmit={async (e) => {
            e.preventDefault();
            try {
              const payload: any = {
                name: form.name, transport: form.transport, endpoint: form.endpoint,
                description: form.description, enabled: true, timeout_seconds: 30,
              };
              if (form.transport === "stdio") {
                payload.command = form.command;
                payload.args = form.args.split(/\s+/).filter(Boolean);
              }
              await api("/api/mcp/servers", { method: "POST", body: JSON.stringify(payload) });
              setForm({ name: "", transport: "http", endpoint: "", command: "", args: "", description: "" });
              await refresh();
              notify("MCP server saved.");
            } catch (err: any) {
              notify(err.message, true);
            }
          }}
        >
          <input className={inputCls} required placeholder="Server name" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
          <select className={inputCls} value={form.transport} onChange={(e) => setForm({ ...form, transport: e.target.value })}>
            <option value="http">http</option>
            <option value="sse">sse</option>
            <option value="stdio">stdio (sandboxed)</option>
          </select>
          {form.transport === "stdio" ? (
            <input className={inputCls} required placeholder="Command (e.g. npx)" value={form.command} onChange={(e) => setForm({ ...form, command: e.target.value })} />
          ) : (
            <input className={inputCls} required placeholder="https://mcp.example.org/rpc" value={form.endpoint} onChange={(e) => setForm({ ...form, endpoint: e.target.value })} />
          )}
          <input className={`${inputCls} md:col-span-2`} placeholder="Description (optional)" value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} />
          <div><Btn variant="primary" type="submit">Add MCP server</Btn></div>
        </form>
      </Card>

      <div className="grid gap-5 lg:grid-cols-2">
        <Card title={`MCP servers (${mcpServers.length})`}>
          {!mcpServers.length ? (
            <EmptyState icon="tools" title="No MCP servers registered" description="Add an HTTP, SSE, or stdio MCP server above to expose extra tools." />
          ) : (
            <div className="divide-y divide-[#262D3D]">
              {mcpServers.map((s) => (
                <div key={s.id} className="flex flex-wrap items-center justify-between gap-2 py-2.5 text-xs">
                  <div>
                    <strong className="text-sm text-[#F2F4F8]">{s.name}</strong>
                    <div className="text-[#9AA3B2]">{s.transport} · {s.endpoint || s.command}</div>
                  </div>
                  <div className="flex gap-1.5">
                    <Btn size="sm" onClick={() => api(`/api/mcp/servers/${s.id}/test`, { method: "POST" }).then((r) => notify(`${s.name}: ${r.count} tool(s)`)).catch((e) => notify(e.message, true))}>Test</Btn>
                    <Btn variant="danger" size="sm" onClick={() => api(`/api/mcp/servers/${s.id}`, { method: "DELETE" }).then(refresh).catch((e) => notify(e.message, true))}>Delete</Btn>
                  </div>
                </div>
              ))}
            </div>
          )}
        </Card>

        <Card title={<span>Built-in tools ({tools.length}) <TermHint term="deferred tool" /></span>} subtitle={beginnerMode ? "Deferred unlock is blocked while Beginner Mode is ON." : "Enable/disable tools or manage deferred unlocks."}>
          <div className="max-h-96 divide-y divide-[#262D3D] overflow-y-auto pr-1">
            {tools.map((t) => (
              <div key={t.id} className="flex flex-wrap items-center justify-between gap-2 py-2.5 text-xs">
                <div className="min-w-0">
                  <span className="font-mono font-semibold text-[#60A5FA]">{t.name}</span>
                  <span className="ml-2 text-[#9AA3B2]">{t.category}</span>
                  <div className="line-clamp-2 text-[11px] leading-snug text-[#9AA3B2]">{t.description}</div>
                </div>
                <div className="flex shrink-0 items-center gap-1.5">
                  <Badge tone={!t.enabled ? "red" : t.deferred ? "amber" : "emerald"}>{!t.enabled ? "off" : t.deferred ? "deferred" : "active"}</Badge>
                  <Btn size="sm" onClick={() => api("/api/tools", { method: "POST", body: JSON.stringify({ ...t, enabled: !t.enabled }) }).then(refresh).catch((e) => notify(e.message, true))}>
                    {t.enabled ? "Disable" : "Enable"}
                  </Btn>
                  {t.deferred && (
                    <Btn size="sm" disabled={beginnerMode} onClick={() => { setUnlockTarget(t); setUnlockAgent(agents[0]?.id || "worker"); }}>
                      Unlock
                    </Btn>
                  )}
                </div>
              </div>
            ))}
          </div>
          {toolUnlocks.length > 0 && (
            <div className="mt-3 border-t border-[#262D3D] pt-3 text-xs text-[#9AA3B2]">
              Active unlocks: {toolUnlocks.map((u) => `${u.tool_name}→${u.agent_id}`).join(", ")}
            </div>
          )}
        </Card>
      </div>

      <Modal open={!!unlockTarget} title={`Unlock ${unlockTarget?.name || ""}`} subtitle="Assign a deferred tool to one agent role." onClose={() => setUnlockTarget(null)}>
        <div className="space-y-3">
          <select className={inputCls} value={unlockAgent} onChange={(e) => setUnlockAgent(e.target.value)} aria-label="Select agent to unlock for">
            {agents.map((a) => <option key={a.id} value={a.id}>{a.name} ({a.id})</option>)}
          </select>
          <div className="flex justify-end gap-2">
            <Btn variant="secondary" onClick={() => setUnlockTarget(null)}>Cancel</Btn>
            <Btn
              variant="primary"
              onClick={async () => {
                try {
                  await api(`/api/tools/${encodeURIComponent(unlockTarget.id)}/unlock`, { method: "POST", body: JSON.stringify({ agent_id: unlockAgent, note: "dashboard unlock" }) });
                  setUnlockTarget(null);
                  await refresh();
                  notify(`Unlocked ${unlockTarget.name} for ${unlockAgent}.`);
                } catch (e: any) {
                  notify(e.message, true);
                }
              }}
            >
              Confirm unlock
            </Btn>
          </div>
        </div>
      </Modal>
    </div>
  );
}

/* ─────────────────────────── 14. SKILLS ─────────────────────────── */
export function SkillsPage({ skills, gaps, refresh, notify }: { skills: any[]; gaps: any[]; refresh: () => Promise<void>; notify: (m: string, e?: boolean) => void }) {
  const [title, setTitle] = useState("");
  const [desc, setDesc] = useState("");

  return (
    <div className="space-y-5">
      <Card title={`Local skill guides (${skills.length})`} subtitle="Read-only playbooks loaded from skills/*/SKILL.md.">
        {!skills.length ? (
          <EmptyState icon="skills" title="No skills loaded" description="Check ARES_SKILLS_DIR or workspace skills/ folder." />
        ) : (
          <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
            {skills.map((s) => (
              <div key={s.name} className="rounded-xl border border-[#262D3D] bg-[#0B0D12] p-3.5 text-xs">
                <div className="font-mono font-semibold text-[#60A5FA]">{s.name}</div>
                <p className="mt-1 text-[#CBD2DF]">{s.description}</p>
              </div>
            ))}
          </div>
        )}
      </Card>

      <Card title={`Capability gaps (${gaps.length})`} subtitle="Record missing workflows or playbooks for later review.">
        <form
          className="mb-4 grid gap-2 md:grid-cols-3"
          onSubmit={async (e) => {
            e.preventDefault();
            try {
              await api("/api/skills/gaps", { method: "POST", body: JSON.stringify({ title, description: desc }) });
              setTitle(""); setDesc("");
              await refresh();
              notify("Capability gap recorded.");
            } catch (err: any) {
              notify(err.message, true);
            }
          }}
        >
          <input className={inputCls} required placeholder="Gap title" value={title} onChange={(e) => setTitle(e.target.value)} />
          <input className={inputCls} placeholder="Description" value={desc} onChange={(e) => setDesc(e.target.value)} />
          <div><Btn variant="primary" type="submit">Log gap</Btn></div>
        </form>
        {!gaps.length ? (
          <p className="text-sm text-[#9AA3B2]">No gaps recorded yet.</p>
        ) : (
          <div className="divide-y divide-[#262D3D] text-xs">
            {gaps.map((g: any) => (
              <div key={g.id} className="py-2"><strong className="text-[#F2F4F8]">{g.title}</strong> — <span className="text-[#9AA3B2]">{g.description}</span></div>
            ))}
          </div>
        )}
      </Card>
    </div>
  );
}

/* ─────────────────────────── 15. MEMORY ─────────────────────────── */
export function MemoryPage({ lessons, tasks, refresh, notify }: { lessons: any[]; tasks: any[]; refresh: () => Promise<void>; notify: (m: string, e?: boolean) => void }) {
  const [summary, setSummary] = useState("");
  const [taskId, setTaskId] = useState(tasks[0]?.id || "");
  const [facts, setFacts] = useState<any[]>([]);

  React.useEffect(() => {
    if (!taskId) { setFacts([]); return; }
    api(`/api/tasks/${taskId}/graph`).then((g) => setFacts(g?.facts || [])).catch(() => setFacts([]));
  }, [taskId]);

  return (
    <div className="space-y-5">
      <div className="rounded-xl border border-[#262D3D] bg-[#141821] px-4 py-3 text-xs text-[#9AA3B2]">
        <strong className="text-[#F2F4F8]">Note:</strong> Unified global vector memory (<code className="font-mono">/api/memory</code>) is <strong>not available yet</strong>. This page displays the real stored lessons, shadow proposals, and per-task facts.
      </div>

      <Card title={<span>Shadow lessons & proposals ({lessons.length}) <TermHint term="shadow lesson" /></span>} subtitle="Owner approval required before adoption. Nothing is auto-applied.">
        <form
          className="mb-4 flex flex-col gap-2 sm:flex-row"
          onSubmit={async (e) => {
            e.preventDefault();
            try {
              await api("/api/lessons", { method: "POST", body: JSON.stringify({ summary, kind: "lesson" }) });
              setSummary("");
              await refresh();
              notify("Shadow lesson saved.");
            } catch (err: any) {
              notify(err.message, true);
            }
          }}
        >
          <input className={inputCls} required placeholder="Record a lesson learned…" value={summary} onChange={(e) => setSummary(e.target.value)} />
          <Btn variant="primary" type="submit" className="shrink-0">Add lesson</Btn>
        </form>
        {!lessons.length ? (
          <EmptyState icon="memory" title="No lessons stored yet" description="Completed tasks extract shadow lessons here for your review." />
        ) : (
          <div className="divide-y divide-[#262D3D]">
            {lessons.map((l) => {
              const st = statusBadge(l.status);
              return (
                <div key={l.id} className="flex flex-wrap items-center justify-between gap-2 py-2.5 text-sm">
                  <div className="min-w-0 flex-1">
                    <Badge tone={st.tone} icon={st.icon}>{l.status}</Badge>
                    <p className="mt-1 text-[#F2F4F8]">{l.summary}</p>
                  </div>
                  {l.status === "shadow" && (
                    <div className="flex gap-1.5">
                      <Btn size="sm" onClick={() => api(`/api/lessons/${l.id}/decide`, { method: "POST", body: JSON.stringify({ status: "approved" }) }).then(refresh).catch((e) => notify(e.message, true))}>Approve</Btn>
                      <Btn variant="danger" size="sm" onClick={() => api(`/api/lessons/${l.id}/decide`, { method: "POST", body: JSON.stringify({ status: "rejected" }) }).then(refresh).catch((e) => notify(e.message, true))}>Reject</Btn>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </Card>

      <Card
        title="Recorded facts by task"
        action={
          <select aria-label="Select task to view facts" className="min-h-[34px] rounded-lg border border-[#374157] bg-[#0B0D12] px-2.5 text-xs text-[#F2F4F8]" value={taskId} onChange={(e) => setTaskId(e.target.value)}>
            <option value="">Select task…</option>
            {tasks.map((t) => <option key={t.id} value={t.id}>{t.title}</option>)}
          </select>
        }
      >
        {!facts.length ? (
          <p className="py-4 text-sm text-[#9AA3B2]">No facts recorded for this task yet.</p>
        ) : (
          <div className="space-y-2 text-xs">
            {facts.map((f: any) => (
              <div key={f.id} className="rounded-lg border border-[#262D3D] bg-[#0B0D12] p-3 text-[#F2F4F8]">{f.statement}</div>
            ))}
          </div>
        )}
      </Card>
    </div>
  );
}

/* ─────────────────────────── 16. SCHEDULES & TRIGGERS ─────────────────────────── */
export function AutomationPage({ schedules, triggers, refresh, notify }: { schedules: any[]; triggers: any[]; refresh: () => Promise<void>; notify: (m: string, e?: boolean) => void }) {
  const [sch, setSch] = useState({ name: "", goal: "", scope: "", interval_seconds: 3600, enabled: true });
  const [trg, setTrg] = useState({ name: "", event_kind: "manual", agent_ids: "orchestrator", execution_mode: "parallel", prompt_template: "", enabled: true });

  return (
    <div className="space-y-5">
      <div className="rounded-xl border border-[#262D3D] bg-[#141821] px-4 py-3 text-xs text-[#9AA3B2]">
        <strong className="text-[#F2F4F8]">Backend note:</strong> Deleting schedules/triggers is <strong>not available yet</strong>, and scheduled runs fail closed unless bound to a verified project (no <code className="font-mono">project_id</code> column on <code className="font-mono">schedules</code> yet).
      </div>
      <div className="grid gap-5 lg:grid-cols-2">
        <Card title={`Schedules (${schedules.length})`}>
          <form
            className="mb-4 space-y-2"
            onSubmit={async (e) => {
              e.preventDefault();
              try {
                await api("/api/schedules", { method: "POST", body: JSON.stringify({ ...sch, scope: sch.scope.split(",").map((x) => x.trim()).filter(Boolean) }) });
                setSch({ ...sch, name: "", goal: "" });
                await refresh();
                notify("Schedule saved.");
              } catch (err: any) {
                notify(err.message, true);
              }
            }}
          >
            <input className={inputCls} required placeholder="Schedule name" value={sch.name} onChange={(e) => setSch({ ...sch, name: e.target.value })} />
            <input className={inputCls} required placeholder="Goal" value={sch.goal} onChange={(e) => setSch({ ...sch, goal: e.target.value })} />
            <div className="grid grid-cols-2 gap-2">
              <input className={inputCls} placeholder="Scope" value={sch.scope} onChange={(e) => setSch({ ...sch, scope: e.target.value })} />
              <input className={inputCls} type="number" min={60} value={sch.interval_seconds} onChange={(e) => setSch({ ...sch, interval_seconds: Number(e.target.value) })} />
            </div>
            <Btn variant="primary" type="submit">Add schedule</Btn>
          </form>
          {!schedules.length ? <EmptyState icon="schedule" title="No schedules" description="Create a recurring schedule above." /> : schedules.map((s) => (
            <div key={s.id} className="border-t border-[#262D3D] py-2.5 text-xs">
              <div className="flex justify-between"><strong className="text-[#F2F4F8]">{s.name}</strong><Badge tone={s.enabled ? "emerald" : "neutral"}>{s.enabled ? "enabled" : "paused"}</Badge></div>
              <div className="text-[#9AA3B2]">Every {s.interval_seconds}s · {s.goal}</div>
            </div>
          ))}
        </Card>

        <Card title={`Triggers (${triggers.length})`}>
          <form
            className="mb-4 space-y-2"
            onSubmit={async (e) => {
              e.preventDefault();
              try {
                await api("/api/triggers", { method: "POST", body: JSON.stringify({ ...trg, agent_ids: trg.agent_ids.split(",").map((x) => x.trim()).filter(Boolean) }) });
                setTrg({ ...trg, name: "", prompt_template: "" });
                await refresh();
                notify("Trigger saved.");
              } catch (err: any) {
                notify(err.message, true);
              }
            }}
          >
            <input className={inputCls} required placeholder="Trigger name" value={trg.name} onChange={(e) => setTrg({ ...trg, name: e.target.value })} />
            <input className={inputCls} placeholder="Agent IDs (comma-separated)" value={trg.agent_ids} onChange={(e) => setTrg({ ...trg, agent_ids: e.target.value })} />
            <textarea className={inputCls} rows={2} required placeholder="Prompt template" value={trg.prompt_template} onChange={(e) => setTrg({ ...trg, prompt_template: e.target.value })} />
            <Btn variant="primary" type="submit">Add trigger</Btn>
          </form>
          {!triggers.length ? <EmptyState icon="schedule" title="No triggers" description="Add a manual trigger above." /> : triggers.map((tr) => (
            <div key={tr.id} className="flex items-center justify-between gap-2 border-t border-[#262D3D] py-2.5 text-xs">
              <div><strong className="text-[#F2F4F8]">{tr.name}</strong><div className="text-[#9AA3B2]">{tr.event_kind}</div></div>
              <Btn size="sm" onClick={() => api(`/api/triggers/${tr.id}/fire`, { method: "POST", body: JSON.stringify({ event: "manual" }) }).then(() => notify(`Fired ${tr.name}`)).catch((e) => notify(e.message, true))}>Fire</Btn>
            </div>
          ))}
        </Card>
      </div>
    </div>
  );
}
