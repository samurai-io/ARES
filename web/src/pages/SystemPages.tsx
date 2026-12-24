import React, { useEffect, useState } from "react";
import { api } from "../api";
import { GLOSSARY_LIST, NOT_AVAILABLE_YET } from "../lib/glossary";
import { AuthState, Project } from "../lib/types";
import { Icon } from "../ui/icons";
import { Badge, Btn, Card, EmptyState, inputCls, statusBadge, TermHint } from "../ui/primitives";

/* ─────────────────────────── 17. LLM MODELS ─────────────────────────── */
export function LlmModelsPage({
  profiles,
  bindings,
  llmHealth,
  advanced,
  refresh,
  notify,
}: {
  profiles: any[];
  bindings: Record<string, string>;
  llmHealth: any[];
  advanced: boolean;
  refresh: () => Promise<void>;
  notify: (m: string, e?: boolean) => void;
}) {
  const [form, setForm] = useState({ name: "", provider: "ollama", base_url: "http://host.docker.internal:11434/v1", model: "qwen3.5:4b", api_key: "" });
  const [testState, setTestState] = useState<{ ok: boolean; msg: string } | null>(null);
  const [busy, setBusy] = useState(false);

  async function testDraft() {
    setBusy(true); setTestState(null);
    try {
      const res = await api("/api/llm/profiles/test", { method: "POST", body: JSON.stringify(form) });
      setTestState({ ok: true, msg: `Connection OK (${res.duration_ms ?? 0}ms)` });
    } catch (e: any) {
      setTestState({ ok: false, msg: e.message || "Connection failed." });
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-5">
      <Card title="Add AI model provider" subtitle="API keys are encrypted at rest and never shown again after saving.">
        <form
          className="grid gap-3 md:grid-cols-3"
          onSubmit={async (e) => {
            e.preventDefault();
            try {
              await api("/api/llm/profiles", { method: "POST", body: JSON.stringify({ ...form, enabled: true, priority: 10 }) });
              setForm({ ...form, name: "", api_key: "" });
              await refresh();
              notify("Model profile saved (API key stored encrypted).");
            } catch (err: any) {
              notify(err.message, true);
            }
          }}
        >
          <input className={inputCls} required placeholder="Profile name" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
          <select className={inputCls} value={form.provider} onChange={(e) => setForm({ ...form, provider: e.target.value })}>
            {["ollama", "openai", "anthropic", "gemini", "bedrock"].map((p) => <option key={p}>{p}</option>)}
          </select>
          <input className={inputCls} required placeholder="Model name" value={form.model} onChange={(e) => setForm({ ...form, model: e.target.value })} />
          <input className={`${inputCls} md:col-span-2`} required placeholder="Endpoint base URL" value={form.base_url} onChange={(e) => setForm({ ...form, base_url: e.target.value })} />
          <input className={inputCls} type="password" placeholder="API key (never shown after save)" value={form.api_key} onChange={(e) => setForm({ ...form, api_key: e.target.value })} />
          <div className="flex flex-wrap gap-2 md:col-span-3">
            <Btn variant="secondary" type="button" disabled={busy || !form.base_url} onClick={testDraft}>
              <Icon name="traffic" className="h-4 w-4" />Test connection
            </Btn>
            <Btn variant="primary" type="submit">Save profile</Btn>
            {testState && <Badge tone={testState.ok ? "emerald" : "red"} icon={testState.ok ? "check" : "alert"}>{testState.msg}</Badge>}
          </div>
        </form>
      </Card>

      <Card title={<span>Providers & health ({llmHealth.length}) <TermHint term="circuit breaker" /></span>}>
        {!llmHealth.length ? (
          <EmptyState icon="llm" title="No AI model added yet" description="Add Ollama or a cloud API above — ARES X falls back to built-in safe mode until then." />
        ) : (
          <div className="space-y-2.5">
            {llmHealth.map((h) => {
              const st = statusBadge(h.breaker.state);
              return (
                <div key={h.profile.id} className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[#262D3D] bg-[#0B0D12] p-3.5 text-xs">
                  <div>
                    <div className="flex items-center gap-2">
                      <strong className="text-sm text-[#F2F4F8]">{h.profile.name}</strong>
                      {h.profile.has_api_key && <Badge tone="emerald" icon="lock">Key saved</Badge>}
                    </div>
                    <div className="mt-0.5 text-[#9AA3B2]">{h.profile.provider} · {h.profile.model} · {h.profile.base_url}</div>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Badge tone={st.tone} icon={st.icon}>{h.breaker.state}</Badge>
                    <Btn size="sm" onClick={() => api("/api/llm/profiles/test", { method: "POST", body: JSON.stringify({ profile_id: h.profile.id }) }).then((r) => notify(`OK (${r.duration_ms}ms)`)).catch((e) => notify(e.message, true))}>Test</Btn>
                    {advanced && <Btn size="sm" onClick={() => api(`/api/llm/breakers/${h.profile.id}/reset`, { method: "POST" }).then(refresh)}>Reset</Btn>}
                    <Btn variant="danger" size="sm" onClick={() => api(`/api/llm/profiles/${h.profile.id}`, { method: "DELETE" }).then(refresh).catch((e) => notify(e.message, true))}>Delete</Btn>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </Card>

      {advanced && (
        <Card title="Role bindings" subtitle="Map each internal agent role to a preferred model profile.">
          <div className="grid gap-3 sm:grid-cols-5">
            {["planner", "worker", "main", "goals", "chat"].map((role) => (
              <div key={role}>
                <label className="mb-1 block text-xs uppercase text-[#9AA3B2]">{role}</label>
                <select className={inputCls} value={bindings[role] || ""} onChange={(e) => e.target.value && api("/api/llm/bindings", { method: "POST", body: JSON.stringify({ role_name: role, profile_id: e.target.value }) }).then(refresh)}>
                  <option value="">Default pool</option>
                  {profiles.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
                </select>
              </div>
            ))}
          </div>
        </Card>
      )}
    </div>
  );
}

/* ─────────────────────────── 18. LOGS ─────────────────────────── */
export function LogsPage({ activity, audit, advanced }: { activity: any[]; audit: any[]; advanced: boolean }) {
  return (
    <div className="space-y-5">
      <Card title={`Live activity (${activity.length})`} subtitle="Real-time SSE stream of task, assistant, and safety events.">
        {!activity.length ? (
          <EmptyState icon="logs" title="No events yet" description="Events appear here as soon as you chat or run a check." />
        ) : (
          <div className="max-h-96 space-y-2 overflow-y-auto pr-1 text-xs">
            {activity.slice().reverse().map((ev) => (
              <div key={ev.id} className="rounded-lg border border-[#262D3D] bg-[#0B0D12] px-3 py-2">
                <span className="tabular-nums text-[#9AA3B2]">{ev.created_at ? new Date(ev.created_at).toLocaleTimeString() : ""}</span>{" "}
                <strong className="text-[#60A5FA]">{ev.agent_id || "system"}</strong>{" "}
                <span className="text-[#9AA3B2]">[{ev.kind}]</span>{" "}
                <span className="text-[#F2F4F8]">{ev.message}</span>
              </div>
            ))}
          </div>
        )}
      </Card>

      {advanced ? (
        <Card title={`Raw audit log (${audit.length})`} subtitle="Full immutable record of every tool call, denial, and approval.">
          {!audit.length ? <p className="text-sm text-[#9AA3B2]">No audit records yet.</p> : (
            <div className="max-h-96 overflow-auto">
              <table className="w-full min-w-[640px] text-left text-xs">
                <thead className="sticky top-0 border-b border-[#262D3D] bg-[#141821] text-[#9AA3B2]">
                  <tr><th className="py-2 pr-2">Time</th><th className="pr-2">Actor</th><th className="pr-2">Tool</th><th className="pr-2">Target / Command</th><th>Status</th></tr>
                </thead>
                <tbody className="divide-y divide-[#262D3D]">
                  {audit.map((a) => {
                    const st = statusBadge(a.status);
                    return (
                      <tr key={a.id}>
                        <td className="py-2 pr-2 tabular-nums text-[#9AA3B2]">{new Date(a.created_at).toLocaleTimeString()}</td>
                        <td className="pr-2 text-[#F2F4F8]">{a.actor || a.agent_id || "system"}</td>
                        <td className="pr-2 font-mono text-[#60A5FA]">{a.tool}</td>
                        <td className="max-w-[260px] truncate pr-2 text-[#CBD2DF]" title={`${a.target} ${a.command} ${a.error || ""}`}>{a.target} {a.command}</td>
                        <td><Badge tone={st.tone} icon={st.icon}>{a.status}</Badge></td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      ) : (
        <p className="text-xs text-[#9AA3B2]">Switch to <strong>Advanced</strong> in the top bar to view the full raw tool audit table.</p>
      )}
    </div>
  );
}

/* ─────────────────────────── 19. SCOPE & APPROVALS ─────────────────────────── */
export function SecurityPage({
  projects,
  rules,
  approvals,
  refresh,
  notify,
}: {
  projects: Project[];
  rules: any[];
  approvals: any[];
  refresh: () => Promise<void>;
  notify: (m: string, e?: boolean) => void;
}) {
  const [proj, setProj] = useState({ name: "", kind: "website" as "website" | "local_repo", target: "", owner_name: "", verification_method: "dns_txt" as "dns_txt" | "file_upload" | "local_repo", permission_attested: false });
  const [ruleForm, setRuleForm] = useState({ pattern: "", action: "allow", note: "" });
  const [scopeText, setScopeText] = useState("");
  const [scopeRes, setScopeRes] = useState<any>(null);

  return (
    <div className="space-y-5">
      <Card title={<span>Verified target projects ({projects.length}) <TermHint term="ownership proof" /></span>} subtitle="Add a website or local repo, prove ownership (DNS / file / local token), and record permission before scanning.">
        <form
          className="mb-5 grid gap-3 md:grid-cols-3"
          onSubmit={async (e) => {
            e.preventDefault();
            try {
              await api("/api/projects", {
                method: "POST",
                body: JSON.stringify({
                  ...proj,
                  permission_note: "Recorded in Scope & Approvals",
                  verification_method: proj.kind === "local_repo" ? "local_repo" : proj.verification_method,
                }),
              });
              setProj({ ...proj, name: "", target: "", permission_attested: false });
              await refresh();
              notify("Project created. Follow the proof instructions below, then click Verify.");
            } catch (err: any) {
              notify(err.message, true);
            }
          }}
        >
          <input className={inputCls} required placeholder="Project name" value={proj.name} onChange={(e) => setProj({ ...proj, name: e.target.value })} />
          <select className={inputCls} value={proj.kind} onChange={(e) => {
            const k = e.target.value as "website" | "local_repo";
            setProj({ ...proj, kind: k, verification_method: k === "local_repo" ? "local_repo" : "dns_txt" });
          }}>
            <option value="website">Website / Domain</option>
            <option value="local_repo">Local code repo</option>
          </select>
          <input className={inputCls} required placeholder={proj.kind === "local_repo" ? "sample-app" : "app.example.org"} value={proj.target} onChange={(e) => setProj({ ...proj, target: e.target.value })} />
          <input className={inputCls} required placeholder="Owner name" value={proj.owner_name} onChange={(e) => setProj({ ...proj, owner_name: e.target.value })} />
          {proj.kind === "website" ? (
            <select className={inputCls} value={proj.verification_method} onChange={(e) => setProj({ ...proj, verification_method: e.target.value as "dns_txt" | "file_upload" })}>
              <option value="dns_txt">DNS TXT record</option>
              <option value="file_upload">File upload (.well-known)</option>
            </select>
          ) : (
            <div className="flex items-center rounded-lg border border-[#262D3D] bg-[#0B0D12] px-3 text-xs text-[#9AA3B2]">Method: .ares-verify file</div>
          )}
          <label className="flex items-center gap-2 text-xs text-[#CBD2DF]">
            <input type="checkbox" checked={proj.permission_attested} onChange={(e) => setProj({ ...proj, permission_attested: e.target.checked })} required />
            I own or have written permission
          </label>
          <div><Btn variant="primary" type="submit">Add project</Btn></div>
        </form>

        {!projects.length ? (
          <EmptyState icon="shield" title="No verified targets yet" description="Add your first website or local folder above to unlock safe checks." />
        ) : (
          <div className="space-y-3">
            {projects.map((p) => {
              const st = statusBadge(p.verification_status);
              return (
                <div key={p.id} className="rounded-xl border border-[#262D3D] bg-[#0B0D12] p-4 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <strong className="text-sm text-[#F2F4F8]">{p.name}</strong>
                      <span className="font-mono text-[#9AA3B2]">{p.target}</span>
                      <Badge tone={st.tone} icon={st.icon}>{p.verification_status}</Badge>
                      {p.permission_recorded_at && <Badge tone="blue" icon="check">Permission recorded</Badge>}
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {p.verification_status !== "verified" && (
                        <Btn variant="primary" size="sm" onClick={() => api(`/api/projects/${p.id}/verify`, { method: "POST", body: "{}" }).then(() => { refresh(); notify("Ownership verified!"); }).catch((e) => { refresh(); notify(e.message, true); })}>
                          Verify
                        </Btn>
                      )}
                      {p.verification_status === "verified" && (
                        <Btn variant="danger" size="sm" onClick={() => api(`/api/projects/${p.id}/revoke`, { method: "POST", body: "{}" }).then(() => { refresh(); notify("Verification revoked."); }).catch((e) => notify(e.message, true))}>
                          Revoke
                        </Btn>
                      )}
                      <Btn variant="secondary" size="sm" onClick={() => api(`/api/projects/${p.id}`, { method: "DELETE" }).then(() => { refresh(); notify("Project removed."); }).catch((e) => notify(e.message, true))}>
                        Delete
                      </Btn>
                    </div>
                  </div>
                  <div className="mt-2 font-mono text-[#93C5FD]">
                    {p.verification_method === "dns_txt" && `TXT _ares-verify.${p.target} = ares-verify=${p.verification_token}`}
                    {p.verification_method === "file_upload" && `https://${p.target}/.well-known/ares-verify.txt → ares-verify=${p.verification_token}`}
                    {p.verification_method === "local_repo" && `${p.target}/.ares-verify → ${p.verification_token}`}
                  </div>
                  {p.verification_error && <p className="mt-1.5 text-[#FCA5A5]">{p.verification_error}</p>}
                </div>
              );
            })}
          </div>
        )}
      </Card>

      <div className="grid gap-5 lg:grid-cols-2">
        <Card title={<span>Allow / block rules ({rules.length}) <TermHint term="scope" /></span>} subtitle="Block rules always win over allow rules.">
          <form
            className="mb-3 flex flex-wrap gap-2"
            onSubmit={async (e) => {
              e.preventDefault();
              try {
                await api("/api/targets/rules", { method: "POST", body: JSON.stringify(ruleForm) });
                setRuleForm({ pattern: "", action: "allow", note: "" });
                await refresh();
                notify("Rule saved.");
              } catch (err: any) {
                notify(err.message, true);
              }
            }}
          >
            <input className={`${inputCls} flex-1 min-w-[160px]`} required placeholder="*.example.org" value={ruleForm.pattern} onChange={(e) => setRuleForm({ ...ruleForm, pattern: e.target.value })} />
            <select aria-label="Rule action" className="min-h-[40px] min-w-[96px] rounded-lg border border-[#374157] bg-[#0B0D12] px-3 py-1.5 text-xs text-[#F2F4F8]" value={ruleForm.action} onChange={(e) => setRuleForm({ ...ruleForm, action: e.target.value })}>
              <option value="allow">allow</option>
              <option value="block">block</option>
            </select>
            <Btn variant="primary" type="submit">Add</Btn>
          </form>
          {!rules.length ? <p className="text-sm text-[#9AA3B2]">No global target rules set.</p> : rules.map((r) => (
            <div key={r.id} className="flex items-center justify-between border-t border-[#262D3D] py-2 text-xs">
              <div className="flex items-center gap-2"><Badge tone={r.action === "block" ? "red" : "emerald"}>{r.action}</Badge><span className="font-mono text-[#F2F4F8]">{r.pattern}</span></div>
              <Btn variant="danger" size="sm" onClick={() => api(`/api/targets/rules/${r.id}`, { method: "DELETE" }).then(refresh)}>Remove</Btn>
            </div>
          ))}
        </Card>

        <Card title={`Pending & past approvals (${approvals.length})`} subtitle="Human approval queue for gated commands.">
          {!approvals.length ? <EmptyState icon="shield" title="No approvals waiting" description="Risky commands pause here for your decision." /> : approvals.map((a) => {
            const st = statusBadge(a.status);
            return (
              <div key={a.id} className="flex flex-wrap items-start justify-between gap-2 border-t border-[#262D3D] py-2.5 text-xs">
                <div className="min-w-0 flex-1">
                  <div className="break-all font-mono text-[#F2F4F8]">{a.action}</div>
                  <div className="truncate text-[#9AA3B2]">{a.reason}</div>
                </div>
                <div className="flex shrink-0 items-center gap-1.5">
                  <Badge tone={st.tone} icon={st.icon}>{a.status}</Badge>
                  {a.status === "pending" && (
                    <>
                      <Btn size="sm" onClick={() => api(`/api/approvals/${a.id}/decide`, { method: "POST", body: JSON.stringify({ status: "approved" }) }).then(refresh)}>Approve</Btn>
                      <Btn variant="danger" size="sm" onClick={() => api(`/api/approvals/${a.id}/decide`, { method: "POST", body: JSON.stringify({ status: "denied" }) }).then(refresh)}>Deny</Btn>
                    </>
                  )}
                </div>
              </div>
            );
          })}
        </Card>
      </div>

      <Card title="SCOPE.md validator" subtitle="Verify all required written authorization fields before testing.">
        <textarea className={`${inputCls} font-mono text-xs`} rows={5} placeholder={"Owner: ...\nAuthorization: ...\nIn-scope targets: ...\nOut of scope: ...\nTest window: ...\nTest accounts: ...\nEmergency contact: ..."} value={scopeText} onChange={(e) => setScopeText(e.target.value)} />
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <Btn
            variant="primary"
            size="sm"
            onClick={async () => {
              const res = await fetch("/api/scope/validate", {
                method: "POST",
                headers: { "Content-Type": "application/json", Authorization: `Bearer ${localStorage.getItem("ares_token") ?? ""}` },
                body: JSON.stringify({ markdown: scopeText }),
              });
              setScopeRes(await res.json());
            }}
          >
            Validate SCOPE.md
          </Btn>
          {scopeRes && (
            <Badge tone={scopeRes.valid ? "emerald" : "red"} icon={scopeRes.valid ? "check" : "alert"}>
              {scopeRes.valid ? "Valid" : `Missing: ${(scopeRes.missing_fields || []).join(", ")}`}
            </Badge>
          )}
        </div>
      </Card>
    </div>
  );
}

/* ─────────────────────────── 20. SETTINGS ─────────────────────────── */
export function SettingsPage({
  authState,
  settingsData,
  advanced,
  refresh,
  notify,
}: {
  authState: AuthState;
  settingsData: any;
  advanced: boolean;
  refresh: () => Promise<void>;
  notify: (m: string, e?: boolean) => void;
}) {
  const [confirmOff, setConfirmOff] = useState("");
  const [gateMode, setGateMode] = useState("manual");
  const [gateRules, setGateRules] = useState("[]");

  useEffect(() => {
    const g = settingsData?.control_gate;
    if (g) {
      setGateMode(g.mode || "manual");
      setGateRules(JSON.stringify(g.rules || [], null, 2));
    }
  }, [settingsData?.control_gate?.mode, JSON.stringify(settingsData?.control_gate?.rules || [])]);

  return (
    <div className="space-y-5">
      <Card title={<span>Runtime safety posture <TermHint term="sandbox" /></span>} subtitle="Core protections enforced in the Go backend.">
        <div className="grid gap-3 sm:grid-cols-3 text-sm">
          <div className="rounded-xl border border-[#262D3D] bg-[#0B0D12] p-3.5">
            <div className="text-xs text-[#9AA3B2]">Sandbox</div>
            <div className="mt-1"><Badge tone={authState.sandbox_mode === "required" ? "emerald" : "red"} icon={authState.sandbox_mode === "required" ? "shield" : "alert"}>{authState.sandbox_mode}</Badge></div>
          </div>
          <div className="rounded-xl border border-[#262D3D] bg-[#0B0D12] p-3.5">
            <div className="text-xs text-[#9AA3B2]">Egress policy</div>
            <div className="mt-1"><Badge tone="blue" icon="shield">{authState.egress_mode}</Badge></div>
          </div>
          <div className="rounded-xl border border-[#262D3D] bg-[#0B0D12] p-3.5">
            <div className="text-xs text-[#9AA3B2]">Beginner Mode</div>
            <div className="mt-1"><Badge tone={authState.beginner_mode ? "emerald" : "amber"} icon={authState.beginner_mode ? "shield" : "alert"}>{authState.beginner_mode ? "ON (recommended)" : "OFF"}</Badge></div>
          </div>
        </div>
      </Card>

      <Card title={<span>Beginner Mode <TermHint term="beginner mode" /></span>} subtitle="When ON, only code review and non-destructive checks are allowed. No exploitation, credential attacks, or DoS.">
        {authState.beginner_mode ? (
          <div className="space-y-3 text-xs text-[#CBD2DF]">
            <p>To disable Beginner Mode (admin only), type <code className="rounded bg-[#0B0D12] px-1.5 py-0.5 font-mono text-[#FCA5A5]">I_UNDERSTAND_DISABLE_BEGINNER_MODE</code> below.</p>
            <div className="flex flex-col gap-2 sm:flex-row">
              <input className={inputCls} placeholder="Confirmation token" value={confirmOff} onChange={(e) => setConfirmOff(e.target.value)} />
              <Btn
                variant="danger"
                className="shrink-0 whitespace-nowrap"
                disabled={confirmOff !== "I_UNDERSTAND_DISABLE_BEGINNER_MODE"}
                onClick={async () => {
                  try {
                    await api("/api/settings", { method: "POST", body: JSON.stringify({ key: "safety.beginner_mode", value: "false", confirm: confirmOff }) });
                    setConfirmOff("");
                    await refresh();
                    notify("Beginner Mode disabled (audited).");
                  } catch (e: any) {
                    notify(e.message, true);
                  }
                }}
              >
                Disable Beginner Mode
              </Btn>
            </div>
          </div>
        ) : (
          <Btn variant="primary" onClick={() => api("/api/settings", { method: "POST", body: JSON.stringify({ key: "safety.beginner_mode", value: "true" }) }).then(() => { refresh(); notify("Beginner Mode re-enabled."); }).catch((e) => notify(e.message, true))}>
            Re-enable Beginner Mode
          </Btn>
        )}
      </Card>

      {advanced ? (
        <Card title={<span>Approval control gate <TermHint term="control gate" /></span>} subtitle="Deny rules and hard-denied patterns always win, even in auto_approve.">
          <form
            className="space-y-3"
            onSubmit={async (e) => {
              e.preventDefault();
              try {
                await api("/api/settings", { method: "POST", body: JSON.stringify({ key: "gate.mode", value: gateMode }) });
                await api("/api/settings", { method: "POST", body: JSON.stringify({ key: "gate.rules", value: gateRules }) });
                await refresh();
                notify("Control gate saved.");
              } catch (err: any) {
                notify(err.message, true);
              }
            }}
          >
            <select className={`${inputCls} max-w-xs`} value={gateMode} onChange={(e) => setGateMode(e.target.value)}>
              <option value="manual">manual</option>
              <option value="auto_approve">auto_approve</option>
            </select>
            <textarea className={`${inputCls} font-mono text-xs`} rows={5} value={gateRules} onChange={(e) => setGateRules(e.target.value)} />
            <Btn variant="primary" type="submit">Save control gate</Btn>
          </form>
        </Card>
      ) : (
        <p className="text-xs text-[#9AA3B2]">Toggle <strong>Advanced</strong> in the top bar to edit control-gate rules and raw policy.</p>
      )}
    </div>
  );
}

/* ─────────────────────────── 21. HELP ─────────────────────────── */
export function HelpPage({ onOpenWizard }: { onOpenWizard: () => void }) {
  const [health, setHealth] = useState<string>("Checking…");

  useEffect(() => {
    fetch("/healthz")
      .then((r) => r.json())
      .then((d) => setHealth(d.ok ? `OK (sandbox=${d.sandbox_mode}, egress=${d.egress_mode})` : "Unavailable"))
      .catch(() => setHealth("Unavailable"));
  }, []);

  return (
    <div className="space-y-5">
      <Card
        title="Quickstart for beginners"
        subtitle="You do not need to read the docs to use ARES X safely."
        action={<Btn variant="primary" size="sm" onClick={onOpenWizard}>Open setup wizard</Btn>}
      >
        <ol className="list-decimal space-y-2 pl-5 text-sm text-[#CBD2DF]">
          <li>Connect an AI model in <strong>LLM Models</strong> (or use the built-in safe assistant offline).</li>
          <li>Add a website or local code folder in <strong>Scope & Approvals</strong> and prove you own it.</li>
          <li>Start a safe template from <strong>Tasks</strong> or ask the <strong>Personal Assistant</strong>.</li>
          <li>Review evidence-backed issues in <strong>Findings</strong> and export reports under <strong>Reports & Evidence</strong>.</li>
          <li>Use the red <strong>Stop All</strong> button in the header anytime to halt running tasks.</li>
        </ol>
        <div className="mt-4 flex items-center gap-2 text-xs text-[#9AA3B2]">
          <span>Backend health:</span>
          <Badge tone={health.startsWith("OK") ? "emerald" : "red"}>{health}</Badge>
        </div>
      </Card>

      <Card title="Plain-English glossary" subtitle="Short definitions for terms used across ARES X.">
        <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {GLOSSARY_LIST.map((g) => (
            <div key={g.term} className="rounded-xl border border-[#262D3D] bg-[#0B0D12] p-3">
              <dt className="text-xs font-semibold text-[#60A5FA]">{g.term}</dt>
              <dd className="mt-1 text-xs leading-relaxed text-[#CBD2DF]">{g.short}</dd>
            </div>
          ))}
        </dl>
      </Card>

      <Card title="Not available yet (honest roadmap)" subtitle="Features intentionally shown disabled because they have no backend in this build.">
        <div className="space-y-2 text-xs">
          {NOT_AVAILABLE_YET.map((item) => (
            <div key={item.feature} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#262D3D] bg-[#0B0D12] px-3 py-2.5">
              <div>
                <div className="font-semibold text-[#F2F4F8]">{item.feature}</div>
                <div className="text-[#9AA3B2]">{item.reason}</div>
              </div>
              <Badge tone="neutral">Not available yet</Badge>
            </div>
          ))}
        </div>
      </Card>
    </div>
  );
}
