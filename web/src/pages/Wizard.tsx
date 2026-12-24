import React, { useState } from "react";
import { api, setToken } from "../api";
import { TASK_TEMPLATES } from "../lib/glossary";
import { AuthState, Project } from "../lib/types";
import { Icon } from "../ui/icons";
import { Badge, Btn, ErrorState, inputCls, Modal, TermHint } from "../ui/primitives";

export function FirstRunWizard({
  open,
  authState,
  onClose,
  onComplete,
}: {
  open: boolean;
  authState: AuthState;
  onClose: () => void;
  onComplete: () => Promise<void>;
}) {
  const initialStep = authState.needs_setup ? 1 : 2;
  const [step, setStep] = useState<1 | 2 | 3 | 4>(initialStep);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  // Step 1: admin
  const [setupToken, setSetupToken] = useState("");
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");

  // Step 2: model provider
  const [provider, setProvider] = useState("ollama");
  const [baseUrl, setBaseUrl] = useState("http://host.docker.internal:11434/v1");
  const [model, setModel] = useState("qwen3.5:4b");
  const [apiKey, setApiKey] = useState("");
  const [testResult, setTestResult] = useState<{ ok: boolean; msg: string } | null>(null);

  // Step 3: authorized target
  const [projName, setProjName] = useState("");
  const [projKind, setProjKind] = useState<"website" | "local_repo">("website");
  const [projTarget, setProjTarget] = useState("");
  const [projOwner, setProjOwner] = useState("");
  const [verifyMethod, setVerifyMethod] = useState<"dns_txt" | "file_upload" | "local_repo">("dns_txt");
  const [attested, setAttested] = useState(false);
  const [createdProject, setCreatedProject] = useState<Project | null>(null);

  // Step 4: first safe task
  const [selectedTemplate, setSelectedTemplate] = useState(TASK_TEMPLATES[0].id);

  async function submitAdmin(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const res = await api<{ token: string }>("/api/auth/setup", {
        method: "POST",
        body: JSON.stringify({ setup_token: setupToken, username, password }),
      });
      setToken(res.token);
      setPassword("");
      setSetupToken("");
      await onComplete();
      setStep(2);
    } catch (err: any) {
      setError(err.message || "Could not create admin account.");
    } finally {
      setBusy(false);
    }
  }

  async function testConnection() {
    setBusy(true);
    setError("");
    setTestResult(null);
    try {
      const res = await api<{ ok: boolean; duration_ms?: number; error?: string }>("/api/llm/profiles/test", {
        method: "POST",
        body: JSON.stringify({ provider, base_url: baseUrl, model, api_key: apiKey }),
      });
      setTestResult({ ok: true, msg: `Connected in ${res.duration_ms ?? 0}ms.` });
    } catch (err: any) {
      setTestResult({ ok: false, msg: err.message || "Connection test failed." });
    } finally {
      setBusy(false);
    }
  }

  async function saveModel(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      await api("/api/llm/profiles", {
        method: "POST",
        body: JSON.stringify({
          name: `${provider} ${model}`,
          provider,
          base_url: baseUrl,
          model,
          api_key: apiKey,
          enabled: true,
          priority: 1,
        }),
      });
      setApiKey("");
      await onComplete();
      setStep(3);
    } catch (err: any) {
      setError(err.message || "Could not save model provider.");
    } finally {
      setBusy(false);
    }
  }

  async function createTarget(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const p = await api<Project>("/api/projects", {
        method: "POST",
        body: JSON.stringify({
          name: projName || projTarget,
          kind: projKind,
          target: projTarget,
          owner_name: projOwner,
          permission_note: "Recorded in first-run wizard",
          permission_attested: attested,
          verification_method: projKind === "local_repo" ? "local_repo" : verifyMethod,
        }),
      });
      setCreatedProject(p);
      await onComplete();
    } catch (err: any) {
      setError(err.message || "Could not save target.");
    } finally {
      setBusy(false);
    }
  }

  async function verifyNow() {
    if (!createdProject) return;
    setBusy(true);
    setError("");
    try {
      const updated = await api<Project>(`/api/projects/${createdProject.id}/verify`, { method: "POST", body: "{}" });
      setCreatedProject(updated);
      await onComplete();
      setStep(4);
    } catch (err: any) {
      setError(err.message || "Ownership verification failed yet.");
    } finally {
      setBusy(false);
    }
  }

  async function runFirstTask() {
    const tpl = TASK_TEMPLATES.find((t) => t.id === selectedTemplate) || TASK_TEMPLATES[0];
    if (!createdProject) {
      onClose();
      return;
    }
    setBusy(true);
    setError("");
    try {
      await api("/api/tasks", {
        method: "POST",
        body: JSON.stringify({
          project_id: createdProject.id,
          title: `${tpl.title}: ${createdProject.target}`,
          goal: tpl.goal,
          scope: [createdProject.kind === "local_repo" ? `workspace://${createdProject.target}` : createdProject.target],
          workflow: tpl.workflow,
          concurrency: 2,
        }),
      });
      await onComplete();
      onClose();
    } catch (err: any) {
      setError(err.message || "Could not start the task yet.");
    } finally {
      setBusy(false);
    }
  }

  const labels = ["Admin account", "Model provider", "Authorized target", "First safe task"];

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="First-run setup wizard"
      subtitle="Configure ARES X in four short steps. You can skip optional steps and finish later."
    >
      <ol className="mb-5 grid grid-cols-2 gap-2 sm:grid-cols-4">
        {labels.map((label, i) => {
          const n = (i + 1) as 1 | 2 | 3 | 4;
          const active = step === n;
          const done = step > n;
          return (
            <li
              key={label}
              className={`flex items-center gap-2 rounded-lg border px-2.5 py-2 text-xs ${
                active
                  ? "border-[#3B82F6] bg-[#3B82F6]/15 font-semibold text-[#F2F4F8]"
                  : done
                    ? "border-[#10B981]/40 bg-[#10B981]/10 text-[#6EE7B7]"
                    : "border-[#262D3D] bg-[#0B0D12] text-[#9AA3B2]"
              }`}
            >
              <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-black/30 text-[11px]">
                {done ? "✓" : n}
              </span>
              <span className="truncate">{label}</span>
            </li>
          );
        })}
      </ol>

      {error && (
        <div className="mb-4">
          <ErrorState message={error} />
        </div>
      )}

      {step === 1 && (
        <form onSubmit={submitAdmin} className="space-y-3">
          <p className="text-sm text-[#9AA3B2]">Create the first administrator account using the one-time setup token from server logs.</p>
          <div>
            <label htmlFor="wiz-token" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Setup token</label>
            <input id="wiz-token" className={inputCls} required value={setupToken} onChange={(e) => setSetupToken(e.target.value)} placeholder="Token printed in server logs" />
          </div>
          <div>
            <label htmlFor="wiz-user" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Username</label>
            <input id="wiz-user" className={inputCls} required value={username} onChange={(e) => setUsername(e.target.value)} />
          </div>
          <div>
            <label htmlFor="wiz-pass" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Password (minimum 10 characters)</label>
            <input id="wiz-pass" type="password" minLength={10} className={inputCls} required value={password} onChange={(e) => setPassword(e.target.value)} />
          </div>
          <div className="flex justify-end pt-2">
            <Btn variant="primary" type="submit" disabled={busy}>
              {busy ? "Creating…" : "Create account & continue"}
            </Btn>
          </div>
        </form>
      )}

      {step === 2 && (
        <form onSubmit={saveModel} className="space-y-3">
          <p className="text-sm text-[#9AA3B2]">
            Connect a local or cloud AI model. API keys are encrypted at rest and never shown again after saving.
          </p>
          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label htmlFor="wiz-prov" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Provider</label>
              <select
                id="wiz-prov"
                className={inputCls}
                value={provider}
                onChange={(e) => {
                  const p = e.target.value;
                  setProvider(p);
                  if (p === "ollama") setBaseUrl("http://host.docker.internal:11434/v1");
                  if (p === "openai") setBaseUrl("https://api.openai.com/v1");
                  if (p === "anthropic") setBaseUrl("https://api.anthropic.com");
                  if (p === "gemini") setBaseUrl("https://generativelanguage.googleapis.com");
                }}
              >
                <option value="ollama">Ollama (local)</option>
                <option value="openai">OpenAI-compatible</option>
                <option value="anthropic">Anthropic</option>
                <option value="gemini">Gemini</option>
                <option value="bedrock">Bedrock</option>
              </select>
            </div>
            <div>
              <label htmlFor="wiz-model" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Model name</label>
              <input id="wiz-model" className={inputCls} required value={model} onChange={(e) => setModel(e.target.value)} />
            </div>
          </div>
          <div>
            <label htmlFor="wiz-url" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Endpoint URL</label>
            <input id="wiz-url" className={inputCls} required value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} />
          </div>
          <div>
            <label htmlFor="wiz-key" className="mb-1 block text-xs font-medium text-[#F2F4F8]">API key (optional for Ollama)</label>
            <input id="wiz-key" type="password" className={inputCls} value={apiKey} onChange={(e) => setApiKey(e.target.value)} placeholder="Stored encrypted — never displayed again" />
          </div>
          {testResult && (
            <Badge tone={testResult.ok ? "emerald" : "red"} icon={testResult.ok ? "check" : "alert"}>
              {testResult.msg}
            </Badge>
          )}
          <div className="flex flex-wrap items-center justify-between gap-2 pt-2">
            <Btn variant="secondary" type="button" disabled={busy || !baseUrl} onClick={testConnection}>
              <Icon name="traffic" className="h-4 w-4" />
              Test connection
            </Btn>
            <div className="flex gap-2">
              <Btn variant="ghost" type="button" onClick={() => setStep(3)}>
                Skip for now
              </Btn>
              <Btn variant="primary" type="submit" disabled={busy}>
                Save & continue
              </Btn>
            </div>
          </div>
        </form>
      )}

      {step === 3 && (
        <div className="space-y-4">
          <p className="text-sm text-[#9AA3B2]">
            Add a target you own or have written permission to check, and define its{" "}
            <span className="inline-flex items-center text-[#F2F4F8]">
              scope <TermHint term="scope" />
            </span>
            . ARES never scans without verified ownership.
          </p>

          {!createdProject ? (
            <form onSubmit={createTarget} className="space-y-3">
              <div className="grid gap-3 sm:grid-cols-2">
                <div>
                  <label htmlFor="wiz-pname" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Project name</label>
                  <input id="wiz-pname" className={inputCls} required value={projName} onChange={(e) => setProjName(e.target.value)} placeholder="My App" />
                </div>
                <div>
                  <label htmlFor="wiz-pkind" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Target type</label>
                  <select
                    id="wiz-pkind"
                    className={inputCls}
                    value={projKind}
                    onChange={(e) => {
                      const k = e.target.value as "website" | "local_repo";
                      setProjKind(k);
                      setVerifyMethod(k === "local_repo" ? "local_repo" : "dns_txt");
                    }}
                  >
                    <option value="website">Website / Domain</option>
                    <option value="local_repo">Local code repo</option>
                  </select>
                </div>
              </div>
              <div>
                <label htmlFor="wiz-ptarget" className="mb-1 block text-xs font-medium text-[#F2F4F8]">
                  {projKind === "local_repo" ? "Folder inside ARES_WORKSPACE_ROOT" : "Domain or URL"}
                </label>
                <input id="wiz-ptarget" className={inputCls} required value={projTarget} onChange={(e) => setProjTarget(e.target.value)} placeholder={projKind === "local_repo" ? "sample-app" : "app.example.org"} />
              </div>
              {projKind === "website" && (
                <div>
                  <label htmlFor="wiz-vmethod" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Ownership proof method</label>
                  <select id="wiz-vmethod" className={inputCls} value={verifyMethod} onChange={(e) => setVerifyMethod(e.target.value as "dns_txt" | "file_upload")}>
                    <option value="dns_txt">DNS TXT record</option>
                    <option value="file_upload">Well-known file upload</option>
                  </select>
                </div>
              )}
              <div>
                <label htmlFor="wiz-owner" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Owner / team name</label>
                <input id="wiz-owner" className={inputCls} required value={projOwner} onChange={(e) => setProjOwner(e.target.value)} placeholder="Your name or team" />
              </div>
              <label className="flex items-start gap-2.5 rounded-lg border border-[#262D3D] bg-[#0B0D12] p-3 text-xs text-[#CBD2DF]">
                <input type="checkbox" checked={attested} onChange={(e) => setAttested(e.target.checked)} required className="mt-0.5" />
                <span>I confirm I own this target or have explicit written permission to run safe security checks.</span>
              </label>
              <div className="flex justify-between pt-2">
                <Btn variant="ghost" type="button" onClick={() => setStep(4)}>Skip for now</Btn>
                <Btn variant="primary" type="submit" disabled={busy}>Create & get proof token</Btn>
              </div>
            </form>
          ) : (
            <div className="space-y-3 rounded-xl border border-[#3B82F6]/40 bg-[#0B0D12] p-4 text-xs">
              <div className="flex items-center justify-between">
                <strong className="text-sm text-[#F2F4F8]">{createdProject.target}</strong>
                <Badge tone={createdProject.verification_status === "verified" ? "emerald" : "amber"}>
                  {createdProject.verification_status}
                </Badge>
              </div>
              {createdProject.verification_method === "dns_txt" && (
                <p className="text-[#CBD2DF]">
                  Add a DNS TXT record at <code className="font-mono text-[#93C5FD]">_ares-verify.{createdProject.target}</code> with value{" "}
                  <code className="font-mono text-[#93C5FD]">ares-verify={createdProject.verification_token}</code>
                </p>
              )}
              {createdProject.verification_method === "file_upload" && (
                <p className="text-[#CBD2DF]">
                  Upload <code className="font-mono text-[#93C5FD]">https://{createdProject.target}/.well-known/ares-verify.txt</code> containing{" "}
                  <code className="font-mono text-[#93C5FD]">ares-verify={createdProject.verification_token}</code>
                </p>
              )}
              {createdProject.verification_method === "local_repo" && (
                <p className="text-[#CBD2DF]">
                  Create <code className="font-mono text-[#93C5FD]">{createdProject.target}/.ares-verify</code> inside your workspace root containing{" "}
                  <code className="font-mono text-[#93C5FD]">{createdProject.verification_token}</code>
                </p>
              )}
              <div className="flex flex-wrap justify-between gap-2 pt-2">
                <Btn variant="ghost" type="button" onClick={() => setStep(4)}>Verify later in Scope & Approvals</Btn>
                <Btn variant="primary" type="button" disabled={busy} onClick={verifyNow}>
                  <Icon name="check" className="h-4 w-4" />
                  {busy ? "Checking proof…" : "Verify ownership"}
                </Btn>
              </div>
            </div>
          )}
        </div>
      )}

      {step === 4 && (
        <div className="space-y-4">
          <p className="text-sm text-[#9AA3B2]">Choose a safe starter template to run your first check, or finish and open the Dashboard.</p>
          <div className="grid gap-2.5">
            {TASK_TEMPLATES.map((tpl) => (
              <button
                key={tpl.id}
                type="button"
                onClick={() => setSelectedTemplate(tpl.id)}
                className={`rounded-xl border p-3.5 text-left transition ${
                  selectedTemplate === tpl.id
                    ? "border-[#3B82F6] bg-[#3B82F6]/15"
                    : "border-[#262D3D] bg-[#0B0D12] hover:border-[#374157]"
                }`}
              >
                <div className="text-sm font-semibold text-[#F2F4F8]">{tpl.title}</div>
                <div className="mt-0.5 text-xs text-[#9AA3B2]">{tpl.summary}</div>
              </button>
            ))}
          </div>
          <div className="flex justify-between pt-2">
            <Btn variant="secondary" type="button" onClick={onClose}>Finish to Dashboard</Btn>
            <Btn variant="primary" type="button" disabled={busy || !createdProject || createdProject.verification_status !== "verified"} onClick={runFirstTask}>
              <Icon name="tasks" className="h-4 w-4" />
              {busy ? "Starting…" : "Start first task"}
            </Btn>
          </div>
          {!createdProject && (
            <p className="text-xs text-[#9AA3B2]">Verify a target under <strong>Scope & Approvals</strong> first to launch a task.</p>
          )}
        </div>
      )}
    </Modal>
  );
}
