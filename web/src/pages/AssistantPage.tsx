import React, { useEffect, useRef, useState } from "react";
import { api } from "../api";
import { AssistantProposal, ChatMessage, Project } from "../lib/types";
import { Icon } from "../ui/icons";
import { SafeMarkdown } from "../ui/markdown";
import { Badge, Btn, ErrorState, LoadingState, statusBadge, TermHint } from "../ui/primitives";

export interface AssistantSharedState {
  conversationId: string;
  messages: ChatMessage[];
  proposals: AssistantProposal[];
  loading: boolean;
  sending: boolean;
  error: string;
  llmReady: boolean;
  llmLabel: string;
  sendMessage: (content: string, projectId?: string, findingId?: string) => Promise<void>;
  approveProposal: (id: string) => Promise<void>;
  cancelProposal: (id: string) => Promise<void>;
  reload: () => Promise<void>;
  clearError: () => void;
}

export function useAssistantState(onTaskStarted: () => Promise<void>): AssistantSharedState {
  const [conversationId, setConversationId] = useState("");
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [proposals, setProposals] = useState<AssistantProposal[]>([]);
  const [loading, setLoading] = useState(true);
  const [sending, setSending] = useState(false);
  const [error, setError] = useState("");
  const [llmReady, setLlmReady] = useState(false);
  const [llmLabel, setLlmLabel] = useState("Offline (built-in safe assistant)");

  async function reload() {
    setError("");
    try {
      const res = await api("/api/assistant/conversation");
      setConversationId(res.conversation?.id || "");
      setMessages(res.messages || []);
      setProposals(res.proposals || []);
      setLlmReady(!!res.llm_ready);
      setLlmLabel(res.llm_provider_label || "Offline (built-in safe assistant)");
    } catch (e: any) {
      setError(e.message || "Could not load your assistant conversation.");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    reload();
  }, []);

  async function sendMessage(content: string, projectId?: string, findingId?: string) {
    const trimmed = content.trim();
    if (!trimmed || sending) return;
    setSending(true);
    setError("");
    try {
      const res = await api("/api/assistant/message", {
        method: "POST",
        body: JSON.stringify({
          conversation_id: conversationId || undefined,
          project_id: projectId || undefined,
          finding_id: findingId || undefined,
          content: trimmed,
        }),
      });
      if (res.conversation_id) setConversationId(res.conversation_id);
      if (Array.isArray(res.messages)) setMessages((prev) => [...prev, ...res.messages]);
      if (Array.isArray(res.proposals) && res.proposals.length) {
        setProposals((prev) => [...prev, ...res.proposals]);
      }
    } catch (e: any) {
      setError(e.message || "Could not send message.");
    } finally {
      setSending(false);
    }
  }

  async function approveProposal(id: string) {
    setError("");
    try {
      const res = await api(`/api/assistant/proposals/${encodeURIComponent(id)}/approve`, {
        method: "POST",
        body: JSON.stringify({}),
      });
      setProposals((prev) => prev.map((p) => (p.id === id ? res.proposal : p)));
      await onTaskStarted();
    } catch (e: any) {
      setError(e.message || "Could not start the approved check.");
    }
  }

  async function cancelProposal(id: string) {
    setError("");
    try {
      const res = await api(`/api/assistant/proposals/${encodeURIComponent(id)}/cancel`, {
        method: "POST",
        body: JSON.stringify({}),
      });
      setProposals((prev) => prev.map((p) => (p.id === id ? res : p)));
    } catch (e: any) {
      setError(e.message || "Could not cancel request.");
    }
  }

  return {
    conversationId,
    messages,
    proposals,
    loading,
    sending,
    error,
    llmReady,
    llmLabel,
    sendMessage,
    approveProposal,
    cancelProposal,
    reload,
    clearError: () => setError(""),
  };
}

export function AssistantChat({
  state,
  projects,
  activeTasks,
  activity,
  onOpenTasks,
  onOpenSecurity,
  compact = false,
}: {
  state: AssistantSharedState;
  projects: Project[];
  activeTasks: any[];
  activity: any[];
  onOpenTasks: (taskId?: string) => void;
  onOpenSecurity: () => void;
  compact?: boolean;
}) {
  const [draft, setDraft] = useState("");
  const [selectedProjectId, setSelectedProjectId] = useState("");
  const [busyProposal, setBusyProposal] = useState("");
  const endRef = useRef<HTMLDivElement>(null);

  const verifiedProjects = projects.filter((p) => p.verification_status === "verified" && p.permission_recorded_at);
  const latestDelegation = activity
    .slice()
    .reverse()
    .find((ev) => ev.agent_id && ev.agent_id !== "personal_assistant" && activeTasks.some((t) => t.id === ev.task_id));

  useEffect(() => {
    if (!selectedProjectId && verifiedProjects.length === 1) {
      setSelectedProjectId(verifiedProjects[0].id);
    }
  }, [verifiedProjects.length, selectedProjectId]);

  useEffect(() => {
    endRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [state.messages.length, state.proposals.length, state.sending]);

  async function submit(text: string) {
    if (!text.trim()) return;
    await state.sendMessage(text, selectedProjectId || undefined);
    setDraft("");
  }

  return (
    <div className={`flex flex-col ${compact ? "h-full" : "mx-auto max-w-4xl"}`}>
      {/* Status & project selector bar */}
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[#262D3D] bg-[#141821] px-4 py-2.5">
        <div className="flex items-center gap-2.5">
          <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-[#2563EB] text-white">
            <Icon name="assistant" className="h-4 w-4" />
          </span>
          <div>
            <div className="text-sm font-semibold text-[#F2F4F8]">Personal Assistant</div>
            <div className="text-xs text-[#9AA3B2]">
              {state.llmReady ? state.llmLabel : "Built-in safe mode · English & Malayalam"}
            </div>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {verifiedProjects.length > 0 ? (
            <select
              aria-label="Select verified target project"
              value={selectedProjectId}
              onChange={(e) => setSelectedProjectId(e.target.value)}
              className="min-h-[34px] rounded-lg border border-[#374157] bg-[#0B0D12] px-2.5 text-xs text-[#F2F4F8]"
            >
              <option value="">Choose verified target…</option>
              {verifiedProjects.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name} ({p.target})
                </option>
              ))}
            </select>
          ) : (
            <Btn variant="secondary" size="sm" onClick={onOpenSecurity}>
              <Icon name="shield" className="h-3.5 w-3.5" />
              Verify target first
            </Btn>
          )}
          <button
            type="button"
            disabled
            title="Not available yet — no voice backend endpoint exists in this build."
            className="inline-flex min-h-[34px] cursor-not-allowed items-center gap-1.5 rounded-lg border border-[#262D3D] bg-[#0B0D12] px-2.5 text-xs text-[#9AA3B2]/70"
          >
            <Icon name="mic" className="h-3.5 w-3.5" />
            <span className="hidden sm:inline">Voice · Not available yet</span>
          </button>
          <button
            type="button"
            disabled
            title="Not available yet — no calendar backend integration exists in this build."
            className="inline-flex min-h-[34px] cursor-not-allowed items-center gap-1.5 rounded-lg border border-[#262D3D] bg-[#0B0D12] px-2.5 text-xs text-[#9AA3B2]/70"
          >
            <Icon name="calendar" className="h-3.5 w-3.5" />
            <span className="hidden sm:inline">Calendar · Not available yet</span>
          </button>
        </div>
      </div>

      {/* Live delegated specialist banner */}
      {activeTasks.length > 0 && (
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[#3B82F6]/45 bg-[#3B82F6]/10 px-4 py-2.5 text-xs text-[#BFDBFE]">
          <div className="flex items-center gap-2">
            <span className="h-2 w-2 animate-pulse rounded-full bg-[#3B82F6]" aria-hidden="true" />
            <span>
              <strong>Active task:</strong> {activeTasks[0].title}
              {latestDelegation ? ` · Working agent: ${latestDelegation.agent_id}` : " · Starting delegated checks"}
            </span>
          </div>
          <Btn variant="secondary" size="sm" onClick={() => onOpenTasks(activeTasks[0].id)}>
            Open task transcript
          </Btn>
        </div>
      )}

      {/* Conversation list */}
      <div className={`flex-1 space-y-4 overflow-y-auto rounded-xl border border-[#262D3D] bg-[#141821] p-4 ${compact ? "min-h-[260px]" : "min-h-[380px]"}`}>
        {state.loading && <LoadingState label="Loading your conversation…" />}

        {!state.loading && state.messages.length === 0 && state.proposals.length === 0 && (
          <div className="py-8 text-center">
            <h2 className="text-base font-semibold text-[#F2F4F8]">Ask ARES X in plain English or Malayalam (മലയാളം)</h2>
            <p className="mx-auto mt-1.5 max-w-lg text-sm text-[#9AA3B2]">
              Before starting any scan or test, I will show the target,{" "}
              <span className="inline-flex items-center text-[#F2F4F8]">
                scope <TermHint term="scope" />
              </span>
              , and planned actions — and wait for your confirmation.
            </p>
            <div className="mt-5 flex flex-wrap justify-center gap-2">
              {["Check my website", "Review my code", "Explain a finding"].map((q) => (
                <Btn key={q} variant="secondary" size="sm" onClick={() => submit(q)}>
                  {q}
                </Btn>
              ))}
            </div>
          </div>
        )}

        {state.messages.map((m) =>
          m.role === "user" ? (
            <div key={m.id} className="flex justify-end">
              <div className="max-w-[85%] rounded-2xl rounded-br-sm border border-[#3B82F6]/40 bg-[#2563EB] px-4 py-2.5 text-sm text-white">
                <p className="whitespace-pre-wrap">{m.content}</p>
              </div>
            </div>
          ) : (
            <div key={m.id} className="flex items-start gap-2.5">
              <span className="mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-lg bg-[#1B212E] text-[#60A5FA]">
                <Icon name="assistant" className="h-4 w-4" />
              </span>
              <article className="min-w-0 flex-1 rounded-2xl rounded-tl-sm border border-[#262D3D] bg-[#0B0D12] px-4 py-3">
                <div className="mb-1 text-[11px] font-semibold text-[#60A5FA]">Personal Assistant</div>
                <SafeMarkdown text={m.content} />
              </article>
            </div>
          ),
        )}

        {/* Inline confirmation cards (target, scope, planned actions) */}
        {state.proposals.map((p) => {
          const st = statusBadge(p.status);
          return (
            <section
              key={p.id}
              aria-label={`Confirmation required: ${p.title}`}
              className="rounded-xl border border-[#3B82F6]/50 bg-[#0B0D12] p-4"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Icon name="shield" className="h-4 w-4 text-[#60A5FA]" />
                  <h3 className="text-sm font-semibold text-[#F2F4F8]">{p.title}</h3>
                </div>
                <Badge tone={st.tone} icon={st.icon}>
                  {p.status === "pending" ? "Needs confirmation" : p.status}
                </Badge>
              </div>
              <dl className="mt-3 grid gap-2 text-xs sm:grid-cols-2">
                <div className="rounded-lg border border-[#262D3D] bg-[#141821] p-2.5">
                  <dt className="font-semibold uppercase tracking-wide text-[#9AA3B2]">Target / Scope</dt>
                  <dd className="mt-1 font-mono text-[#F2F4F8]">{(p.scope || []).join(", ") || "None"}</dd>
                </div>
                <div className="rounded-lg border border-[#262D3D] bg-[#141821] p-2.5">
                  <dt className="font-semibold uppercase tracking-wide text-[#9AA3B2]">Risk</dt>
                  <dd className="mt-1 text-[#F2F4F8]">{p.risk.toUpperCase()} — {p.risk_note}</dd>
                </div>
                <div className="rounded-lg border border-[#262D3D] bg-[#141821] p-2.5 sm:col-span-2">
                  <dt className="font-semibold uppercase tracking-wide text-[#9AA3B2]">Planned actions</dt>
                  <dd className="mt-1 text-[#F2F4F8]">{p.what}</dd>
                </div>
                <div className="rounded-lg border border-[#262D3D] bg-[#141821] p-2.5 sm:col-span-2">
                  <dt className="font-semibold uppercase tracking-wide text-[#9AA3B2]">Why</dt>
                  <dd className="mt-1 text-[#F2F4F8]">{p.why}</dd>
                </div>
              </dl>
              <div className="mt-3 flex flex-wrap gap-2">
                {p.status === "pending" ? (
                  <>
                    <Btn
                      variant="primary"
                      size="sm"
                      disabled={busyProposal === p.id}
                      onClick={async () => {
                        setBusyProposal(p.id);
                        await state.approveProposal(p.id);
                        setBusyProposal("");
                      }}
                    >
                      <Icon name="check" className="h-3.5 w-3.5" />
                      {busyProposal === p.id ? "Starting…" : "Confirm & Run"}
                    </Btn>
                    <Btn
                      variant="secondary"
                      size="sm"
                      disabled={busyProposal === p.id}
                      onClick={async () => {
                        setBusyProposal(p.id);
                        await state.cancelProposal(p.id);
                        setBusyProposal("");
                      }}
                    >
                      Cancel
                    </Btn>
                  </>
                ) : p.task_id ? (
                  <Btn variant="secondary" size="sm" onClick={() => onOpenTasks(p.task_id)}>
                    View task & transcript
                  </Btn>
                ) : null}
              </div>
            </section>
          );
        })}

        {state.sending && (
          <div role="status" className="flex items-center gap-2 text-xs text-[#9AA3B2]">
            <span className="h-3.5 w-3.5 animate-spin rounded-full border-2 border-[#374157] border-t-[#3B82F6]" />
            Personal Assistant is thinking…
          </div>
        )}
        <div ref={endRef} />
      </div>

      {state.error && (
        <div className="mt-3">
          <ErrorState message={state.error} onRetry={state.reload} />
        </div>
      )}

      <form
        onSubmit={(e) => {
          e.preventDefault();
          submit(draft);
        }}
        className="mt-3 flex items-end gap-2 rounded-xl border border-[#374157] bg-[#141821] p-2 focus-within:border-[#3B82F6]"
      >
        <label htmlFor={compact ? "assistant-float-input" : "assistant-page-input"} className="sr-only">
          Ask Personal Assistant
        </label>
        <textarea
          id={compact ? "assistant-float-input" : "assistant-page-input"}
          rows={1}
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.shiftKey) {
              e.preventDefault();
              submit(draft);
            }
          }}
          placeholder="Message in English or മലയാളം…"
          className="max-h-28 min-h-[40px] flex-1 resize-none bg-transparent px-2.5 py-2 text-sm text-[#F2F4F8] placeholder:text-[#9AA3B2] focus:outline-none"
        />
        <Btn variant="primary" type="submit" disabled={state.sending || !draft.trim()}>
          <Icon name="send" className="h-4 w-4" />
          <span>Send</span>
        </Btn>
      </form>
      <p className="mt-1.5 text-[11px] text-[#9AA3B2]">
        One assistant, one conversation. Specialized agents run inside tasks after you confirm target and scope.
      </p>
    </div>
  );
}
