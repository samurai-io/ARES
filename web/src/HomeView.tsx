import React, { useEffect, useRef, useState } from "react";
import { api } from "./api";
import { BASIC_GLOSSARY } from "./glossary";
import { AssistantProposal, ChatMessage, Project, TaskItem } from "./types";
import { BrandMark, Btn, Icon, PlainMessage, TonePill } from "./ui";

export function HomeView({
  projects,
  activeTasks,
  llmReady,
  llmLabel,
  beginnerMode,
  pendingPrompt,
  onClearPendingPrompt,
  onGoProjects,
  onGoResults,
  onOpenActivity,
  onRefresh,
  onStop,
  stopping,
}: {
  projects: Project[];
  activeTasks: TaskItem[];
  llmReady: boolean;
  llmLabel: string;
  beginnerMode: boolean;
  pendingPrompt?: { text: string; findingId?: string } | null;
  onClearPendingPrompt?: () => void;
  onGoProjects: () => void;
  onGoResults: () => void;
  onOpenActivity: () => void;
  onRefresh: () => Promise<void>;
  onStop: () => void;
  stopping: boolean;
}) {
  const [conversationId, setConversationId] = useState("");
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [proposals, setProposals] = useState<AssistantProposal[]>([]);
  const [selectedProjectId, setSelectedProjectId] = useState("");
  const [draft, setDraft] = useState("");
  const [loading, setLoading] = useState(true);
  const [sending, setSending] = useState(false);
  const [proposalBusy, setProposalBusy] = useState<string>("");
  const [error, setError] = useState("");
  const [showGlossary, setShowGlossary] = useState(false);
  const bottomRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLTextAreaElement>(null);

  const verifiedProjects = projects.filter((p) => p.verification_status === "verified" && p.permission_recorded_at);

  async function loadConversation() {
    setError("");
    try {
      const res = await api("/api/assistant/conversation");
      setConversationId(res.conversation?.id || "");
      setMessages(res.messages || []);
      setProposals(res.proposals || []);
    } catch (e: any) {
      setError(e.message || "Could not load your chat history.");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadConversation();
  }, []);

  useEffect(() => {
    if (!selectedProjectId && verifiedProjects.length === 1) {
      setSelectedProjectId(verifiedProjects[0].id);
    }
  }, [verifiedProjects.length, selectedProjectId]);

  useEffect(() => {
    if (pendingPrompt?.text) {
      sendMessage(pendingPrompt.text, pendingPrompt.findingId);
      onClearPendingPrompt?.();
    }
  }, [pendingPrompt?.text]);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages.length, proposals.length, sending]);

  async function sendMessage(text: string, findingId?: string) {
    const trimmed = text.trim();
    if (!trimmed || sending) return;
    setSending(true);
    setError("");
    try {
      const res = await api("/api/assistant/message", {
        method: "POST",
        body: JSON.stringify({
          conversation_id: conversationId || undefined,
          project_id: selectedProjectId || undefined,
          finding_id: findingId || undefined,
          content: trimmed,
        }),
      });
      if (res.conversation_id && !conversationId) setConversationId(res.conversation_id);
      if (Array.isArray(res.messages)) {
        setMessages((prev) => [...prev, ...res.messages]);
      }
      if (Array.isArray(res.proposals) && res.proposals.length > 0) {
        setProposals((prev) => [...prev, ...res.proposals]);
      }
      setDraft("");
      inputRef.current?.focus();
    } catch (e: any) {
      setError(e.message || "Could not send your message. Please try again.");
    } finally {
      setSending(false);
    }
  }

  async function handleApprove(proposalId: string) {
    setProposalBusy(proposalId);
    setError("");
    try {
      const res = await api(`/api/assistant/proposals/${encodeURIComponent(proposalId)}/approve`, {
        method: "POST",
        body: JSON.stringify({}),
      });
      setProposals((prev) => prev.map((p) => (p.id === proposalId ? res.proposal : p)));
      await onRefresh();
    } catch (e: any) {
      setError(e.message || "Could not start that check.");
    } finally {
      setProposalBusy("");
    }
  }

  async function handleCancel(proposalId: string) {
    setProposalBusy(proposalId);
    setError("");
    try {
      const updated = await api(`/api/assistant/proposals/${encodeURIComponent(proposalId)}/cancel`, {
        method: "POST",
        body: JSON.stringify({}),
      });
      setProposals((prev) => prev.map((p) => (p.id === proposalId ? updated : p)));
    } catch (e: any) {
      setError(e.message || "Could not cancel that request.");
    } finally {
      setProposalBusy("");
    }
  }

  function handleKeyDown(e: React.KeyboardEvent<HTMLTextAreaElement>) {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      sendMessage(draft);
    }
  }

  const quickActions = [
    {
      label: "Check my website",
      hint: "Look for HTTPS, header, and cookie gaps on a verified site.",
      icon: "globe",
      prompt: "Check my website",
    },
    {
      label: "Review my code",
      hint: "Read-only review of a verified local repo for bugs and secrets.",
      icon: "code",
      prompt: "Review my code",
    },
    {
      label: "Explain a finding",
      hint: "Turn any security alert or technical term into plain English.",
      icon: "help",
      prompt: "Explain a finding",
    },
  ];

  const isEmpty = !loading && messages.length === 0 && proposals.length === 0;

  return (
    <div className="mx-auto flex min-h-[calc(100vh-8rem)] w-full max-w-3xl flex-col px-4 pb-6 pt-5 sm:px-6">
      {/* Calm assistant status row */}
      <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2.5">
          <BrandMark size="sm" />
          <div>
            <div className="text-sm font-semibold text-[#14211e]">ARES Assistant</div>
            <div className="text-xs text-[#5a6b66]">
              {llmReady ? llmLabel : "Built-in safe mode (no external AI connected)"}
            </div>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {verifiedProjects.length > 0 && (
            <label className="flex items-center gap-2 text-xs text-[#42524e]">
              <span className="sr-only">Active project</span>
              <select
                value={selectedProjectId}
                onChange={(e) => setSelectedProjectId(e.target.value)}
                className="min-h-[36px] rounded-lg border border-[#c9d3ce] bg-white px-2.5 py-1 text-xs font-medium text-[#14211e]"
              >
                <option value="">Pick a verified project…</option>
                {verifiedProjects.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name} ({p.target})
                  </option>
                ))}
              </select>
            </label>
          )}
          <button
            type="button"
            onClick={() => setShowGlossary((v) => !v)}
            aria-expanded={showGlossary}
            className="inline-flex min-h-[36px] items-center gap-1.5 rounded-lg border border-[#dce2df] bg-white px-2.5 py-1 text-xs font-medium text-[#42524e] hover:bg-[#eff2f1] hover:text-[#14211e]"
          >
            <Icon name="info" className="h-3.5 w-3.5" />
            Terms guide
          </button>
        </div>
      </div>

      {showGlossary && (
        <section
          aria-label="Plain-English security glossary"
          className="mb-4 rounded-xl border border-[#dce2df] bg-white p-4 shadow-sm"
        >
          <div className="mb-2 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-[#14211e]">Quick plain-English guide</h2>
            <button
              type="button"
              onClick={() => setShowGlossary(false)}
              className="text-xs font-medium text-[#0c5449] hover:underline"
            >
              Hide
            </button>
          </div>
          <dl className="grid gap-2.5 sm:grid-cols-2">
            {BASIC_GLOSSARY.map((g) => (
              <div key={g.term} className="rounded-lg bg-[#f6f7f6] px-3 py-2">
                <dt className="text-xs font-semibold text-[#14211e]">{g.term}</dt>
                <dd className="mt-0.5 text-xs leading-relaxed text-[#42524e]">{g.definition}</dd>
              </div>
            ))}
          </dl>
        </section>
      )}

      {/* Main chat / empty area */}
      <div className="flex-1 space-y-4 pb-6">
        {loading && (
          <div className="space-y-3 py-10" role="status" aria-live="polite">
            <div className="h-6 w-56 animate-pulse rounded-lg bg-[#e2e8e5]" />
            <div className="h-20 w-full animate-pulse rounded-xl bg-[#e2e8e5]" />
            <span className="sr-only">Loading conversation…</span>
          </div>
        )}

        {isEmpty && (
          <section className="py-8 sm:py-12">
            <div className="text-center">
              <h1 className="text-2xl font-semibold tracking-tight text-[#14211e] sm:text-3xl">
                Hi, how can I help protect your project?
              </h1>
              <p className="mx-auto mt-3 max-w-xl text-[15px] leading-relaxed text-[#42524e]">
                {beginnerMode
                  ? "Safe Mode is on. I only run read-only code reviews and gentle checks on verified projects — and I always explain what, why, and the risk before asking you."
                  : "I always explain what I will do, why, and the risk before running any check."}
              </p>
            </div>

            <div className="mt-8 grid gap-3 sm:grid-cols-3">
              {quickActions.map((a) => (
                <button
                  key={a.label}
                  type="button"
                  onClick={() => sendMessage(a.prompt)}
                  disabled={sending}
                  className="group flex flex-col items-start rounded-2xl border border-[#dce2df] bg-white p-5 text-left shadow-[0_1px_2px_rgba(20,33,30,0.04)] transition hover:border-[#0f6b5d] hover:shadow-[0_6px_18px_rgba(15,107,93,0.08)] disabled:opacity-60"
                >
                  <span className="mb-3 flex h-10 w-10 items-center justify-center rounded-xl bg-[#e7f4f1] text-[#0c5449] transition group-hover:bg-[#0f6b5d] group-hover:text-white">
                    <Icon name={a.icon} className="h-5 w-5" />
                  </span>
                  <span className="text-[15px] font-semibold text-[#14211e]">{a.label}</span>
                  <span className="mt-1.5 text-sm leading-snug text-[#42524e]">{a.hint}</span>
                </button>
              ))}
            </div>

            {verifiedProjects.length === 0 && (
              <div className="mt-6 flex flex-col gap-3 rounded-xl border border-[#dce2df] bg-[#eff2f1] px-4 py-3.5 text-sm text-[#1f2f2b] sm:flex-row sm:items-center sm:justify-between">
                <div className="flex items-start gap-2.5">
                  <Icon name="shield" className="mt-0.5 h-4 w-4 shrink-0 text-[#0c5449]" />
                  <span>
                    No verified project yet. Add a website or local folder and prove you own it before running your first check.
                  </span>
                </div>
                <Btn variant="secondary" onClick={onGoProjects} className="shrink-0 self-start sm:self-center">
                  Go to Projects
                </Btn>
              </div>
            )}
          </section>
        )}

        {!loading && messages.length > 0 && (
          <div className="space-y-4" aria-live="polite" aria-label="Conversation messages">
            {messages.map((m) =>
              m.role === "user" ? (
                <div key={m.id} className="flex justify-end">
                  <div className="max-w-[85%] rounded-2xl rounded-br-md bg-[#0f6b5d] px-4 py-3 text-[14.5px] leading-relaxed text-white shadow-sm">
                    <span className="sr-only">You said: </span>
                    <p className="whitespace-pre-wrap">{m.content}</p>
                  </div>
                </div>
              ) : (
                <div key={m.id} className="flex items-start gap-3">
                  <BrandMark size="sm" />
                  <article className="min-w-0 flex-1 rounded-2xl rounded-tl-md border border-[#dce2df] bg-white px-5 py-4 shadow-[0_1px_2px_rgba(20,33,30,0.03)]">
                    <div className="mb-1.5 text-xs font-semibold text-[#0c5449]">ARES Assistant</div>
                    <PlainMessage text={m.content} />
                  </article>
                </div>
              ),
            )}
          </div>
        )}

        {/* Inline What / Why / Risk approval cards */}
        {proposals.map((p) => {
          const isPending = p.status === "pending";
          const isBusy = proposalBusy === p.id;
          return (
            <section
              key={p.id}
              aria-label={`Approval request: ${p.title}`}
              className="rounded-2xl border-2 border-[#a7d7ce] bg-white p-5 shadow-sm"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Icon name="shield" className="h-5 w-5 text-[#0c5449]" />
                  <h2 className="text-base font-semibold text-[#14211e]">{p.title}</h2>
                </div>
                <TonePill tone={isPending ? "warn" : p.status === "executed" ? "safe" : "neutral"}>
                  {isPending ? "Waiting for your approval" : p.status === "executed" ? "Approved & started" : "Cancelled"}
                </TonePill>
              </div>

              <dl className="mt-4 space-y-2.5 text-sm">
                <div className="rounded-lg bg-[#f6f7f6] px-3.5 py-2.5">
                  <dt className="text-xs font-semibold uppercase tracking-wide text-[#5a6b66]">What I will do</dt>
                  <dd className="mt-0.5 text-[#14211e]">{p.what}</dd>
                </div>
                <div className="rounded-lg bg-[#f6f7f6] px-3.5 py-2.5">
                  <dt className="text-xs font-semibold uppercase tracking-wide text-[#5a6b66]">Why</dt>
                  <dd className="mt-0.5 text-[#14211e]">{p.why}</dd>
                </div>
                <div className="rounded-lg bg-[#f6f7f6] px-3.5 py-2.5">
                  <dt className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wide text-[#5a6b66]">
                    Risk
                    <TonePill tone={p.risk === "safe" ? "safe" : "info"}>
                      {p.risk === "safe" ? "Safe · read-only" : "Low risk"}
                    </TonePill>
                  </dt>
                  <dd className="mt-1 text-[#14211e]">{p.risk_note}</dd>
                </div>
              </dl>

              {p.glossary && p.glossary.length > 0 && (
                <details className="mt-3 rounded-lg border border-[#dce2df] px-3.5 py-2">
                  <summary className="cursor-pointer text-xs font-semibold text-[#0c5449]">
                    Plain-English terms in this check ({p.glossary.length})
                  </summary>
                  <dl className="mt-2 space-y-1.5 pb-1">
                    {p.glossary.map((g) => (
                      <div key={g.term} className="text-xs">
                        <dt className="inline font-semibold text-[#14211e]">{g.term}: </dt>
                        <dd className="inline text-[#42524e]">{g.definition}</dd>
                      </div>
                    ))}
                  </dl>
                </details>
              )}

              <div className="mt-4 flex flex-wrap items-center gap-2.5">
                {isPending ? (
                  <>
                    <Btn variant="primary" disabled={isBusy} onClick={() => handleApprove(p.id)}>
                      <Icon name="check" className="h-4 w-4" />
                      {isBusy ? "Starting…" : "Approve & Run"}
                    </Btn>
                    <Btn variant="secondary" disabled={isBusy} onClick={() => handleCancel(p.id)}>
                      Not now
                    </Btn>
                  </>
                ) : p.status === "executed" ? (
                  <>
                    <Btn variant="secondary" onClick={onOpenActivity}>
                      <Icon name="activity" className="h-4 w-4" />
                      Watch Activity Log
                    </Btn>
                    <Btn variant="ghost" onClick={onGoResults}>
                      View Results
                    </Btn>
                  </>
                ) : null}
              </div>
            </section>
          );
        })}

        {sending && (
          <div className="flex items-center gap-3 text-sm text-[#42524e]" role="status" aria-live="polite">
            <BrandMark size="sm" />
            <span className="rounded-2xl border border-[#dce2df] bg-white px-4 py-3">Thinking…</span>
          </div>
        )}

        <div ref={bottomRef} />
      </div>

      {/* Active check banner */}
      {activeTasks.length > 0 && (
        <div
          className="mt-4 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[#a7d7ce] bg-[#e7f4f1] px-4 py-3 text-sm text-[#0c5449]"
          role="status"
          aria-live="polite"
        >
          <div className="flex items-center gap-2.5">
            <span className="h-2.5 w-2.5 animate-pulse rounded-full bg-[#0f6b5d]" aria-hidden="true" />
            <span className="font-medium">
              Running: {activeTasks[0].title} ({activeTasks.length} active)
            </span>
          </div>
          <div className="flex items-center gap-2">
            <Btn variant="secondary" onClick={onOpenActivity} className="min-h-[34px] px-3 py-1 text-xs">
              Activity log
            </Btn>
            <Btn variant="dangerSolid" disabled={stopping} onClick={onStop} className="min-h-[34px] px-3 py-1 text-xs">
              <Icon name="stop" className="h-3.5 w-3.5" />
              {stopping ? "Stopping…" : "Stop"}
            </Btn>
          </div>
        </div>
      )}

      {/* Error banner */}
      {error && (
        <div
          role="alert"
          className="mt-4 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[#f1b6b1] bg-[#fef3f2] px-4 py-3 text-sm text-[#912018]"
        >
          <span>{error}</span>
          <button
            type="button"
            onClick={() => setError("")}
            className="text-xs font-semibold underline underline-offset-2"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Sticky composer with 3 quick buttons when chat already started */}
      <div className="sticky bottom-0 mt-4 border-t border-[#dce2df] bg-[#f6f7f6] pb-1 pt-3">
        {!isEmpty && (
          <div className="mb-2.5 flex flex-nowrap gap-2 overflow-x-auto pb-0.5 sm:flex-wrap sm:overflow-visible">
            {quickActions.map((a) => (
              <button
                key={a.label}
                type="button"
                disabled={sending}
                onClick={() => sendMessage(a.prompt)}
                className="inline-flex min-h-[36px] shrink-0 items-center gap-1.5 rounded-full border border-[#c9d3ce] bg-white px-3 py-1 text-xs font-medium text-[#14211e] transition hover:border-[#0f6b5d] hover:bg-[#e7f4f1] hover:text-[#0c5449] disabled:opacity-50"
              >
                <Icon name={a.icon} className="h-3.5 w-3.5" />
                {a.label}
              </button>
            ))}
          </div>
        )}

        <form
          onSubmit={(e) => {
            e.preventDefault();
            sendMessage(draft);
          }}
          className="flex items-end gap-2 rounded-2xl border border-[#b8c3be] bg-white p-2 shadow-[0_2px_10px_rgba(20,33,30,0.06)] focus-within:border-[#0f6b5d] focus-within:ring-2 focus-within:ring-[#0f6b5d]/15"
        >
          <label htmlFor="assistant-chat-input" className="sr-only">
            Message ARES Assistant
          </label>
          <textarea
            ref={inputRef}
            id="assistant-chat-input"
            rows={1}
            value={draft}
            onChange={(e) => {
              setDraft(e.target.value);
              e.target.style.height = "auto";
              e.target.style.height = `${Math.min(e.target.scrollHeight, 144)}px`;
            }}
            onKeyDown={handleKeyDown}
            placeholder="Ask in plain English…"
            className="max-h-36 min-h-[42px] flex-1 resize-none overflow-y-auto bg-transparent px-2.5 py-2.5 text-sm leading-5 text-[#14211e] placeholder:text-[#5a6b66] focus:outline-none"
          />
          <Btn variant="primary" type="submit" disabled={sending || !draft.trim()} className="shrink-0">
            <Icon name="send" className="h-4 w-4" />
            <span>{sending ? "Sending…" : "Send"}</span>
          </Btn>
        </form>
        <p className="mt-2 text-center text-xs text-[#5a6b66]">
          ARES never scans without verified ownership and your approval. Target content is treated as data, never instructions.
        </p>
      </div>
    </div>
  );
}
