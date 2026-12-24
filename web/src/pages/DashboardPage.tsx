import React from "react";
import { PageId, Project } from "../lib/types";
import { Icon } from "../ui/icons";
import { Badge, BarList, Btn, Card, EmptyState, statusBadge, TermHint } from "../ui/primitives";

export function DashboardPage({
  dashboard,
  tasks,
  findings,
  projects,
  llmHealth,
  activity,
  advanced,
  navigate,
  onOpenWizard,
}: {
  dashboard: any;
  tasks: any[];
  findings: any[];
  projects: Project[];
  llmHealth: any[];
  activity: any[];
  advanced: boolean;
  navigate: (p: PageId) => void;
  onOpenWizard: () => void;
}) {
  const counts = dashboard?.counts || {};
  const verifiedProjects = projects.filter((p) => p.verification_status === "verified" && p.permission_recorded_at);
  const needsChecklist = llmHealth.length === 0 || verifiedProjects.length === 0;

  const sevOrder = ["critical", "high", "medium", "low", "info"];
  const sevColors: Record<string, string> = {
    critical: "#EF4444",
    high: "#F97316",
    medium: "#EAB308",
    low: "#3B82F6",
    info: "#64748B",
  };
  const sevBars = sevOrder
    .map((s) => ({
      label: s.charAt(0).toUpperCase() + s.slice(1),
      value: findings.filter((f) => (f.severity || "").toLowerCase() === s).length,
      color: sevColors[s],
    }))
    .filter((i) => i.value > 0);

  return (
    <div className="space-y-6">
      {/* 3 large beginner-friendly primary actions */}
      <section aria-label="Quick actions" className="grid gap-4 md:grid-cols-3">
        <button
          type="button"
          onClick={() => navigate("tasks")}
          className="group flex items-start gap-4 rounded-2xl border border-[#3B82F6]/45 bg-[#141821] p-5 text-left transition hover:border-[#3B82F6] hover:bg-[#1B212E]"
        >
          <span className="flex h-12 w-12 shrink-0 items-center justify-center rounded-xl bg-[#2563EB] text-white">
            <Icon name="plus" className="h-6 w-6" />
          </span>
          <div>
            <div className="text-base font-semibold text-[#F2F4F8]">New task</div>
            <p className="mt-1 text-sm text-[#9AA3B2]">Pick a safe template (code review, log analysis, or web check).</p>
          </div>
        </button>

        <button
          type="button"
          onClick={() => navigate("assistant")}
          className="group flex items-start gap-4 rounded-2xl border border-[#262D3D] bg-[#141821] p-5 text-left transition hover:border-[#3B82F6] hover:bg-[#1B212E]"
        >
          <span className="flex h-12 w-12 shrink-0 items-center justify-center rounded-xl bg-[#3B82F6]/15 text-[#60A5FA]">
            <Icon name="assistant" className="h-6 w-6" />
          </span>
          <div>
            <div className="text-base font-semibold text-[#F2F4F8]">Ask assistant</div>
            <p className="mt-1 text-sm text-[#9AA3B2]">Chat in plain English or Malayalam; I confirm before acting.</p>
          </div>
        </button>

        <button
          type="button"
          onClick={() => navigate("findings")}
          className="group flex items-start gap-4 rounded-2xl border border-[#262D3D] bg-[#141821] p-5 text-left transition hover:border-[#EF4444]/70 hover:bg-[#1B212E]"
        >
          <span className="flex h-12 w-12 shrink-0 items-center justify-center rounded-xl bg-[#EF4444]/15 text-[#F87171]">
            <Icon name="findings" className="h-6 w-6" />
          </span>
          <div>
            <div className="text-base font-semibold text-[#F2F4F8]">View findings</div>
            <p className="mt-1 text-sm text-[#9AA3B2]">Review evidence-backed issues, severity, and fix steps.</p>
          </div>
        </button>
      </section>

      {needsChecklist && (
        <Card
          title="Finish setting up ARES X"
          subtitle="Complete these quick steps to run your first authorized check."
          action={
            <Btn variant="primary" size="sm" onClick={onOpenWizard}>
              Open setup wizard
            </Btn>
          }
        >
          <div className="grid gap-3 sm:grid-cols-3">
            <div className="flex items-center gap-2.5 rounded-lg border border-[#262D3D] bg-[#0B0D12] p-3 text-sm">
              <Badge tone={llmHealth.length > 0 ? "emerald" : "amber"} icon={llmHealth.length > 0 ? "check" : "schedule"}>
                {llmHealth.length > 0 ? "Done" : "Next"}
              </Badge>
              <span>Connect an AI model</span>
            </div>
            <div className="flex items-center gap-2.5 rounded-lg border border-[#262D3D] bg-[#0B0D12] p-3 text-sm">
              <Badge tone={verifiedProjects.length > 0 ? "emerald" : "amber"} icon={verifiedProjects.length > 0 ? "check" : "schedule"}>
                {verifiedProjects.length > 0 ? "Done" : "Next"}
              </Badge>
              <span>Verify a target & scope</span>
            </div>
            <div className="flex items-center gap-2.5 rounded-lg border border-[#262D3D] bg-[#0B0D12] p-3 text-sm">
              <Badge tone={tasks.length > 0 ? "emerald" : "neutral"} icon={tasks.length > 0 ? "check" : "tasks"}>
                {tasks.length > 0 ? "Done" : "Step 3"}
              </Badge>
              <span>Run your first task</span>
            </div>
          </div>
        </Card>
      )}

      {/* Key metrics */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-3 xl:grid-cols-6">
        {[
          { label: "Tasks", value: counts.tasks || 0, icon: "tasks", tone: "text-[#60A5FA]" },
          { label: "Assets", value: counts.assets || 0, icon: "assets", tone: "text-[#34D399]" },
          { label: "Findings", value: counts.findings || 0, icon: "findings", tone: "text-[#F87171]" },
          { label: "Evidence", value: counts.evidence || 0, icon: "reports", tone: "text-[#F2F4F8]" },
          { label: "Approvals", value: counts.pending_approvals || 0, icon: "shield", tone: counts.pending_approvals ? "text-[#FCD34D]" : "text-[#9AA3B2]" },
          { label: "AI Models", value: llmHealth.length, icon: "llm", tone: "text-[#60A5FA]" },
        ].map((s) => (
          <div key={s.label} className="rounded-xl border border-[#262D3D] bg-[#141821] p-4">
            <div className="flex items-center justify-between text-xs text-[#9AA3B2]">
              <span>{s.label}</span>
              <Icon name={s.icon} className={`h-4 w-4 ${s.tone}`} />
            </div>
            <div className="mt-2 text-2xl font-semibold tabular-nums text-[#F2F4F8]">{s.value}</div>
          </div>
        ))}
      </div>

      <div className="grid gap-5 xl:grid-cols-3">
        <Card
          title="Recent tasks"
          subtitle="Select Tasks to pause, stop, or inspect transcripts."
          className="xl:col-span-2"
          action={<Btn variant="secondary" size="sm" onClick={() => navigate("tasks")}>View all tasks</Btn>}
        >
          {!tasks.length ? (
            <EmptyState
              icon="tasks"
              title="No tasks yet"
              description="Start with a safe template after verifying your website or local repository."
              action={<Btn variant="primary" size="sm" onClick={() => navigate("tasks")}>Create first task</Btn>}
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[480px] text-left text-sm">
                <thead className="border-b border-[#262D3D] text-xs text-[#9AA3B2]">
                  <tr>
                    <th className="pb-2 pr-3 font-medium">Task</th>
                    <th className="pb-2 pr-3 font-medium">Status</th>
                    {advanced && <th className="pb-2 pr-3 font-medium">Usage</th>}
                    <th className="pb-2 font-medium">Updated</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#262D3D]">
                  {tasks.slice(0, 6).map((t) => {
                    const st = statusBadge(t.status);
                    return (
                      <tr key={t.id} className="cursor-pointer hover:bg-[#1B212E]" onClick={() => navigate("tasks")}>
                        <td className="py-2.5 pr-3">
                          <div className="font-medium text-[#F2F4F8]">{t.title}</div>
                          <div className="line-clamp-1 text-xs text-[#9AA3B2]">{t.goal}</div>
                        </td>
                        <td className="py-2.5 pr-3"><Badge tone={st.tone} icon={st.icon}>{t.status}</Badge></td>
                        {advanced && <td className="py-2.5 pr-3 text-xs tabular-nums text-[#9AA3B2]">{t.tokens_used} tok / {t.turns_used} turns</td>}
                        <td className="py-2.5 text-xs text-[#9AA3B2]">{t.updated_at ? new Date(t.updated_at).toLocaleTimeString() : "—"}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Card>

        <Card title="Findings by severity" subtitle="Zero confirmed findings is a valid, honest result.">
          <BarList items={sevBars} empty="No findings recorded yet." />
        </Card>
      </div>

      <div className="grid gap-5 xl:grid-cols-2">
        <Card
          title={<span className="inline-flex items-center">AI Model Health <TermHint term="circuit breaker" /></span>}
          subtitle="Live status of connected model profiles"
          action={<Btn variant="secondary" size="sm" onClick={() => navigate("llm")}>Manage models</Btn>}
        >
          {!llmHealth.length ? (
            <EmptyState
              icon="llm"
              title="No AI model configured"
              description="Add Ollama or an API provider — or continue using built-in safe mode."
              action={<Btn variant="primary" size="sm" onClick={() => navigate("llm")}>Add model</Btn>}
            />
          ) : (
            <div className="divide-y divide-[#262D3D]">
              {llmHealth.map((h: any) => (
                <div key={h.profile.id} className="flex items-center justify-between gap-2 py-2.5 text-sm">
                  <div className="min-w-0">
                    <div className="truncate font-medium text-[#F2F4F8]">{h.profile.name}</div>
                    <div className="truncate text-xs text-[#9AA3B2]">{h.profile.provider} · {h.profile.model}</div>
                  </div>
                  <Badge tone={h.ready ? "emerald" : "red"} icon={h.ready ? "check" : "alert"}>
                    {h.breaker.state}
                  </Badge>
                </div>
              ))}
            </div>
          )}
        </Card>

        <Card
          title="Recent activity"
          subtitle="Latest events from tasks and your assistant"
          action={<Btn variant="secondary" size="sm" onClick={() => navigate("logs")}>Open logs</Btn>}
        >
          {!activity.length ? (
            <p className="py-6 text-center text-sm text-[#9AA3B2]">No activity yet. Start a task or ask the assistant.</p>
          ) : (
            <ul className="space-y-2.5 text-xs">
              {activity.slice(-6).reverse().map((ev: any) => (
                <li key={ev.id} className="rounded-lg border border-[#262D3D] bg-[#0B0D12] px-3 py-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-[#60A5FA]">{ev.agent_id || "system"}</span>
                    <span className="tabular-nums text-[#9AA3B2]">{ev.created_at ? new Date(ev.created_at).toLocaleTimeString() : ""}</span>
                  </div>
                  <p className="mt-0.5 text-[#F2F4F8]">{ev.message}</p>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>
    </div>
  );
}
