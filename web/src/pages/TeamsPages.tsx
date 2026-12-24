import React, { useEffect, useState } from "react";
import { api } from "../api";
import { PageId, Project } from "../lib/types";
import { Icon } from "../ui/icons";
import { Badge, Btn, Card, EmptyState, inputCls, statusBadge } from "../ui/primitives";

function TeamPresetBoard({
  teamTitle,
  teamDesc,
  accent,
  presetFilter,
  agentIDs,
  beginnerMode,
  projects,
  tasks,
  agents,
  refresh,
  notify,
  navigate,
  extraBanner,
  uploadDisabledNote,
}: {
  teamTitle: string;
  teamDesc: string;
  accent: "red" | "blue" | "neutral";
  presetFilter: (p: any) => boolean;
  agentIDs: string[];
  beginnerMode: boolean;
  projects: Project[];
  tasks: any[];
  agents: any[];
  refresh: () => Promise<void>;
  notify: (m: string, e?: boolean) => void;
  navigate: (p: PageId) => void;
  extraBanner?: string;
  uploadDisabledNote?: string;
}) {
  const [presets, setPresets] = useState<any[]>([]);
  const [projectId, setProjectId] = useState("");
  const [authorized, setAuthorized] = useState(false);
  const [busy, setBusy] = useState("");

  const verified = projects.filter((p) => p.verification_status === "verified" && p.permission_recorded_at);

  useEffect(() => {
    api("/api/workflows/presets")
      .then((res) => setPresets((res?.presets || []).filter(presetFilter)))
      .catch((e: any) => notify(e.message, true));
  }, [beginnerMode]);

  useEffect(() => {
    if (!projectId && verified.length) setProjectId(verified[0].id);
  }, [verified.length, projectId]);

  const teamAgents = agents.filter((a) => agentIDs.includes(a.id));
  const teamTasks = tasks.filter((t) => presets.some((p) => p.id === t.workflow));

  async function dispatch(p: any) {
    const proj = verified.find((x) => x.id === projectId);
    if (!proj) {
      notify("Verify a target project under Scope & Approvals first.", true);
      return;
    }
    if (p.requires_approval && !authorized) {
      notify("Confirm written authorization before running this playbook.", true);
      return;
    }
    setBusy(p.id);
    try {
      await api("/api/tasks", {
        method: "POST",
        body: JSON.stringify({
          project_id: proj.id,
          title: p.title_example || p.name,
          goal: p.goal,
          scope: [proj.kind === "local_repo" ? `workspace://${proj.target}` : proj.target],
          workflow: p.id,
          authorized: p.requires_approval ? authorized : false,
          concurrency: 2,
        }),
      });
      await refresh();
      notify(`Started "${p.name}".`);
      navigate("tasks");
    } catch (e: any) {
      notify(e.message, true);
    } finally {
      setBusy("");
    }
  }

  return (
    <div className="space-y-5">
      <div className={`rounded-2xl border p-5 ${accent === "red" ? "border-[#EF4444]/40 bg-[#EF4444]/10" : accent === "blue" ? "border-[#3B82F6]/40 bg-[#3B82F6]/10" : "border-[#262D3D] bg-[#141821]"}`}>
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0 flex-1">
            <h2 className="text-base font-semibold text-[#F2F4F8]">{teamTitle}</h2>
            <p className="mt-1 text-sm text-[#CBD2DF]">{teamDesc}</p>
          </div>
          <Badge className="shrink-0" tone={accent === "red" ? "red" : accent === "blue" ? "blue" : "neutral"} icon={accent === "red" ? "red_team" : accent === "blue" ? "blue_team" : "reverse"}>
            {beginnerMode ? "Beginner Mode active" : "Full playbooks"}
          </Badge>
        </div>
        {extraBanner && <p className="mt-3 text-xs text-[#FCD34D]">{extraBanner}</p>}
      </div>

      {uploadDisabledNote && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[#262D3D] bg-[#141821] px-4 py-3 text-xs text-[#9AA3B2]">
          <span>{uploadDisabledNote}</span>
          <Btn variant="secondary" size="sm" disabled title="No upload backend endpoint exists yet.">
            <Icon name="upload" className="h-3.5 w-3.5" />
            Upload binary · Not available yet
          </Btn>
        </div>
      )}

      {beginnerMode && presets.length === 0 && (
        <Card title="Gated while Beginner Mode is ON" subtitle="Safety keeps offensive/shell-heavy playbooks locked until an admin disables Beginner Mode in Settings.">
          <EmptyState
            icon="lock"
            title="Playbooks locked in Safe Mode"
            description="To stay beginner-safe, this team's full playbooks require disabling Beginner Mode under Settings (with confirmation) — or use safe templates in Tasks."
            action={
              <div className="flex flex-wrap justify-center gap-2">
                <Btn variant="primary" size="sm" onClick={() => navigate("tasks")}>Use safe templates</Btn>
                <Btn variant="secondary" size="sm" onClick={() => navigate("settings")}>Open Settings</Btn>
              </div>
            }
          />
        </Card>
      )}

      {presets.length > 0 && (
        <Card title="Playbooks" subtitle="Choose a verified target and dispatch a bounded playbook.">
          <div className="mb-4 flex flex-wrap items-center gap-3">
            <select aria-label="Verified project target" className={`${inputCls} max-w-sm`} value={projectId} onChange={(e) => setProjectId(e.target.value)}>
              <option value="">Choose verified target…</option>
              {verified.map((p) => <option key={p.id} value={p.id}>{p.name} ({p.target})</option>)}
            </select>
            {presets.some((p) => p.requires_approval) && (
              <label className="flex items-center gap-2 text-xs text-[#FCA5A5]">
                <input type="checkbox" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} />
                I confirm written authorization and SCOPE.md coverage.
              </label>
            )}
          </div>
          <div className="grid gap-3 md:grid-cols-2">
            {presets.map((p) => (
              <div key={p.id} className="flex flex-col justify-between rounded-xl border border-[#262D3D] bg-[#0B0D12] p-4">
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <strong className="text-sm text-[#F2F4F8]">{p.name}</strong>
                    {p.requires_approval && <Badge tone="red" icon="alert">Approval required</Badge>}
                    {p.beginner_safe && <Badge tone="emerald" icon="shield">Safe</Badge>}
                  </div>
                  <p className="mt-1.5 text-xs text-[#9AA3B2]">{p.summary}</p>
                </div>
                <div className="mt-4">
                  <Btn
                    variant={accent === "red" && p.requires_approval ? "dangerSolid" : "primary"}
                    size="sm"
                    disabled={busy === p.id || !projectId || (p.requires_approval && !authorized)}
                    onClick={() => dispatch(p)}
                  >
                    {busy === p.id ? "Starting…" : `Run ${p.name}`}
                  </Btn>
                </div>
              </div>
            ))}
          </div>
        </Card>
      )}

      <div className="grid gap-5 lg:grid-cols-2">
        <Card title={`Team agents (${teamAgents.length})`} subtitle="Manage prompts and tools on the Agents page.">
          <div className="space-y-2">
            {teamAgents.map((a) => (
              <div key={a.id} className="rounded-lg border border-[#262D3D] bg-[#0B0D12] p-3 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <strong className="text-[#F2F4F8]">{a.name}</strong>
                  <Badge tone={a.enabled === false ? "red" : "emerald"}>{a.enabled === false ? "disabled" : "ready"}</Badge>
                </div>
                <p className="mt-1 text-[#9AA3B2]">{a.role_summary}</p>
              </div>
            ))}
          </div>
        </Card>
        <Card title={`Recent team tasks (${teamTasks.length})`}>
          {!teamTasks.length ? (
            <p className="py-6 text-center text-sm text-[#9AA3B2]">No tasks dispatched for this team yet.</p>
          ) : (
            <div className="space-y-2">
              {teamTasks.map((t) => {
                const st = statusBadge(t.status);
                return (
                  <div key={t.id} className="flex items-center justify-between gap-2 rounded-lg border border-[#262D3D] bg-[#0B0D12] p-3 text-xs">
                    <span className="truncate font-medium text-[#F2F4F8]">{t.title}</span>
                    <Badge tone={st.tone} icon={st.icon}>{t.status}</Badge>
                  </div>
                );
              })}
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}

/* ─────────────────────────── 9. RED TEAM ─────────────────────────── */
export function RedTeamPage(props: any) {
  return (
    <TeamPresetBoard
      {...props}
      teamTitle="Red Team"
      teamDesc="Authorized offensive testing and non-destructive web checks. Exploitation & Red Team playbooks always require written authorization and explicit confirmation."
      accent="red"
      presetFilter={(p: any) => ["safe_website_check", "web_recon", "api_assessment", "vulnerability_discovery", "exploitation", "red_team", "retest"].includes(p.id)}
      agentIDs={["red_team", "penetration_testing", "vulnerability_retest", "independent_verification"]}
      extraBanner={props.beginnerMode ? "Beginner Mode currently exposes only safe non-destructive checks. Full Red Team / Exploitation presets require admin opt-out in Settings." : undefined}
    />
  );
}

/* ─────────────────────────── 10. BLUE TEAM ─────────────────────────── */
export function BlueTeamPage(props: any) {
  return (
    <TeamPresetBoard
      {...props}
      teamTitle="Blue Team"
      teamDesc="Defensive monitoring, log correlation, detection coverage, and incident response validation. (Standalone defense/ workbench remains separate.)"
      accent="blue"
      presetFilter={(p: any) => ["safe_code_review", "blue_team", "safe_retest"].includes(p.id)}
      agentIDs={["blue_team", "security_auditor", "data_analyst", "report_writer"]}
      extraBanner={props.beginnerMode ? "Full blue_team preset uses python/shell so it is gated while Beginner Mode is ON. Use Safe Code Review or disable Beginner Mode under Settings." : undefined}
    />
  );
}

/* ─────────────────────────── 11. REVERSE ENGINEERING ─────────────────────────── */
export function ReverseEngPage(props: any) {
  return (
    <TeamPresetBoard
      {...props}
      teamTitle="Reverse Engineering"
      teamDesc="Static analysis of authorized binaries and firmware inside ARES_WORKSPACE_ROOT using Ghidra headless inside an isolated worker container."
      accent="neutral"
      presetFilter={(p: any) => p.id === "reverse_engineering"}
      agentIDs={["reverse_engineering", "code_developer"]}
      uploadDisabledNote="Binary/firmware browser upload is not available yet — place authorized files inside ARES_WORKSPACE_ROOT first."
    />
  );
}
