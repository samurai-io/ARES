import React, { useCallback, useEffect, useMemo, useState } from "react";
import { api, getToken } from "../api";
import { Project } from "../lib/types";
import { Icon } from "../ui/icons";
import { Badge, Btn, Card, EmptyState, ErrorState, inputCls, LoadingState, TermHint, Tone } from "../ui/primitives";

type GRCTab = "overview" | "risks" | "compliance" | "policies" | "treatments" | "vendors" | "evidence";

const TABS: { id: GRCTab; label: string; icon: string }[] = [
  { id: "overview", label: "Overview", icon: "dashboard" },
  { id: "risks", label: "Risk Register", icon: "findings" },
  { id: "compliance", label: "Compliance", icon: "shield" },
  { id: "policies", label: "Policies", icon: "reports" },
  { id: "treatments", label: "Risk Treatment", icon: "tasks" },
  { id: "vendors", label: "Vendors", icon: "assets" },
  { id: "evidence", label: "Audit & Evidence", icon: "logs" },
];

const CONTROL_STATUSES = ["not_assessed", "effective", "partially_effective", "ineffective", "not_applicable", "evidence_expired"];
const STRATEGIES = ["mitigate", "accept", "transfer", "avoid"];
const POLICY_NEXT: Record<string, string[]> = {
  draft: ["review"],
  review: ["draft", "approval"],
  approval: ["review", "published"],
  published: ["periodic_review", "archived"],
  periodic_review: ["published", "review", "archived"],
  archived: [],
};
const TREATMENT_NEXT: Record<string, string[]> = {
  planned: ["in_progress", "blocked", "cancelled"],
  in_progress: ["verification_pending", "blocked", "cancelled"],
  blocked: ["in_progress", "cancelled"],
  verification_pending: ["in_progress", "cancelled"],
  verified: ["in_progress"],
  closed: [],
  cancelled: [],
};

function isOverdue(value?: string | null): boolean {
  if (!value) return false;
  const d = new Date(value);
  return !Number.isNaN(d.getTime()) && d.getTime() <= Date.now();
}

function fmtDate(value?: string | null): string {
  if (!value) return "—";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

function toDateInput(value?: string | null): string {
  if (!value) return "";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return "";
  return d.toISOString().slice(0, 10);
}

function toLocalInput(value?: string | null): string {
  if (!value) return "";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return "";
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function isoDate(value: string): string | undefined {
  if (!value.trim()) return undefined;
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? undefined : d.toISOString();
}

function splitList(value: string): string[] {
  return value.split(/[\n,]/).map((v) => v.trim()).filter(Boolean);
}

function grcTone(status?: string): Tone {
  const s = (status || "").toLowerCase();
  if (["effective", "completed", "approved", "published", "closed", "verified", "accepted", "valid", "in_progress", "monitored", "mitigate"].includes(s)) return "emerald";
  if (["partially_effective", "pending", "pending_review", "pending_approval", "onboarding", "planned", "review", "approval", "periodic_review", "planned_verification", "verification_pending", "transfer"].includes(s)) return "amber";
  if (["ineffective", "rejected", "expired", "evidence_expired", "overdue", "offboarded", "blocked", "cancelled", "critical", "high", "avoid", "accept"].includes(s)) return "red";
  if (["not_assessed", "unknown", "unverified", "to_validate", "not_applicable", "archived", "draft", "low"].includes(s)) return "neutral";
  return "neutral";
}

function label(value?: string | null): string {
  if (!value) return "—";
  return value.replace(/_/g, " ");
}

function shortId(id?: string | null): string {
  if (!id) return "—";
  return id.length > 10 ? `${id.slice(0, 8)}…` : id;
}

interface GRCData {
  overview: any | null;
  risks: any[];
  frameworks: any[];
  controls: any[];
  assessments: any[];
  evidenceMappings: any[];
  policies: any[];
  exceptions: any[];
  treatments: any[];
  vendors: any[];
  approvals: any[];
  runs: any[];
  reports: { type: string; title: string }[];
  rawEvidence: any[];
  audit: any[];
}

const EMPTY_DATA: GRCData = {
  overview: null,
  risks: [],
  frameworks: [],
  controls: [],
  assessments: [],
  evidenceMappings: [],
  policies: [],
  exceptions: [],
  treatments: [],
  vendors: [],
  approvals: [],
  runs: [],
  reports: [],
  rawEvidence: [],
  audit: [],
};

function StatCard({ label: title, value, hint, tone = "neutral" }: { label: string; value: React.ReactNode; hint?: string; tone?: Tone }) {
  const border: Record<Tone, string> = {
    neutral: "border-[#262D3D]",
    blue: "border-[#3B82F6]/45",
    red: "border-[#EF4444]/45",
    amber: "border-[#F59E0B]/45",
    emerald: "border-[#10B981]/45",
  };
  return (
    <div className={`rounded-xl border ${border[tone]} bg-[#141821] p-4`}>
      <div className="text-[11px] font-medium uppercase tracking-wide text-[#9AA3B2]">{title}</div>
      <div className="mt-1 text-2xl font-semibold tabular-nums text-[#F2F4F8]">{value}</div>
      {hint && <div className="mt-1 text-xs leading-snug text-[#9AA3B2]">{hint}</div>}
    </div>
  );
}

function Heatmap({ cells, title, caption }: { cells: any[]; title: string; caption: string }) {
  const byKey = useMemo(() => {
    const m = new Map<string, number>();
    for (const c of cells || []) m.set(`${c.likelihood}-${c.impact}`, Number(c.count) || 0);
    return m;
  }, [cells]);
  const cellBg = (score: number) => {
    if (score >= 17) return "bg-[#EF4444]/25 border-[#EF4444]/55";
    if (score >= 10) return "bg-[#F59E0B]/20 border-[#F59E0B]/45";
    if (score >= 5) return "bg-[#EAB308]/15 border-[#EAB308]/35";
    return "bg-[#10B981]/15 border-[#10B981]/35";
  };
  return (
    <div>
      <h3 className="text-sm font-semibold text-[#F2F4F8]">{title}</h3>
      <p className="mb-2 text-xs text-[#9AA3B2]">{caption}</p>
      <div className="overflow-x-auto">
        <table className="w-full min-w-[360px] border-separate border-spacing-1 text-xs" aria-label={title}>
          <caption className="sr-only">{title}. 5 by 5 likelihood and business impact heatmap with stored risk counts.</caption>
          <thead>
            <tr>
              <th scope="col" className="px-1 py-1 text-left font-medium text-[#9AA3B2]">Impact ↓ / Likelihood →</th>
              {[1, 2, 3, 4, 5].map((l) => (
                <th key={l} scope="col" className="px-1 py-1 text-center font-medium text-[#9AA3B2]">{l}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {[5, 4, 3, 2, 1].map((impact) => (
              <tr key={impact}>
                <th scope="row" className="px-1 py-1 text-left font-medium text-[#9AA3B2]">{impact}</th>
                {[1, 2, 3, 4, 5].map((likelihood) => {
                  const count = byKey.get(`${likelihood}-${impact}`) || 0;
                  const score = likelihood * impact;
                  return (
                    <td key={likelihood} className="p-0">
                      <div
                        className={`flex h-11 items-center justify-center rounded-lg border text-sm font-semibold tabular-nums ${cellBg(score)} ${count > 0 ? "ring-1 ring-[#F2F4F8]/50 text-[#F2F4F8]" : "text-[#9AA3B2]"}`}
                        aria-label={`Likelihood ${likelihood}, impact ${impact}, score ${score}, ${count} stored risk${count === 1 ? "" : "s"}`}
                      >
                        {count}
                      </div>
                    </td>
                  );
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function ApprovalRow({ a, isAdmin, onDecide }: { a: any; isAdmin: boolean; onDecide: (id: string, decision: string) => void }) {
  return (
    <tr>
      <td className="px-3 py-2 text-xs text-[#9AA3B2]"><span title={a.id}>{shortId(a.id)}</span></td>
      <td className="px-3 py-2 text-xs text-[#F2F4F8]">{label(a.action)}<div className="text-[#9AA3B2]">{label(a.resource_type)} · {shortId(a.resource_id)}</div></td>
      <td className="px-3 py-2">
        <Badge tone={grcTone(a.status)}>{label(a.status)}</Badge>
      </td>
      <td className="px-3 py-2 text-xs text-[#CBD2DF]">{a.requested_by || "—"}</td>
      <td className="max-w-[280px] px-3 py-2 text-xs text-[#9AA3B2]">{a.rationale}</td>
      <td className="px-3 py-2 text-xs">
        {a.status === "pending" ? (
          isAdmin ? (
            <div className="flex flex-wrap gap-1.5">
              <Btn size="sm" variant="primary" onClick={() => onDecide(a.id, "approve")}>Approve</Btn>
              <Btn size="sm" variant="danger" onClick={() => onDecide(a.id, "reject")}>Reject</Btn>
            </div>
          ) : (
            <span className="text-[#9AA3B2]">Requires administrator decision</span>
          )
        ) : (
          <span className="text-[#9AA3B2]">{a.decided_by || "—"} {a.decided_at ? `· ${fmtDate(a.decided_at)}` : ""}</span>
        )}
      </td>
    </tr>
  );
}

function riskInit(initial?: any) {
  return {
    title: initial?.title || "",
    description: initial?.description || "",
    owner: initial?.owner || "",
    category: initial?.category || "",
    likelihood: String(initial?.likelihood || 3),
    business_impact: String(initial?.business_impact || 3),
    residual_likelihood: initial?.residual_likelihood ? String(initial.residual_likelihood) : "",
    residual_impact: initial?.residual_impact ? String(initial.residual_impact) : "",
    existing_controls: initial?.existing_controls || "",
    treatment_plan: initial?.treatment_plan || "",
    review_deadline: toLocalInput(initial?.review_deadline),
    appetite_threshold: initial?.appetite_threshold ? String(initial.appetite_threshold) : "",
    tolerance_threshold: initial?.tolerance_threshold ? String(initial.tolerance_threshold) : "",
    scoring_method: initial?.scoring_config?.method || initial?.scoring_method || "likelihood_x_impact",
    likelihood_weight: String(initial?.scoring_config?.likelihood_weight || 1),
    impact_weight: String(initial?.scoring_config?.impact_weight || 1),
    asset_ids: (initial?.asset_ids || []).join(", "),
    finding_ids: (initial?.finding_ids || []).join(", "),
  };
}

function RiskForm({
  initial,
  projectId,
  submitLabel,
  notify,
  onSaved,
  onCancel,
}: {
  initial?: any;
  projectId: string;
  submitLabel: string;
  notify: (m: string, e?: boolean) => void;
  onSaved: () => Promise<void>;
  onCancel?: () => void;
}) {
  const [f, setF] = useState(() => riskInit(initial));
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [busy, setBusy] = useState(false);
  const prefix = React.useId();
  useEffect(() => {
    setF(riskInit(initial));
  }, [initial?.id]);

  function set<K extends keyof ReturnType<typeof riskInit>>(key: K, value: string) {
    setF((cur) => ({ ...cur, [key]: value }));
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const body: any = {
        project_id: initial?.project_id ?? projectId,
        title: f.title,
        description: f.description,
        owner: f.owner,
        category: f.category,
        likelihood: Number(f.likelihood),
        business_impact: Number(f.business_impact),
        existing_controls: f.existing_controls,
        treatment_plan: f.treatment_plan,
        scoring_config: f.scoring_method === "weighted"
          ? { method: "weighted", likelihood_weight: Number(f.likelihood_weight) || 1, impact_weight: Number(f.impact_weight) || 1 }
          : { method: "likelihood_x_impact" },
        asset_ids: splitList(f.asset_ids),
        finding_ids: splitList(f.finding_ids),
      };
      if (f.residual_likelihood !== "") body.residual_likelihood = Number(f.residual_likelihood);
      if (f.residual_impact !== "") body.residual_impact = Number(f.residual_impact);
      if (f.review_deadline) body.review_deadline = isoDate(f.review_deadline);
      if (f.appetite_threshold !== "") body.appetite_threshold = Number(f.appetite_threshold);
      if (f.tolerance_threshold !== "") body.tolerance_threshold = Number(f.tolerance_threshold);
      const editing = Boolean(initial?.id);
      await api(editing ? `/api/grc/risks/${initial.id}` : "/api/grc/risks", {
        method: editing ? "PUT" : "POST",
        body: JSON.stringify(body),
      });
      notify(editing ? "Risk updated with human-reviewed scores." : "Risk added to the register with deterministic scores.");
      if (!editing) setF(riskInit(undefined));
      await onSaved();
    } catch (err: any) {
      notify(err?.message || "Could not save risk.", true);
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} className="space-y-3">
      <div className="grid gap-3 md:grid-cols-2">
        <div>
          <label htmlFor={`${prefix}-title`} className="mb-1 block text-xs font-medium text-[#F2F4F8]">Risk title</label>
          <input id={`${prefix}-title`} className={inputCls} required value={f.title} onChange={(e) => set("title", e.target.value)} placeholder="Customer data exposure via partner API" />
        </div>
        <div>
          <label htmlFor={`${prefix}-owner`} className="mb-1 block text-xs font-medium text-[#F2F4F8]">Risk owner</label>
          <input id={`${prefix}-owner`} className={inputCls} required value={f.owner} onChange={(e) => set("owner", e.target.value)} placeholder="Security lead or accountable role" />
        </div>
      </div>
      <div>
        <label htmlFor={`${prefix}-desc`} className="mb-1 block text-xs font-medium text-[#F2F4F8]">Description and business context</label>
        <textarea id={`${prefix}-desc`} className={`${inputCls} min-h-[72px]`} required value={f.description} onChange={(e) => set("description", e.target.value)} placeholder="What could happen, who is affected, and why it matters to the business" />
      </div>
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <div>
          <label htmlFor={`${prefix}-likelihood`} className="mb-1 block text-xs font-medium text-[#F2F4F8]">Likelihood (1–5) <TermHint term="likelihood" text="1 = rare, 5 = almost certain. Business likelihood, not scanner severity." /></label>
          <select id={`${prefix}-likelihood`} className={inputCls} value={f.likelihood} onChange={(e) => set("likelihood", e.target.value)}>
            {[1, 2, 3, 4, 5].map((n) => <option key={n} value={n}>{n}</option>)}
          </select>
        </div>
        <div>
          <label htmlFor={`${prefix}-impact`} className="mb-1 block text-xs font-medium text-[#F2F4F8]">Business impact (1–5) <TermHint term="business impact" text="1 = negligible, 5 = severe business harm. Do not substitute CVSS severity." /></label>
          <select id={`${prefix}-impact`} className={inputCls} value={f.business_impact} onChange={(e) => set("business_impact", e.target.value)}>
            {[1, 2, 3, 4, 5].map((n) => <option key={n} value={n}>{n}</option>)}
          </select>
        </div>
        <div>
          <label htmlFor={`${prefix}-res-l`} className="mb-1 block text-xs font-medium text-[#F2F4F8]">Residual likelihood</label>
          <select id={`${prefix}-res-l`} className={inputCls} value={f.residual_likelihood} onChange={(e) => set("residual_likelihood", e.target.value)}>
            <option value="">Same as inherent</option>
            {[1, 2, 3, 4, 5].map((n) => <option key={n} value={n}>{n}</option>)}
          </select>
        </div>
        <div>
          <label htmlFor={`${prefix}-res-i`} className="mb-1 block text-xs font-medium text-[#F2F4F8]">Residual impact</label>
          <select id={`${prefix}-res-i`} className={inputCls} value={f.residual_impact} onChange={(e) => set("residual_impact", e.target.value)}>
            <option value="">Same as inherent</option>
            {[1, 2, 3, 4, 5].map((n) => <option key={n} value={n}>{n}</option>)}
          </select>
        </div>
      </div>
      <div className="grid gap-3 md:grid-cols-2">
        <div>
          <label htmlFor={`${prefix}-controls`} className="mb-1 block text-xs font-medium text-[#F2F4F8]">Existing controls</label>
          <textarea id={`${prefix}-controls`} className={`${inputCls} min-h-[60px]`} value={f.existing_controls} onChange={(e) => set("existing_controls", e.target.value)} placeholder="Controls already in place" />
        </div>
        <div>
          <label htmlFor={`${prefix}-plan`} className="mb-1 block text-xs font-medium text-[#F2F4F8]">Treatment plan</label>
          <textarea id={`${prefix}-plan`} className={`${inputCls} min-h-[60px]`} value={f.treatment_plan} onChange={(e) => set("treatment_plan", e.target.value)} placeholder="Planned risk response or mitigation" />
        </div>
      </div>
      <details className="rounded-lg border border-[#262D3D] bg-[#0B0D12] p-3" open={showAdvanced} onToggle={(e) => setShowAdvanced((e.target as HTMLDetailsElement).open)}>
        <summary className="cursor-pointer text-xs font-medium text-[#9AA3B2]">Advanced scoring, thresholds, and linked records (optional)</summary>
        <div className="mt-3 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <div>
            <label htmlFor={`${prefix}-review`} className="mb-1 block text-xs font-medium text-[#F2F4F8]">Review deadline</label>
            <input id={`${prefix}-review`} type="datetime-local" className={inputCls} value={f.review_deadline} onChange={(e) => set("review_deadline", e.target.value)} />
          </div>
          <div>
            <label htmlFor={`${prefix}-appetite`} className="mb-1 block text-xs font-medium text-[#F2F4F8]">Appetite threshold</label>
            <input id={`${prefix}-appetite`} type="number" min={1} max={25} className={inputCls} value={f.appetite_threshold} onChange={(e) => set("appetite_threshold", e.target.value)} placeholder="Default 6" />
          </div>
          <div>
            <label htmlFor={`${prefix}-tol`} className="mb-1 block text-xs font-medium text-[#F2F4F8]">Tolerance threshold</label>
            <input id={`${prefix}-tol`} type="number" min={1} max={25} className={inputCls} value={f.tolerance_threshold} onChange={(e) => set("tolerance_threshold", e.target.value)} placeholder="Default 12" />
          </div>
          <div>
            <label htmlFor={`${prefix}-method`} className="mb-1 block text-xs font-medium text-[#F2F4F8]">Scoring method</label>
            <select id={`${prefix}-method`} className={inputCls} value={f.scoring_method} onChange={(e) => set("scoring_method", e.target.value)}>
              <option value="likelihood_x_impact">Likelihood × impact (default)</option>
              <option value="weighted">Weighted deterministic</option>
            </select>
          </div>
          {f.scoring_method === "weighted" && (
            <>
              <div>
                <label htmlFor={`${prefix}-lw`} className="mb-1 block text-xs font-medium text-[#F2F4F8]">Likelihood weight (1–10)</label>
                <input id={`${prefix}-lw`} type="number" min={1} max={10} className={inputCls} value={f.likelihood_weight} onChange={(e) => set("likelihood_weight", e.target.value)} />
              </div>
              <div>
                <label htmlFor={`${prefix}-iw`} className="mb-1 block text-xs font-medium text-[#F2F4F8]">Impact weight (1–10)</label>
                <input id={`${prefix}-iw`} type="number" min={1} max={10} className={inputCls} value={f.impact_weight} onChange={(e) => set("impact_weight", e.target.value)} />
              </div>
            </>
          )}
          <div>
            <label htmlFor={`${prefix}-assets`} className="mb-1 block text-xs font-medium text-[#F2F4F8]">Linked asset IDs</label>
            <input id={`${prefix}-assets`} className={inputCls} value={f.asset_ids} onChange={(e) => set("asset_ids", e.target.value)} placeholder="Comma-separated stored asset IDs" />
          </div>
          <div>
            <label htmlFor={`${prefix}-findings`} className="mb-1 block text-xs font-medium text-[#F2F4F8]">Linked finding IDs</label>
            <input id={`${prefix}-findings`} className={inputCls} value={f.finding_ids} onChange={(e) => set("finding_ids", e.target.value)} placeholder="Comma-separated stored finding IDs" />
          </div>
        </div>
      </details>
      <p className="text-xs text-[#9AA3B2]">
        Scores use business likelihood and impact only. AI recommendations are proposals and never change the register without an authorized human saving the risk.
      </p>
      <div className="flex flex-wrap gap-2">
        <Btn type="submit" variant="primary" disabled={busy}>{busy ? "Saving…" : submitLabel}</Btn>
        {onCancel && <Btn type="button" variant="ghost" onClick={onCancel}>Cancel</Btn>}
      </div>
    </form>
  );
}

export function GRCPage({
  projects,
  role,
  beginnerMode,
  notify,
}: {
  projects: Project[];
  role?: string;
  beginnerMode?: boolean;
  notify: (m: string, e?: boolean) => void;
}) {
  const canWrite = !role || role === "analyst" || role === "admin";
  const isAdmin = role === "admin";
  const [tab, setTab] = useState<GRCTab>("overview");
  const [projectId, setProjectId] = useState("");
  const [data, setData] = useState<GRCData>(EMPTY_DATA);
  const [loading, setLoading] = useState(true);
  const [err, setErr] = useState("");
  const [detailTick, setDetailTick] = useState(0);

  const load = useCallback(async (spinner = false) => {
    if (spinner) setLoading(true);
    setErr("");
    try {
      const suffix = projectId ? `?project_id=${encodeURIComponent(projectId)}` : "";
      const amp = projectId ? `&project_id=${encodeURIComponent(projectId)}` : "";
      const [overview, riskPage, frameworkPage, controlPage, assessmentPage, evidencePage, policyPage, exceptionPage, treatmentPage, vendorPage, approvalPage, runPage, reportCat, rawEvidence, audit] = await Promise.all([
        api(`/api/grc/overview${suffix}`),
        api(`/api/grc/risks?limit=500${amp}`),
        api("/api/grc/frameworks?limit=500"),
        api("/api/grc/controls?limit=500"),
        api(`/api/grc/assessments?limit=500${amp}`),
        api(`/api/grc/evidence?limit=500${amp}`),
        api(`/api/grc/policies?limit=500${amp}`),
        api(`/api/grc/exceptions?limit=500${amp}`),
        api(`/api/grc/treatments?limit=500${amp}`),
        api(`/api/grc/vendors?limit=500${amp}`),
        api(`/api/grc/approvals?limit=500${amp}`),
        api(`/api/grc/runs?limit=100${amp}`),
        api("/api/grc/reports"),
        api<any[]>("/api/evidence"),
        api<any[]>("/api/audit?limit=200"),
      ]);
      setData({
        overview,
        risks: riskPage?.items || [],
        frameworks: frameworkPage?.items || [],
        controls: controlPage?.items || [],
        assessments: assessmentPage?.items || [],
        evidenceMappings: evidencePage?.items || [],
        policies: policyPage?.items || [],
        exceptions: exceptionPage?.items || [],
        treatments: treatmentPage?.items || [],
        vendors: vendorPage?.items || [],
        approvals: approvalPage?.items || [],
        runs: runPage?.items || [],
        reports: reportCat?.reports || [],
        rawEvidence: rawEvidence || [],
        audit: audit || [],
      });
    } catch (e: any) {
      setErr(e?.message || "Could not load GRC records from the backend.");
    } finally {
      setLoading(false);
    }
  }, [projectId]);

  const reload = useCallback(async () => {
    await load(false);
    setDetailTick((v) => v + 1);
  }, [load]);

  useEffect(() => {
    load(true);
  }, [load]);

  async function act(label: string, path: string, method: string, body?: any): Promise<any | null> {
    try {
      const res = await api(path, { method, body: body === undefined ? undefined : JSON.stringify(body) });
      notify(label);
      await reload();
      return res;
    } catch (e: any) {
      notify(e?.message || "Request failed.", true);
      return null;
    }
  }

  async function decideApproval(id: string, decision: string) {
    await act(
      decision === "approve" ? "Approval recorded by authorized administrator." : "Approval rejected by authorized administrator.",
      `/api/grc/approvals/${id}/decide`,
      "POST",
      { decision, note: "Decision recorded in Security & Compliance workspace" }
    );
  }

  async function downloadReport(type: string, format: string) {
    try {
      const suffix = projectId ? `&project_id=${encodeURIComponent(projectId)}` : "";
      const res = await fetch(`/api/grc/reports/${encodeURIComponent(type)}?format=${encodeURIComponent(format)}${suffix}`, {
        headers: { Authorization: `Bearer ${getToken()}` },
        credentials: "same-origin",
      });
      if (!res.ok) {
        const text = await res.text();
        let msg = `Export failed (${res.status})`;
        try { msg = JSON.parse(text)?.error || msg; } catch { /* ignore */ }
        throw new Error(msg);
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `ares-grc-${type}-${projectId || "organization"}.${format === "markdown" ? "md" : format}`;
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      notify(`Exported ${type} report (${format.toUpperCase()}).`);
    } catch (e: any) {
      notify(e?.message || "Could not export report.", true);
    }
  }

  const project = projects.find((p) => p.id === projectId);
  const summary = data.overview?.summary || {};
  const pendingApprovals = data.approvals.filter((a) => a.status === "pending");
  const grcAudit = data.audit.filter((a) => String(a.tool || "").startsWith("grc_"));

  // Risk register state
  const [showRiskCreate, setShowRiskCreate] = useState(false);
  const [selectedRiskId, setSelectedRiskId] = useState("");
  const [riskQuery, setRiskQuery] = useState("");
  const [riskBand, setRiskBand] = useState("");
  const [riskRecommend, setRiskRecommend] = useState({ likelihood: "3", business_impact: "3", rationale: "" });
  const [riskRecommendations, setRiskRecommendations] = useState<Record<string, any>>({});
  const [acceptJustification, setAcceptJustification] = useState("");
  const [editingRisk, setEditingRisk] = useState(false);
  const [confirmDeleteRisk, setConfirmDeleteRisk] = useState(false);

  const selectedRisk = data.risks.find((r) => r.id === selectedRiskId) || null;

  async function submitRecommendation(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedRisk) return;
    try {
      const res = await api(`/api/grc/risks/${selectedRisk.id}/recommend`, {
        method: "POST",
        body: JSON.stringify({ likelihood: Number(riskRecommend.likelihood), business_impact: Number(riskRecommend.business_impact), rationale: riskRecommend.rationale }),
      });
      setRiskRecommendations((cur) => ({ ...cur, [selectedRisk.id]: res }));
      setRiskRecommend((cur) => ({ ...cur, rationale: "" }));
      notify("AI score recommendation recorded as a proposal only; a human must review and edit the risk.");
      await reload();
    } catch (err: any) {
      notify(err?.message || "Could not create recommendation.", true);
    }
  }

  async function requestAcceptance(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedRisk) return;
    const res = await act(
      "Risk acceptance requested; it is pending explicit administrator approval.",
      `/api/grc/risks/${selectedRisk.id}/accept`,
      "POST",
      { justification: acceptJustification }
    );
    if (res) setAcceptJustification("");
  }

  async function deleteRisk() {
    if (!selectedRisk) return;
    const res = await act("Risk deleted from the register.", `/api/grc/risks/${selectedRisk.id}`, "DELETE");
    if (res) {
      setSelectedRiskId("");
      setConfirmDeleteRisk(false);
    }
  }

  const filteredRisks = data.risks.filter((r) => {
    const q = riskQuery.trim().toLowerCase();
    if (q && !`${r.id} ${r.title} ${r.description} ${r.owner} ${r.category}`.toLowerCase().includes(q)) return false;
    if (riskBand && grcBand(r.residual_score) !== riskBand) return false;
    return true;
  });

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-semibold text-[#F2F4F8]">
            <Icon name="shield" className="h-5 w-5 text-[#60A5FA]" />
            Security &amp; Compliance
          </h1>
          <p className="mt-1 max-w-3xl text-sm text-[#9AA3B2]">
            One GRC workspace for enterprise risks, controls and frameworks, policies, treatments, vendors, and audit evidence.
            Stored records are shown as-is; missing evidence is unknown, never a pass.
          </p>
        </div>
        <div className="flex flex-wrap items-end gap-2">
          <div>
            <label htmlFor="grc-scope" className="mb-1 block text-xs font-medium text-[#9AA3B2]">Scope</label>
            <select id="grc-scope" className={inputCls} value={projectId} onChange={(e) => setProjectId(e.target.value)}>
              <option value="">Organization-wide (all stored records)</option>
              {projects.map((p) => (
                <option key={p.id} value={p.id}>{p.name} ({p.target})</option>
              ))}
            </select>
          </div>
          <Btn variant="secondary" onClick={() => reload()}>
            <Icon name="refresh" className="h-4 w-4" />
            Refresh
          </Btn>
        </div>
      </div>

      <div className="flex flex-wrap items-start gap-2 rounded-xl border border-[#F59E0B]/40 bg-[#F59E0B]/10 px-4 py-3 text-xs leading-relaxed text-[#FCD34D]">
        <Icon name="alert" className="mt-0.5 h-4 w-4 shrink-0" />
        <span>
          <strong>Read this first:</strong> automated checks, stored evidence, and AI suggestions never establish certification or legal compliance.
          Risk acceptance, policy publication, exceptions, and vendor onboarding require authorized human approval. Missing or expired evidence is reported as unknown.
        </span>
      </div>

      {!canWrite && (
        <div className="rounded-xl border border-[#262D3D] bg-[#141821] px-4 py-2.5 text-xs text-[#9AA3B2]">
          You are signed in with read-only access. Forms and approval controls are hidden; stored GRC records and reports remain available.
        </div>
      )}

      <div role="tablist" aria-label="Security and Compliance sections" className="flex flex-wrap gap-1.5 border-b border-[#262D3D] pb-2">
        {TABS.map((t) => (
          <button
            key={t.id}
            type="button"
            role="tab"
            aria-selected={tab === t.id}
            onClick={() => setTab(t.id)}
            className={`inline-flex min-h-[36px] items-center gap-2 rounded-lg border px-3 py-1.5 text-xs font-medium transition ${
              tab === t.id
                ? "border-[#3B82F6]/60 bg-[#3B82F6]/15 text-[#F2F4F8]"
                : "border-transparent text-[#9AA3B2] hover:bg-[#1B212E] hover:text-[#F2F4F8]"
            }`}
          >
            <Icon name={t.icon} className="h-4 w-4" />
            {t.label}
            {t.id === "evidence" && pendingApprovals.length > 0 && (
              <span className="rounded-full bg-[#F59E0B]/20 px-1.5 text-[10px] font-semibold text-[#FCD34D]">{pendingApprovals.length}</span>
            )}
          </button>
        ))}
      </div>

      {err && <ErrorState message={err} onRetry={() => load(true)} />}
      {loading && !data.overview ? (
        <LoadingState label="Loading Security & Compliance records…" />
      ) : (
        <div role="tabpanel" aria-label={TABS.find((t) => t.id === tab)?.label} className="space-y-5">
          {tab === "overview" && (
            <div className="space-y-5">
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4 xl:grid-cols-6">
                <StatCard label="Controls assessed" value={`${summary.controls_assessed || 0} / ${summary.controls_total || 0}`} hint="Stored assessments against the framework library" />
                <StatCard label="Effective" value={summary.effective || 0} tone="emerald" hint="Human-assessed with current evidence" />
                <StatCard label="Partially effective" value={summary.partially_effective || 0} tone="amber" />
                <StatCard label="Ineffective" value={summary.ineffective || 0} tone={summary.ineffective ? "red" : "neutral"} />
                <StatCard label="Unknown / not assessed" value={summary.unknown || 0} hint="Missing data is never counted as passing" />
                <StatCard label="Expired evidence" value={summary.evidence_expired || 0} tone={summary.evidence_expired ? "red" : "neutral"} />
                <StatCard label="Open risks" value={summary.open_risks || 0} hint={`${summary.high_risks || 0} high · ${summary.overdue_risks || 0} overdue review`} tone={summary.high_risks ? "red" : "neutral"} />
                <StatCard label="Open treatments" value={summary.open_treatments || 0} hint={`${summary.overdue_treatments || 0} overdue`} tone={summary.overdue_treatments ? "red" : "neutral"} />
                <StatCard label="Published policies" value={summary.published_policies || 0} hint={`${summary.overdue_policies || 0} overdue review`} tone={summary.overdue_policies ? "amber" : "neutral"} />
                <StatCard label="Vendors overdue review" value={summary.overdue_vendors || 0} tone={summary.overdue_vendors ? "red" : "neutral"} />
                <StatCard label="Pending approvals" value={summary.pending_approvals || pendingApprovals.length || 0} tone={(summary.pending_approvals || pendingApprovals.length) ? "amber" : "neutral"} />
                <StatCard label="Deterministic gaps" value={summary.gap_count || (data.overview?.gaps || []).length || 0} hint="Computed from stored records" />
              </div>

              <div className="grid gap-4 xl:grid-cols-2">
                <Card title="Inherent risk heatmap" subtitle="Stored risks scored on likelihood × business impact (1–25). Cell values are counts of stored risks.">
                  <Heatmap cells={data.overview?.heatmap_inherent || []} title="Inherent risk" caption={project ? `Project ${project.name} (${project.target})` : "Organization-wide stored risks"} />
                </Card>
                <Card title="Residual risk heatmap" subtitle="Residual scores after existing controls or treatments. Missing or unknown data stays uncoloured in tables; no scores are invented.">
                  <Heatmap cells={data.overview?.heatmap_residual || []} title="Residual risk" caption={project ? `Project ${project.name} (${project.target})` : "Organization-wide stored risks"} />
                </Card>
              </div>

              <div className="grid gap-4 xl:grid-cols-2">
                <Card title="Deterministic gaps" subtitle="Computed from stored records and scheduler evaluations. These are prompts for human review, not compliance verdicts.">
                  {(data.overview?.gaps || []).length === 0 ? (
                    <EmptyState icon="check" title="No deterministic gaps detected" description="No deterministic gaps were detected in the stored records for this scope. Missing assessments are still reported as unknown in the compliance view." />
                  ) : (
                    <div className="max-h-[320px] overflow-auto">
                      <table className="w-full text-left text-xs">
                        <caption className="sr-only">Deterministic GRC gaps</caption>
                        <thead className="sticky top-0 bg-[#141821] text-[#9AA3B2]">
                          <tr>
                            <th scope="col" className="px-2 py-2">Severity</th>
                            <th scope="col" className="px-2 py-2">Gap</th>
                            <th scope="col" className="px-2 py-2">Record</th>
                            <th scope="col" className="px-2 py-2">Message</th>
                          </tr>
                        </thead>
                        <tbody>
                          {(data.overview?.gaps || []).map((g: any, i: number) => (
                            <tr key={`${g.kind}-${g.resource_id}-${i}`} className="border-t border-[#262D3D] align-top">
                              <td className="px-2 py-2"><Badge tone={grcTone(g.severity)}>{g.severity}</Badge></td>
                              <td className="px-2 py-2 font-mono text-[11px] text-[#CBD2DF]">{g.kind}</td>
                              <td className="px-2 py-2 text-[#9AA3B2]">{label(g.resource_type)} · <span title={g.resource_id}>{shortId(g.resource_id)}</span></td>
                              <td className="px-2 py-2 text-[#F2F4F8]">{g.message}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </Card>

                <div className="space-y-4">
                  <Card title="Pending human approvals" subtitle="Only an administrator can approve or reject these organizational decisions.">
                    {pendingApprovals.length === 0 ? (
                      <EmptyState icon="shield" title="No approvals waiting" description="Risk acceptance, policy publication, exceptions, and vendor onboarding approval requests will appear here." />
                    ) : (
                      <div className="overflow-x-auto">
                        <table className="w-full min-w-[560px] text-left text-xs">
                          <caption className="sr-only">Pending GRC approvals</caption>
                          <thead className="text-[#9AA3B2]">
                            <tr>
                              <th scope="col" className="px-2 py-2">ID</th>
                              <th scope="col" className="px-2 py-2">Action / record</th>
                              <th scope="col" className="px-2 py-2">Status</th>
                              <th scope="col" className="px-2 py-2">Requested by</th>
                              <th scope="col" className="px-2 py-2">Rationale</th>
                              <th scope="col" className="px-2 py-2">Decision</th>
                            </tr>
                          </thead>
                          <tbody>
                            {pendingApprovals.map((a) => <ApprovalRow key={a.id} a={a} isAdmin={isAdmin} onDecide={decideApproval} />)}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </Card>
                  <Card title="Continuous assessment history" subtitle="Scheduled or manual deterministic evaluation runs.">
                    {data.runs.length === 0 ? (
                      <EmptyState icon="schedule" title="No evaluation runs yet" description="Run continuous evaluation from Audit & Evidence to store a timestamped assessment run and gap snapshot." />
                    ) : (
                      <ul className="space-y-2 text-xs">
                        {data.runs.slice(0, 6).map((r) => (
                          <li key={r.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#262D3D] bg-[#0B0D12] px-3 py-2">
                            <span><Badge tone={r.trigger === "scheduled" ? "blue" : "neutral"}>{label(r.trigger)}</Badge> <span className="ml-2 text-[#9AA3B2]">{fmtDate(r.started_at)}</span></span>
                            <span className="text-[#CBD2DF]">{r.summary?.gap_count ?? (r.gaps || []).length} gap(s) · {r.summary?.unknown ?? 0} unknown</span>
                          </li>
                        ))}
                      </ul>
                    )}
                  </Card>
                </div>
              </div>
            </div>
          )}

          {tab === "risks" && (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="text-base font-semibold text-[#F2F4F8]">Enterprise Risk Register</h2>
                  <p className="text-xs text-[#9AA3B2]">Business risks with deterministic scoring (default likelihood × business impact, 1–25), ownership, appetite, tolerance, review deadlines, and history.</p>
                </div>
                {canWrite && (
                  <Btn variant="primary" onClick={() => setShowRiskCreate((v) => !v)}>
                    <Icon name={showRiskCreate ? "x" : "plus"} className="h-4 w-4" />
                    {showRiskCreate ? "Hide form" : "Register risk"}
                  </Btn>
                )}
              </div>
              {showRiskCreate && canWrite && (
                <Card title="Register a new risk" subtitle="Default scoring is likelihood × business impact. CVSS severity is never substituted for business impact.">
                  <RiskForm projectId={projectId} submitLabel="Add risk to register" notify={notify} onSaved={reload} onCancel={() => setShowRiskCreate(false)} />
                </Card>
              )}

              <Card
                title="Stored risks"
                subtitle={`${filteredRisks.length} of ${data.risks.length} stored risk(s) in the current scope`}
                action={
                  <div className="flex flex-wrap gap-2">
                    <input aria-label="Search risks" className={`${inputCls} min-w-[180px]`} placeholder="Search risks…" value={riskQuery} onChange={(e) => setRiskQuery(e.target.value)} />
                    <select aria-label="Filter by residual risk band" className={inputCls} value={riskBand} onChange={(e) => setRiskBand(e.target.value)}>
                      <option value="">All risk bands</option>
                      <option value="low">Low</option>
                      <option value="medium">Medium</option>
                      <option value="high">High</option>
                      <option value="critical">Critical</option>
                    </select>
                  </div>
                }
              >
                {data.risks.length === 0 ? (
                  <EmptyState icon="findings" title="No risks stored in this scope" description="Register a business risk to track inherent and residual scores, ownership, treatment, and review deadlines. Nothing is fabricated when the register is empty." />
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full min-w-[980px] text-left text-xs">
                      <caption className="sr-only">Enterprise risk register</caption>
                      <thead className="text-[#9AA3B2]">
                        <tr>
                          <th scope="col" className="px-2 py-2">Risk</th>
                          <th scope="col" className="px-2 py-2">Owner</th>
                          <th scope="col" className="px-2 py-2">Likelihood × impact</th>
                          <th scope="col" className="px-2 py-2">Inherent</th>
                          <th scope="col" className="px-2 py-2">Residual</th>
                          <th scope="col" className="px-2 py-2">Band</th>
                          <th scope="col" className="px-2 py-2">Status</th>
                          <th scope="col" className="px-2 py-2">Review due</th>
                          <th scope="col" className="px-2 py-2">Acceptance</th>
                          <th scope="col" className="px-2 py-2">Details</th>
                        </tr>
                      </thead>
                      <tbody>
                        {filteredRisks.map((r) => (
                          <tr key={r.id} className="border-t border-[#262D3D] align-top hover:bg-[#1B212E]/40">
                            <td className="px-2 py-2">
                              <div className="font-medium text-[#F2F4F8]">{r.title}</div>
                              <div className="text-[#9AA3B2]"><span title={r.id}>{shortId(r.id)}</span>{r.category ? ` · ${r.category}` : ""}</div>
                            </td>
                            <td className="px-2 py-2 text-[#CBD2DF]">{r.owner}</td>
                            <td className="px-2 py-2 text-[#CBD2DF]">{r.likelihood} × {r.business_impact} <span className="block text-[#9AA3B2]">residual {r.residual_likelihood} × {r.residual_impact}</span></td>
                            <td className="px-2 py-2 tabular-nums text-[#F2F4F8]">{r.inherent_score}</td>
                            <td className="px-2 py-2 tabular-nums text-[#F2F4F8]">{r.residual_score}<span className="block text-[#9AA3B2]">appetite {r.appetite_threshold}/{r.tolerance_threshold}</span></td>
                            <td className="px-2 py-2"><Badge tone={grcTone(grcBand(r.residual_score))}>{grcBand(r.residual_score)}</Badge></td>
                            <td className="px-2 py-2"><Badge tone={grcTone(r.status)}>{label(r.status)}</Badge></td>
                            <td className={`px-2 py-2 ${isOverdue(r.review_deadline) && r.status !== "closed" && r.status !== "accepted" ? "text-[#FCA5A5]" : "text-[#CBD2DF]"}`}>{fmtDate(r.review_deadline)}</td>
                            <td className="px-2 py-2"><Badge tone={grcTone(r.acceptance_status)}>{label(r.acceptance_status)}</Badge></td>
                            <td className="px-2 py-2">
                              <Btn size="sm" variant="secondary" onClick={() => { setSelectedRiskId(selectedRiskId === r.id ? "" : r.id); setEditingRisk(false); setConfirmDeleteRisk(false); setAcceptJustification(""); }}>
                                {selectedRiskId === r.id ? "Hide" : "Open"}
                              </Btn>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </Card>

              {selectedRisk && (
                <Card title={`Risk detail: ${selectedRisk.title}`} subtitle={`ID ${selectedRisk.id} · created by ${selectedRisk.created_by || "—"} · last updated ${fmtDate(selectedRisk.updated_at)}`}>
                  <div className="space-y-4">
                    <div className="grid gap-3 md:grid-cols-3">
                      <div className="rounded-lg border border-[#262D3D] bg-[#0B0D12] p-3 text-xs">
                        <div className="text-[#9AA3B2]">Description</div>
                        <p className="mt-1 whitespace-pre-wrap text-[#F2F4F8]">{selectedRisk.description}</p>
                        <div className="mt-3 text-[#9AA3B2]">Existing controls</div>
                        <p className="mt-1 whitespace-pre-wrap text-[#CBD2DF]">{selectedRisk.existing_controls || "None recorded"}</p>
                      </div>
                      <div className="rounded-lg border border-[#262D3D] bg-[#0B0D12] p-3 text-xs">
                        <div className="text-[#9AA3B2]">Scoring and treatment</div>
                        <div className="mt-1 text-[#F2F4F8]">Method: {selectedRisk.scoring_method}</div>
                        <div className="text-[#F2F4F8]">Inherent {selectedRisk.inherent_score} → Residual {selectedRisk.residual_score}</div>
                        <div className="text-[#F2F4F8]">Appetite {selectedRisk.appetite_threshold} · Tolerance {selectedRisk.tolerance_threshold}</div>
                        <div className="mt-2 text-[#9AA3B2]">Treatment plan</div>
                        <p className="mt-1 whitespace-pre-wrap text-[#CBD2DF]">{selectedRisk.treatment_plan || "Not recorded"}</p>
                        <div className="mt-2 text-[#9AA3B2]">Strategy: {selectedRisk.treatment_strategy || "—"}</div>
                      </div>
                      <div className="rounded-lg border border-[#262D3D] bg-[#0B0D12] p-3 text-xs">
                        <div className="text-[#9AA3B2]">Linked records</div>
                        <div className="mt-1 text-[#F2F4F8]">Assets: {selectedRisk.asset_ids?.length ? selectedRisk.asset_ids.join(", ") : "none"}</div>
                        <div className="text-[#F2F4F8]">Findings: {selectedRisk.finding_ids?.length ? selectedRisk.finding_ids.join(", ") : "none"}</div>
                        <div className="mt-2 text-[#9AA3B2]">Acceptance</div>
                        <div className="mt-1"><Badge tone={grcTone(selectedRisk.acceptance_status)}>{label(selectedRisk.acceptance_status)}</Badge></div>
                        {selectedRisk.acceptance_approved_by && <div className="mt-1 text-[#CBD2DF]">Decided by {selectedRisk.acceptance_approved_by} on {fmtDate(selectedRisk.acceptance_approved_at)}</div>}
                        {selectedRisk.acceptance_justification && <p className="mt-1 text-[#CBD2DF]">{selectedRisk.acceptance_justification}</p>}
                      </div>
                    </div>

                    <div>
                      <h3 className="mb-2 text-sm font-semibold text-[#F2F4F8]">Risk history</h3>
                      <div className="max-h-[220px] overflow-auto rounded-lg border border-[#262D3D]">
                        <table className="w-full text-left text-xs">
                          <caption className="sr-only">Risk history entries</caption>
                          <thead className="sticky top-0 bg-[#141821] text-[#9AA3B2]">
                            <tr>
                              <th scope="col" className="px-2 py-2">When</th>
                              <th scope="col" className="px-2 py-2">Actor</th>
                              <th scope="col" className="px-2 py-2">Action</th>
                              <th scope="col" className="px-2 py-2">Detail</th>
                              <th scope="col" className="px-2 py-2">Scores</th>
                            </tr>
                          </thead>
                          <tbody>
                            {[...(selectedRisk.history || [])].reverse().map((h: any, i: number) => (
                              <tr key={i} className="border-t border-[#262D3D] align-top">
                                <td className="px-2 py-2 text-[#9AA3B2]">{fmtDate(h.at)}</td>
                                <td className="px-2 py-2 text-[#CBD2DF]">{h.actor}</td>
                                <td className="px-2 py-2 text-[#F2F4F8]">{label(h.action)}</td>
                                <td className="px-2 py-2 text-[#CBD2DF]">{h.detail || "—"}</td>
                                <td className="px-2 py-2 text-[#9AA3B2]">{h.inherent_score ? `${h.inherent_score}/${h.residual_score}` : "—"}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>

                    {canWrite && (
                      <div className="flex flex-wrap gap-2">
                        <Btn variant="secondary" onClick={() => setEditingRisk((v) => !v)}>
                          <Icon name="settings" className="h-4 w-4" />
                          {editingRisk ? "Hide editing" : "Edit risk with human review"}
                        </Btn>
                        {selectedRisk.acceptance_status !== "approved" && selectedRisk.acceptance_status !== "pending" && (
                          <Btn variant="danger" onClick={() => setConfirmDeleteRisk((v) => !v)}>Delete risk</Btn>
                        )}
                      </div>
                    )}
                    {confirmDeleteRisk && canWrite && (
                      <div className="rounded-lg border border-[#EF4444]/45 bg-[#EF4444]/10 p-3 text-xs text-[#FCA5A5]">
                        <p>Deleting a risk is permanent and may remove linked treatment context from the active register. Confirm only if this record was created in error.</p>
                        <div className="mt-2 flex gap-2">
                          <Btn size="sm" variant="dangerSolid" onClick={deleteRisk}>Confirm delete</Btn>
                          <Btn size="sm" variant="ghost" onClick={() => setConfirmDeleteRisk(false)}>Cancel</Btn>
                        </div>
                      </div>
                    )}
                    {editingRisk && canWrite && (
                      <div className="rounded-xl border border-[#374157] bg-[#0B0D12] p-4">
                        <h3 className="mb-3 text-sm font-semibold text-[#F2F4F8]">Edit risk (authorized human review)</h3>
                        <RiskForm key={selectedRisk.id} initial={selectedRisk} projectId={projectId} submitLabel="Save human-reviewed risk" notify={notify} onSaved={async () => { await reload(); setEditingRisk(false); }} onCancel={() => setEditingRisk(false)} />
                      </div>
                    )}

                    {canWrite && (
                      <div className="grid gap-4 lg:grid-cols-2">
                        <div className="rounded-lg border border-[#262D3D] bg-[#0B0D12] p-3">
                          <h3 className="text-sm font-semibold text-[#F2F4F8]">AI score recommendation (proposal only)</h3>
                          <p className="mt-1 text-xs text-[#9AA3B2]">The recommendation is recorded in history and never applied automatically. An authorized human must edit and save the risk.</p>
                          <form onSubmit={submitRecommendation} className="mt-3 space-y-2">
                            <div className="grid grid-cols-2 gap-2">
                              <div>
                                <label htmlFor={`rec-l-${selectedRisk.id}`} className="mb-1 block text-xs text-[#9AA3B2]">Likelihood</label>
                                <select id={`rec-l-${selectedRisk.id}`} className={inputCls} value={riskRecommend.likelihood} onChange={(e) => setRiskRecommend({ ...riskRecommend, likelihood: e.target.value })}>
                                  {[1, 2, 3, 4, 5].map((n) => <option key={n} value={n}>{n}</option>)}
                                </select>
                              </div>
                              <div>
                                <label htmlFor={`rec-i-${selectedRisk.id}`} className="mb-1 block text-xs text-[#9AA3B2]">Business impact</label>
                                <select id={`rec-i-${selectedRisk.id}`} className={inputCls} value={riskRecommend.business_impact} onChange={(e) => setRiskRecommend({ ...riskRecommend, business_impact: e.target.value })}>
                                  {[1, 2, 3, 4, 5].map((n) => <option key={n} value={n}>{n}</option>)}
                                </select>
                              </div>
                            </div>
                            <div>
                              <label htmlFor={`rec-r-${selectedRisk.id}`} className="mb-1 block text-xs text-[#9AA3B2]">Rationale (required)</label>
                              <textarea id={`rec-r-${selectedRisk.id}`} className={`${inputCls} min-h-[56px]`} required value={riskRecommend.rationale} onChange={(e) => setRiskRecommend({ ...riskRecommend, rationale: e.target.value })} placeholder="Why this business rating may fit; human decides" />
                            </div>
                            <Btn type="submit" size="sm" variant="secondary">Record recommendation</Btn>
                          </form>
                          {riskRecommendations[selectedRisk.id] && (
                            <div className="mt-3 rounded-lg border border-[#3B82F6]/40 bg-[#3B82F6]/10 p-2.5 text-xs text-[#93C5FD]">
                              Proposed score {riskRecommendations[selectedRisk.id].recommended_score} ({riskRecommendations[selectedRisk.id].band}) — applied: {String(riskRecommendations[selectedRisk.id].applied)}. Human review required.
                            </div>
                          )}
                        </div>

                        <div className="rounded-lg border border-[#262D3D] bg-[#0B0D12] p-3">
                          <h3 className="text-sm font-semibold text-[#F2F4F8]">Risk acceptance approval</h3>
                          <p className="mt-1 text-xs text-[#9AA3B2]">Accepting a risk above appetite or tolerance requires explicit administrator approval. The justification is stored with the approval record.</p>
                          {selectedRisk.acceptance_status === "pending" ? (
                            <p className="mt-3 rounded-lg border border-[#F59E0B]/40 bg-[#F59E0B]/10 p-2.5 text-xs text-[#FCD34D]">Acceptance is pending authorized human approval. See Pending approvals or Audit &amp; Evidence.</p>
                          ) : selectedRisk.acceptance_status === "approved" ? (
                            <p className="mt-3 rounded-lg border border-[#10B981]/40 bg-[#10B981]/10 p-2.5 text-xs text-[#6EE7B7]">Accepted by {selectedRisk.acceptance_approved_by} on {fmtDate(selectedRisk.acceptance_approved_at)}.</p>
                          ) : (
                            <form onSubmit={requestAcceptance} className="mt-3 space-y-2">
                              <label htmlFor={`acc-${selectedRisk.id}`} className="block text-xs text-[#9AA3B2]">Justification</label>
                              <textarea id={`acc-${selectedRisk.id}`} className={`${inputCls} min-h-[64px]`} required value={acceptJustification} onChange={(e) => setAcceptJustification(e.target.value)} placeholder="Business reason, compensating controls, and acceptance period" />
                              <Btn type="submit" size="sm" variant="danger">Request acceptance approval</Btn>
                            </form>
                          )}
                        </div>
                      </div>
                    )}
                  </div>
                </Card>
              )}
            </div>
          )}

          {tab === "compliance" && <ComplianceTab data={data} projectId={projectId} canWrite={canWrite} isAdmin={isAdmin} notify={notify} reload={reload} detailTick={detailTick} />}
          {tab === "policies" && <PoliciesTab data={data} projectId={projectId} canWrite={canWrite} isAdmin={isAdmin} notify={notify} reload={reload} detailTick={detailTick} decideApproval={decideApproval} />}
          {tab === "treatments" && <TreatmentsTab data={data} projectId={projectId} canWrite={canWrite} notify={notify} reload={reload} />}
          {tab === "vendors" && <VendorsTab data={data} projectId={projectId} canWrite={canWrite} isAdmin={isAdmin} notify={notify} reload={reload} detailTick={detailTick} decideApproval={decideApproval} />}
          {tab === "evidence" && <EvidenceTab data={data} projectId={projectId} canWrite={canWrite} isAdmin={isAdmin} grcAudit={grcAudit} reports={data.reports} downloadReport={downloadReport} notify={notify} reload={reload} decideApproval={decideApproval} />}
        </div>
      )}
    </div>
  );
}

function grcBand(score?: number): string {
  const s = Number(score) || 0;
  if (s >= 17) return "critical";
  if (s >= 10) return "high";
  if (s >= 5) return "medium";
  return "low";
}

async function runAction(
  notify: (m: string, e?: boolean) => void,
  reload: () => Promise<void>,
  label: string,
  path: string,
  method: string,
  body?: any
): Promise<any | null> {
  try {
    const res = await api(path, { method, body: body === undefined ? undefined : JSON.stringify(body) });
    notify(label);
    await reload();
    return res;
  } catch (e: any) {
    notify(e?.message || "Request failed.", true);
    return null;
  }
}

function EvidencePicker({
  evidence,
  selected,
  onChange,
  labelText = "Stored evidence",
}: {
  evidence: any[];
  selected: string[];
  onChange: (ids: string[]) => void;
  labelText?: string;
}) {
  if (!evidence.length) {
    return <p className="rounded-lg border border-dashed border-[#374157] bg-[#0B0D12] px-3 py-2 text-xs text-[#9AA3B2]">No stored evidence records are available. Add evidence in Reports &amp; Evidence or the related task before linking it; missing evidence remains unknown.</p>;
  }
  return (
    <fieldset>
      <legend className="mb-1 text-xs font-medium text-[#F2F4F8]">{labelText}</legend>
      <div className="max-h-[150px] space-y-1 overflow-auto rounded-lg border border-[#374157] bg-[#0B0D12] p-2">
        {evidence.map((ev) => {
          const checked = selected.includes(ev.id);
          return (
            <label key={ev.id} className="flex cursor-pointer items-start gap-2 rounded px-1.5 py-1 text-xs hover:bg-[#1B212E]">
              <input
                type="checkbox"
                className="mt-0.5"
                checked={checked}
                onChange={(e) => onChange(e.target.checked ? [...selected, ev.id] : selected.filter((id) => id !== ev.id))}
              />
              <span className="min-w-0">
                <span className="block truncate text-[#F2F4F8]">{ev.title || ev.id}</span>
                <span className="block text-[#9AA3B2]">{label(ev.kind)} · {ev.source || "stored"} · <span title={ev.id}>{shortId(ev.id)}</span></span>
              </span>
            </label>
          );
        })}
      </div>
    </fieldset>
  );
}

function ComplianceTab({
  data,
  projectId,
  canWrite,
  isAdmin,
  notify,
  reload,
  detailTick,
}: {
  data: GRCData;
  projectId: string;
  canWrite: boolean;
  isAdmin: boolean;
  notify: (m: string, e?: boolean) => void;
  reload: () => Promise<void>;
  detailTick: number;
}) {
  const [frameworkFilter, setFrameworkFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [selectedControlId, setSelectedControlId] = useState("");
  const [controlDetail, setControlDetail] = useState<any | null>(null);
  const [showAssessment, setShowAssessment] = useState(false);
  const [showEvidenceLink, setShowEvidenceLink] = useState(false);
  const [showImport, setShowImport] = useState(false);
  const [busy, setBusy] = useState(false);
  const [assessmentForm, setAssessmentForm] = useState({
    control_id: "",
    status: "not_assessed",
    owner: "",
    method: "",
    notes: "",
    proposed_by: "human",
    proposal_rationale: "",
    review_deadline: "",
    finding_ids: "",
    evidence_ids: [] as string[],
  });
  const [evidenceForm, setEvidenceForm] = useState({ control_id: "", evidence_id: "", expires_at: "", notes: "" });
  const [importForm, setImportForm] = useState({
    name: "", version: "", publisher: "", license: "", source_url: "", license_url: "", description: "",
    controls: '[{"control_id":"C-1","title":"Example control","requirement":"Describe the control requirement in your own words","category":"governance"}]',
    license_acknowledged: false,
  });

  useEffect(() => {
    if (!selectedControlId) {
      setControlDetail(null);
      return;
    }
    let alive = true;
    const suffix = projectId ? `?project_id=${encodeURIComponent(projectId)}` : "";
    api(`/api/grc/controls/${selectedControlId}${suffix}`)
      .then((res) => { if (alive) setControlDetail(res); })
      .catch(() => { if (alive) setControlDetail(null); });
    return () => { alive = false; };
  }, [selectedControlId, projectId, detailTick]);

  const controlById = useMemo(() => {
    const m = new Map<string, any>();
    for (const c of data.controls) m.set(c.id, c);
    return m;
  }, [data.controls]);

  const visibleControls = useMemo(() => {
    return data.controls.filter((c) => !frameworkFilter || c.framework_id === frameworkFilter);
  }, [data.controls, frameworkFilter]);

  const visibleAssessments = data.assessments.filter((a) => {
    if (statusFilter && a.status !== statusFilter) return false;
    if (frameworkFilter) {
      const c = controlById.get(a.control_id);
      if (!c || c.framework_id !== frameworkFilter) return false;
    }
    return true;
  });

  async function createAssessment(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const body: any = {
        project_id: projectId,
        control_id: assessmentForm.control_id,
        status: assessmentForm.status,
        owner: assessmentForm.owner,
        method: assessmentForm.method,
        notes: assessmentForm.notes,
        evidence_ids: assessmentForm.evidence_ids,
        finding_ids: splitList(assessmentForm.finding_ids),
      };
      if (assessmentForm.review_deadline) body.review_deadline = isoDate(assessmentForm.review_deadline);
      if (assessmentForm.proposed_by === "ai") {
        body.proposed_by = "ai";
        body.proposed_status = assessmentForm.status;
        body.proposal_rationale = assessmentForm.proposal_rationale;
      }
      await api("/api/grc/assessments", { method: "POST", body: JSON.stringify(body) });
      notify(assessmentForm.proposed_by === "ai" ? "AI assessment proposal stored as pending human validation; it does not count as assessed." : "Control assessment recorded from human review.");
      setAssessmentForm({ ...assessmentForm, notes: "", proposal_rationale: "", evidence_ids: [] });
      setShowAssessment(false);
      await reload();
    } catch (err: any) {
      notify(err?.message || "Could not save assessment.", true);
    } finally {
      setBusy(false);
    }
  }

  async function createEvidenceLink(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    const body: any = {
      project_id: projectId,
      control_id: evidenceForm.control_id,
      evidence_id: evidenceForm.evidence_id,
      notes: evidenceForm.notes,
    };
    if (evidenceForm.expires_at) body.expires_at = isoDate(evidenceForm.expires_at);
    const res = await runAction(notify, reload, "Evidence mapped to control with stored digest and source.", "/api/grc/evidence", "POST", body);
    if (res) {
      setEvidenceForm({ control_id: evidenceForm.control_id, evidence_id: "", expires_at: "", notes: "" });
      setShowEvidenceLink(false);
    }
    setBusy(false);
  }

  async function importFramework(e: React.FormEvent) {
    e.preventDefault();
    let controls: any[] = [];
    try {
      controls = JSON.parse(importForm.controls);
      if (!Array.isArray(controls)) throw new Error("Controls must be a JSON array.");
    } catch (err: any) {
      notify(`Controls JSON is invalid: ${err?.message || "parse error"}`, true);
      return;
    }
    setBusy(true);
    const body = {
      license_acknowledged: importForm.license_acknowledged,
      framework: {
        name: importForm.name,
        version: importForm.version,
        publisher: importForm.publisher,
        license: importForm.license,
        source_url: importForm.source_url,
        license_url: importForm.license_url,
        description: importForm.description,
      },
      controls,
    };
    const res = await runAction(notify, reload, "Framework imported with license acknowledgement. Use only content you are lawfully permitted to use.", "/api/grc/frameworks/import", "POST", body);
    if (res) setShowImport(false);
    setBusy(false);
  }

  async function reviewProposal(id: string, decision: "validate" | "reject", proposedStatus?: string) {
    const body: any = { decision, notes: decision === "validate" ? "Human reviewer validated proposal after inspecting evidence." : "Human reviewer rejected proposal." };
    if (decision === "validate") {
      if (!proposedStatus) {
        notify("This proposal has no proposed status; choose an assessment manually instead.", true);
        return;
      }
      body.status = proposedStatus;
    }
    await runAction(notify, reload, decision === "validate" ? "Proposal validated by human reviewer." : "Proposal rejected; control remains not assessed.", `/api/grc/assessments/${id}/validate`, "POST", body);
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h2 className="text-base font-semibold text-[#F2F4F8]">Compliance Frameworks &amp; Control Assessments</h2>
          <p className="text-xs text-[#9AA3B2]">
            Versioned framework metadata and controls. States distinguish human assessment, evidence expiry, and unknown/missing data. AI mappings remain proposals until human validation.
          </p>
        </div>
        {canWrite && (
          <div className="flex flex-wrap gap-2">
            <Btn variant="secondary" onClick={() => setShowEvidenceLink((v) => !v)}>
              <Icon name="plus" className="h-4 w-4" /> Link evidence
            </Btn>
            <Btn variant="primary" onClick={() => setShowAssessment((v) => !v)}>
              <Icon name={showAssessment ? "x" : "plus"} className="h-4 w-4" /> {showAssessment ? "Hide form" : "Assess control"}
            </Btn>
          </div>
        )}
      </div>

      <div className="rounded-xl border border-[#3B82F6]/40 bg-[#3B82F6]/10 px-4 py-3 text-xs text-[#93C5FD]">
        Missing evidence or assessment is <strong>unknown</strong>, never an automatic pass. No automated check or AI proposal can establish certification or legal compliance; a qualified human must review the scope and evidence.
      </div>

      {showAssessment && canWrite && (
        <Card title="Record a control assessment" subtitle="Effective or partially effective states require linked stored evidence. Choose AI proposal to submit a mapping for human validation instead.">
          <form onSubmit={createAssessment} className="space-y-3">
            <div className="grid gap-3 md:grid-cols-2">
              <div>
                <label htmlFor="asm-control" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Control</label>
                <select id="asm-control" className={inputCls} required value={assessmentForm.control_id} onChange={(e) => setAssessmentForm({ ...assessmentForm, control_id: e.target.value })}>
                  <option value="">Select a stored control…</option>
                  {data.controls.map((c) => (
                    <option key={c.id} value={c.id}>{c.control_id} · {c.title} ({c.framework_name} {c.framework_version})</option>
                  ))}
                </select>
              </div>
              <div>
                <label htmlFor="asm-status" className="mb-1 block text-xs font-medium text-[#F2F4F8]">{assessmentForm.proposed_by === "ai" ? "Proposed status (proposal only)" : "Assessment status"}</label>
                <select id="asm-status" className={inputCls} value={assessmentForm.status} onChange={(e) => setAssessmentForm({ ...assessmentForm, status: e.target.value })}>
                  {CONTROL_STATUSES.map((s) => <option key={s} value={s}>{label(s)}</option>)}
                </select>
              </div>
              <div>
                <label htmlFor="asm-owner" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Control owner</label>
                <input id="asm-owner" className={inputCls} value={assessmentForm.owner} onChange={(e) => setAssessmentForm({ ...assessmentForm, owner: e.target.value })} placeholder="Accountable owner" />
              </div>
              <div>
                <label htmlFor="asm-method" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Assessment method</label>
                <input id="asm-method" className={inputCls} value={assessmentForm.method} onChange={(e) => setAssessmentForm({ ...assessmentForm, method: e.target.value })} placeholder="e.g. document review, technical verification, interview" />
              </div>
              <div>
                <label htmlFor="asm-source" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Assessor type</label>
                <select id="asm-source" className={inputCls} value={assessmentForm.proposed_by} onChange={(e) => setAssessmentForm({ ...assessmentForm, proposed_by: e.target.value })}>
                  <option value="human">Human assessment (authorized reviewer)</option>
                  <option value="ai">AI proposal (requires human validation)</option>
                </select>
              </div>
              <div>
                <label htmlFor="asm-review" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Review deadline</label>
                <input id="asm-review" type="datetime-local" className={inputCls} value={assessmentForm.review_deadline} onChange={(e) => setAssessmentForm({ ...assessmentForm, review_deadline: e.target.value })} />
              </div>
            </div>
            {assessmentForm.proposed_by === "ai" && (
              <div>
                <label htmlFor="asm-rat" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Proposal rationale (required)</label>
                <textarea id="asm-rat" className={`${inputCls} min-h-[60px]`} required value={assessmentForm.proposal_rationale} onChange={(e) => setAssessmentForm({ ...assessmentForm, proposal_rationale: e.target.value })} placeholder="Why the AI suggests this mapping; human must validate against evidence" />
              </div>
            )}
            <div className="grid gap-3 md:grid-cols-2">
              <div>
                <label htmlFor="asm-notes" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Notes</label>
                <textarea id="asm-notes" className={`${inputCls} min-h-[60px]`} value={assessmentForm.notes} onChange={(e) => setAssessmentForm({ ...assessmentForm, notes: e.target.value })} />
              </div>
              <div>
                <label htmlFor="asm-findings" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Linked finding IDs</label>
                <input id="asm-findings" className={inputCls} value={assessmentForm.finding_ids} onChange={(e) => setAssessmentForm({ ...assessmentForm, finding_ids: e.target.value })} placeholder="Comma-separated stored finding IDs" />
                <p className="mt-1 text-[11px] text-[#9AA3B2]">Linked verified high/critical findings deterministically downgrade an effective control to partially effective during evaluation.</p>
              </div>
            </div>
            <EvidencePicker evidence={data.rawEvidence} selected={assessmentForm.evidence_ids} onChange={(ids) => setAssessmentForm({ ...assessmentForm, evidence_ids: ids })} />
            <Btn type="submit" variant="primary" disabled={busy}>{busy ? "Saving…" : assessmentForm.proposed_by === "ai" ? "Submit AI proposal for validation" : "Save assessment"}</Btn>
          </form>
        </Card>
      )}

      {showEvidenceLink && canWrite && (
        <Card title="Link stored evidence to a control" subtitle="Evidence must already be stored in ARES. The link records the digest, kind, and source from the stored evidence.">
          <form onSubmit={createEvidenceLink} className="space-y-3">
            <div className="grid gap-3 md:grid-cols-2">
              <div>
                <label htmlFor="ev-control" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Control</label>
                <select id="ev-control" className={inputCls} required value={evidenceForm.control_id} onChange={(e) => setEvidenceForm({ ...evidenceForm, control_id: e.target.value })}>
                  <option value="">Select a stored control…</option>
                  {data.controls.map((c) => <option key={c.id} value={c.id}>{c.control_id} · {c.title}</option>)}
                </select>
              </div>
              <div>
                <label htmlFor="ev-id" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Stored evidence</label>
                <select id="ev-id" className={inputCls} required value={evidenceForm.evidence_id} onChange={(e) => setEvidenceForm({ ...evidenceForm, evidence_id: e.target.value })}>
                  <option value="">Select stored evidence…</option>
                  {data.rawEvidence.map((ev) => <option key={ev.id} value={ev.id}>{ev.title || ev.id} ({ev.kind})</option>)}
                </select>
              </div>
              <div>
                <label htmlFor="ev-exp" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Expires at (optional, must be future)</label>
                <input id="ev-exp" type="datetime-local" className={inputCls} value={evidenceForm.expires_at} onChange={(e) => setEvidenceForm({ ...evidenceForm, expires_at: e.target.value })} />
              </div>
              <div>
                <label htmlFor="ev-notes" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Notes</label>
                <input id="ev-notes" className={inputCls} value={evidenceForm.notes} onChange={(e) => setEvidenceForm({ ...evidenceForm, notes: e.target.value })} />
              </div>
            </div>
            <Btn type="submit" variant="primary" disabled={busy}>{busy ? "Saving…" : "Link evidence"}</Btn>
          </form>
        </Card>
      )}

      <div className="grid gap-4 xl:grid-cols-[minmax(0,1.1fr)_minmax(0,0.9fr)]">
        <Card
          title="Framework library"
          subtitle={`${data.frameworks.length} stored framework(s). Starter metadata is provided for reference only; consult publishers for authoritative copyrighted requirements.`}
          action={isAdmin ? (
            <Btn size="sm" variant="secondary" onClick={() => setShowImport((v) => !v)}>
              <Icon name={showImport ? "x" : "upload"} className="h-4 w-4" /> {showImport ? "Hide import" : "Import licensed framework"}
            </Btn>
          ) : undefined}
        >
          {showImport && isAdmin && (
            <form onSubmit={importFramework} className="mb-4 space-y-3 rounded-lg border border-[#374157] bg-[#0B0D12] p-3">
              <p className="text-xs text-[#9AA3B2]">Only import framework content you are lawfully permitted to use. Do not paste copyrighted standard text without permission; keep concise summaries or licensed references.</p>
              <div className="grid gap-2 sm:grid-cols-2">
                <div><label htmlFor="imp-name" className="mb-1 block text-xs text-[#F2F4F8]">Framework name</label><input id="imp-name" className={inputCls} required value={importForm.name} onChange={(e) => setImportForm({ ...importForm, name: e.target.value })} /></div>
                <div><label htmlFor="imp-ver" className="mb-1 block text-xs text-[#F2F4F8]">Version</label><input id="imp-ver" className={inputCls} required value={importForm.version} onChange={(e) => setImportForm({ ...importForm, version: e.target.value })} /></div>
                <div><label htmlFor="imp-pub" className="mb-1 block text-xs text-[#F2F4F8]">Publisher</label><input id="imp-pub" className={inputCls} required value={importForm.publisher} onChange={(e) => setImportForm({ ...importForm, publisher: e.target.value })} /></div>
                <div><label htmlFor="imp-lic" className="mb-1 block text-xs text-[#F2F4F8]">License</label><input id="imp-lic" className={inputCls} required value={importForm.license} onChange={(e) => setImportForm({ ...importForm, license: e.target.value })} /></div>
                <div><label htmlFor="imp-src" className="mb-1 block text-xs text-[#F2F4F8]">Source URL</label><input id="imp-src" className={inputCls} required value={importForm.source_url} onChange={(e) => setImportForm({ ...importForm, source_url: e.target.value })} /></div>
                <div><label htmlFor="imp-lurl" className="mb-1 block text-xs text-[#F2F4F8]">License URL</label><input id="imp-lurl" className={inputCls} value={importForm.license_url} onChange={(e) => setImportForm({ ...importForm, license_url: e.target.value })} /></div>
              </div>
              <div><label htmlFor="imp-desc" className="mb-1 block text-xs text-[#F2F4F8]">Description</label><input id="imp-desc" className={inputCls} value={importForm.description} onChange={(e) => setImportForm({ ...importForm, description: e.target.value })} /></div>
              <div>
                <label htmlFor="imp-controls" className="mb-1 block text-xs text-[#F2F4F8]">Controls JSON array (max 2000; control_id, title, requirement required)</label>
                <textarea id="imp-controls" className={`${inputCls} min-h-[96px] font-mono text-xs`} required value={importForm.controls} onChange={(e) => setImportForm({ ...importForm, controls: e.target.value })} />
              </div>
              <label className="flex items-start gap-2 text-xs text-[#F2F4F8]">
                <input type="checkbox" className="mt-0.5" checked={importForm.license_acknowledged} onChange={(e) => setImportForm({ ...importForm, license_acknowledged: e.target.checked })} />
                <span>I confirm the organization has the lawful right to store and use this framework's control text under the stated license.</span>
              </label>
              <Btn type="submit" variant="primary" size="sm" disabled={busy || !importForm.license_acknowledged}>Import framework</Btn>
            </form>
          )}
          {data.frameworks.length === 0 ? (
            <EmptyState icon="shield" title="No frameworks stored" description="The framework library is empty. Starter frameworks are seeded on server startup; an administrator may also import a licensed framework." />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[640px] text-left text-xs">
                <caption className="sr-only">Stored compliance frameworks</caption>
                <thead className="text-[#9AA3B2]">
                  <tr>
                    <th scope="col" className="px-2 py-2">Framework</th>
                    <th scope="col" className="px-2 py-2">Publisher / license</th>
                    <th scope="col" className="px-2 py-2">Source</th>
                    <th scope="col" className="px-2 py-2">Controls</th>
                    <th scope="col" className="px-2 py-2">Filter</th>
                  </tr>
                </thead>
                <tbody>
                  {data.frameworks.map((f) => (
                    <tr key={f.id} className="border-t border-[#262D3D] align-top">
                      <td className="px-2 py-2">
                        <div className="font-medium text-[#F2F4F8]">{f.name} <span className="text-[#9AA3B2]">{f.version}</span></div>
                        <div className="mt-0.5 flex flex-wrap gap-1">
                          {f.builtin ? <Badge tone="blue">starter summary</Badge> : <Badge tone="neutral">imported</Badge>}
                          {f.imported_by && <span className="text-[#9AA3B2]">by {f.imported_by}</span>}
                        </div>
                      </td>
                      <td className="px-2 py-2 text-[#CBD2DF]">{f.publisher}<div className="text-[#9AA3B2]">{f.license}</div></td>
                      <td className="px-2 py-2 text-[#9AA3B2]">
                        {f.source_url ? <a className="text-[#93C5FD] underline hover:text-[#F2F4F8]" href={f.source_url} target="_blank" rel="noreferrer">Publisher source</a> : "—"}
                        {f.license_url && <div><a className="text-[#93C5FD] underline hover:text-[#F2F4F8]" href={f.license_url} target="_blank" rel="noreferrer">License terms</a></div>}
                      </td>
                      <td className="px-2 py-2 tabular-nums text-[#CBD2DF]">{data.controls.filter((c) => c.framework_id === f.id).length}</td>
                      <td className="px-2 py-2">
                        <Btn size="sm" variant={frameworkFilter === f.id ? "primary" : "secondary"} onClick={() => setFrameworkFilter(frameworkFilter === f.id ? "" : f.id)}>
                          {frameworkFilter === f.id ? "Showing" : "Filter"}
                        </Btn>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>

        <Card title="Control library" subtitle={frameworkFilter ? "Filtered to the selected framework." : `${visibleControls.length} stored control(s). Select a control to inspect stored assessments and evidence.`}>
          <div className="max-h-[430px] overflow-auto">
            <table className="w-full text-left text-xs">
              <caption className="sr-only">Compliance controls</caption>
              <thead className="sticky top-0 bg-[#141821] text-[#9AA3B2]">
                <tr>
                  <th scope="col" className="px-2 py-2">Control</th>
                  <th scope="col" className="px-2 py-2">Framework</th>
                  <th scope="col" className="px-2 py-2">Inspect</th>
                </tr>
              </thead>
              <tbody>
                {visibleControls.map((c) => (
                  <tr key={c.id} className="border-t border-[#262D3D] align-top">
                    <td className="px-2 py-2">
                      <div className="font-medium text-[#F2F4F8]">{c.control_id} · {c.title}</div>
                      <div className="mt-0.5 line-clamp-2 text-[#9AA3B2]">{c.requirement}</div>
                    </td>
                    <td className="px-2 py-2 text-[#9AA3B2]">{c.framework_name} {c.framework_version}</td>
                    <td className="px-2 py-2">
                      <Btn size="sm" variant="secondary" onClick={() => setSelectedControlId(selectedControlId === c.id ? "" : c.id)}>{selectedControlId === c.id ? "Hide" : "Open"}</Btn>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {selectedControlId && controlDetail?.control && (
            <div className="mt-3 rounded-lg border border-[#374157] bg-[#0B0D12] p-3 text-xs">
              <div className="font-semibold text-[#F2F4F8]">{controlDetail.control.control_id} · {controlDetail.control.title}</div>
              <p className="mt-1 text-[#CBD2DF]">{controlDetail.control.requirement}</p>
              <div className="mt-2 text-[#9AA3B2]">Framework: {controlDetail.control.framework_name} {controlDetail.control.framework_version} · Category: {controlDetail.control.category || "—"} · Method: {controlDetail.control.method || "—"}</div>
              <div className="mt-2 text-[#9AA3B2]">Stored assessments in scope: {(controlDetail.assessments || []).length} · evidence mappings: {(controlDetail.evidence || []).length}</div>
              {(controlDetail.evidence || []).length > 0 && (
                <ul className="mt-2 list-disc space-y-1 pl-4 text-[#CBD2DF]">
                  {controlDetail.evidence.map((e: any) => (
                    <li key={e.id}>Mapping {shortId(e.id)}: {label(e.status)} · kind {e.evidence_kind || "—"} · source {e.evidence_source || "—"} · digest <span title={e.evidence_digest}>{shortId(e.evidence_digest)}</span> · expires {fmtDate(e.expires_at)}</li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </Card>
      </div>

      <Card
        title="Control assessments"
        subtitle="Human assessments and AI proposals for the current scope. Pending AI proposals are not treated as assessed until validated."
        action={
          <select aria-label="Filter assessments by status" className={inputCls} value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
            <option value="">All statuses</option>
            {CONTROL_STATUSES.map((s) => <option key={s} value={s}>{label(s)}</option>)}
          </select>
        }
      >
        {visibleAssessments.length === 0 ? (
          <EmptyState icon="shield" title="No control assessments in this scope" description="Assess a control with evidence backed by stored records, or submit an AI mapping as a proposal for human validation. Unassessed controls remain unknown." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[900px] text-left text-xs">
              <caption className="sr-only">Control assessment records</caption>
              <thead className="text-[#9AA3B2]">
                <tr>
                  <th scope="col" className="px-2 py-2">Control</th>
                  <th scope="col" className="px-2 py-2">Status</th>
                  <th scope="col" className="px-2 py-2">Validation</th>
                  <th scope="col" className="px-2 py-2">Owner / assessor</th>
                  <th scope="col" className="px-2 py-2">Evidence / findings</th>
                  <th scope="col" className="px-2 py-2">Review</th>
                  <th scope="col" className="px-2 py-2">Notes</th>
                  <th scope="col" className="px-2 py-2">Actions</th>
                </tr>
              </thead>
              <tbody>
                {visibleAssessments.map((a) => {
                  const c = controlById.get(a.control_id);
                  return (
                    <tr key={a.id} className="border-t border-[#262D3D] align-top">
                      <td className="px-2 py-2">
                        <div className="font-medium text-[#F2F4F8]">{c ? `${c.control_id} · ${c.title}` : shortId(a.control_id)}</div>
                        <div className="text-[#9AA3B2]">{c ? `${c.framework_name} ${c.framework_version}` : "control not in current library"}</div>
                      </td>
                      <td className="px-2 py-2"><Badge tone={grcTone(a.status)}>{label(a.status)}</Badge></td>
                      <td className="px-2 py-2">
                        <Badge tone={grcTone(a.validation_status)}>{label(a.validation_status)}</Badge>
                        {a.proposed_by && <div className="mt-1 text-[#9AA3B2]">proposed by {a.proposed_by}{a.proposed_status ? `: ${label(a.proposed_status)}` : ""}</div>}
                        {a.reviewed_by && <div className="text-[#9AA3B2]">reviewed by {a.reviewed_by}</div>}
                      </td>
                      <td className="px-2 py-2 text-[#CBD2DF]">{a.owner || "—"}<div className="text-[#9AA3B2]">by {a.assessed_by || "—"}</div></td>
                      <td className="px-2 py-2 text-[#9AA3B2]">
                        <div>Evidence: {(a.evidence_ids || []).length ? (a.evidence_ids || []).map((id: string) => <span key={id} title={id} className="mr-1 font-mono">{shortId(id)}</span>) : "none"}</div>
                        <div>Findings: {(a.finding_ids || []).length ? (a.finding_ids || []).map((id: string) => <span key={id} title={id} className="mr-1 font-mono">{shortId(id)}</span>) : "none"}</div>
                      </td>
                      <td className="px-2 py-2 text-[#CBD2DF]">{fmtDate(a.next_review_at || a.review_deadline)}</td>
                      <td className="max-w-[260px] px-2 py-2 text-[#CBD2DF]">{a.notes || "—"}{a.proposal_rationale && <div className="mt-1 text-[#9AA3B2]">Proposal: {a.proposal_rationale}</div>}</td>
                      <td className="px-2 py-2">
                        {a.validation_status === "pending" && canWrite ? (
                          <div className="flex flex-wrap gap-1.5">
                            <Btn size="sm" variant="primary" onClick={() => reviewProposal(a.id, "validate", a.proposed_status)}>Validate</Btn>
                            <Btn size="sm" variant="danger" onClick={() => reviewProposal(a.id, "reject", a.proposed_status)}>Reject</Btn>
                          </div>
                        ) : (
                          <span className="text-[#9AA3B2]">ID <span title={a.id}>{shortId(a.id)}</span></span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <Card title="Evidence mappings" subtitle="Stored evidence links with expiry. Expired or missing evidence never passes; expired links downgrade affected control assessments during evaluation.">
        {data.evidenceMappings.length === 0 ? (
          <EmptyState icon="reports" title="No evidence mappings in this scope" description="Link stored evidence to a control so assessments can reference verifiable proof. Without evidence, affected controls remain unknown." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[900px] text-left text-xs">
              <caption className="sr-only">Evidence mappings for controls</caption>
              <thead className="text-[#9AA3B2]">
                <tr>
                  <th scope="col" className="px-2 py-2">Control</th>
                  <th scope="col" className="px-2 py-2">Evidence</th>
                  <th scope="col" className="px-2 py-2">Digest / source</th>
                  <th scope="col" className="px-2 py-2">Status</th>
                  <th scope="col" className="px-2 py-2">Expires</th>
                  <th scope="col" className="px-2 py-2">Linked by</th>
                  <th scope="col" className="px-2 py-2">Notes</th>
                </tr>
              </thead>
              <tbody>
                {data.evidenceMappings.map((e) => {
                  const c = controlById.get(e.control_id);
                  const expired = e.status === "expired" || (e.expires_at && new Date(e.expires_at).getTime() <= Date.now());
                  return (
                    <tr key={e.id} className="border-t border-[#262D3D] align-top">
                      <td className="px-2 py-2 text-[#F2F4F8]">{c ? `${c.control_id} · ${c.title}` : shortId(e.control_id)}</td>
                      <td className="px-2 py-2 text-[#CBD2DF]"><span title={e.evidence_id}>{shortId(e.evidence_id) || "—"}</span><div className="text-[#9AA3B2]">{label(e.evidence_kind)}</div></td>
                      <td className="px-2 py-2 text-[#9AA3B2]"><span title={e.evidence_digest}>{shortId(e.evidence_digest)}</span><div>{e.evidence_source || "—"}</div></td>
                      <td className="px-2 py-2"><Badge tone={grcTone(expired ? "expired" : e.status)}>{label(expired ? "expired" : e.status)}</Badge></td>
                      <td className={`px-2 py-2 ${expired ? "text-[#FCA5A5]" : "text-[#CBD2DF]"}`}>{fmtDate(e.expires_at)}</td>
                      <td className="px-2 py-2 text-[#9AA3B2]">{e.linked_by || "—"}</td>
                      <td className="px-2 py-2 text-[#9AA3B2]">{e.notes || "—"}</td>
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

const POLICY_CATEGORIES = [
  "information_security", "access_control", "data_protection", "incident_response",
  "vulnerability_management", "ai_governance", "business_continuity", "vendor_security", "acceptable_use", "other",
];

function PoliciesTab({
  data,
  projectId,
  canWrite,
  isAdmin,
  notify,
  reload,
  detailTick,
  decideApproval,
}: {
  data: GRCData;
  projectId: string;
  canWrite: boolean;
  isAdmin: boolean;
  notify: (m: string, e?: boolean) => void;
  reload: () => Promise<void>;
  detailTick: number;
  decideApproval: (id: string, decision: string) => Promise<void>;
}) {
  const [showCreate, setShowCreate] = useState(false);
  const [selectedPolicyId, setSelectedPolicyId] = useState("");
  const [policyDetail, setPolicyDetail] = useState<any | null>(null);
  const [busy, setBusy] = useState(false);
  const [createForm, setCreateForm] = useState({ title: "", category: "information_security", owner: "", description: "", content: "", change_summary: "" });
  const [versionForm, setVersionForm] = useState({ title: "", content: "", change_summary: "" });
  const [exceptionForm, setExceptionForm] = useState({ reason: "", scope: "", compensating_controls: "", expires_at: "" });
  const [approvalRationale, setApprovalRationale] = useState("");

  useEffect(() => {
    if (!selectedPolicyId) {
      setPolicyDetail(null);
      return;
    }
    let alive = true;
    api(`/api/grc/policies/${selectedPolicyId}`)
      .then((res) => {
        if (!alive) return;
        setPolicyDetail(res);
        setVersionForm({ title: res.policy?.title || "", content: "", change_summary: "" });
      })
      .catch(() => { if (alive) setPolicyDetail(null); });
    return () => { alive = false; };
  }, [selectedPolicyId, detailTick]);

  async function createPolicy(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const res = await api("/api/grc/policies", {
        method: "POST",
        body: JSON.stringify({
          project_id: projectId,
          title: createForm.title,
          category: createForm.category,
          owner: createForm.owner,
          description: createForm.description,
          content: createForm.content,
          change_summary: createForm.change_summary,
        }),
      });
      notify("Policy created in Draft state. Publication requires review and authorized approval.");
      setCreateForm({ title: "", category: "information_security", owner: "", description: "", content: "", change_summary: "" });
      setShowCreate(false);
      await reload();
      if (res?.id) setSelectedPolicyId(res.id);
    } catch (err: any) {
      notify(err?.message || "Could not create policy.", true);
    } finally {
      setBusy(false);
    }
  }

  async function transition(to: string) {
    if (!selectedPolicyId) return;
    const p = policyDetail?.policy;
    if (to === "published") {
      const approved = data.approvals.find((a) => a.resource_id === selectedPolicyId && a.action === "policy_publication" && a.status === "approved");
      if (!approved) {
        notify("Publication blocked: request policy publication approval and have an administrator approve it first.", true);
        return;
      }
    }
    await runAction(notify, reload, `Policy moved to ${label(to)}.`, `/api/grc/policies/${selectedPolicyId}/transition`, "POST", { to, note: "Lifecycle transition recorded in Security & Compliance workspace" });
    void p;
  }

  async function newVersion(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedPolicyId) return;
    setBusy(true);
    const res = await runAction(notify, reload, "New draft policy version recorded in version history.", `/api/grc/policies/${selectedPolicyId}/versions`, "POST", versionForm);
    if (res) setVersionForm({ ...versionForm, content: "", change_summary: "" });
    setBusy(false);
  }

  async function requestPublicationApproval(e: React.FormEvent) {
    e.preventDefault();
    const p = policyDetail?.policy;
    if (!p) return;
    setBusy(true);
    const res = await runAction(notify, reload, "Policy publication approval requested; awaiting administrator decision.", "/api/grc/approvals", "POST", {
      project_id: p.project_id || "",
      resource_type: "policy",
      resource_id: p.id,
      action: "policy_publication",
      rationale: approvalRationale || "Request authorization to publish approved policy version",
    });
    if (res) setApprovalRationale("");
    setBusy(false);
  }

  async function createException(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedPolicyId) return;
    setBusy(true);
    const body: any = { ...exceptionForm, expires_at: isoDate(exceptionForm.expires_at) };
    const res = await runAction(notify, reload, "Policy exception requested; pending authorized approval.", `/api/grc/policies/${selectedPolicyId}/exceptions`, "POST", body);
    if (res) setExceptionForm({ reason: "", scope: "", compensating_controls: "", expires_at: "" });
    setBusy(false);
  }

  const p = policyDetail?.policy;
  const relatedApprovals = selectedPolicyId ? data.approvals.filter((a) => a.resource_id === selectedPolicyId) : [];
  const approvedPub = relatedApprovals.find((a) => a.action === "policy_publication" && a.status === "approved");

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h2 className="text-base font-semibold text-[#F2F4F8]">Organizational Policy Lifecycle</h2>
          <p className="text-xs text-[#9AA3B2]">
            Versioned policies progress Draft → Review → Approval → Published → Periodic Review → Archived. Publication requires an approved publication approval; exceptions require justification, compensating controls, expiry, and approval.
          </p>
        </div>
        {canWrite && (
          <Btn variant="primary" onClick={() => setShowCreate((v) => !v)}>
            <Icon name={showCreate ? "x" : "plus"} className="h-4 w-4" /> {showCreate ? "Hide form" : "Create policy"}
          </Btn>
        )}
      </div>

      {showCreate && canWrite && (
        <Card title="Create a policy" subtitle="Creates version 1 in Draft state. The initial content is stored as a draft version; nothing is published automatically.">
          <form onSubmit={createPolicy} className="space-y-3">
            <div className="grid gap-3 md:grid-cols-2">
              <div>
                <label htmlFor="pol-title" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Policy title</label>
                <input id="pol-title" className={inputCls} required value={createForm.title} onChange={(e) => setCreateForm({ ...createForm, title: e.target.value })} placeholder="Access Control Policy" />
              </div>
              <div>
                <label htmlFor="pol-cat" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Policy category</label>
                <select id="pol-cat" className={inputCls} value={createForm.category} onChange={(e) => setCreateForm({ ...createForm, category: e.target.value })}>
                  {POLICY_CATEGORIES.map((c) => <option key={c} value={c}>{label(c)}</option>)}
                </select>
              </div>
              <div>
                <label htmlFor="pol-owner" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Policy owner</label>
                <input id="pol-owner" className={inputCls} required value={createForm.owner} onChange={(e) => setCreateForm({ ...createForm, owner: e.target.value })} placeholder="Accountable executive or role" />
              </div>
              <div>
                <label htmlFor="pol-sum" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Change summary</label>
                <input id="pol-sum" className={inputCls} value={createForm.change_summary} onChange={(e) => setCreateForm({ ...createForm, change_summary: e.target.value })} placeholder="Initial draft" />
              </div>
            </div>
            <div>
              <label htmlFor="pol-desc" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Description / purpose</label>
              <input id="pol-desc" className={inputCls} value={createForm.description} onChange={(e) => setCreateForm({ ...createForm, description: e.target.value })} placeholder="What this policy requires and who it applies to" />
            </div>
            <div>
              <label htmlFor="pol-content" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Draft content</label>
              <textarea id="pol-content" className={`${inputCls} min-h-[120px]`} value={createForm.content} onChange={(e) => setCreateForm({ ...createForm, content: e.target.value })} placeholder="Policy requirements, scope, responsibilities, and review cycle" />
            </div>
            <Btn type="submit" variant="primary" disabled={busy}>{busy ? "Saving…" : "Create draft policy"}</Btn>
          </form>
        </Card>
      )}

      <Card title="Stored policies" subtitle={`${data.policies.length} policy record(s) in scope. Select a policy to inspect versions, lifecycle transitions, approvals, and exceptions.`}>
        {data.policies.length === 0 ? (
          <EmptyState icon="reports" title="No policies stored in this scope" description="Create a policy to begin the Draft → Review → Approval → Published lifecycle. No policy is assumed to exist when the list is empty." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[900px] text-left text-xs">
              <caption className="sr-only">Organizational policies</caption>
              <thead className="text-[#9AA3B2]">
                <tr>
                  <th scope="col" className="px-2 py-2">Policy</th>
                  <th scope="col" className="px-2 py-2">Category</th>
                  <th scope="col" className="px-2 py-2">Owner</th>
                  <th scope="col" className="px-2 py-2">State</th>
                  <th scope="col" className="px-2 py-2">Version</th>
                  <th scope="col" className="px-2 py-2">Approved by</th>
                  <th scope="col" className="px-2 py-2">Next review</th>
                  <th scope="col" className="px-2 py-2">Details</th>
                </tr>
              </thead>
              <tbody>
                {data.policies.map((pol) => (
                  <tr key={pol.id} className="border-t border-[#262D3D] align-top">
                    <td className="px-2 py-2"><div className="font-medium text-[#F2F4F8]">{pol.title}</div><div className="text-[#9AA3B2]">{shortId(pol.id)}</div></td>
                    <td className="px-2 py-2 text-[#CBD2DF]">{label(pol.category)}</td>
                    <td className="px-2 py-2 text-[#CBD2DF]">{pol.owner}</td>
                    <td className="px-2 py-2"><Badge tone={grcTone(pol.lifecycle_state)}>{label(pol.lifecycle_state)}</Badge></td>
                    <td className="px-2 py-2 tabular-nums text-[#F2F4F8]">v{pol.current_version}</td>
                    <td className="px-2 py-2 text-[#CBD2DF]">{pol.approved_by || "—"}</td>
                    <td className={`px-2 py-2 ${isOverdue(pol.next_review_at || pol.review_deadline) && pol.lifecycle_state === "published" ? "text-[#FCA5A5]" : "text-[#CBD2DF]"}`}>{fmtDate(pol.next_review_at || pol.review_deadline)}</td>
                    <td className="px-2 py-2">
                      <Btn size="sm" variant="secondary" onClick={() => setSelectedPolicyId(selectedPolicyId === pol.id ? "" : pol.id)}>{selectedPolicyId === pol.id ? "Hide" : "Open"}</Btn>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      {selectedPolicyId && p && (
        <Card title={`Policy detail: ${p.title}`} subtitle={`ID ${p.id} · current version v${p.current_version} · effective ${fmtDate(p.effective_at)} · created by ${p.created_by || "—"}`}>
          <div className="space-y-4">
            <div className="grid gap-3 md:grid-cols-3">
              <div className="rounded-lg border border-[#262D3D] bg-[#0B0D12] p-3 text-xs">
                <div className="text-[#9AA3B2]">Lifecycle state</div>
                <div className="mt-1"><Badge tone={grcTone(p.lifecycle_state)}>{label(p.lifecycle_state)}</Badge></div>
                <div className="mt-2 text-[#CBD2DF]">Owner: {p.owner}</div>
                <div className="text-[#CBD2DF]">Category: {label(p.category)}</div>
                <div className="text-[#CBD2DF]">Approved by: {p.approved_by || "not approved"}</div>
                <div className="text-[#CBD2DF]">Published: {fmtDate(p.published_at)}</div>
                <div className="text-[#CBD2DF]">Next review: {fmtDate(p.next_review_at || p.review_deadline)}</div>
              </div>
              <div className="rounded-lg border border-[#262D3D] bg-[#0B0D12] p-3 text-xs md:col-span-2">
                <div className="text-[#9AA3B2]">Description</div>
                <p className="mt-1 whitespace-pre-wrap text-[#F2F4F8]">{p.description || "No description recorded."}</p>
                {p.lifecycle_state === "approval" && !approvedPub && (
                  <form onSubmit={requestPublicationApproval} className="mt-3 flex flex-wrap items-end gap-2">
                    <div className="min-w-[220px] flex-1">
                      <label htmlFor="pol-pub-rat" className="mb-1 block text-xs text-[#9AA3B2]">Publication approval rationale</label>
                      <input id="pol-pub-rat" className={inputCls} value={approvalRationale} onChange={(e) => setApprovalRationale(e.target.value)} placeholder="Why this policy is ready for publication" />
                    </div>
                    <Btn type="submit" size="sm" variant="primary" disabled={busy}>Request publication approval</Btn>
                  </form>
                )}
                {approvedPub && <p className="mt-2 text-[#6EE7B7]">Publication approved by {approvedPub.decided_by} on {fmtDate(approvedPub.decided_at)}.</p>}
              </div>
            </div>

            {canWrite && (
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-xs text-[#9AA3B2]">Lifecycle actions:</span>
                {(POLICY_NEXT[p.lifecycle_state] || []).map((to) => (
                  <Btn
                    key={to}
                    size="sm"
                    variant={to === "archived" ? "danger" : "secondary"}
                    disabled={to === "published" && !approvedPub}
                    title={to === "published" && !approvedPub ? "Requires an approved policy_publication approval from an administrator" : undefined}
                    onClick={() => transition(to)}
                  >
                    Move to {label(to)}
                  </Btn>
                ))}
                {(POLICY_NEXT[p.lifecycle_state] || []).length === 0 && <span className="text-xs text-[#9AA3B2]">Archived policies are terminal.</span>}
              </div>
            )}

            {relatedApprovals.length > 0 && (
              <div className="overflow-x-auto">
                <h3 className="mb-2 text-sm font-semibold text-[#F2F4F8]">Policy approvals</h3>
                <table className="w-full min-w-[640px] text-left text-xs">
                  <caption className="sr-only">Approvals related to this policy</caption>
                  <thead className="text-[#9AA3B2]">
                    <tr>
                      <th scope="col" className="px-2 py-2">ID</th>
                      <th scope="col" className="px-2 py-2">Action / record</th>
                      <th scope="col" className="px-2 py-2">Status</th>
                      <th scope="col" className="px-2 py-2">Requested by</th>
                      <th scope="col" className="px-2 py-2">Rationale</th>
                      <th scope="col" className="px-2 py-2">Decision</th>
                    </tr>
                  </thead>
                  <tbody>
                    {relatedApprovals.map((a) => <ApprovalRow key={a.id} a={a} isAdmin={isAdmin} onDecide={decideApproval} />)}
                  </tbody>
                </table>
              </div>
            )}

            <div className="grid gap-4 xl:grid-cols-2">
              <div className="space-y-3">
                <h3 className="text-sm font-semibold text-[#F2F4F8]">Version history</h3>
                {(policyDetail?.versions || []).length === 0 ? (
                  <p className="text-xs text-[#9AA3B2]">No policy versions stored.</p>
                ) : (
                  <div className="max-h-[250px] overflow-auto rounded-lg border border-[#262D3D]">
                    <table className="w-full text-left text-xs">
                      <caption className="sr-only">Policy version history</caption>
                      <thead className="sticky top-0 bg-[#141821] text-[#9AA3B2]">
                        <tr>
                          <th scope="col" className="px-2 py-2">Version</th>
                          <th scope="col" className="px-2 py-2">Title</th>
                          <th scope="col" className="px-2 py-2">Status</th>
                          <th scope="col" className="px-2 py-2">Created by</th>
                          <th scope="col" className="px-2 py-2">Approved by</th>
                          <th scope="col" className="px-2 py-2">Content / summary</th>
                        </tr>
                      </thead>
                      <tbody>
                        {[...(policyDetail.versions || [])].reverse().map((v: any) => (
                          <tr key={v.id} className="border-t border-[#262D3D] align-top">
                            <td className="px-2 py-2 tabular-nums text-[#F2F4F8]">v{v.version}</td>
                            <td className="px-2 py-2 text-[#F2F4F8]">{v.title}</td>
                            <td className="px-2 py-2"><Badge tone={grcTone(v.status)}>{label(v.status)}</Badge></td>
                            <td className="px-2 py-2 text-[#9AA3B2]">{v.created_by || "—"}</td>
                            <td className="px-2 py-2 text-[#9AA3B2]">{v.approved_by || "—"} {v.approved_at ? `· ${fmtDate(v.approved_at)}` : ""}</td>
                            <td className="max-w-[260px] px-2 py-2 text-[#CBD2DF]"><div className="whitespace-pre-wrap">{v.content}</div>{v.change_summary && <div className="mt-1 text-[#9AA3B2]">{v.change_summary}</div>}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
                {canWrite && p.lifecycle_state !== "archived" && (
                  <form onSubmit={newVersion} className="space-y-2 rounded-lg border border-[#262D3D] bg-[#0B0D12] p-3">
                    <h4 className="text-xs font-semibold text-[#F2F4F8]">Create new draft version</h4>
                    <div>
                      <label htmlFor="pol-v-title" className="mb-1 block text-xs text-[#9AA3B2]">Title</label>
                      <input id="pol-v-title" className={inputCls} required value={versionForm.title} onChange={(e) => setVersionForm({ ...versionForm, title: e.target.value })} />
                    </div>
                    <div>
                      <label htmlFor="pol-v-content" className="mb-1 block text-xs text-[#9AA3B2]">Content</label>
                      <textarea id="pol-v-content" className={`${inputCls} min-h-[72px]`} required value={versionForm.content} onChange={(e) => setVersionForm({ ...versionForm, content: e.target.value })} />
                    </div>
                    <div>
                      <label htmlFor="pol-v-sum" className="mb-1 block text-xs text-[#9AA3B2]">Change summary</label>
                      <input id="pol-v-sum" className={inputCls} value={versionForm.change_summary} onChange={(e) => setVersionForm({ ...versionForm, change_summary: e.target.value })} />
                    </div>
                    <Btn type="submit" size="sm" variant="secondary" disabled={busy}>Add draft version</Btn>
                  </form>
                )}
              </div>

              <div className="space-y-3">
                <h3 className="text-sm font-semibold text-[#F2F4F8]">Exceptions</h3>
                {(policyDetail?.exceptions || []).length === 0 ? (
                  <p className="text-xs text-[#9AA3B2]">No exceptions recorded for this policy. Exceptions are not assumed.</p>
                ) : (
                  <div className="overflow-x-auto rounded-lg border border-[#262D3D]">
                    <table className="w-full min-w-[520px] text-left text-xs">
                      <caption className="sr-only">Policy exceptions</caption>
                      <thead className="bg-[#141821] text-[#9AA3B2]">
                        <tr>
                          <th scope="col" className="px-2 py-2">Status</th>
                          <th scope="col" className="px-2 py-2">Reason / scope</th>
                          <th scope="col" className="px-2 py-2">Compensating controls</th>
                          <th scope="col" className="px-2 py-2">Expires</th>
                          <th scope="col" className="px-2 py-2">Decision</th>
                        </tr>
                      </thead>
                      <tbody>
                        {(policyDetail.exceptions || []).map((ex: any) => {
                          const status = ex.status === "approved" && isOverdue(ex.expires_at) ? "expired" : ex.status;
                          return (
                            <tr key={ex.id} className="border-t border-[#262D3D] align-top">
                              <td className="px-2 py-2"><Badge tone={grcTone(status)}>{label(status)}</Badge></td>
                              <td className="px-2 py-2 text-[#F2F4F8]">{ex.reason}<div className="text-[#9AA3B2]">{ex.scope}</div></td>
                              <td className="px-2 py-2 text-[#CBD2DF]">{ex.compensating_controls}</td>
                              <td className={`px-2 py-2 ${isOverdue(ex.expires_at) ? "text-[#FCA5A5]" : "text-[#CBD2DF]"}`}>{fmtDate(ex.expires_at)}</td>
                              <td className="px-2 py-2 text-[#9AA3B2]">{ex.decided_by || "pending"}{ex.decision_note ? ` · ${ex.decision_note}` : ""}</td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
                {canWrite && (
                  <form onSubmit={createException} className="space-y-2 rounded-lg border border-[#262D3D] bg-[#0B0D12] p-3">
                    <h4 className="text-xs font-semibold text-[#F2F4F8]">Request a policy exception</h4>
                    <p className="text-[11px] text-[#9AA3B2]">Requires justification, limited scope, compensating controls, a future expiry, and explicit administrator approval.</p>
                    <div className="grid gap-2 sm:grid-cols-2">
                      <div>
                        <label htmlFor="pol-ex-reason" className="mb-1 block text-xs text-[#9AA3B2]">Reason</label>
                        <input id="pol-ex-reason" className={inputCls} required value={exceptionForm.reason} onChange={(e) => setExceptionForm({ ...exceptionForm, reason: e.target.value })} />
                      </div>
                      <div>
                        <label htmlFor="pol-ex-scope" className="mb-1 block text-xs text-[#9AA3B2]">Scope / affected systems</label>
                        <input id="pol-ex-scope" className={inputCls} required value={exceptionForm.scope} onChange={(e) => setExceptionForm({ ...exceptionForm, scope: e.target.value })} />
                      </div>
                      <div>
                        <label htmlFor="pol-ex-comp" className="mb-1 block text-xs text-[#9AA3B2]">Compensating controls</label>
                        <input id="pol-ex-comp" className={inputCls} required value={exceptionForm.compensating_controls} onChange={(e) => setExceptionForm({ ...exceptionForm, compensating_controls: e.target.value })} />
                      </div>
                      <div>
                        <label htmlFor="pol-ex-exp" className="mb-1 block text-xs text-[#9AA3B2]">Expires at (future)</label>
                        <input id="pol-ex-exp" type="datetime-local" className={inputCls} required value={exceptionForm.expires_at} onChange={(e) => setExceptionForm({ ...exceptionForm, expires_at: e.target.value })} />
                      </div>
                    </div>
                    <Btn type="submit" size="sm" variant="secondary" disabled={busy}>Request exception approval</Btn>
                  </form>
                )}
              </div>
            </div>
          </div>
        </Card>
      )}

      <Card title="All policy exceptions in scope" subtitle="Approved exceptions past their expiry are reported as expired and appear as deterministic gaps in continuous evaluation.">
        {data.exceptions.length === 0 ? (
          <p className="text-xs text-[#9AA3B2]">No policy exceptions stored in this scope.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[760px] text-left text-xs">
              <caption className="sr-only">All policy exceptions</caption>
              <thead className="text-[#9AA3B2]">
                <tr>
                  <th scope="col" className="px-2 py-2">Policy</th>
                  <th scope="col" className="px-2 py-2">Status</th>
                  <th scope="col" className="px-2 py-2">Reason / scope</th>
                  <th scope="col" className="px-2 py-2">Compensating controls</th>
                  <th scope="col" className="px-2 py-2">Expires</th>
                  <th scope="col" className="px-2 py-2">Decided by</th>
                </tr>
              </thead>
              <tbody>
                {data.exceptions.map((ex) => {
                  const pol = data.policies.find((x) => x.id === ex.policy_id);
                  const status = ex.status === "approved" && isOverdue(ex.expires_at) ? "expired" : ex.status;
                  return (
                    <tr key={ex.id} className="border-t border-[#262D3D] align-top">
                      <td className="px-2 py-2 text-[#F2F4F8]">{pol?.title || shortId(ex.policy_id)}</td>
                      <td className="px-2 py-2"><Badge tone={grcTone(status)}>{label(status)}</Badge></td>
                      <td className="px-2 py-2 text-[#CBD2DF]">{ex.reason}<div className="text-[#9AA3B2]">{ex.scope}</div></td>
                      <td className="px-2 py-2 text-[#CBD2DF]">{ex.compensating_controls}</td>
                      <td className={`px-2 py-2 ${isOverdue(ex.expires_at) ? "text-[#FCA5A5]" : "text-[#CBD2DF]"}`}>{fmtDate(ex.expires_at)}</td>
                      <td className="px-2 py-2 text-[#9AA3B2]">{ex.decided_by || "pending"}</td>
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

function TreatmentsTab({
  data,
  projectId,
  canWrite,
  notify,
  reload,
}: {
  data: GRCData;
  projectId: string;
  canWrite: boolean;
  notify: (m: string, e?: boolean) => void;
  reload: () => Promise<void>;
}) {
  const [showCreate, setShowCreate] = useState(false);
  const [selectedId, setSelectedId] = useState("");
  const [busy, setBusy] = useState(false);
  const [createForm, setCreateForm] = useState({
    risk_id: "", strategy: "mitigate", description: "", owner: "", due_date: "",
    expected_residual_score: "", verification_requirements: "", remediation_task: "",
  });
  const [verifyForm, setVerifyForm] = useState({
    evidence_ids: [] as string[],
    notes: "",
    close: false,
    residual_likelihood: "",
    residual_impact: "",
  });

  const riskById = useMemo(() => {
    const m = new Map<string, any>();
    for (const r of data.risks) m.set(r.id, r);
    return m;
  }, [data.risks]);

  const selected = data.treatments.find((t) => t.id === selectedId) || null;
  const selectedRisk = selected ? riskById.get(selected.risk_id) : null;
  const openTreatments = data.treatments.filter((t) => !["closed", "cancelled"].includes(t.status));

  async function createTreatment(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const body: any = {
        project_id: projectId,
        risk_id: createForm.risk_id,
        strategy: createForm.strategy,
        description: createForm.description,
        owner: createForm.owner,
        verification_requirements: splitList(createForm.verification_requirements),
        remediation_task: createForm.remediation_task,
      };
      if (createForm.due_date) body.due_date = isoDate(createForm.due_date);
      if (createForm.expected_residual_score !== "") body.expected_residual_score = Number(createForm.expected_residual_score);
      await api("/api/grc/treatments", { method: "POST", body: JSON.stringify(body) });
      notify("Treatment plan created. Closure requires evidence-backed human verification; AI success claims are not accepted.");
      setCreateForm({ ...createForm, description: "", due_date: "", expected_residual_score: "", verification_requirements: "", remediation_task: "" });
      setShowCreate(false);
      await reload();
    } catch (err: any) {
      notify(err?.message || "Could not create treatment.", true);
    } finally {
      setBusy(false);
    }
  }

  async function setStatus(to: string) {
    if (!selected) return;
    await runAction(notify, reload, `Treatment status changed to ${label(to)}.`, `/api/grc/treatments/${selected.id}`, "PUT", { status: to });
  }

  async function startTask() {
    if (!selected) return;
    const res = await runAction(notify, reload, "Authorized ARES remediation task linked to this treatment.", `/api/grc/treatments/${selected.id}/task`, "POST", {});
    if (res) notify(`Linked task ${res.task?.id || selected.task_id || ""} (existing task reused if already linked).`);
  }

  async function verifyTreatment(e: React.FormEvent) {
    e.preventDefault();
    if (!selected) return;
    setBusy(true);
    const body: any = {
      verification_evidence_ids: verifyForm.evidence_ids,
      verification_notes: verifyForm.notes,
      close: verifyForm.close,
    };
    if (verifyForm.residual_likelihood !== "") body.residual_likelihood = Number(verifyForm.residual_likelihood);
    if (verifyForm.residual_impact !== "") body.residual_impact = Number(verifyForm.residual_impact);
    const res = await runAction(
      notify,
      reload,
      verifyForm.close ? "Treatment verified with evidence and closed after human review." : "Treatment verification recorded with evidence; status verified.",
      `/api/grc/treatments/${selected.id}/verify`,
      "POST",
      body
    );
    if (res) setVerifyForm({ evidence_ids: [], notes: "", close: false, residual_likelihood: "", residual_impact: "" });
    setBusy(false);
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h2 className="text-base font-semibold text-[#F2F4F8]">Risk Treatment Plans</h2>
          <p className="text-xs text-[#9AA3B2]">
            Choose Mitigate, Accept, Transfer, or Avoid with an owner, due date, milestones, verification requirements, and history. ARES remediation tasks reuse the existing task engine only for verified projects with active permission.
          </p>
        </div>
        {canWrite && (
          <Btn variant="primary" disabled={data.risks.length === 0} onClick={() => setShowCreate((v) => !v)}>
            <Icon name={showCreate ? "x" : "plus"} className="h-4 w-4" /> {showCreate ? "Hide form" : "Plan treatment"}
          </Btn>
        )}
      </div>

      <div className="rounded-xl border border-[#262D3D] bg-[#141821] px-4 py-2.5 text-xs text-[#9AA3B2]">
        Open treatments: <strong className="text-[#F2F4F8]">{openTreatments.length}</strong> · Overdue: <strong className={openTreatments.some((t) => isOverdue(t.due_date)) ? "text-[#FCA5A5]" : "text-[#F2F4F8]"}>{openTreatments.filter((t) => isOverdue(t.due_date)).length}</strong>. A risk is never closed solely because an AI claims success; evidence and human verification are required.
      </div>

      {showCreate && canWrite && (
        <Card title="Create treatment plan" subtitle={data.risks.length === 0 ? "Register a risk first before planning treatment." : "Link the plan to a stored risk. Verification requirements describe what humans must check before closure."}>
          {data.risks.length > 0 && (
            <form onSubmit={createTreatment} className="space-y-3">
              <div className="grid gap-3 md:grid-cols-2">
                <div>
                  <label htmlFor="tr-risk" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Risk</label>
                  <select id="tr-risk" className={inputCls} required value={createForm.risk_id} onChange={(e) => setCreateForm({ ...createForm, risk_id: e.target.value })}>
                    <option value="">Select a stored risk…</option>
                    {data.risks.map((r) => <option key={r.id} value={r.id}>{r.title} (residual {r.residual_score})</option>)}
                  </select>
                </div>
                <div>
                  <label htmlFor="tr-strategy" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Treatment strategy</label>
                  <select id="tr-strategy" className={inputCls} value={createForm.strategy} onChange={(e) => setCreateForm({ ...createForm, strategy: e.target.value })}>
                    {STRATEGIES.map((s) => <option key={s} value={s}>{label(s)}</option>)}
                  </select>
                </div>
                <div>
                  <label htmlFor="tr-owner" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Treatment owner</label>
                  <input id="tr-owner" className={inputCls} required value={createForm.owner} onChange={(e) => setCreateForm({ ...createForm, owner: e.target.value })} />
                </div>
                <div>
                  <label htmlFor="tr-due" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Due date</label>
                  <input id="tr-due" type="datetime-local" className={inputCls} value={createForm.due_date} onChange={(e) => setCreateForm({ ...createForm, due_date: e.target.value })} />
                </div>
                <div>
                  <label htmlFor="tr-exp" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Expected residual score (1–25, optional)</label>
                  <input id="tr-exp" type="number" min={1} max={25} className={inputCls} value={createForm.expected_residual_score} onChange={(e) => setCreateForm({ ...createForm, expected_residual_score: e.target.value })} />
                </div>
                <div>
                  <label htmlFor="tr-rem" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Remediation task note (optional)</label>
                  <input id="tr-rem" className={inputCls} value={createForm.remediation_task} onChange={(e) => setCreateForm({ ...createForm, remediation_task: e.target.value })} />
                </div>
              </div>
              <div>
                <label htmlFor="tr-desc" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Treatment description</label>
                <textarea id="tr-desc" className={`${inputCls} min-h-[60px]`} required value={createForm.description} onChange={(e) => setCreateForm({ ...createForm, description: e.target.value })} placeholder="Concrete remediation or risk response actions" />
              </div>
              <div>
                <label htmlFor="tr-req" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Verification requirements (one per line)</label>
                <textarea id="tr-req" className={`${inputCls} min-h-[60px]`} value={createForm.verification_requirements} onChange={(e) => setCreateForm({ ...createForm, verification_requirements: e.target.value })} placeholder="Retest endpoint&#10;Attach closure evidence" />
              </div>
              <Btn type="submit" variant="primary" disabled={busy}>{busy ? "Saving…" : "Create treatment plan"}</Btn>
            </form>
          )}
        </Card>
      )}

      <Card title="Stored treatments" subtitle="Overdue plans are highlighted. Verification and closure are separate, evidence-gated actions.">
        {data.treatments.length === 0 ? (
          <EmptyState icon="tasks" title="No treatment plans in this scope" description="Create a treatment plan for a stored risk to track remediation ownership, due dates, milestones, verification requirements, and closure evidence." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[980px] text-left text-xs">
              <caption className="sr-only">Risk treatment plans</caption>
              <thead className="text-[#9AA3B2]">
                <tr>
                  <th scope="col" className="px-2 py-2">Risk</th>
                  <th scope="col" className="px-2 py-2">Strategy</th>
                  <th scope="col" className="px-2 py-2">Description</th>
                  <th scope="col" className="px-2 py-2">Owner</th>
                  <th scope="col" className="px-2 py-2">Status</th>
                  <th scope="col" className="px-2 py-2">Due</th>
                  <th scope="col" className="px-2 py-2">Verification</th>
                  <th scope="col" className="px-2 py-2">ARES task</th>
                  <th scope="col" className="px-2 py-2">Details</th>
                </tr>
              </thead>
              <tbody>
                {data.treatments.map((t) => {
                  const rk = riskById.get(t.risk_id);
                  const overdue = isOverdue(t.due_date) && !["closed", "cancelled"].includes(t.status);
                  return (
                    <tr key={t.id} className="border-t border-[#262D3D] align-top">
                      <td className="px-2 py-2 text-[#F2F4F8]">{rk?.title || shortId(t.risk_id)}</td>
                      <td className="px-2 py-2"><Badge tone={grcTone(t.strategy)}>{label(t.strategy)}</Badge></td>
                      <td className="max-w-[260px] px-2 py-2 text-[#CBD2DF]">{t.description}</td>
                      <td className="px-2 py-2 text-[#CBD2DF]">{t.owner}</td>
                      <td className="px-2 py-2"><Badge tone={grcTone(t.status)}>{label(t.status)}</Badge></td>
                      <td className={`px-2 py-2 ${overdue ? "text-[#FCA5A5]" : "text-[#CBD2DF]"}`}>{fmtDate(t.due_date)}{overdue && <span className="block text-[10px]">overdue</span>}</td>
                      <td className="px-2 py-2 text-[#9AA3B2]">
                        {(t.verification_evidence_ids || []).length > 0 ? <Badge tone="emerald">{t.verification_evidence_ids.length} evidence ref(s)</Badge> : <Badge tone="neutral">not verified</Badge>}
                        {t.verified_by && <div className="mt-1">by {t.verified_by} · {fmtDate(t.verified_at)}</div>}
                      </td>
                      <td className="px-2 py-2 text-[#9AA3B2]"><span title={t.task_id}>{shortId(t.task_id)}</span>{t.remediation_task && <div>{t.remediation_task}</div>}</td>
                      <td className="px-2 py-2">
                        <Btn size="sm" variant="secondary" onClick={() => setSelectedId(selectedId === t.id ? "" : t.id)}>{selectedId === t.id ? "Hide" : "Open"}</Btn>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      {selected && (
        <Card title={`Treatment detail: ${selected.description}`} subtitle={`ID ${selected.id} · risk ${selectedRisk?.title || selected.risk_id} · created by ${selected.created_by || "—"}`}>
          <div className="space-y-4">
            <div className="grid gap-3 md:grid-cols-3">
              <div className="rounded-lg border border-[#262D3D] bg-[#0B0D12] p-3 text-xs">
                <div className="text-[#9AA3B2]">Status and ownership</div>
                <div className="mt-1"><Badge tone={grcTone(selected.status)}>{label(selected.status)}</Badge></div>
                <div className="mt-2 text-[#CBD2DF]">Owner: {selected.owner}</div>
                <div className="text-[#CBD2DF]">Strategy: {label(selected.strategy)}</div>
                <div className="text-[#CBD2DF]">Due: {fmtDate(selected.due_date)}</div>
                <div className="text-[#CBD2DF]">Expected residual score: {selected.expected_residual_score || "not set"}</div>
              </div>
              <div className="rounded-lg border border-[#262D3D] bg-[#0B0D12] p-3 text-xs">
                <div className="text-[#9AA3B2]">Verification requirements</div>
                {(selected.verification_requirements || []).length ? (
                  <ul className="mt-1 list-disc space-y-1 pl-4 text-[#CBD2DF]">{selected.verification_requirements.map((r: string, i: number) => <li key={i}>{r}</li>)}</ul>
                ) : <p className="mt-1 text-[#CBD2DF]">None recorded.</p>}
                {(selected.verification_evidence_ids || []).length > 0 && (
                  <div className="mt-2 text-[#6EE7B7]">Verified by {selected.verified_by} on {fmtDate(selected.verified_at)} with {selected.verification_evidence_ids.length} evidence reference(s): {selected.verification_notes || "no notes"}</div>
                )}
              </div>
              <div className="rounded-lg border border-[#262D3D] bg-[#0B0D12] p-3 text-xs">
                <div className="text-[#9AA3B2]">Milestones / linked task</div>
                {(selected.milestones || []).length ? (
                  <ul className="mt-1 space-y-1 text-[#CBD2DF]">{selected.milestones.map((m: any, i: number) => <li key={i}>{m.done ? "✓" : "○"} {m.title} {m.due_date ? `(due ${fmtDate(m.due_date)})` : ""}</li>)}</ul>
                ) : <p className="mt-1 text-[#CBD2DF]">No milestones recorded.</p>}
                <div className="mt-2 text-[#9AA3B2]">Linked ARES task: {selected.task_id || "none"}</div>
                {selected.remediation_task && <div className="text-[#CBD2DF]">{selected.remediation_task}</div>}
              </div>
            </div>

            {canWrite && (
              <div className="space-y-3">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-xs text-[#9AA3B2]">Actions:</span>
                  <Btn size="sm" variant="secondary" onClick={startTask}>Start / reuse ARES remediation task</Btn>
                  {(TREATMENT_NEXT[selected.status] || []).map((to) => (
                    <Btn key={to} size="sm" variant={to === "cancelled" ? "danger" : "secondary"} onClick={() => setStatus(to)}>Move to {label(to)}</Btn>
                  ))}
                </div>
                {selected.status !== "closed" && selected.status !== "cancelled" && (
                  <form onSubmit={verifyTreatment} className="space-y-3 rounded-lg border border-[#374157] bg-[#0B0D12] p-3">
                    <h3 className="text-sm font-semibold text-[#F2F4F8]">Evidence-backed human verification</h3>
                    <p className="text-xs text-[#9AA3B2]">At least one stored evidence reference is required. Closing updates the linked risk residual score if supplied; a risk is not closed solely on an AI claim.</p>
                    <EvidencePicker evidence={data.rawEvidence} selected={verifyForm.evidence_ids} onChange={(ids) => setVerifyForm({ ...verifyForm, evidence_ids: ids })} labelText="Verification evidence" />
                    <div className="grid gap-3 md:grid-cols-4">
                      <div className="md:col-span-2">
                        <label htmlFor="tr-v-notes" className="mb-1 block text-xs text-[#9AA3B2]">Verification notes</label>
                        <input id="tr-v-notes" className={inputCls} value={verifyForm.notes} onChange={(e) => setVerifyForm({ ...verifyForm, notes: e.target.value })} placeholder="What was checked and by whom" />
                      </div>
                      <div>
                        <label htmlFor="tr-v-rl" className="mb-1 block text-xs text-[#9AA3B2]">Residual likelihood</label>
                        <select id="tr-v-rl" className={inputCls} value={verifyForm.residual_likelihood} onChange={(e) => setVerifyForm({ ...verifyForm, residual_likelihood: e.target.value })}>
                          <option value="">Unchanged</option>
                          {[1, 2, 3, 4, 5].map((n) => <option key={n} value={n}>{n}</option>)}
                        </select>
                      </div>
                      <div>
                        <label htmlFor="tr-v-ri" className="mb-1 block text-xs text-[#9AA3B2]">Residual impact</label>
                        <select id="tr-v-ri" className={inputCls} value={verifyForm.residual_impact} onChange={(e) => setVerifyForm({ ...verifyForm, residual_impact: e.target.value })}>
                          <option value="">Unchanged</option>
                          {[1, 2, 3, 4, 5].map((n) => <option key={n} value={n}>{n}</option>)}
                        </select>
                      </div>
                    </div>
                    <label className="flex items-center gap-2 text-xs text-[#F2F4F8]">
                      <input type="checkbox" checked={verifyForm.close} onChange={(e) => setVerifyForm({ ...verifyForm, close: e.target.checked })} />
                      Close treatment after this human verification (requires supplied evidence)
                    </label>
                    <Btn type="submit" variant="primary" size="sm" disabled={busy || verifyForm.evidence_ids.length === 0}>{busy ? "Recording…" : "Record verification"}</Btn>
                  </form>
                )}
              </div>
            )}

            <div>
              <h3 className="mb-2 text-sm font-semibold text-[#F2F4F8]">Treatment history</h3>
              <div className="max-h-[200px] overflow-auto rounded-lg border border-[#262D3D]">
                <table className="w-full text-left text-xs">
                  <caption className="sr-only">Treatment history entries</caption>
                  <thead className="sticky top-0 bg-[#141821] text-[#9AA3B2]">
                    <tr>
                      <th scope="col" className="px-2 py-2">When</th>
                      <th scope="col" className="px-2 py-2">Actor</th>
                      <th scope="col" className="px-2 py-2">Action</th>
                      <th scope="col" className="px-2 py-2">Detail</th>
                    </tr>
                  </thead>
                  <tbody>
                    {[...(selected.history || [])].reverse().map((h: any, i: number) => (
                      <tr key={i} className="border-t border-[#262D3D] align-top">
                        <td className="px-2 py-2 text-[#9AA3B2]">{fmtDate(h.at)}</td>
                        <td className="px-2 py-2 text-[#CBD2DF]">{h.actor}</td>
                        <td className="px-2 py-2 text-[#F2F4F8]">{label(h.action)}</td>
                        <td className="px-2 py-2 text-[#CBD2DF]">{h.detail || "—"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </Card>
      )}
    </div>
  );
}

const VENDOR_QUESTIONS = [
  "Is security ownership and incident contact documented?",
  "Is multi-factor authentication enforced for administrative access?",
  "Is data encrypted at rest and in transit?",
  "Are subprocessors and supply-chain dependencies disclosed?",
  "Is a current independent security certification or report available?",
  "Are breach notification and data deletion commitments documented?",
];

function VendorsTab({
  data,
  projectId,
  canWrite,
  isAdmin,
  notify,
  reload,
  detailTick,
  decideApproval,
}: {
  data: GRCData;
  projectId: string;
  canWrite: boolean;
  isAdmin: boolean;
  notify: (m: string, e?: boolean) => void;
  reload: () => Promise<void>;
  detailTick: number;
  decideApproval: (id: string, decision: string) => Promise<void>;
}) {
  const [showCreate, setShowCreate] = useState(false);
  const [selectedVendorId, setSelectedVendorId] = useState("");
  const [vendorDetail, setVendorDetail] = useState<any | null>(null);
  const [busy, setBusy] = useState(false);
  const [createForm, setCreateForm] = useState({
    name: "",
    service_description: "",
    business_criticality: "medium",
    data_access_classification: "internal",
    owner: "",
    contract_refs: "",
    certification_refs: "",
    supply_chain_risk_notes: "",
    review_interval_days: "365",
    assessment_evidence_ids: [] as string[],
  });
  const [editForm, setEditForm] = useState({
    service_description: "",
    business_criticality: "medium",
    data_access_classification: "",
    owner: "",
    contract_refs: "",
    certification_refs: "",
    supply_chain_risk_notes: "",
    review_interval_days: "365",
  });
  const [assessmentForm, setAssessmentForm] = useState({
    answers: VENDOR_QUESTIONS.map(() => ""),
    evidence_ids: [] as string[],
    notes: "",
  });
  const [offboardRecord, setOffboardRecord] = useState("");

  useEffect(() => {
    if (!selectedVendorId) {
      setVendorDetail(null);
      return;
    }
    let alive = true;
    api(`/api/grc/vendors/${selectedVendorId}`)
      .then((res) => {
        if (!alive) return;
        setVendorDetail(res);
        const v = res.vendor || {};
        setEditForm({
          service_description: v.service_description || "",
          business_criticality: v.business_criticality || "medium",
          data_access_classification: v.data_access_classification || "",
          owner: v.owner || "",
          contract_refs: (v.contract_refs || []).join(", "),
          certification_refs: (v.certification_refs || []).join(", "),
          supply_chain_risk_notes: v.supply_chain_risk_notes || "",
          review_interval_days: String(v.review_interval_days || 365),
        });
        setOffboardRecord("");
      })
      .catch(() => { if (alive) setVendorDetail(null); });
    return () => { alive = false; };
  }, [selectedVendorId, detailTick]);

  async function createVendor(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const body: any = {
        project_id: projectId,
        name: createForm.name,
        service_description: createForm.service_description,
        business_criticality: createForm.business_criticality,
        data_access_classification: createForm.data_access_classification,
        owner: createForm.owner,
        contract_refs: splitList(createForm.contract_refs),
        certification_refs: splitList(createForm.certification_refs),
        assessment_evidence_ids: createForm.assessment_evidence_ids,
        supply_chain_risk_notes: createForm.supply_chain_risk_notes,
        review_interval_days: Number(createForm.review_interval_days) || 365,
      };
      const res = await api("/api/grc/vendors", { method: "POST", body: JSON.stringify(body) });
      notify("Vendor added to inventory; onboarding is pending administrator approval.");
      setCreateForm({ ...createForm, name: "", service_description: "", owner: "", contract_refs: "", certification_refs: "", supply_chain_risk_notes: "", assessment_evidence_ids: [] });
      setShowCreate(false);
      await reload();
      if (res?.vendor?.id) setSelectedVendorId(res.vendor.id);
    } catch (err: any) {
      notify(err?.message || "Could not create vendor.", true);
    } finally {
      setBusy(false);
    }
  }

  async function updateVendor(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedVendorId) return;
    setBusy(true);
    const body = {
      service_description: editForm.service_description,
      business_criticality: editForm.business_criticality,
      data_access_classification: editForm.data_access_classification,
      owner: editForm.owner,
      contract_refs: splitList(editForm.contract_refs),
      certification_refs: splitList(editForm.certification_refs),
      supply_chain_risk_notes: editForm.supply_chain_risk_notes,
      review_interval_days: Number(editForm.review_interval_days) || 365,
    };
    const res = await runAction(notify, reload, "Vendor inventory record updated; risk score recomputed deterministically.", `/api/grc/vendors/${selectedVendorId}`, "PUT", body);
    if (res) await reload();
    setBusy(false);
  }

  async function createAssessment(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedVendorId) return;
    setBusy(true);
    try {
      const questionnaire = VENDOR_QUESTIONS.map((q, i) => ({ question: q, answer: assessmentForm.answers[i] }));
      await api(`/api/grc/vendors/${selectedVendorId}/assessments`, {
        method: "POST",
        body: JSON.stringify({
          project_id: projectId,
          questionnaire,
          evidence_ids: assessmentForm.evidence_ids,
          notes: assessmentForm.notes,
          next_review_at: undefined,
        }),
      });
      notify("Vendor assessment stored as pending review with deterministic score. Missing or negative answers increase the score.");
      setAssessmentForm({ answers: VENDOR_QUESTIONS.map(() => ""), evidence_ids: [], notes: "" });
      await reload();
    } catch (err: any) {
      notify(err?.message || "Could not save vendor assessment.", true);
    } finally {
      setBusy(false);
    }
  }

  async function validateAssessment(id: string, decision: "validate" | "reject") {
    await runAction(
      notify,
      reload,
      decision === "validate" ? "Vendor assessment completed; vendor risk rating updated." : "Vendor assessment rejected; prior vendor rating retained.",
      `/api/grc/vendor-assessments/${id}/validate`,
      "POST",
      { decision, notes: decision === "validate" ? "Validated in Security & Compliance workspace" : "Rejected in Security & Compliance workspace" }
    );
  }

  async function offboardVendor(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedVendorId) return;
    setBusy(true);
    const res = await runAction(notify, reload, "Vendor offboarded with record.", `/api/grc/vendors/${selectedVendorId}/offboard`, "POST", { offboarding_record: offboardRecord });
    if (res) setOffboardRecord("");
    setBusy(false);
  }

  const vendor = vendorDetail?.vendor || data.vendors.find((v) => v.id === selectedVendorId) || null;
  const vendorAssessments = vendorDetail?.assessments || [];
  const vendorApprovals = selectedVendorId ? data.approvals.filter((a) => a.resource_id === selectedVendorId) : [];

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h2 className="text-base font-semibold text-[#F2F4F8]">Vendor &amp; Supply-Chain Risk</h2>
          <p className="text-xs text-[#9AA3B2]">
            Vendor inventory, criticality, data-access classification, questionnaires, contract and certification references, evidence, review schedules, risk ratings, onboarding approval, and offboarding records. No active testing is performed against vendors.
          </p>
        </div>
        {canWrite && (
          <Btn variant="primary" onClick={() => setShowCreate((v) => !v)}>
            <Icon name={showCreate ? "x" : "plus"} className="h-4 w-4" /> {showCreate ? "Hide form" : "Add vendor"}
          </Btn>
        )}
      </div>

      <div className="rounded-xl border border-[#F59E0B]/40 bg-[#F59E0B]/10 px-4 py-2.5 text-xs leading-relaxed text-[#FCD34D]">
        Vendor onboarding requires explicit administrator approval. Questionnaire answers and evidence are supplied by humans or imported records; the deterministic score is a triage aid, not a legal or certification verdict. Undisclosed or missing evidence is treated as unknown.
      </div>

      {showCreate && canWrite && (
        <Card title="Add a vendor to the inventory" subtitle="A pending vendor_onboarding approval is created automatically. Vendor risk score = business criticality × data-access sensitivity, adjusted by reviewed assessments.">
          <form onSubmit={createVendor} className="space-y-3">
            <div className="grid gap-3 md:grid-cols-2">
              <div>
                <label htmlFor="vend-name" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Vendor name</label>
                <input id="vend-name" className={inputCls} required value={createForm.name} onChange={(e) => setCreateForm({ ...createForm, name: e.target.value })} />
              </div>
              <div>
                <label htmlFor="vend-owner" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Internal owner</label>
                <input id="vend-owner" className={inputCls} required value={createForm.owner} onChange={(e) => setCreateForm({ ...createForm, owner: e.target.value })} />
              </div>
              <div>
                <label htmlFor="vend-crit" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Business criticality</label>
                <select id="vend-crit" className={inputCls} value={createForm.business_criticality} onChange={(e) => setCreateForm({ ...createForm, business_criticality: e.target.value })}>
                  {["low", "medium", "high", "critical"].map((c) => <option key={c} value={c}>{label(c)}</option>)}
                </select>
              </div>
              <div>
                <label htmlFor="vend-access" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Data access classification</label>
                <select id="vend-access" className={inputCls} value={createForm.data_access_classification} onChange={(e) => setCreateForm({ ...createForm, data_access_classification: e.target.value })}>
                  {["none", "public", "internal", "customer", "confidential", "pii", "restricted", "credentials"].map((c) => <option key={c} value={c}>{label(c)}</option>)}
                </select>
              </div>
              <div>
                <label htmlFor="vend-desc" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Service description</label>
                <input id="vend-desc" className={inputCls} value={createForm.service_description} onChange={(e) => setCreateForm({ ...createForm, service_description: e.target.value })} placeholder="What the vendor provides and how it is used" />
              </div>
              <div>
                <label htmlFor="vend-review" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Review interval (days, 7–3650)</label>
                <input id="vend-review" type="number" min={7} max={3650} className={inputCls} value={createForm.review_interval_days} onChange={(e) => setCreateForm({ ...createForm, review_interval_days: e.target.value })} />
              </div>
              <div>
                <label htmlFor="vend-contract" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Contract refs (comma-separated)</label>
                <input id="vend-contract" className={inputCls} value={createForm.contract_refs} onChange={(e) => setCreateForm({ ...createForm, contract_refs: e.target.value })} />
              </div>
              <div>
                <label htmlFor="vend-cert" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Certification refs (comma-separated)</label>
                <input id="vend-cert" className={inputCls} value={createForm.certification_refs} onChange={(e) => setCreateForm({ ...createForm, certification_refs: e.target.value })} placeholder="e.g. vendor-provided SOC 2 reference" />
              </div>
            </div>
            <div>
              <label htmlFor="vend-sc" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Supply-chain risk notes</label>
              <textarea id="vend-sc" className={`${inputCls} min-h-[60px]`} value={createForm.supply_chain_risk_notes} onChange={(e) => setCreateForm({ ...createForm, supply_chain_risk_notes: e.target.value })} placeholder="Subprocessors, fourth-party dependencies, known limitations" />
            </div>
            <EvidencePicker evidence={data.rawEvidence} selected={createForm.assessment_evidence_ids} onChange={(ids) => setCreateForm({ ...createForm, assessment_evidence_ids: ids })} labelText="Stored assessment evidence" />
            <Btn type="submit" variant="primary" disabled={busy}>{busy ? "Saving…" : "Add vendor (pending approval)"}</Btn>
          </form>
        </Card>
      )}

      <Card title="Vendor inventory" subtitle={`${data.vendors.length} stored vendor(s) in scope. Overdue reviews: ${data.vendors.filter((v) => v.status !== "offboarded" && isOverdue(v.next_review_at)).length}.`}>
        {data.vendors.length === 0 ? (
          <EmptyState icon="assets" title="No vendors stored in this scope" description="Add a vendor to record service description, business criticality, data-access classification, questionnaires, assessment evidence, review schedule, and onboarding approval." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[1000px] text-left text-xs">
              <caption className="sr-only">Vendor inventory</caption>
              <thead className="text-[#9AA3B2]">
                <tr>
                  <th scope="col" className="px-2 py-2">Vendor</th>
                  <th scope="col" className="px-2 py-2">Criticality</th>
                  <th scope="col" className="px-2 py-2">Data access</th>
                  <th scope="col" className="px-2 py-2">Owner</th>
                  <th scope="col" className="px-2 py-2">Onboarding / status</th>
                  <th scope="col" className="px-2 py-2">Risk rating</th>
                  <th scope="col" className="px-2 py-2">Next review</th>
                  <th scope="col" className="px-2 py-2">Details</th>
                </tr>
              </thead>
              <tbody>
                {data.vendors.map((v) => {
                  const overdue = isOverdue(v.next_review_at) && v.status !== "offboarded";
                  return (
                    <tr key={v.id} className="border-t border-[#262D3D] align-top">
                      <td className="px-2 py-2">
                        <div className="font-medium text-[#F2F4F8]">{v.name}</div>
                        <div className="text-[#9AA3B2]">{v.service_description || "—"}</div>
                      </td>
                      <td className="px-2 py-2"><Badge tone={grcTone(v.business_criticality)}>{label(v.business_criticality)}</Badge></td>
                      <td className="px-2 py-2 text-[#CBD2DF]">{label(v.data_access_classification)}</td>
                      <td className="px-2 py-2 text-[#CBD2DF]">{v.owner}</td>
                      <td className="px-2 py-2">
                        <Badge tone={grcTone(v.status)}>{label(v.status)}</Badge>
                        <div className="mt-1 text-[#9AA3B2]">{label(v.onboarding_status)}{v.approved_by ? ` · by ${v.approved_by}` : ""}</div>
                      </td>
                      <td className="px-2 py-2">
                        <Badge tone={grcTone(v.risk_rating)}>{label(v.risk_rating)}</Badge>
                        <div className="text-[#9AA3B2]">score {v.risk_score}</div>
                      </td>
                      <td className={`px-2 py-2 ${overdue ? "text-[#FCA5A5]" : "text-[#CBD2DF]"}`}>{fmtDate(v.next_review_at)}{overdue && <span className="block text-[10px]">overdue</span>}</td>
                      <td className="px-2 py-2">
                        <Btn size="sm" variant="secondary" onClick={() => setSelectedVendorId(selectedVendorId === v.id ? "" : v.id)}>{selectedVendorId === v.id ? "Hide" : "Open"}</Btn>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      {selectedVendorId && vendor && (
        <Card title={`Vendor detail: ${vendor.name}`} subtitle={`ID ${vendor.id} · created by ${vendor.created_by || "—"} · review interval ${vendor.review_interval_days} days`}>
          <div className="space-y-4">
            <div className="grid gap-3 md:grid-cols-3">
              <div className="rounded-lg border border-[#262D3D] bg-[#0B0D12] p-3 text-xs">
                <div className="text-[#9AA3B2]">Service and classification</div>
                <p className="mt-1 text-[#F2F4F8]">{vendor.service_description || "No description recorded."}</p>
                <div className="mt-2 text-[#CBD2DF]">Criticality: {label(vendor.business_criticality)}</div>
                <div className="text-[#CBD2DF]">Data access: {label(vendor.data_access_classification)}</div>
                <div className="text-[#CBD2DF]">Owner: {vendor.owner}</div>
                <div className="text-[#CBD2DF]">Review interval: {vendor.review_interval_days} days</div>
                <div className="text-[#CBD2DF]">Next review: {fmtDate(vendor.next_review_at)}</div>
              </div>
              <div className="rounded-lg border border-[#262D3D] bg-[#0B0D12] p-3 text-xs">
                <div className="text-[#9AA3B2]">Contract / certification / supply chain</div>
                <div className="mt-1 text-[#CBD2DF]">Contracts: {(vendor.contract_refs || []).join(", ") || "none recorded"}</div>
                <div className="text-[#CBD2DF]">Certification references: {(vendor.certification_refs || []).join(", ") || "none recorded"}</div>
                <div className="mt-1 whitespace-pre-wrap text-[#CBD2DF]">{vendor.supply_chain_risk_notes || "No supply-chain notes recorded."}</div>
                <div className="mt-2 text-[#9AA3B2]">Assessment evidence IDs: {(vendor.assessment_evidence_ids || []).join(", ") || "none"}</div>
              </div>
              <div className="rounded-lg border border-[#262D3D] bg-[#0B0D12] p-3 text-xs">
                <div className="text-[#9AA3B2]">Onboarding and offboarding</div>
                <div className="mt-1"><Badge tone={grcTone(vendor.status)}>{label(vendor.status)}</Badge> <Badge tone={grcTone(vendor.onboarding_status)}>{label(vendor.onboarding_status)}</Badge></div>
                <div className="mt-2 text-[#CBD2DF]">Approved by: {vendor.approved_by || "pending"}{vendor.approved_at ? ` on ${fmtDate(vendor.approved_at)}` : ""}</div>
                <div className="text-[#CBD2DF]">Risk: {vendor.risk_score} ({label(vendor.risk_rating)})</div>
                {vendor.offboarding_record && <div className="mt-2 whitespace-pre-wrap text-[#CBD2DF]">Offboarding record: {vendor.offboarding_record}</div>}
              </div>
            </div>

            {vendorApprovals.length > 0 && (
              <div className="overflow-x-auto">
                <h3 className="mb-2 text-sm font-semibold text-[#F2F4F8]">Vendor approvals</h3>
                <table className="w-full min-w-[640px] text-left text-xs">
                  <caption className="sr-only">Approvals related to this vendor</caption>
                  <thead className="text-[#9AA3B2]">
                    <tr>
                      <th scope="col" className="px-2 py-2">ID</th>
                      <th scope="col" className="px-2 py-2">Action / record</th>
                      <th scope="col" className="px-2 py-2">Status</th>
                      <th scope="col" className="px-2 py-2">Requested by</th>
                      <th scope="col" className="px-2 py-2">Rationale</th>
                      <th scope="col" className="px-2 py-2">Decision</th>
                    </tr>
                  </thead>
                  <tbody>
                    {vendorApprovals.map((a) => <ApprovalRow key={a.id} a={a} isAdmin={isAdmin} onDecide={decideApproval} />)}
                  </tbody>
                </table>
              </div>
            )}

            {canWrite && (
              <div className="space-y-3 rounded-lg border border-[#374157] bg-[#0B0D12] p-3">
                <h3 className="text-sm font-semibold text-[#F2F4F8]">Record a vendor assessment</h3>
                <p className="text-xs text-[#9AA3B2]">Answer from the vendor questionnaire you obtained. Blank answers count as unknown and increase the deterministic score. Link stored evidence where available; this does not perform active vendor testing.</p>
                <form onSubmit={createAssessment} className="space-y-3">
                  <div className="grid gap-2 md:grid-cols-2">
                    {VENDOR_QUESTIONS.map((q, i) => (
                      <div key={q}>
                        <label htmlFor={`vq-${i}`} className="mb-1 block text-xs text-[#CBD2DF]">{q}</label>
                        <select
                          id={`vq-${i}`}
                          className={inputCls}
                          value={assessmentForm.answers[i]}
                          onChange={(e) => {
                            const answers = [...assessmentForm.answers];
                            answers[i] = e.target.value;
                            setAssessmentForm({ ...assessmentForm, answers });
                          }}
                        >
                          <option value="">Unknown / no answer</option>
                          <option value="yes">Yes — documented</option>
                          <option value="partial">Partial</option>
                          <option value="no">No / not implemented</option>
                          <option value="not_applicable">Not applicable</option>
                        </select>
                      </div>
                    ))}
                  </div>
                  <div>
                    <label htmlFor="vend-ass-notes" className="mb-1 block text-xs text-[#9AA3B2]">Assessor notes</label>
                    <textarea id="vend-ass-notes" className={`${inputCls} min-h-[60px]`} value={assessmentForm.notes} onChange={(e) => setAssessmentForm({ ...assessmentForm, notes: e.target.value })} placeholder="Source of answers, limitations, follow-ups" />
                  </div>
                  <EvidencePicker evidence={data.rawEvidence} selected={assessmentForm.evidence_ids} onChange={(ids) => setAssessmentForm({ ...assessmentForm, evidence_ids: ids })} labelText="Stored vendor evidence" />
                  {vendor.status === "offboarded" ? (
                    <p className="text-xs text-[#FCA5A5]">Vendor is offboarded; new assessments are not expected.</p>
                  ) : (
                    <Btn type="submit" variant="primary" size="sm" disabled={busy}>{busy ? "Saving…" : "Submit vendor assessment for review"}</Btn>
                  )}
                </form>
              </div>
            )}

            <div>
              <h3 className="mb-2 text-sm font-semibold text-[#F2F4F8]">Assessment history</h3>
              {vendorAssessments.length === 0 ? (
                <p className="text-xs text-[#9AA3B2]">No vendor assessments stored. The vendor risk score is the deterministic inherent score from criticality and data-access classification only.</p>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full min-w-[860px] text-left text-xs">
                    <caption className="sr-only">Vendor assessment history</caption>
                    <thead className="text-[#9AA3B2]">
                      <tr>
                        <th scope="col" className="px-2 py-2">When</th>
                        <th scope="col" className="px-2 py-2">Status</th>
                        <th scope="col" className="px-2 py-2">Score / rating</th>
                        <th scope="col" className="px-2 py-2">Assessor</th>
                        <th scope="col" className="px-2 py-2">Questionnaire</th>
                        <th scope="col" className="px-2 py-2">Evidence</th>
                        <th scope="col" className="px-2 py-2">Notes</th>
                        <th scope="col" className="px-2 py-2">Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {[...vendorAssessments].reverse().map((a: any) => (
                        <tr key={a.id} className="border-t border-[#262D3D] align-top">
                          <td className="px-2 py-2 text-[#9AA3B2]">{fmtDate(a.assessed_at)}</td>
                          <td className="px-2 py-2"><Badge tone={grcTone(a.status)}>{label(a.status)}</Badge></td>
                          <td className="px-2 py-2 text-[#F2F4F8]">{a.score} <Badge tone={grcTone(a.risk_rating)}>{label(a.risk_rating)}</Badge></td>
                          <td className="px-2 py-2 text-[#CBD2DF]">{a.assessor}</td>
                          <td className="max-w-[260px] px-2 py-2 text-[#9AA3B2]">
                            {(a.questionnaire || []).map((q: any, i: number) => (
                              <div key={i}>{q.answer ? label(q.answer) : "unknown"} · {q.question}</div>
                            ))}
                          </td>
                          <td className="px-2 py-2 text-[#9AA3B2]">{(a.evidence_ids || []).length ? a.evidence_ids.map((id: string) => <span key={id} title={id} className="mr-1 font-mono">{shortId(id)}</span>) : "none"}</td>
                          <td className="max-w-[220px] px-2 py-2 text-[#CBD2DF]">{a.notes || "—"}</td>
                          <td className="px-2 py-2">
                            {a.status === "pending_review" && canWrite ? (
                              <div className="flex flex-wrap gap-1.5">
                                <Btn size="sm" variant="primary" onClick={() => validateAssessment(a.id, "validate")}>Validate</Btn>
                                <Btn size="sm" variant="danger" onClick={() => validateAssessment(a.id, "reject")}>Reject</Btn>
                              </div>
                            ) : (
                              <span className="text-[#9AA3B2]">{a.status === "completed" ? "human reviewed" : label(a.status)}</span>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            {canWrite && vendor.status !== "offboarded" && (
              <div className="rounded-lg border border-[#262D3D] bg-[#0B0D12] p-3">
                <h3 className="text-sm font-semibold text-[#F2F4F8]">Update inventory record</h3>
                <form onSubmit={updateVendor} className="mt-2 space-y-3">
                  <div className="grid gap-2 md:grid-cols-3">
                    <div>
                      <label htmlFor="ve-owner" className="mb-1 block text-xs text-[#9AA3B2]">Owner</label>
                      <input id="ve-owner" className={inputCls} value={editForm.owner} onChange={(e) => setEditForm({ ...editForm, owner: e.target.value })} />
                    </div>
                    <div>
                      <label htmlFor="ve-crit" className="mb-1 block text-xs text-[#9AA3B2]">Business criticality</label>
                      <select id="ve-crit" className={inputCls} value={editForm.business_criticality} onChange={(e) => setEditForm({ ...editForm, business_criticality: e.target.value })}>
                        {["low", "medium", "high", "critical"].map((c) => <option key={c} value={c}>{label(c)}</option>)}
                      </select>
                    </div>
                    <div>
                      <label htmlFor="ve-access" className="mb-1 block text-xs text-[#9AA3B2]">Data access classification</label>
                      <select id="ve-access" className={inputCls} value={editForm.data_access_classification} onChange={(e) => setEditForm({ ...editForm, data_access_classification: e.target.value })}>
                        {["none", "public", "internal", "customer", "confidential", "pii", "restricted", "credentials"].map((c) => <option key={c} value={c}>{label(c)}</option>)}
                      </select>
                    </div>
                    <div>
                      <label htmlFor="ve-review" className="mb-1 block text-xs text-[#9AA3B2]">Review interval (days)</label>
                      <input id="ve-review" type="number" min={7} max={3650} className={inputCls} value={editForm.review_interval_days} onChange={(e) => setEditForm({ ...editForm, review_interval_days: e.target.value })} />
                    </div>
                    <div>
                      <label htmlFor="ve-contract" className="mb-1 block text-xs text-[#9AA3B2]">Contract refs</label>
                      <input id="ve-contract" className={inputCls} value={editForm.contract_refs} onChange={(e) => setEditForm({ ...editForm, contract_refs: e.target.value })} />
                    </div>
                    <div>
                      <label htmlFor="ve-cert" className="mb-1 block text-xs text-[#9AA3B2]">Certification refs</label>
                      <input id="ve-cert" className={inputCls} value={editForm.certification_refs} onChange={(e) => setEditForm({ ...editForm, certification_refs: e.target.value })} />
                    </div>
                  </div>
                  <div>
                    <label htmlFor="ve-desc" className="mb-1 block text-xs text-[#9AA3B2]">Service description</label>
                    <input id="ve-desc" className={inputCls} value={editForm.service_description} onChange={(e) => setEditForm({ ...editForm, service_description: e.target.value })} />
                  </div>
                  <div>
                    <label htmlFor="ve-sc" className="mb-1 block text-xs text-[#9AA3B2]">Supply-chain risk notes</label>
                    <textarea id="ve-sc" className={`${inputCls} min-h-[56px]`} value={editForm.supply_chain_risk_notes} onChange={(e) => setEditForm({ ...editForm, supply_chain_risk_notes: e.target.value })} />
                  </div>
                  <Btn type="submit" size="sm" variant="secondary" disabled={busy}>Save inventory changes</Btn>
                </form>
              </div>
            )}

            {canWrite && vendor.status !== "offboarded" && (
              <form onSubmit={offboardVendor} className="space-y-2 rounded-lg border border-[#EF4444]/40 bg-[#EF4444]/10 p-3">
                <h3 className="text-sm font-semibold text-[#FCA5A5]">Offboard vendor</h3>
                <p className="text-xs text-[#FCA5A5]">Records the offboarding details and prevents further onboarding actions. This is a terminal status change.</p>
                <label htmlFor="vend-offboard" className="block text-xs text-[#F2F4F8]">Offboarding record (access revoked, data deleted/returned, date, reviewer)</label>
                <textarea id="vend-offboard" className={`${inputCls} min-h-[56px]`} required value={offboardRecord} onChange={(e) => setOffboardRecord(e.target.value)} />
                <Btn type="submit" size="sm" variant="dangerSolid" disabled={busy}>Offboard vendor</Btn>
              </form>
            )}
          </div>
        </Card>
      )}
    </div>
  );
}

function EvidenceTab({
  data,
  projectId,
  canWrite,
  isAdmin,
  grcAudit,
  reports,
  downloadReport,
  notify,
  reload,
  decideApproval,
}: {
  data: GRCData;
  projectId: string;
  canWrite: boolean;
  isAdmin: boolean;
  grcAudit: any[];
  reports: { type: string; title: string }[];
  downloadReport: (type: string, format: string) => Promise<void>;
  notify: (m: string, e?: boolean) => void;
  reload: () => Promise<void>;
  decideApproval: (id: string, decision: string) => Promise<void>;
}) {
  const [runNotes, setRunNotes] = useState("");
  const [runBusy, setRunBusy] = useState(false);
  const [mappingEdits, setMappingEdits] = useState<Record<string, { status: string; expires_at: string; notes: string }>>({});
  const [approvalFilter, setApprovalFilter] = useState("");

  const approvals = data.approvals.filter((a) => !approvalFilter || a.status === approvalFilter);

  async function createRun(e: React.FormEvent) {
    e.preventDefault();
    setRunBusy(true);
    const res = await runAction(
      notify,
      reload,
      "Continuous compliance evaluation completed. Missing or expired evidence downgrades results; automation never promotes a control to effective.",
      "/api/grc/runs",
      "POST",
      { project_id: projectId, notes: runNotes }
    );
    if (res) setRunNotes("");
    setRunBusy(false);
  }

  async function verifyMapping(id: string, status: string) {
    const edit = mappingEdits[id];
    const body: any = { status, notes: edit?.notes || "" };
    if (edit?.expires_at) body.expires_at = isoDate(edit.expires_at);
    await runAction(notify, reload, `Evidence mapping marked ${status}.`, `/api/grc/evidence/${id}/verify`, "POST", body);
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h2 className="text-base font-semibold text-[#F2F4F8]">Audit &amp; Evidence</h2>
          <p className="text-xs text-[#9AA3B2]">
            Human approval decisions, continuous compliance runs, stored evidence mappings, report exports, and GRC audit trail. Evidence digests and source references come from stored ARES records.
          </p>
        </div>
        {canWrite && (
          <form onSubmit={createRun} className="flex flex-wrap items-end gap-2">
            <div>
              <label htmlFor="run-notes" className="mb-1 block text-xs text-[#9AA3B2]">Run notes (optional)</label>
              <input id="run-notes" className={inputCls} value={runNotes} onChange={(e) => setRunNotes(e.target.value)} placeholder="Reason for evaluation" />
            </div>
            <Btn type="submit" variant="primary" disabled={runBusy}>
              <Icon name="play" className="h-4 w-4" /> {runBusy ? "Running…" : "Run continuous evaluation"}
            </Btn>
          </form>
        )}
      </div>

      <div className="rounded-xl border border-[#252D3E] bg-[#141821] px-4 py-2.5 text-xs text-[#9AA3B2]">
        Scheduled evaluations run in the server background loop (default 15 minutes, configurable via <code className="rounded bg-black/30 px-1 font-mono">ARES_GRC_SCHEDULE_INTERVAL</code>). Scheduled runs broadcast gap notifications when gaps are found. Automated checks distinguish technical verification from human, organizational, and legal assessment; they never substitute for an auditor.
      </div>

      <Card
        title="Approvals"
        subtitle="Risk acceptance, policy publication, policy exceptions, and vendor onboarding require explicit administrator decisions. Requested rationale and decisions are preserved."
        action={
          <select aria-label="Filter approvals by status" className={inputCls} value={approvalFilter} onChange={(e) => setApprovalFilter(e.target.value)}>
            <option value="">All approval statuses</option>
            <option value="pending">Pending</option>
            <option value="approved">Approved</option>
            <option value="rejected">Rejected</option>
          </select>
        }
      >
        {approvals.length === 0 ? (
          <EmptyState icon="shield" title="No approval records" description="Approval requests for risk acceptance, policy publication, policy exceptions, and vendor onboarding will be stored here with their decisions and audit events." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[980px] text-left text-xs">
              <caption className="sr-only">GRC approvals</caption>
              <thead className="text-[#9AA3B2]">
                <tr>
                  <th scope="col" className="px-2 py-2">ID</th>
                  <th scope="col" className="px-2 py-2">Action / record</th>
                  <th scope="col" className="px-2 py-2">Status</th>
                  <th scope="col" className="px-2 py-2">Requested by</th>
                  <th scope="col" className="px-2 py-2">Rationale</th>
                  <th scope="col" className="px-2 py-2">Decision</th>
                  <th scope="col" className="px-2 py-2">Notes</th>
                </tr>
              </thead>
              <tbody>
                {approvals.map((a) => (
                  <tr key={a.id} className="border-t border-[#262D3D] align-top">
                    <td className="px-2 py-2 text-[#9AA3B2]"><span title={a.id}>{shortId(a.id)}</span></td>
                    <td className="px-2 py-2 text-[#F2F4F8]">{label(a.action)}<div className="text-[#9AA3B2]">{label(a.resource_type)} · {shortId(a.resource_id)}</div></td>
                    <td className="px-2 py-2"><Badge tone={grcTone(a.status)}>{label(a.status)}</Badge></td>
                    <td className="px-2 py-2 text-[#CBD2DF]">{a.requested_by || "—"}</td>
                    <td className="max-w-[280px] px-2 py-2 text-[#9AA3B2]">{a.rationale}</td>
                    <td className="px-2 py-2 text-xs">
                      {a.status === "pending" ? (
                        isAdmin ? (
                          <div className="flex flex-wrap gap-1.5">
                            <Btn size="sm" variant="primary" onClick={() => decideApproval(a.id, "approve")}>Approve</Btn>
                            <Btn size="sm" variant="danger" onClick={() => decideApproval(a.id, "reject")}>Reject</Btn>
                          </div>
                        ) : (
                          <span className="text-[#9AA3B2]">Requires administrator decision</span>
                        )
                      ) : (
                        <span className="text-[#9AA3B2]">{a.decided_by || "—"} {a.decided_at ? `· ${fmtDate(a.decided_at)}` : ""}</span>
                      )}
                    </td>
                    <td className="max-w-[200px] px-2 py-2 text-[#9AA3B2]">{a.decision_note || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <Card title="Continuous compliance evaluation runs" subtitle="Each run snapshots deterministic gaps and assessment summary for the current scope.">
        {data.runs.length === 0 ? (
          <EmptyState icon="schedule" title="No evaluation runs stored" description="Use Run continuous evaluation above or trigger an authenticated POST /api/grc/runs. Scheduled runs are created automatically by the background scheduler when the server is running." />
        ) : (
          <div className="space-y-3">
            {data.runs.map((r) => (
              <div key={r.id} className="rounded-lg border border-[#262D3D] bg-[#0B0D12] p-3 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge tone={r.trigger === "scheduled" ? "blue" : "neutral"}>{label(r.trigger)}</Badge>
                    <span className="text-[#CBD2DF]">{fmtDate(r.started_at)}</span>
                    <span className="text-[#9AA3B2]">ID <span title={r.id}>{shortId(r.id)}</span></span>
                  </div>
                  <div className="flex flex-wrap gap-2 text-[#9AA3B2]">
                    <span>Assessed {r.summary?.controls_assessed ?? 0}/{r.summary?.controls_total ?? 0}</span>
                    <span>Effective {r.summary?.effective ?? 0}</span>
                    <span>Unknown {r.summary?.unknown ?? 0}</span>
                    <span>Expired {r.summary?.evidence_expired ?? 0}</span>
                    <span>Gaps {(r.gaps || []).length}</span>
                  </div>
                </div>
                {r.notes && <p className="mt-1 text-[#CBD2DF]">{r.notes}</p>}
                {(r.gaps || []).length > 0 && (
                  <details className="mt-2">
                    <summary className="cursor-pointer font-medium text-[#FCD34D]">Show {r.gaps.length} deterministic gap(s)</summary>
                    <ul className="mt-2 space-y-1">
                      {r.gaps.map((g: any, i: number) => (
                        <li key={`${g.kind}-${g.resource_id}-${i}`} className="flex flex-wrap items-center gap-2 text-[#CBD2DF]">
                          <Badge tone={grcTone(g.severity)}>{g.severity}</Badge>
                          <span className="font-mono text-[11px] text-[#9AA3B2]">{g.kind}</span>
                          <span>{g.message}</span>
                        </li>
                      ))}
                    </ul>
                  </details>
                )}
              </div>
            ))}
          </div>
        )}
      </Card>

      <Card title="GRC reports" subtitle="Markdown, JSON, and CSV exports include scope, framework versions, assessment date, evidence references, unknowns, and limitations. Automated checks never establish certification or legal compliance.">
        {reports.length === 0 ? (
          <EmptyState icon="reports" title="Report catalog unavailable" description="Could not load report types from the server. Refresh to retry." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[620px] text-left text-xs">
              <caption className="sr-only">Available GRC reports</caption>
              <thead className="text-[#9AA3B2]">
                <tr>
                  <th scope="col" className="px-2 py-2">Report</th>
                  <th scope="col" className="px-2 py-2">Type</th>
                  <th scope="col" className="px-2 py-2">Export</th>
                </tr>
              </thead>
              <tbody>
                {reports.map((r) => (
                  <tr key={r.type} className="border-t border-[#262D3D] align-top">
                    <td className="px-2 py-2 text-[#F2F4F8]">{r.title}</td>
                    <td className="px-2 py-2 font-mono text-[11px] text-[#9AA3B2]">{r.type}</td>
                    <td className="px-2 py-2">
                      <div className="flex flex-wrap gap-1.5">
                        {["markdown", "json", "csv"].map((fmt) => (
                          <Btn key={fmt} size="sm" variant="secondary" onClick={() => downloadReport(r.type, fmt)}>
                            <Icon name="download" className="h-3.5 w-3.5" />{fmt === "markdown" ? "MD" : fmt.toUpperCase()}
                          </Btn>
                        ))}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <Card title="Stored evidence mappings" subtitle="Mapping status is derived from expiry; expired links never count as passing evidence. Verification requires stored evidence and a future expiry.">
        {data.evidenceMappings.length === 0 ? (
          <EmptyState icon="reports" title="No evidence mappings in scope" description="Map stored evidence to controls in the Compliance tab. Without evidence, control assessments cannot be effective." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[1050px] text-left text-xs">
              <caption className="sr-only">Evidence mappings with verification controls</caption>
              <thead className="text-[#9AA3B2]">
                <tr>
                  <th scope="col" className="px-2 py-2">Control / evidence</th>
                  <th scope="col" className="px-2 py-2">Digest / source</th>
                  <th scope="col" className="px-2 py-2">Status</th>
                  <th scope="col" className="px-2 py-2">Expires</th>
                  <th scope="col" className="px-2 py-2">Notes</th>
                  {canWrite && <th scope="col" className="px-2 py-2">Verify / update</th>}
                </tr>
              </thead>
              <tbody>
                {data.evidenceMappings.map((e) => {
                  const control = data.controls.find((c) => c.id === e.control_id);
                  const edit = mappingEdits[e.id] || { status: e.status, expires_at: toLocalInput(e.expires_at), notes: e.notes || "" };
                  return (
                    <tr key={e.id} className="border-t border-[#262D3D] align-top">
                      <td className="px-2 py-2">
                        <div className="text-[#F2F4F8]">{control ? `${control.control_id} · ${control.title}` : shortId(e.control_id)}</div>
                        <div className="text-[#9AA3B2]">mapping <span title={e.id}>{shortId(e.id)}</span> · evidence <span title={e.evidence_id}>{shortId(e.evidence_id)}</span> · {label(e.evidence_kind)}</div>
                      </td>
                      <td className="px-2 py-2 text-[#9AA3B2]"><span title={e.evidence_digest}>{shortId(e.evidence_digest)}</span><div>{e.evidence_source || "—"}</div></td>
                      <td className="px-2 py-2"><Badge tone={grcTone(e.status)}>{label(e.status)}</Badge><div className="mt-1 text-[#9AA3B2]">linked by {e.linked_by || "—"}</div></td>
                      <td className={`px-2 py-2 ${isOverdue(e.expires_at) ? "text-[#FCA5A5]" : "text-[#CBD2DF]"}`}>{fmtDate(e.expires_at)}</td>
                      <td className="max-w-[200px] px-2 py-2 text-[#CBD2DF]">{e.notes || "—"}</td>
                      {canWrite && (
                        <td className="px-2 py-2">
                          <div className="space-y-1.5">
                            <div className="flex flex-wrap gap-1.5">
                              <Btn size="sm" variant="secondary" onClick={() => verifyMapping(e.id, "valid")}>Mark valid</Btn>
                              <Btn size="sm" variant="danger" onClick={() => verifyMapping(e.id, "expired")}>Mark expired</Btn>
                              <Btn size="sm" variant="ghost" onClick={() => verifyMapping(e.id, "unverified")}>Unverified</Btn>
                            </div>
                            <input
                              aria-label="New expiry for evidence mapping"
                              type="datetime-local"
                              className={inputCls}
                              value={edit.expires_at}
                              onChange={(ev) => setMappingEdits({ ...mappingEdits, [e.id]: { ...edit, expires_at: ev.target.value } })}
                            />
                            <input
                              aria-label="Verification notes for evidence mapping"
                              className={inputCls}
                              placeholder="Verification notes"
                              value={edit.notes}
                              onChange={(ev) => setMappingEdits({ ...mappingEdits, [e.id]: { ...edit, notes: ev.target.value } })}
                            />
                          </div>
                        </td>
                      )}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <Card title="Stored evidence library" subtitle="Read-only references to evidence artifacts stored in ARES for this workspace. Confidential evidence content is not sent to cloud models automatically.">
        {data.rawEvidence.length === 0 ? (
          <p className="text-xs text-[#9AA3B2]">No evidence artifacts stored. Add evidence from Reports &amp; Evidence or task output; missing evidence remains unknown.</p>
        ) : (
          <div className="max-h-[260px] overflow-auto">
            <table className="w-full text-left text-xs">
              <caption className="sr-only">Stored evidence artifacts</caption>
              <thead className="sticky top-0 bg-[#141821] text-[#9AA3B2]">
                <tr>
                  <th scope="col" className="px-2 py-2">ID</th>
                  <th scope="col" className="px-2 py-2">Title</th>
                  <th scope="col" className="px-2 py-2">Kind</th>
                  <th scope="col" className="px-2 py-2">Source / task</th>
                  <th scope="col" className="px-2 py-2">Digest</th>
                </tr>
              </thead>
              <tbody>
                {data.rawEvidence.map((ev) => (
                  <tr key={ev.id} className="border-t border-[#262D3D] align-top">
                    <td className="px-2 py-2 font-mono text-[11px] text-[#9AA3B2]"><span title={ev.id}>{shortId(ev.id)}</span></td>
                    <td className="px-2 py-2 text-[#F2F4F8]">{ev.title || "—"}</td>
                    <td className="px-2 py-2"><Badge tone="blue">{label(ev.kind)}</Badge></td>
                    <td className="px-2 py-2 text-[#9AA3B2]">{ev.source || "—"}{ev.task_id ? ` · task ${shortId(ev.task_id)}` : ""}</td>
                    <td className="px-2 py-2 font-mono text-[11px] text-[#9AA3B2]"><span title={ev.digest}>{shortId(ev.digest)}</span></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <Card title="GRC audit trail" subtitle={`${grcAudit.length} GRC-related audit event(s) from the server audit log. Times and actors are recorded by the server.`}>
        {grcAudit.length === 0 ? (
          <p className="text-xs text-[#9AA3B2]">No GRC audit events recorded yet. Audit entries are created for GRC mutations, approvals, report exports, and evaluation runs.</p>
        ) : (
          <div className="max-h-[300px] overflow-auto">
            <table className="w-full text-left text-xs">
              <caption className="sr-only">GRC audit trail</caption>
              <thead className="sticky top-0 bg-[#141821] text-[#9AA3B2]">
                <tr>
                  <th scope="col" className="px-2 py-2">When</th>
                  <th scope="col" className="px-2 py-2">Actor</th>
                  <th scope="col" className="px-2 py-2">Tool</th>
                  <th scope="col" className="px-2 py-2">Target</th>
                  <th scope="col" className="px-2 py-2">Command / result</th>
                  <th scope="col" className="px-2 py-2">Status</th>
                </tr>
              </thead>
              <tbody>
                {grcAudit.map((a: any, i: number) => (
                  <tr key={a.id || i} className="border-t border-[#262D3D] align-top">
                    <td className="px-2 py-2 text-[#9AA3B2]">{fmtDate(a.timestamp || a.created_at || a.at)}</td>
                    <td className="px-2 py-2 text-[#CBD2DF]">{a.actor || "—"}</td>
                    <td className="px-2 py-2 font-mono text-[11px] text-[#9AA3B2]">{a.tool}</td>
                    <td className="px-2 py-2 text-[#CBD2DF]">{a.target || "—"}</td>
                    <td className="max-w-[320px] px-2 py-2 text-[#CBD2DF]">{a.command || "—"}{a.result ? ` → ${a.result}` : ""}</td>
                    <td className="px-2 py-2"><Badge tone={a.status === "ok" ? "emerald" : a.status === "denied" ? "red" : "neutral"}>{a.status || "—"}</Badge></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}
