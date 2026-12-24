import React, { useEffect, useState } from "react";
import { TERMS } from "../lib/glossary";
import { Icon } from "./icons";

export type Tone = "neutral" | "blue" | "red" | "amber" | "emerald";

export function Badge({
  children,
  tone = "neutral",
  icon,
  className = "",
}: {
  children: React.ReactNode;
  tone?: Tone;
  icon?: string;
  className?: string;
}) {
  const styles: Record<Tone, string> = {
    neutral: "border-[#2D3648] bg-[#1B212E] text-[#CBD2DF]",
    blue: "border-[#3B82F6]/45 bg-[#3B82F6]/15 text-[#93C5FD]",
    red: "border-[#EF4444]/45 bg-[#EF4444]/15 text-[#FCA5A5]",
    amber: "border-[#F59E0B]/45 bg-[#F59E0B]/15 text-[#FCD34D]",
    emerald: "border-[#10B981]/45 bg-[#10B981]/15 text-[#6EE7B7]",
  };
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium leading-5 ${styles[tone]} ${className}`}>
      {icon && <Icon name={icon} className="h-3.5 w-3.5 shrink-0" />}
      {children}
    </span>
  );
}

export function statusBadge(status: string): { tone: Tone; icon: string } {
  switch ((status || "").toLowerCase()) {
    case "completed":
    case "verified":
    case "confirmed":
    case "approved":
    case "satisfied":
    case "ready":
    case "closed":
    case "ok":
    case "executed":
      return { tone: "emerald", icon: "check" };
    case "running":
    case "queued":
    case "open":
    case "half_open":
    case "needs_review":
      return { tone: "blue", icon: "traffic" };
    case "paused":
    case "pending":
    case "pending_approval":
    case "candidate":
    case "shadow":
    case "incomplete":
      return { tone: "amber", icon: "schedule" };
    case "critical":
    case "failed":
    case "cancelled":
    case "denied":
    case "refuted":
    case "rejected":
    case "revoked":
    case "block":
    case "error":
      return { tone: "red", icon: "alert" };
    case "high":
      return { tone: "red", icon: "alert" };
    case "medium":
      return { tone: "amber", icon: "info" };
    case "low":
      return { tone: "blue", icon: "info" };
    default:
      return { tone: "neutral", icon: "info" };
  }
}

export function Card({
  title,
  subtitle,
  action,
  children,
  className = "",
}: {
  title?: React.ReactNode;
  subtitle?: string;
  action?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <section className={`overflow-hidden rounded-xl border border-[#262D3D] bg-[#141821] ${className}`}>
      {(title || action) && (
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#262D3D] px-5 py-3.5">
          <div className="min-w-0">
            {title && <h2 className="text-[15px] font-semibold text-[#F2F4F8]">{title}</h2>}
            {subtitle && <p className="mt-0.5 text-xs text-[#9AA3B2]">{subtitle}</p>}
          </div>
          {action}
        </div>
      )}
      <div className="p-5">{children}</div>
    </section>
  );
}

export function Btn({
  children,
  variant = "secondary",
  size = "md",
  className = "",
  ...rest
}: React.ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: "primary" | "secondary" | "danger" | "dangerSolid" | "ghost";
  size?: "sm" | "md" | "lg";
}) {
  const sizes = {
    sm: "min-h-[34px] px-3 py-1.5 text-xs",
    md: "min-h-[38px] px-3.5 py-2 text-sm",
    lg: "min-h-[44px] px-5 py-2.5 text-sm",
  };
  const styles = {
    primary: "border border-[#3B82F6]/60 bg-[#2563EB] text-white hover:bg-[#1D4ED8] disabled:border-[#262D3D] disabled:bg-[#1B212E] disabled:text-[#9AA3B2]",
    secondary: "border border-[#374157] bg-[#1B212E] text-[#F2F4F8] hover:border-[#4B5873] hover:bg-[#232B3C] disabled:opacity-50",
    danger: "border border-[#EF4444]/50 bg-[#EF4444]/10 text-[#FCA5A5] hover:bg-[#EF4444]/20 disabled:opacity-50",
    dangerSolid: "border border-[#EF4444]/60 bg-[#DC2626] text-white hover:bg-[#B91C1C] disabled:opacity-50",
    ghost: "border border-transparent bg-transparent text-[#9AA3B2] hover:bg-[#1B212E] hover:text-[#F2F4F8] disabled:opacity-50",
  };
  return (
    <button
      {...rest}
      className={`inline-flex items-center justify-center gap-2 rounded-lg font-medium transition disabled:cursor-not-allowed ${sizes[size]} ${styles[variant]} ${className}`}
    >
      {children}
    </button>
  );
}

export const inputCls =
  "min-h-[40px] w-full rounded-lg border border-[#374157] bg-[#0B0D12] px-3 py-1.5 leading-normal text-sm text-[#F2F4F8] placeholder:text-[#9AA3B2]/80 focus:border-[#3B82F6]";

export function TermHint({ term, text }: { term: string; text?: string }) {
  const def = text || TERMS[term.toLowerCase()];
  if (!def) return null;
  return (
    <span
      tabIndex={0}
      title={def}
      aria-label={`${term}: ${def}`}
      className="group relative ml-1 inline-flex h-4 w-4 cursor-help items-center justify-center rounded-full border border-[#374157] text-[10px] font-semibold text-[#9AA3B2] hover:border-[#3B82F6] hover:text-[#93C5FD]"
    >
      ?
      <span
        role="tooltip"
        className="pointer-events-none invisible absolute bottom-full left-1/2 z-50 mb-2 w-60 -translate-x-1/2 rounded-lg border border-[#374157] bg-[#0B0D12] px-3 py-2 text-left text-xs font-normal leading-snug text-[#F2F4F8] opacity-0 shadow-xl transition group-hover:visible group-hover:opacity-100 group-focus:visible group-focus:opacity-100"
      >
        {def}
      </span>
    </span>
  );
}

export function LoadingState({ label = "Loading…" }: { label?: string }) {
  return (
    <div role="status" aria-live="polite" className="rounded-xl border border-[#262D3D] bg-[#141821] p-8 text-center">
      <div className="mx-auto mb-3 h-6 w-6 animate-spin rounded-full border-2 border-[#374157] border-t-[#3B82F6]" aria-hidden="true" />
      <p className="text-sm text-[#9AA3B2]">{label}</p>
    </div>
  );
}

export function EmptyState({
  icon = "info",
  title,
  description,
  action,
}: {
  icon?: string;
  title: string;
  description: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-[#374157] bg-[#141821]/60 px-6 py-12 text-center">
      <span className="mb-3 flex h-11 w-11 items-center justify-center rounded-xl border border-[#262D3D] bg-[#1B212E] text-[#60A5FA]">
        <Icon name={icon} className="h-5 w-5" />
      </span>
      <h3 className="text-sm font-semibold text-[#F2F4F8]">{title}</h3>
      <p className="mt-1 max-w-md text-sm text-[#9AA3B2]">{description}</p>
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function ErrorState({
  message,
  onRetry,
}: {
  message: string;
  onRetry?: () => void;
}) {
  return (
    <div role="alert" className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[#EF4444]/45 bg-[#EF4444]/10 px-4 py-3 text-sm text-[#FCA5A5]">
      <div className="flex items-start gap-2.5">
        <Icon name="alert" className="mt-0.5 h-4 w-4 shrink-0" />
        <span>{message}</span>
      </div>
      {onRetry && (
        <Btn variant="secondary" size="sm" onClick={onRetry}>
          Try again
        </Btn>
      )}
    </div>
  );
}

export function Modal({
  open,
  title,
  subtitle,
  onClose,
  children,
}: {
  open: boolean;
  title: string;
  subtitle?: string;
  onClose: () => void;
  children: React.ReactNode;
}) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4" role="dialog" aria-modal="true" aria-label={title}>
      <button type="button" aria-label="Close dialog" className="fixed inset-0 bg-black/65 backdrop-blur-[1px]" onClick={onClose} />
      <div className="relative z-10 max-h-[90vh] w-full max-w-2xl overflow-y-auto rounded-2xl border border-[#374157] bg-[#141821] shadow-2xl">
        <div className="flex items-start justify-between gap-3 border-b border-[#262D3D] px-5 py-4">
          <div>
            <h2 className="text-base font-semibold text-[#F2F4F8]">{title}</h2>
            {subtitle && <p className="mt-0.5 text-xs text-[#9AA3B2]">{subtitle}</p>}
          </div>
          <button
            type="button"
            aria-label="Close dialog"
            onClick={onClose}
            className="flex h-8 w-8 items-center justify-center rounded-lg text-[#9AA3B2] hover:bg-[#1B212E] hover:text-[#F2F4F8]"
          >
            <Icon name="x" className="h-4 w-4" />
          </button>
        </div>
        <div className="p-5">{children}</div>
      </div>
    </div>
  );
}

export function BarList({
  items,
  empty = "No data recorded yet.",
}: {
  items: { label: string; value: number; color?: string }[];
  empty?: string;
}) {
  if (!items.length) return <p className="py-6 text-center text-sm text-[#9AA3B2]">{empty}</p>;
  const max = Math.max(1, ...items.map((i) => i.value));
  return (
    <div className="space-y-3">
      {items.map((it) => (
        <div key={it.label}>
          <div className="mb-1 flex items-center justify-between gap-2 text-xs">
            <span className="truncate font-medium text-[#F2F4F8]">{it.label}</span>
            <span className="shrink-0 tabular-nums text-[#9AA3B2]">{it.value.toLocaleString()}</span>
          </div>
          <div className="h-2 overflow-hidden rounded-full bg-[#0B0D12]">
            <div className="h-full rounded-full" style={{ width: `${Math.max(4, (it.value / max) * 100)}%`, background: it.color || "#3B82F6" }} />
          </div>
        </div>
      ))}
    </div>
  );
}

export function GraphSVG({
  nodes,
  edges,
  legend,
}: {
  nodes: { id: string; label: string; group: string }[];
  edges: { from: string; to: string; label?: string }[];
  legend?: { color: string; label: string }[];
}) {
  const [selected, setSelected] = useState<string | null>(null);
  if (!nodes.length) {
    return <EmptyState icon="graph" title="No graph nodes yet" description="Add assets or run a task to map relationships here." />;
  }
  const w = 960;
  const h = 400;
  const cx = w / 2;
  const cy = h / 2;
  const rx = 390;
  const ry = 148;
  const pos = new Map<string, { x: number; y: number }>();
  nodes.forEach((n, i) => {
    const a = (2 * Math.PI * i) / Math.max(nodes.length, 1) - Math.PI / 2;
    pos.set(n.id, { x: cx + Math.cos(a) * rx, y: cy + Math.sin(a) * ry });
  });
  const color = (g: string) => {
    if (g === "finding" || g === "endpoint") return "#EF4444";
    if (g === "goal" || g === "domain" || g === "task") return "#3B82F6";
    if (g === "intent" || g === "service" || g === "ip") return "#10B981";
    return "#F59E0B";
  };
  const activeNode = nodes.find((n) => n.id === selected);
  return (
    <div className="space-y-3">
      <div className="overflow-x-auto rounded-xl border border-[#262D3D] bg-[#0B0D12] p-2">
        <svg viewBox={`0 0 ${w} ${h}`} className="h-[310px] w-full min-w-[600px]" role="img" aria-label="Exploration and asset relationship graph">
          {edges.map((e, i) => {
            const a = pos.get(e.from);
            const b = pos.get(e.to);
            if (!a || !b) return null;
            return (
              <g key={i}>
                <line x1={a.x} y1={a.y} x2={b.x} y2={b.y} stroke="#374157" strokeWidth={1.5} />
                {e.label && (
                  <text
                    x={a.x + (b.x - a.x) * 0.36}
                    y={a.y + (b.y - a.y) * 0.36 - 6}
                    fill="#CBD2DF"
                    stroke="#0B0D12"
                    strokeWidth={4}
                    paintOrder="stroke"
                    fontSize={10}
                    textAnchor="middle"
                  >
                    {e.label}
                  </text>
                )}
              </g>
            );
          })}
          {nodes.map((n) => {
            const p = pos.get(n.id)!;
            const c = color(n.group);
            return (
              <g
                key={n.id}
                transform={`translate(${p.x},${p.y})`}
                className="cursor-pointer"
                onClick={() => setSelected(n.id === selected ? null : n.id)}
              >
                <circle r={selected === n.id ? 16 : 13} fill="#141821" stroke={c} strokeWidth={selected === n.id ? 3 : 2} />
                <circle r={4} fill={c} />
                <text
                  y={29}
                  fill="#F2F4F8"
                  stroke="#0B0D12"
                  strokeWidth={4}
                  paintOrder="stroke"
                  fontSize={10.5}
                  textAnchor="middle"
                >
                  {n.label.length > 18 ? n.label.slice(0, 18) + "…" : n.label}
                </text>
              </g>
            );
          })}
        </svg>
      </div>
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-[#9AA3B2]">
        <div className="flex flex-wrap gap-3">
          {(legend || [
            { color: "text-[#60A5FA]", label: "Goal / Task / Domain" },
            { color: "text-[#34D399]", label: "Intent / IP / Service" },
            { color: "text-[#F87171]", label: "Finding / Endpoint" },
            { color: "text-[#FCD34D]", label: "Fact / Other" },
          ]).map((it) => (
            <span key={it.label}><strong className={it.color}>●</strong> {it.label}</span>
          ))}
        </div>
        {activeNode && (
          <span className="rounded-lg border border-[#262D3D] bg-[#1B212E] px-2.5 py-1 text-[#F2F4F8]">
            Selected ({activeNode.group}): {activeNode.label}
          </span>
        )}
      </div>
    </div>
  );
}
