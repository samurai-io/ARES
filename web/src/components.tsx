import React from "react";

export function Icon({ name, className = "h-4 w-4" }: { name: string; className?: string }) {
  const common = {
    className,
    viewBox: "0 0 24 24",
    fill: "none",
    stroke: "currentColor",
    strokeWidth: 1.8,
    strokeLinecap: "round" as const,
    strokeLinejoin: "round" as const,
    "aria-hidden": true,
  };
  switch (name) {
    case "dashboard":
      return (
        <svg {...common}>
          <rect x="3" y="3" width="7" height="7" rx="1.5" />
          <rect x="14" y="3" width="7" height="7" rx="1.5" />
          <rect x="3" y="14" width="7" height="7" rx="1.5" />
          <rect x="14" y="14" width="7" height="7" rx="1.5" />
        </svg>
      );
    case "chat":
      return (
        <svg {...common}>
          <path d="M21 12a8 8 0 0 1-8 8H7l-4 2 1.2-4.2A8 8 0 1 1 21 12Z" />
        </svg>
      );
    case "target":
      return (
        <svg {...common}>
          <circle cx="12" cy="12" r="8" />
          <circle cx="12" cy="12" r="3" />
          <path d="M12 2v3M12 19v3M2 12h3M19 12h3" />
        </svg>
      );
    case "bug":
      return (
        <svg {...common}>
          <path d="M8 6a4 4 0 0 1 8 0" />
          <rect x="7" y="8" width="10" height="12" rx="5" />
          <path d="M3 11h4M17 11h4M4 17h3M17 17h3M12 8v12" />
        </svg>
      );
    case "activity":
      return (
        <svg {...common}>
          <path d="M3 12h4l2.5-6 5 12L17 12h4" />
        </svg>
      );
    case "network":
      return (
        <svg {...common}>
          <rect x="9" y="3" width="6" height="5" rx="1" />
          <rect x="3" y="16" width="6" height="5" rx="1" />
          <rect x="15" y="16" width="6" height="5" rx="1" />
          <path d="M12 8v4M6 16v-2h12v2" />
        </svg>
      );
    case "sparkles":
      return (
        <svg {...common}>
          <path d="m12 3 1.4 3.8L17 8.2l-3.6 1.4L12 13.5l-1.4-3.9L7 8.2l3.6-1.4L12 3Z" />
          <path d="m19 14 .8 2.2L22 17l-2.2.8L19 20l-.8-2.2L16 17l2.2-.8L19 14ZM5 13l.7 1.8L7.5 15.5l-1.8.7L5 18l-.7-1.8L2.5 15.5l1.8-.7L5 13Z" />
        </svg>
      );
    case "plug":
      return (
        <svg {...common}>
          <path d="M9 2v5M15 2v5M6 7h12v4a6 6 0 0 1-12 0V7ZM12 17v5" />
        </svg>
      );
    case "shield":
      return (
        <svg {...common}>
          <path d="M12 3 4.5 6v5.5c0 4.4 3.1 8.1 7.5 9.5 4.4-1.4 7.5-5.1 7.5-9.5V6L12 3Z" />
          <path d="m9 12 2 2 4-4" />
        </svg>
      );
    case "list":
      return (
        <svg {...common}>
          <path d="M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01" />
        </svg>
      );
    case "settings":
      return (
        <svg {...common}>
          <circle cx="12" cy="12" r="3" />
          <path d="M19.4 15a1.7 1.7 0 0 0 .3 1.9l.1.1-2.8 2.8-.1-.1a1.7 1.7 0 0 0-1.9-.3 1.7 1.7 0 0 0-1 1.6v.2h-4V21a1.7 1.7 0 0 0-1-1.6 1.7 1.7 0 0 0-1.9.3l-.1.1L4.2 17l.1-.1a1.7 1.7 0 0 0 .3-1.9A1.7 1.7 0 0 0 3 14H2.8v-4H3a1.7 1.7 0 0 0 1.6-1 1.7 1.7 0 0 0-.3-1.9L4.2 7 7 4.2l.1.1a1.7 1.7 0 0 0 1.9.3A1.7 1.7 0 0 0 10 3V2.8h4V3a1.7 1.7 0 0 0 1 1.6 1.7 1.7 0 0 0 1.9-.3l.1-.1L19.8 7l-.1.1a1.7 1.7 0 0 0-.3 1.9 1.7 1.7 0 0 0 1.6 1h.2v4H21a1.7 1.7 0 0 0-1.6 1Z" />
        </svg>
      );
    case "menu":
      return (
        <svg {...common}>
          <path d="M4 6h16M4 12h16M4 18h16" />
        </svg>
      );
    case "search":
      return (
        <svg {...common}>
          <circle cx="11" cy="11" r="7" />
          <path d="m20 20-4-4" />
        </svg>
      );
    case "refresh":
      return (
        <svg {...common}>
          <path d="M20 11a8 8 0 0 0-14.8-3M4 4v4h4M4 13a8 8 0 0 0 14.8 3M20 20v-4h-4" />
        </svg>
      );
    case "stop":
      return (
        <svg {...common}>
          <rect x="5" y="5" width="14" height="14" rx="2" />
        </svg>
      );
    case "logout":
      return (
        <svg {...common}>
          <path d="M10 4H5v16h5M14 8l4 4-4 4M18 12H9" />
        </svg>
      );
    case "user":
      return (
        <svg {...common}>
          <circle cx="12" cy="8" r="4" />
          <path d="M4 21a8 8 0 0 1 16 0" />
        </svg>
      );
    case "plus":
      return (
        <svg {...common}>
          <path d="M12 5v14M5 12h14" />
        </svg>
      );
    case "download":
      return (
        <svg {...common}>
          <path d="M12 3v12M7 10l5 5 5-5M4 21h16" />
        </svg>
      );
    case "chevron":
      return (
        <svg {...common}>
          <path d="m9 18 6-6-6-6" />
        </svg>
      );
    case "check":
      return (
        <svg {...common}>
          <path d="m5 12 4.5 4.5L19 7" />
        </svg>
      );
    case "clock":
      return (
        <svg {...common}>
          <circle cx="12" cy="12" r="9" />
          <path d="M12 7v5l3 2" />
        </svg>
      );
    case "alert":
      return (
        <svg {...common}>
          <path d="M12 3 2.5 20h19L12 3Z" />
          <path d="M12 9v5M12 17h.01" />
        </svg>
      );
    case "archive":
      return (
        <svg {...common}>
          <rect x="3" y="4" width="18" height="4" rx="1" />
          <path d="M5 8v11h14V8M10 12h4" />
        </svg>
      );
    case "zap":
      return (
        <svg {...common}>
          <path d="M13 2 4 14h7l-1 8 9-12h-7l1-8Z" />
        </svg>
      );
    case "layers":
      return (
        <svg {...common}>
          <path d="m12 3 9 5-9 5-9-5 9-5ZM3 13l9 5 9-5M3 17l9 5 9-5" />
        </svg>
      );
    case "file":
      return (
        <svg {...common}>
          <path d="M14 3H6v18h12V7l-4-4Z" />
          <path d="M14 3v4h4M9 12h6M9 16h6" />
        </svg>
      );
    case "filter":
      return (
        <svg {...common}>
          <path d="M3 5h18l-7 8v6l-4 2v-8L3 5Z" />
        </svg>
      );
    case "copy":
      return (
        <svg {...common}>
          <rect x="8" y="8" width="12" height="12" rx="2" />
          <path d="M16 8V5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h3" />
        </svg>
      );
    default:
      return (
        <svg {...common}>
          <circle cx="12" cy="12" r="8" />
        </svg>
      );
  }
}

export function Badge({
  children,
  tone = "slate",
}: {
  children: React.ReactNode;
  tone?: "slate" | "cyan" | "emerald" | "amber" | "rose";
}) {
  const map: Record<string, string> = {
    slate: "border-[#e5e7eb] bg-[#f5f6f7] text-neutral-600",
    cyan: "border-sky-200 bg-sky-50 text-sky-700",
    emerald: "border-emerald-200 bg-emerald-50 text-emerald-700",
    amber: "border-amber-200 bg-amber-50 text-amber-700",
    rose: "border-rose-200 bg-rose-50 text-rose-600",
  };
  const dot: Record<string, string> = {
    slate: "bg-neutral-400",
    cyan: "bg-sky-500",
    emerald: "bg-emerald-500",
    amber: "bg-amber-500",
    rose: "bg-rose-500",
  };
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[11px] font-medium leading-4 ${map[tone]}`}>
      <span className={`h-1.5 w-1.5 rounded-full ${dot[tone]}`} />
      {children}
    </span>
  );
}

export function Card({
  title,
  subtitle,
  action,
  children,
  className = "",
}: {
  title?: string;
  subtitle?: string;
  action?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <section className={`overflow-hidden rounded-xl border border-[#e6e8eb] bg-white shadow-[0_1px_2px_rgba(16,24,40,0.03)] ${className}`}>
      {(title || action) && (
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#eef0f2] px-4 py-3.5">
          <div className="min-w-0">
            {title && <h2 className="text-[13px] font-semibold text-neutral-900">{title}</h2>}
            {subtitle && <p className="mt-0.5 text-[11px] leading-4 text-neutral-500">{subtitle}</p>}
          </div>
          {action}
        </div>
      )}
      <div className="p-4">{children}</div>
    </section>
  );
}

export function Button({
  children,
  variant = "default",
  className = "",
  ...rest
}: React.ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: "default" | "primary" | "danger" | "ghost";
}) {
  const styles: Record<string, string> = {
    default: "border border-[#e2e5e9] bg-white text-neutral-700 hover:bg-[#f7f8f9] hover:text-neutral-900",
    primary: "border border-neutral-900 bg-neutral-900 text-white hover:bg-neutral-800",
    danger: "border border-rose-200 bg-white text-rose-600 hover:bg-rose-50",
    ghost: "border border-transparent bg-transparent text-neutral-600 hover:bg-neutral-100 hover:text-neutral-900",
  };
  return (
    <button
      {...rest}
      className={`inline-flex items-center justify-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition disabled:cursor-not-allowed disabled:opacity-45 ${styles[variant]} ${className}`}
    >
      {children}
    </button>
  );
}

export const fieldCls =
  "rounded-lg border border-[#e2e5e9] bg-white px-3 py-2 text-xs text-neutral-900 placeholder:text-neutral-400 focus:border-neutral-400 focus:outline-none focus:ring-2 focus:ring-neutral-900/5";

export const inputCls = `w-full ${fieldCls}`;

export function statusTone(status: string): "slate" | "cyan" | "emerald" | "amber" | "rose" {
  switch (status?.toLowerCase()) {
    case "completed":
    case "verified":
    case "closed":
    case "approved":
    case "satisfied":
    case "ready":
      return "emerald";
    case "running":
    case "half_open":
    case "open":
    case "needs_review":
      return "cyan";
    case "paused":
    case "pending":
    case "candidate":
    case "shadow":
      return "amber";
    case "failed":
    case "cancelled":
    case "denied":
    case "refuted":
    case "rejected":
    case "block":
      return "rose";
    default:
      return "slate";
  }
}

export function SimpleGraphSVG({
  nodes,
  edges,
}: {
  nodes: { id: string; label: string; group: string }[];
  edges: { from: string; to: string; label?: string }[];
}) {
  if (!nodes.length) {
    return <p className="py-10 text-center text-xs text-neutral-400">No graph nodes yet. Add assets or run a task to populate this graph.</p>;
  }
  const width = 920;
  const height = 340;
  const cx = width / 2;
  const cy = height / 2;
  const rx = 380;
  const ry = 122;
  const pos = new Map<string, { x: number; y: number }>();
  nodes.forEach((n, i) => {
    const angle = (2 * Math.PI * i) / Math.max(nodes.length, 1) - Math.PI / 2;
    pos.set(n.id, { x: cx + Math.cos(angle) * rx, y: cy + Math.sin(angle) * ry });
  });
  const color = (g: string) => {
    if (g === "goal" || g === "domain" || g === "task") return "#0ea5e9";
    if (g === "intent" || g === "service" || g === "ip") return "#10b981";
    if (g === "finding" || g === "endpoint") return "#f43f5e";
    if (g === "company" || g === "repo") return "#8b5cf6";
    return "#f59e0b";
  };
  return (
    <div className="overflow-x-auto rounded-lg border border-[#eef0f2] bg-[#fbfcfd] p-2">
      <svg viewBox={`0 0 ${width} ${height}`} className="h-[280px] w-full min-w-[600px]">
        {edges.map((e, i) => {
          const a = pos.get(e.from);
          const b = pos.get(e.to);
          if (!a || !b) return null;
          return (
            <g key={i}>
              <line x1={a.x} y1={a.y} x2={b.x} y2={b.y} stroke="#d8dee6" strokeWidth={1.5} />
              {e.label && (
                <text x={(a.x + b.x) / 2} y={(a.y + b.y) / 2 - 4} fill="#94a3b8" fontSize={9} textAnchor="middle">
                  {e.label}
                </text>
              )}
            </g>
          );
        })}
        {nodes.map((n) => {
          const p = pos.get(n.id)!;
          return (
            <g key={n.id} transform={`translate(${p.x},${p.y})`}>
              <circle r={13} fill="#ffffff" stroke={color(n.group)} strokeWidth={2} />
              <circle r={4} fill={color(n.group)} />
              <text y={27} fill="#475569" fontSize={10} textAnchor="middle">
                {n.label.length > 24 ? n.label.slice(0, 24) + "…" : n.label}
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}

export function StatCard({
  label,
  value,
  hint,
  icon,
  tone = "slate",
}: {
  label: string;
  value: React.ReactNode;
  hint?: string;
  icon?: string;
  tone?: "slate" | "cyan" | "emerald" | "amber" | "rose";
}) {
  const iconTone: Record<string, string> = {
    slate: "bg-neutral-100 text-neutral-600",
    cyan: "bg-sky-50 text-sky-600",
    emerald: "bg-emerald-50 text-emerald-600",
    amber: "bg-amber-50 text-amber-600",
    rose: "bg-rose-50 text-rose-600",
  };
  const valueTone: Record<string, string> = {
    slate: "text-neutral-950",
    cyan: "text-sky-600",
    emerald: "text-emerald-600",
    amber: "text-amber-600",
    rose: "text-rose-600",
  };
  return (
    <div className="rounded-xl border border-[#e6e8eb] bg-white p-4 shadow-[0_1px_2px_rgba(16,24,40,0.03)]">
      <div className="flex items-center justify-between gap-2">
        <div className="text-[12px] font-medium text-neutral-500">{label}</div>
        {icon && (
          <span className={`flex h-7 w-7 items-center justify-center rounded-lg ${iconTone[tone]}`}>
            <Icon name={icon} className="h-3.5 w-3.5" />
          </span>
        )}
      </div>
      <div className={`mt-2 text-2xl font-semibold tracking-tight ${valueTone[tone]}`}>{value}</div>
      {hint && <div className="mt-1 truncate text-[11px] text-neutral-400">{hint}</div>}
    </div>
  );
}

export function BarList({
  items,
  empty = "No data yet.",
}: {
  items: { label: string; value: number; sub?: string; color?: string }[];
  empty?: string;
}) {
  const max = Math.max(1, ...items.map((i) => i.value));
  if (!items.length) return <p className="py-6 text-center text-xs text-neutral-400">{empty}</p>;
  return (
    <div className="space-y-3">
      {items.map((it) => (
        <div key={it.label}>
          <div className="mb-1 flex items-center justify-between gap-2 text-xs">
            <span className="truncate font-medium text-neutral-700">{it.label}</span>
            <span className="shrink-0 tabular-nums text-neutral-500">
              {it.value.toLocaleString()}
              {it.sub ? <span className="ml-1 text-neutral-400">{it.sub}</span> : null}
            </span>
          </div>
          <div className="h-2 overflow-hidden rounded-full bg-neutral-100">
            <div
              className="h-full rounded-full"
              style={{ width: `${Math.max(3, (it.value / max) * 100)}%`, background: it.color || "#171717" }}
            />
          </div>
        </div>
      ))}
    </div>
  );
}
