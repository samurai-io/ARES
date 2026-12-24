import React from "react";

export function Icon({ name, className = "h-4 w-4" }: { name: string; className?: string }) {
  const common = {
    className,
    viewBox: "0 0 24 24",
    fill: "none",
    stroke: "currentColor",
    strokeWidth: 1.85,
    strokeLinecap: "round" as const,
    strokeLinejoin: "round" as const,
    "aria-hidden": true as const,
  };
  switch (name) {
    case "home":
      return (
        <svg {...common}>
          <path d="M3 10.5 12 3l9 7.5V20a1 1 0 0 1-1 1h-5.5v-6.5h-5V21H4a1 1 0 0 1-1-1v-9.5Z" />
        </svg>
      );
    case "folder":
      return (
        <svg {...common}>
          <path d="M3 6.5A1.5 1.5 0 0 1 4.5 5h4.2l1.8 2h9A1.5 1.5 0 0 1 21 8.5v9A1.5 1.5 0 0 1 19.5 19h-15A1.5 1.5 0 0 1 3 17.5v-11Z" />
        </svg>
      );
    case "results":
      return (
        <svg {...common}>
          <path d="M9 5H7a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V7a2 2 0 0 0-2-2h-2" />
          <rect x="9" y="3" width="6" height="4" rx="1" />
          <path d="m9 14 2 2 4-4" />
        </svg>
      );
    case "settings":
      return (
        <svg {...common}>
          <circle cx="12" cy="12" r="3" />
          <path d="M19.4 15a1.7 1.7 0 0 0 .3 1.9l.1.1-2.8 2.8-.1-.1a1.7 1.7 0 0 0-1.9-.3 1.7 1.7 0 0 0-1 1.6v.2h-4V21a1.7 1.7 0 0 0-1-1.6 1.7 1.7 0 0 0-1.9.3l-.1.1L4.2 17l.1-.1a1.7 1.7 0 0 0 .3-1.9A1.7 1.7 0 0 0 3 14H2.8v-4H3a1.7 1.7 0 0 0 1.6-1 1.7 1.7 0 0 0-.3-1.9L4.2 7 7 4.2l.1.1a1.7 1.7 0 0 0 1.9.3A1.7 1.7 0 0 0 10 3V2.8h4V3a1.7 1.7 0 0 0 1 1.6 1.7 1.7 0 0 0 1.9-.3l.1-.1L19.8 7l-.1.1a1.7 1.7 0 0 0-.3 1.9 1.7 1.7 0 0 0 1.6 1h.2v4H21a1.7 1.7 0 0 0-1.6 1Z" />
        </svg>
      );
    case "shield":
      return (
        <svg {...common}>
          <path d="M12 3 4.5 6v5.5c0 4.4 3.1 8.1 7.5 9.5 4.4-1.4 7.5-5.1 7.5-9.5V6L12 3Z" />
          <path d="m9 12 2 2 4-4" />
        </svg>
      );
    case "globe":
      return (
        <svg {...common}>
          <circle cx="12" cy="12" r="9" />
          <path d="M3 12h18M12 3a13.5 13.5 0 0 1 0 18M12 3a13.5 13.5 0 0 0 0 18" />
        </svg>
      );
    case "code":
      return (
        <svg {...common}>
          <path d="m8 8-4 4 4 4M16 8l4 4-4 4M13.5 5l-3 14" />
        </svg>
      );
    case "help":
      return (
        <svg {...common}>
          <circle cx="12" cy="12" r="9" />
          <path d="M9.5 9.5a2.5 2.5 0 0 1 4.8.8c0 1.7-2.3 2.1-2.3 3.7" />
          <circle cx="12" cy="17.2" r="0.6" fill="currentColor" stroke="none" />
        </svg>
      );
    case "stop":
      return (
        <svg {...common}>
          <rect x="6" y="6" width="12" height="12" rx="2" fill="currentColor" stroke="none" />
        </svg>
      );
    case "send":
      return (
        <svg {...common}>
          <path d="m22 2-7 20-4-9-9-4 20-7Z" />
          <path d="M22 2 11 13" />
        </svg>
      );
    case "activity":
      return (
        <svg {...common}>
          <path d="M3 12h4l2.5-6 5 12L17 12h4" />
        </svg>
      );
    case "x":
      return (
        <svg {...common}>
          <path d="M18 6 6 18M6 6l12 12" />
        </svg>
      );
    case "logout":
      return (
        <svg {...common}>
          <path d="M10 4H5v16h5M14 8l4 4-4 4M18 12H9" />
        </svg>
      );
    case "check":
      return (
        <svg {...common}>
          <path d="m5 12 4.5 4.5L19 7" />
        </svg>
      );
    case "alert":
      return (
        <svg {...common}>
          <path d="M12 3 2.5 20h19L12 3Z" />
          <path d="M12 9v5M12 17.2h.01" />
        </svg>
      );
    case "info":
      return (
        <svg {...common}>
          <circle cx="12" cy="12" r="9" />
          <path d="M12 11v5M12 8h.01" />
        </svg>
      );
    case "chevron":
      return (
        <svg {...common}>
          <path d="m9 18 6-6-6-6" />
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

export function BrandMark({ size = "md" }: { size?: "sm" | "md" }) {
  const cls = size === "sm" ? "h-8 w-8 rounded-lg text-sm" : "h-9 w-9 rounded-xl text-base";
  return (
    <span
      className={`inline-flex shrink-0 items-center justify-center bg-[#0f6b5d] font-bold tracking-tight text-white shadow-sm ${cls}`}
      aria-hidden="true"
    >
      A
    </span>
  );
}

export function TonePill({
  children,
  tone = "neutral",
  icon,
}: {
  children: React.ReactNode;
  tone?: "neutral" | "safe" | "warn" | "danger" | "info";
  icon?: string;
}) {
  const map: Record<string, string> = {
    neutral: "border-[#dce2df] bg-[#eff2f1] text-[#33443f]",
    safe: "border-[#a7d7ce] bg-[#e7f4f1] text-[#0c5449]",
    warn: "border-[#f3cf8d] bg-[#fef9ec] text-[#7a4f06]",
    danger: "border-[#f1b6b1] bg-[#fef3f2] text-[#912018]",
    info: "border-[#bae0f5] bg-[#f0f9ff] text-[#075985]",
  };
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium leading-5 ${map[tone]}`}>
      {icon && <Icon name={icon} className="h-3.5 w-3.5 shrink-0" />}
      {children}
    </span>
  );
}

export function Btn({
  children,
  variant = "secondary",
  className = "",
  ...rest
}: React.ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: "primary" | "secondary" | "danger" | "dangerSolid" | "ghost";
}) {
  const map: Record<string, string> = {
    primary: "border border-[#0f6b5d] bg-[#0f6b5d] text-white hover:bg-[#0b5348] disabled:border-[#c9d3ce] disabled:bg-[#dce2df] disabled:text-[#42524e] disabled:opacity-100",
    secondary: "border border-[#c9d3ce] bg-white text-[#14211e] hover:bg-[#eff2f1] disabled:opacity-60",
    danger: "border border-[#f1b6b1] bg-white text-[#b42318] hover:bg-[#fef3f2] disabled:opacity-60",
    dangerSolid: "border border-[#b42318] bg-[#b42318] text-white hover:bg-[#912018] disabled:opacity-60",
    ghost: "border border-transparent bg-transparent text-[#42524e] hover:bg-[#eff2f1] hover:text-[#14211e] disabled:opacity-60",
  };
  return (
    <button
      {...rest}
      className={`inline-flex min-h-[40px] items-center justify-center gap-2 rounded-lg px-3.5 py-2 text-sm font-medium transition disabled:cursor-not-allowed ${map[variant]} ${className}`}
    >
      {children}
    </button>
  );
}

export const inputClass =
  "min-h-[42px] w-full rounded-lg border border-[#b8c3be] bg-white px-3.5 py-2 text-sm text-[#14211e] placeholder:text-[#5a6b66] focus:border-[#0f6b5d]";

/** Renders basic markdown (bold, italic, inline code, bullets, numbered lines) safely as React nodes. */
export function PlainMessage({ text }: { text: string }) {
  const blocks = text.split(/\n{2,}/);
  const renderInline = (line: string, keyPrefix: string) => {
    const parts = line.split(/(\*\*[^*]+\*\*|`[^`]+`|\*[^*]+\*)/g);
    return parts.map((part, i) => {
      if (part.startsWith("**") && part.endsWith("**") && part.length > 4) {
        return <strong key={`${keyPrefix}-b-${i}`} className="font-semibold text-[#14211e]">{part.slice(2, -2)}</strong>;
      }
      if (part.startsWith("`") && part.endsWith("`") && part.length > 2) {
        return (
          <code key={`${keyPrefix}-c-${i}`} className="rounded border border-[#dce2df] bg-[#eff2f1] px-1.5 py-0.5 font-mono text-[13px] text-[#14211e]">
            {part.slice(1, -1)}
          </code>
        );
      }
      if (part.startsWith("*") && part.endsWith("*") && part.length > 2) {
        return <em key={`${keyPrefix}-i-${i}`} className="italic text-[#42524e]">{part.slice(1, -1)}</em>;
      }
      return <React.Fragment key={`${keyPrefix}-t-${i}`}>{part}</React.Fragment>;
    });
  };
  return (
    <div className="space-y-2.5 text-[14.5px] leading-relaxed text-[#1f2f2b]">
      {blocks.map((block, bi) => {
        const lines = block.split("\n").filter((l) => l.trim().length > 0);
        if (!lines.length) return null;
        if (lines.every((l) => /^[-*]\s+/.test(l.trim()))) {
          return (
            <ul key={`blk-${bi}`} className="list-disc space-y-1 pl-5">
              {lines.map((l, li) => (
                <li key={`li-${bi}-${li}`}>{renderInline(l.trim().replace(/^[-*]\s+/, ""), `u-${bi}-${li}`)}</li>
              ))}
            </ul>
          );
        }
        if (lines.every((l) => /^\d+\.\s+/.test(l.trim()))) {
          return (
            <ol key={`blk-${bi}`} className="list-decimal space-y-1 pl-5">
              {lines.map((l, li) => (
                <li key={`ol-${bi}-${li}`}>{renderInline(l.trim().replace(/^\d+\.\s+/, ""), `o-${bi}-${li}`)}</li>
              ))}
            </ol>
          );
        }
        return (
          <p key={`blk-${bi}`} className="whitespace-pre-wrap">
            {lines.map((l, li) => (
              <React.Fragment key={`p-${bi}-${li}`}>
                {li > 0 && <br />}
                {renderInline(l, `p-${bi}-${li}`)}
              </React.Fragment>
            ))}
          </p>
        );
      })}
    </div>
  );
}
