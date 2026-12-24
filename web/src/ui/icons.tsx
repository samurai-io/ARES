import React from "react";

export function Icon({ name, className = "h-4 w-4" }: { name: string; className?: string }) {
  const c = {
    className,
    viewBox: "0 0 24 24",
    fill: "none",
    stroke: "currentColor",
    strokeWidth: 1.8,
    strokeLinecap: "round" as const,
    strokeLinejoin: "round" as const,
    "aria-hidden": true as const,
  };
  switch (name) {
    case "dashboard":
      return <svg {...c}><rect x="3" y="3" width="7" height="7" rx="1.5" /><rect x="14" y="3" width="7" height="7" rx="1.5" /><rect x="3" y="14" width="7" height="7" rx="1.5" /><rect x="14" y="14" width="7" height="7" rx="1.5" /></svg>;
    case "assistant":
      return <svg {...c}><path d="M21 11.5a8.4 8.4 0 0 1-8.5 8.5c-1.5 0-2.9-.4-4.1-1L3 20.5l1.6-4.7A8.3 8.3 0 0 1 3.5 11.5 8.5 8.5 0 0 1 12 3a8.5 8.5 0 0 1 9 8.5Z" /><path d="M8.5 11.5h.01M12 11.5h.01M15.5 11.5h.01" /></svg>;
    case "tasks":
      return <svg {...c}><circle cx="12" cy="12" r="8.5" /><circle cx="12" cy="12" r="3" /><path d="M12 2v3M12 19v3M2 12h3M19 12h3" /></svg>;
    case "assets":
      return <svg {...c}><rect x="9" y="3" width="6" height="5" rx="1" /><rect x="3" y="16" width="6" height="5" rx="1" /><rect x="15" y="16" width="6" height="5" rx="1" /><path d="M12 8v4M6 16v-2h12v2" /></svg>;
    case "graph":
      return <svg {...c}><circle cx="5.5" cy="12" r="2.5" /><circle cx="18.5" cy="6" r="2.5" /><circle cx="18.5" cy="18" r="2.5" /><path d="M7.8 11 16.2 7M7.8 13l8.4 4" /></svg>;
    case "findings":
      return <svg {...c}><path d="M8 6a4 4 0 0 1 8 0" /><rect x="7" y="8" width="10" height="12" rx="5" /><path d="M3 11h4M17 11h4M4 17h3M17 17h3M12 8v12" /></svg>;
    case "reports":
      return <svg {...c}><path d="M14 3H6a1.5 1.5 0 0 0-1.5 1.5v15A1.5 1.5 0 0 0 6 21h12a1.5 1.5 0 0 0 1.5-1.5V8.5L14 3Z" /><path d="M14 3v5.5h5.5M8.5 13h7M8.5 16.5h5" /></svg>;
    case "traffic":
      return <svg {...c}><path d="M3 12h4l2.5-6 5 12L17 12h4" /></svg>;
    case "red_team":
      return <svg {...c}><path d="M13 2 4 14h7l-1 8 9-12h-7l1-8Z" /></svg>;
    case "blue_team":
      return <svg {...c}><path d="M12 3 4.5 6v5.5c0 4.4 3.1 8.1 7.5 9.5 4.4-1.4 7.5-5.1 7.5-9.5V6L12 3Z" /><path d="m9 12 2 2 4-4" /></svg>;
    case "reverse":
      return <svg {...c}><path d="m8 8-4 4 4 4M16 8l4 4-4 4M13.5 5l-3 14" /></svg>;
    case "agents":
      return <svg {...c}><circle cx="9" cy="8" r="3" /><path d="M3 19a6 6 0 0 1 12 0" /><circle cx="17.5" cy="9" r="2.2" /><path d="M16 19a4.5 4.5 0 0 1 5.5-4.3" /></svg>;
    case "tools":
      return <svg {...c}><path d="M14.7 6.3a4 4 0 0 0-5.4 5.4L4 17l3 3 5.3-5.3a4 4 0 0 0 5.4-5.4l-2.3 2.3-2-2 2.3-2.3Z" /></svg>;
    case "skills":
      return <svg {...c}><path d="M4 5.5A2.5 2.5 0 0 1 6.5 3H20v16H6.5A2.5 2.5 0 0 0 4 21.5v-16Z" /><path d="M4 19a2.5 2.5 0 0 1 2.5-2.5H20" /></svg>;
    case "memory":
      return <svg {...c}><ellipse cx="12" cy="5.5" rx="7.5" ry="3" /><path d="M4.5 5.5v6.5c0 1.7 3.4 3 7.5 3s7.5-1.3 7.5-3V5.5" /><path d="M4.5 12v6.5c0 1.7 3.4 3 7.5 3s7.5-1.3 7.5-3V12" /></svg>;
    case "schedule":
      return <svg {...c}><circle cx="12" cy="12" r="9" /><path d="M12 7v5l3.5 2" /></svg>;
    case "llm":
      return <svg {...c}><path d="m12 3 1.4 3.8L17.2 8.2l-3.8 1.4L12 13.4l-1.4-3.8L6.8 8.2l3.8-1.4L12 3Z" /><path d="m19 14 .7 2 2 .7-2 .7-.7 2-.7-2-2-.7 2-.7.7-2Z" /></svg>;
    case "logs":
      return <svg {...c}><path d="M9 6h12M9 12h12M9 18h12M4 6h.01M4 12h.01M4 18h.01" /></svg>;
    case "shield":
      return <svg {...c}><path d="M12 3 4.5 6v5.5c0 4.4 3.1 8.1 7.5 9.5 4.4-1.4 7.5-5.1 7.5-9.5V6L12 3Z" /></svg>;
    case "settings":
      return <svg {...c}><circle cx="12" cy="12" r="3" /><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.9l.1.1-2.8 2.8-.1-.1a1.7 1.7 0 0 0-1.9-.3 1.7 1.7 0 0 0-1 1.6v.2h-4V21a1.7 1.7 0 0 0-1-1.6 1.7 1.7 0 0 0-1.9.3l-.1.1L4.2 17l.1-.1a1.7 1.7 0 0 0 .3-1.9A1.7 1.7 0 0 0 3 14H2.8v-4H3a1.7 1.7 0 0 0 1.6-1 1.7 1.7 0 0 0-.3-1.9L4.2 7 7 4.2l.1.1a1.7 1.7 0 0 0 1.9.3A1.7 1.7 0 0 0 10 3V2.8h4V3a1.7 1.7 0 0 0 1 1.6 1.7 1.7 0 0 0 1.9-.3l.1-.1L19.8 7l-.1.1a1.7 1.7 0 0 0-.3 1.9 1.7 1.7 0 0 0 1.6 1h.2v4H21a1.7 1.7 0 0 0-1.6 1Z" /></svg>;
    case "help":
      return <svg {...c}><circle cx="12" cy="12" r="9" /><path d="M9.5 9.5a2.5 2.5 0 0 1 4.8.8c0 1.7-2.3 2.1-2.3 3.7" /><circle cx="12" cy="17.2" r="0.7" fill="currentColor" stroke="none" /></svg>;
    case "stop":
      return <svg {...c}><rect x="6" y="6" width="12" height="12" rx="2" fill="currentColor" stroke="none" /></svg>;
    case "menu":
      return <svg {...c}><path d="M4 6h16M4 12h16M4 18h16" /></svg>;
    case "x":
      return <svg {...c}><path d="M18 6 6 18M6 6l12 12" /></svg>;
    case "logout":
      return <svg {...c}><path d="M10 4H5v16h5M14 8l4 4-4 4M18 12H9" /></svg>;
    case "plus":
      return <svg {...c}><path d="M12 5v14M5 12h14" /></svg>;
    case "check":
      return <svg {...c}><path d="m5 12 4.5 4.5L19 7" /></svg>;
    case "alert":
      return <svg {...c}><path d="M12 3 2.5 20h19L12 3Z" /><path d="M12 9v5M12 17.2h.01" /></svg>;
    case "info":
      return <svg {...c}><circle cx="12" cy="12" r="9" /><path d="M12 11v5M12 8h.01" /></svg>;
    case "send":
      return <svg {...c}><path d="m22 2-7 20-4-9-9-4 20-7Z" /><path d="M22 2 11 13" /></svg>;
    case "download":
      return <svg {...c}><path d="M12 3v12M7 10l5 5 5-5M4 21h16" /></svg>;
    case "refresh":
      return <svg {...c}><path d="M20 11a8 8 0 0 0-14.8-3M4 4v4h4M4 13a8 8 0 0 0 14.8 3M20 20v-4h-4" /></svg>;
    case "search":
      return <svg {...c}><circle cx="11" cy="11" r="7" /><path d="m20 20-4-4" /></svg>;
    case "chevron":
      return <svg {...c}><path d="m9 18 6-6-6-6" /></svg>;
    case "mic":
      return <svg {...c}><rect x="9" y="3" width="6" height="11" rx="3" /><path d="M5 11a7 7 0 0 0 14 0M12 18v3M8 21h8" /></svg>;
    case "calendar":
      return <svg {...c}><rect x="3" y="5" width="18" height="16" rx="2" /><path d="M16 3v4M8 3v4M3 10h18" /></svg>;
    case "upload":
      return <svg {...c}><path d="M12 16V4M7 9l5-5 5 5M4 20h16" /></svg>;
    case "lock":
      return <svg {...c}><rect x="5" y="11" width="14" height="10" rx="2" /><path d="M8 11V7a4 4 0 0 1 8 0v4" /></svg>;
    case "panel":
      return <svg {...c}><rect x="3" y="4" width="18" height="16" rx="2" /><path d="M9 4v16" /></svg>;
    case "soc":
      return <svg {...c}><path d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9" /><path d="M13.73 21a2 2 0 0 1-3.46 0" /></svg>;
    case "siem":
      return <svg {...c}><rect x="3" y="4" width="18" height="16" rx="2" /><path d="M7 9h4M7 13h10M7 17h6M15 9h2" /></svg>;
    case "packet":
      return <svg {...c}><circle cx="6" cy="6" r="2.2" /><circle cx="18" cy="6" r="2.2" /><circle cx="12" cy="18" r="2.2" /><path d="M8.2 6h7.6M7.2 7.9l3.6 8.2M16.8 7.9l-3.6 8.2" /></svg>;
    case "play":
      return <svg {...c}><polygon points="6 4 20 12 6 20 6 4" fill="currentColor" stroke="none" /></svg>;
    case "ml":
      return <svg {...c}><circle cx="5" cy="6" r="2" /><circle cx="5" cy="18" r="2" /><circle cx="12" cy="12" r="2.2" /><circle cx="19" cy="6" r="2" /><circle cx="19" cy="18" r="2" /><path d="M6.8 7 10.2 10.6M6.8 17l3.4-3.6M13.8 10.6 17.2 7M13.8 13.4l3.4 3.6" /></svg>;
    default:
      return <svg {...c}><circle cx="12" cy="12" r="8" /></svg>;
  }
}
