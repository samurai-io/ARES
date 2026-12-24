import React, { useEffect } from "react";
import { AuthState, NAV_GROUPS, NAV_ITEMS, PageId } from "../lib/types";
import { Icon } from "../ui/icons";
import { Badge, Btn } from "../ui/primitives";

export function Shell({
  authState,
  page,
  navigate,
  collapsed,
  setCollapsed,
  mobileOpen,
  setMobileOpen,
  advanced,
  setAdvanced,
  sseLive,
  activeTaskCount,
  pendingApprovals,
  openAlerts = 0,
  stopping,
  onStopAll,
  onLogout,
  onOpenAssistant,
  assistantOpen,
  notice,
  onDismissNotice,
  children,
}: {
  authState: AuthState;
  page: PageId;
  navigate: (p: PageId) => void;
  collapsed: boolean;
  setCollapsed: (v: boolean) => void;
  mobileOpen: boolean;
  setMobileOpen: (v: boolean) => void;
  advanced: boolean;
  setAdvanced: (v: boolean) => void;
  sseLive: boolean;
  activeTaskCount: number;
  pendingApprovals: number;
  openAlerts?: number;
  stopping: boolean;
  onStopAll: () => void;
  onLogout: () => void;
  onOpenAssistant: () => void;
  assistantOpen: boolean;
  notice: { text: string; err: boolean } | null;
  onDismissNotice: () => void;
  children: React.ReactNode;
}) {
  const current = NAV_ITEMS.find((n) => n.id === page) || NAV_ITEMS[0];
  const sandboxOff = authState.sandbox_mode !== "required";

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && mobileOpen) setMobileOpen(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [mobileOpen, setMobileOpen]);

  return (
    <div className="flex min-h-screen flex-col bg-[#0B0D12] text-[#F2F4F8]">
      <a href="#main-content" className="sr-only">
        Skip to main content
      </a>

      {/* Permanent red warning banner whenever ARES_SANDBOX is not required */}
      {sandboxOff && (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-center gap-2 border-b border-[#EF4444]/60 bg-[#7F1D1D] px-4 py-2 text-xs font-medium text-[#FEE2E2]"
        >
          <Icon name="alert" className="h-4 w-4 shrink-0 text-[#FCA5A5]" />
          <span>
            <strong>Sandbox is OFF ({authState.sandbox_mode}).</strong> Commands are not isolated in disposable containers. Set{" "}
            <code className="rounded bg-black/30 px-1 font-mono">ARES_SANDBOX=required</code> for normal use.
          </span>
        </div>
      )}

      <div className="flex min-h-0 flex-1">
        {mobileOpen && (
          <button
            type="button"
            aria-label="Close navigation menu"
            className="fixed inset-0 z-40 bg-black/65 backdrop-blur-[1px] lg:hidden"
            onClick={() => setMobileOpen(false)}
          />
        )}

        {/* Collapsible grouped sidebar (all 21 items) */}
        <aside
          aria-label="Primary navigation"
          className={`fixed inset-y-0 left-0 z-50 flex flex-col border-r border-[#262D3D] bg-[#141821] transition-all duration-200 lg:sticky lg:top-0 lg:z-20 lg:h-screen ${
            collapsed ? "lg:w-[68px]" : "lg:w-[252px]"
          } ${mobileOpen ? "w-[264px] translate-x-0" : "w-[252px] -translate-x-full lg:translate-x-0"}`}
        >
          <div className={`flex h-16 shrink-0 items-center border-b border-[#262D3D] ${collapsed ? "justify-center px-2" : "justify-between px-4"}`}>
            <button
              type="button"
              onClick={() => {
                navigate("dashboard");
                setMobileOpen(false);
              }}
              className="flex items-center gap-2.5 rounded-lg py-1 text-left"
              title="ARES X Home"
            >
              <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-[#2563EB] text-sm font-bold text-white shadow">
                A
              </span>
              {!collapsed && (
                <span className="min-w-0">
                  <span className="block truncate text-sm font-semibold tracking-tight text-[#F2F4F8]">ARES X</span>
                  <span className="block truncate text-[11px] text-[#9AA3B2]">Security Console</span>
                </span>
              )}
            </button>
            <button
              type="button"
              aria-label="Close menu"
              onClick={() => setMobileOpen(false)}
              className="flex h-8 w-8 items-center justify-center rounded-lg text-[#9AA3B2] hover:bg-[#1B212E] hover:text-[#F2F4F8] lg:hidden"
            >
              <Icon name="x" className="h-4 w-4" />
            </button>
          </div>

          <nav className="flex-1 overflow-y-auto px-2.5 py-2">
            {NAV_GROUPS.map((group) => {
              const items = NAV_ITEMS.filter((n) => n.group === group);
              return (
                <div key={group} className="mb-2.5">
                  {!collapsed && (
                    <div className="mb-1 px-2.5 text-[10px] font-semibold uppercase tracking-[0.1em] text-[#9AA3B2]">
                      {group}
                    </div>
                  )}
                  <div className="space-y-0.5">
                    {items.map((item) => {
                      const active = page === item.id;
                      const isRed = item.accent === "red";
                      const iconColor = active
                        ? isRed
                          ? "text-[#F87171]"
                          : "text-[#60A5FA]"
                        : isRed
                          ? "text-[#F87171]/80"
                          : item.accent === "blue"
                            ? "text-[#60A5FA]/80"
                            : "text-[#9AA3B2]";
                      return (
                        <button
                          key={item.id}
                          type="button"
                          aria-current={active ? "page" : undefined}
                          title={collapsed ? item.label : undefined}
                          onClick={() => {
                            navigate(item.id);
                            setMobileOpen(false);
                          }}
                          className={`group relative flex min-h-[30px] w-full items-center gap-2.5 rounded-lg px-2.5 py-1 text-left text-[13px] transition ${
                            collapsed ? "justify-center" : ""
                          } ${
                            active
                              ? isRed
                                ? "bg-[#EF4444]/15 font-medium text-[#FEE2E2]"
                                : "bg-[#3B82F6]/15 font-medium text-[#F2F4F8]"
                              : "text-[#CBD2DF] hover:bg-[#1B212E] hover:text-[#F2F4F8]"
                          }`}
                        >
                          {active && (
                            <span
                              aria-hidden="true"
                              className={`absolute left-0 top-1.5 bottom-1.5 w-0.5 rounded-full ${isRed ? "bg-[#EF4444]" : "bg-[#3B82F6]"}`}
                            />
                          )}
                          <Icon name={item.icon} className={`h-4 w-4 shrink-0 ${iconColor}`} />
                          {!collapsed && <span className="min-w-0 flex-1 truncate">{item.label}</span>}
                          {!collapsed && item.id === "security" && pendingApprovals > 0 && (
                            <span className="rounded-full bg-[#F59E0B]/20 px-1.5 py-0.5 text-[10px] font-semibold tabular-nums text-[#FCD34D]">
                              {pendingApprovals}
                            </span>
                          )}
                          {!collapsed && item.id === "soc" && openAlerts > 0 && (
                            <span className="rounded-full bg-[#EF4444]/20 px-1.5 py-0.5 text-[10px] font-semibold tabular-nums text-[#FCA5A5]">
                              {openAlerts}
                            </span>
                          )}
                        </button>
                      );
                    })}
                  </div>
                </div>
              );
            })}
          </nav>

          <div className={`shrink-0 border-t border-[#262D3D] p-2.5 ${collapsed ? "flex flex-col items-center gap-2" : "space-y-2"}`}>
            {!collapsed && (
              <div className="rounded-lg border border-[#262D3D] bg-[#0B0D12] px-3 py-2 text-xs">
                <div className="flex items-center gap-1.5 font-medium text-[#F2F4F8]">
                  <Icon
                    name={authState.beginner_mode ? "shield" : "alert"}
                    className={`h-3.5 w-3.5 ${authState.beginner_mode ? "text-[#60A5FA]" : "text-[#FCD34D]"}`}
                  />
                  {authState.beginner_mode ? "Safe Mode: ON" : "Safe Mode: OFF"}
                </div>
                <div className="mt-0.5 text-[11px] text-[#9AA3B2]">
                  {authState.username || "admin"} · {authState.role || "admin"}
                </div>
              </div>
            )}
            <button
              type="button"
              onClick={onLogout}
              title="Sign out"
              className={`flex min-h-[36px] w-full items-center gap-2 rounded-lg px-2.5 py-1.5 text-[13px] text-[#9AA3B2] hover:bg-[#1B212E] hover:text-[#F2F4F8] ${
                collapsed ? "justify-center" : ""
              }`}
            >
              <Icon name="logout" className="h-4 w-4 shrink-0" />
              {!collapsed && <span>Sign out</span>}
            </button>
          </div>
        </aside>

        {/* Main workspace column */}
        <div className="flex min-w-0 flex-1 flex-col">
          <header className="sticky top-0 z-10 flex h-16 shrink-0 items-center gap-2.5 border-b border-[#262D3D] bg-[#141821]/95 px-3 backdrop-blur sm:px-5">
            <button
              type="button"
              aria-label="Toggle sidebar"
              onClick={() => {
                if (window.innerWidth < 1024) setMobileOpen(!mobileOpen);
                else setCollapsed(!collapsed);
              }}
              className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-[#262D3D] bg-[#1B212E] text-[#CBD2DF] hover:border-[#374157] hover:text-[#F2F4F8]"
            >
              <Icon name={mobileOpen ? "x" : "panel"} className="h-4 w-4" />
            </button>

            <div className="min-w-0 flex-1">
              <div className="truncate text-[13px] font-semibold text-[#F2F4F8] sm:text-base">{current.label}</div>
              <div className="hidden truncate text-xs text-[#9AA3B2] sm:block">{current.hint}</div>
            </div>

            <div className="flex shrink-0 items-center gap-1.5 sm:gap-2">
              <span className="hidden md:inline-flex">
                <Badge tone={sseLive ? "emerald" : "amber"} icon={sseLive ? "traffic" : "schedule"}>
                  {sseLive ? "Live" : "Reconnecting"}
                </Badge>
              </span>

              {/* Simple / Advanced view toggle */}
              <button
                type="button"
                role="switch"
                aria-checked={advanced}
                aria-label="Toggle Advanced view"
                title="Switch between Simple view and Advanced details (budgets, chains, raw audit logs)"
                onClick={() => setAdvanced(!advanced)}
                className={`inline-flex min-h-[34px] items-center gap-1.5 rounded-lg border px-2 py-1 text-xs font-medium transition sm:min-h-[36px] sm:gap-2 sm:px-2.5 sm:py-1.5 ${
                  advanced
                    ? "border-[#3B82F6]/60 bg-[#3B82F6]/15 text-[#93C5FD]"
                    : "border-[#374157] bg-[#1B212E] text-[#CBD2DF] hover:text-[#F2F4F8]"
                }`}
              >
                <span>{advanced ? "Advanced" : "Simple"}</span>
                <span
                  aria-hidden="true"
                  className={`relative h-4 w-7 shrink-0 rounded-full transition ${advanced ? "bg-[#2563EB]" : "bg-[#374157]"}`}
                >
                  <span
                    className={`absolute top-0.5 h-3 w-3 rounded-full bg-white transition ${advanced ? "left-3.5" : "left-0.5"}`}
                  />
                </span>
              </button>

              {/* Always-visible Stop All button */}
              <Btn
                variant={activeTaskCount > 0 ? "dangerSolid" : "danger"}
                size="sm"
                onClick={onStopAll}
                disabled={stopping}
                aria-label="Stop All active tasks"
                className="min-h-[34px] shrink-0 px-2.5 sm:min-h-[36px] sm:px-3"
              >
                <Icon name="stop" className="h-3.5 w-3.5" />
                <span className="whitespace-nowrap">{stopping ? "Stopping…" : "Stop All"}</span>
              </Btn>
            </div>
          </header>

          {notice && (
            <div
              role={notice.err ? "alert" : "status"}
              aria-live="polite"
              className={`mx-4 mt-4 flex items-center justify-between gap-3 rounded-xl border px-4 py-2.5 text-sm sm:mx-6 ${
                notice.err
                  ? "border-[#EF4444]/45 bg-[#EF4444]/10 text-[#FCA5A5]"
                  : "border-[#3B82F6]/45 bg-[#3B82F6]/10 text-[#BFDBFE]"
              }`}
            >
              <span>{notice.text}</span>
              <button type="button" onClick={onDismissNotice} className="text-xs font-semibold underline underline-offset-2">
                Dismiss
              </button>
            </div>
          )}

          <main id="main-content" className="mx-auto w-full max-w-[1440px] flex-1 p-4 pb-28 sm:p-6 sm:pb-28">
            {children}
          </main>
        </div>
      </div>

      {/* Single floating Personal Assistant launcher (hidden on /assistant) */}
      {page !== "assistant" && !assistantOpen && (
        <button
          type="button"
          onClick={onOpenAssistant}
          aria-label="Open Personal Assistant chat"
          className="fixed bottom-5 right-5 z-30 inline-flex min-h-[48px] items-center gap-2 rounded-full border border-[#60A5FA]/50 bg-[#2563EB] px-4 py-2.5 text-sm font-semibold text-white shadow-[0_8px_28px_rgba(37,99,235,0.45)] transition hover:bg-[#1D4ED8]"
        >
          <Icon name="assistant" className="h-5 w-5" />
          <span className="hidden sm:inline">Ask Assistant</span>
        </button>
      )}
    </div>
  );
}
