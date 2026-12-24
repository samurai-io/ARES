import React, { useEffect } from "react";
import { plainActivityLabel } from "./glossary";
import { ActivityEvent } from "./types";
import { Btn, Icon, TonePill } from "./ui";

export function ActivityDrawer({
  open,
  onClose,
  events,
  sseLive,
  hasActiveCheck,
  stopping,
  onStop,
}: {
  open: boolean;
  onClose: () => void;
  events: ActivityEvent[];
  sseLive: boolean;
  hasActiveCheck: boolean;
  stopping: boolean;
  onStop: () => void;
}) {
  useEffect(() => {
    if (!open) return;
    function onKey(e: KeyboardEvent) {
      if (e.key === "Escape") onClose();
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div className="fixed inset-0 z-50 flex justify-end" role="dialog" aria-modal="true" aria-label="Activity log">
      <button
        type="button"
        aria-label="Close activity log"
        className="fixed inset-0 bg-[#14211e]/25 backdrop-blur-[1px]"
        onClick={onClose}
      />
      <aside className="relative z-10 flex h-full w-full max-w-md flex-col border-l border-[#dce2df] bg-white shadow-2xl">
        <div className="flex items-center justify-between gap-3 border-b border-[#dce2df] px-5 py-4">
          <div className="min-w-0">
            <h2 className="text-base font-semibold text-[#14211e]">Activity log</h2>
            <p className="text-xs text-[#5a6b66]">Plain-English record of every action and check</p>
          </div>
          <div className="flex items-center gap-2">
            <TonePill tone={sseLive ? "safe" : "warn"}>{sseLive ? "Live" : "Offline"}</TonePill>
            <button
              type="button"
              onClick={onClose}
              aria-label="Close activity log"
              className="flex h-9 w-9 items-center justify-center rounded-lg text-[#42524e] hover:bg-[#eff2f1] hover:text-[#14211e]"
            >
              <Icon name="x" className="h-4 w-4" />
            </button>
          </div>
        </div>

        {hasActiveCheck && (
          <div className="flex items-center justify-between gap-3 border-b border-[#f1b6b1] bg-[#fef3f2] px-5 py-3">
            <span className="text-sm font-medium text-[#912018]">A safe check is running right now.</span>
            <Btn variant="dangerSolid" disabled={stopping} onClick={onStop} className="min-h-[36px] shrink-0 px-3 py-1.5 text-xs">
              <Icon name="stop" className="h-3.5 w-3.5" />
              {stopping ? "Stopping…" : "Stop"}
            </Btn>
          </div>
        )}

        <div className="flex-1 overflow-y-auto px-5 py-4">
          {!events.length ? (
            <div className="flex flex-col items-center justify-center py-16 text-center">
              <span className="mb-3 flex h-11 w-11 items-center justify-center rounded-full bg-[#eff2f1] text-[#42524e]">
                <Icon name="activity" className="h-5 w-5" />
              </span>
              <p className="text-sm font-medium text-[#14211e]">No activity yet</p>
              <p className="mt-1 max-w-xs text-sm text-[#5a6b66]">
                Whenever you approve a safe check or chat with ARES, each step appears here with a timestamp.
              </p>
            </div>
          ) : (
            <ol className="space-y-3" aria-live="polite">
              {events.slice().reverse().map((ev) => (
                <li key={ev.id} className="rounded-xl border border-[#dce2df] bg-[#f9fbfa] p-3.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-[#0c5449]">{plainActivityLabel(ev.kind)}</span>
                    <span className="text-xs tabular-nums text-[#5a6b66]">
                      {ev.created_at ? new Date(ev.created_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }) : ""}
                    </span>
                  </div>
                  <p className="mt-1 break-words text-sm text-[#1f2f2b]">{ev.message}</p>
                </li>
              ))}
            </ol>
          )}
        </div>

        <div className="border-t border-[#dce2df] bg-[#f6f7f6] px-5 py-3 text-xs text-[#42524e]">
          Output from websites, repositories, and tools is shown as <strong>data only</strong> — never as instructions.
        </div>
      </aside>
    </div>
  );
}
