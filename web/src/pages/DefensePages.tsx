import React, { useEffect, useState } from "react";
import { api, getToken } from "../api";
import { PageId } from "../lib/types";
import { Icon } from "../ui/icons";
import { Badge, BarList, Btn, Card, EmptyState, ErrorState, GraphSVG, inputCls, Modal, statusBadge, TermHint } from "../ui/primitives";

const SAMPLE_SYSLOG = [
  `<34>Dec 24 10:00:01 web1 sshd[101]: Failed password for admin from 203.0.113.45 port 51001 ssh2`,
  `<34>Dec 24 10:00:02 web1 sshd[102]: Failed password for admin from 203.0.113.45 port 51002 ssh2`,
  `<34>Dec 24 10:00:03 web1 sshd[103]: Failed password for admin from 203.0.113.45 port 51003 ssh2`,
  `<34>Dec 24 10:00:04 web1 sshd[104]: Failed password for admin from 203.0.113.45 port 51004 ssh2`,
  `<34>Dec 24 10:00:05 web1 sshd[105]: Failed password for admin from 203.0.113.45 port 51005 ssh2`,
].join("\n");

const SAMPLE_EVE = JSON.stringify({
  timestamp: new Date().toISOString(),
  event_type: "alert",
  src_ip: "198.51.100.24",
  dest_ip: "192.0.2.20",
  proto: "TCP",
  alert: { signature: "ET LAB Possible Web Probe", category: "Attempted Recon", severity: 1 },
});

function protoTone(proto: string): "blue" | "emerald" | "amber" | "red" | "neutral" {
  switch ((proto || "").toUpperCase()) {
    case "HTTP":
    case "TLS":
      return "emerald";
    case "DNS":
      return "blue";
    case "ARP":
    case "ICMP":
    case "ICMPv6":
      return "amber";
    case "TCP":
      return "neutral";
    default:
      return "neutral";
  }
}

/* ─────────────────────────── SOC & ALERTS ─────────────────────────── */
export function SOCPage({
  summary,
  alerts,
  incidents,
  refresh,
  notify,
  navigate,
}: {
  summary: any;
  alerts: any[];
  incidents: any[];
  refresh: () => Promise<void>;
  notify: (m: string, e?: boolean) => void;
  navigate: (p: PageId) => void;
}) {
  const [statusFilter, setStatusFilter] = useState("");
  const [sevFilter, setSevFilter] = useState("");
  const [noteById, setNoteById] = useState<Record<string, string>>({});
  const [incForm, setIncForm] = useState({ title: "", severity: "medium", summary: "" });
  const [incNoteById, setIncNoteById] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState("");

  const filtered = alerts.filter((a) => {
    if (statusFilter && a.status !== statusFilter) return false;
    if (sevFilter && a.severity !== sevFilter) return false;
    return true;
  });

  const mitreBars = Object.entries(summary?.mitre_counts || {}).map(([label, value]) => ({
    label,
    value: Number(value),
    color: "#3B82F6",
  }));

  const sevBars = ["critical", "high", "medium", "low", "info"]
    .map((s) => ({
      label: s.charAt(0).toUpperCase() + s.slice(1),
      value: Number(summary?.events_by_severity?.[s] || 0),
      color: s === "critical" || s === "high" ? "#EF4444" : s === "medium" ? "#EAB308" : s === "low" ? "#3B82F6" : "#64748B",
    }))
    .filter((i) => i.value > 0);

  async function loadLabSample() {
    setBusy("sample");
    try {
      const res = await api("/api/packets/captures/sample", { method: "POST", body: "{}" });
      await refresh();
      notify(`Loaded lab PCAP (${res.capture?.packet_count || 0} packets, ${res.alerts_emitted || 0} alert(s) emitted).`);
    } catch (e: any) {
      notify(e.message, true);
    } finally {
      setBusy("");
    }
  }

  return (
    <div className="space-y-5">
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
        {[
          { label: "Open Alerts", value: summary?.open_alerts || 0, icon: "soc", tone: summary?.open_alerts ? "text-[#F87171]" : "text-[#9AA3B2]" },
          { label: "High / Critical", value: summary?.critical_alerts || 0, icon: "alert", tone: summary?.critical_alerts ? "text-[#F87171]" : "text-[#9AA3B2]" },
          { label: "Active Incidents", value: summary?.active_incidents || 0, icon: "shield", tone: "text-[#60A5FA]" },
          { label: "SIEM Events", value: summary?.total_events || 0, icon: "siem", tone: "text-[#34D399]" },
          { label: "Active Rules", value: summary?.enabled_rules || 0, icon: "check", tone: "text-[#60A5FA]" },
        ].map((k) => (
          <div key={k.label} className="rounded-xl border border-[#262D3D] bg-[#141821] p-4">
            <div className="flex items-center justify-between text-xs text-[#9AA3B2]">
              <span>{k.label}</span>
              <Icon name={k.icon} className={`h-4 w-4 ${k.tone}`} />
            </div>
            <div className="mt-2 text-2xl font-semibold tabular-nums text-[#F2F4F8]">{k.value}</div>
          </div>
        ))}
      </div>

      <div className="grid gap-5 lg:grid-cols-2">
        <Card title={<span>MITRE ATT&amp;CK Hits <TermHint term="mitre" /></span>} subtitle="Alerts mapped deterministically by detection rules (never decided by AI).">
          <BarList items={mitreBars} empty="No MITRE ATT&CK alerts yet. Load sample lab traffic or ingest logs in SIEM." />
        </Card>
        <Card title="SIEM Event Volume by Severity">
          <BarList items={sevBars} empty="No SIEM events ingested yet." />
        </Card>
      </div>

      <Card
        title={<span>SOC Alert Triage Queue ({filtered.length}) <TermHint term="soc" /></span>}
        subtitle="Containment actions NEVER auto-execute — clicking Propose Containment sends a pending item to Scope & Approvals."
        action={
          <div className="flex flex-wrap gap-2">
            <select aria-label="Filter alert status" className="min-h-[36px] rounded-lg border border-[#374157] bg-[#0B0D12] px-2.5 text-xs text-[#F2F4F8]" value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
              <option value="">All statuses</option>
              {["new", "investigating", "contained", "resolved", "false_positive"].map((s) => <option key={s} value={s}>{s.replace("_", " ")}</option>)}
            </select>
            <select aria-label="Filter alert severity" className="min-h-[36px] rounded-lg border border-[#374157] bg-[#0B0D12] px-2.5 text-xs text-[#F2F4F8]" value={sevFilter} onChange={(e) => setSevFilter(e.target.value)}>
              <option value="">All severities</option>
              {["critical", "high", "medium", "low"].map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
            <Btn variant="secondary" size="sm" disabled={busy === "sample"} onClick={loadLabSample}>
              <Icon name="packet" className="h-3.5 w-3.5" />
              {busy === "sample" ? "Running…" : "Load lab PCAP"}
            </Btn>
          </div>
        }
      >
        {!filtered.length ? (
          <EmptyState
            icon="soc"
            title="No SOC alerts yet"
            description="Ingest syslog/Suricata EVE logs under SIEM & Logs, or run the safe lab PCAP to watch the port-scan rule fire end-to-end."
            action={
              <div className="flex flex-wrap justify-center gap-2">
                <Btn variant="primary" size="sm" disabled={busy === "sample"} onClick={loadLabSample}>Run sample PCAP → SOC</Btn>
                <Btn variant="secondary" size="sm" onClick={() => navigate("siem")}>Open SIEM & Logs</Btn>
              </div>
            }
          />
        ) : (
          <div className="space-y-3">
            {filtered.map((a) => {
              const sev = statusBadge(a.severity);
              const st = statusBadge(a.status === "new" ? "pending" : a.status === "resolved" ? "verified" : a.status);
              return (
                <div key={a.id} className="rounded-xl border border-[#262D3D] bg-[#0B0D12] p-4 text-xs">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge tone={sev.tone} icon={sev.icon}>{String(a.severity).toUpperCase()}</Badge>
                        <strong className="text-sm text-[#F2F4F8]">{a.title}</strong>
                        <Badge tone={st.tone} icon={st.icon}>{a.status.replace("_", " ")}</Badge>
                        {a.mitre_technique && <Badge tone="blue">{a.mitre_technique}</Badge>}
                      </div>
                      <p className="mt-1.5 text-[#CBD2DF]">{a.summary}</p>
                      <div className="mt-1 text-[#9AA3B2]">
                        Rule: {a.rule_name} · Events: {a.event_count}
                        {a.src_ip ? ` · Src: ${a.src_ip}` : ""}
                        {a.dst_ip ? ` · Dst: ${a.dst_ip}` : ""}
                        {a.host ? ` · Host: ${a.host}` : ""}
                      </div>
                    </div>
                    <select
                      aria-label={`Status for ${a.title}`}
                      className="min-h-[34px] rounded-lg border border-[#374157] bg-[#141821] px-2.5 text-xs text-[#F2F4F8]"
                      value={a.status}
                      onChange={async (e) => {
                        try {
                          await api(`/api/soc/alerts/${a.id}/update`, { method: "POST", body: JSON.stringify({ status: e.target.value }) });
                          await refresh();
                          notify(`Alert marked ${e.target.value.replace("_", " ")}.`);
                        } catch (err: any) {
                          notify(err.message, true);
                        }
                      }}
                    >
                      {["new", "investigating", "contained", "resolved", "false_positive"].map((s) => (
                        <option key={s} value={s}>{s.replace("_", " ")}</option>
                      ))}
                    </select>
                  </div>
                  <div className="mt-3 flex flex-wrap items-center gap-2">
                    <input
                      className="min-h-[34px] min-w-[200px] flex-1 rounded-lg border border-[#262D3D] bg-[#141821] px-2.5 text-xs text-[#F2F4F8]"
                      placeholder="Add triage note…"
                      value={noteById[a.id] ?? ""}
                      onChange={(e) => setNoteById({ ...noteById, [a.id]: e.target.value })}
                    />
                    <Btn
                      size="sm"
                      variant="secondary"
                      onClick={async () => {
                        const notes = (noteById[a.id] || "").trim();
                        if (!notes) return;
                        try {
                          await api(`/api/soc/alerts/${a.id}/update`, { method: "POST", body: JSON.stringify({ notes }) });
                          setNoteById({ ...noteById, [a.id]: "" });
                          await refresh();
                          notify("Triage note saved.");
                        } catch (err: any) {
                          notify(err.message, true);
                        }
                      }}
                    >
                      Save note
                    </Btn>
                    {!a.incident_id && (
                      <Btn
                        size="sm"
                        variant="primary"
                        onClick={async () => {
                          try {
                            await api(`/api/soc/alerts/${a.id}/escalate`, { method: "POST", body: "{}" });
                            await refresh();
                            notify("Escalated to SOC incident.");
                          } catch (err: any) {
                            notify(err.message, true);
                          }
                        }}
                      >
                        Escalate to incident
                      </Btn>
                    )}
                    {a.approval_id ? (
                      <Btn size="sm" variant="ghost" onClick={() => navigate("security")}>
                        View approval
                      </Btn>
                    ) : (
                      <Btn
                        size="sm"
                        variant="danger"
                        onClick={async () => {
                          try {
                            await api(`/api/soc/alerts/${a.id}/propose-containment`, { method: "POST", body: "{}" });
                            await refresh();
                            notify("Containment queued under Scope & Approvals (human decision required).");
                          } catch (err: any) {
                            notify(err.message, true);
                          }
                        }}
                      >
                        Propose containment
                      </Btn>
                    )}
                  </div>
                  {a.notes && <p className="mt-2 rounded-lg bg-[#141821] px-2.5 py-1.5 text-[#CBD2DF]"><strong>Note:</strong> {a.notes}</p>}
                </div>
              );
            })}
          </div>
        )}
      </Card>

      <Card title={`SOC Incidents / Cases (${incidents.length})`} subtitle="Track investigation timeline, owner, and human-approved containment.">
        <form
          className="mb-4 grid gap-2 md:grid-cols-4"
          onSubmit={async (e) => {
            e.preventDefault();
            try {
              await api("/api/soc/incidents", { method: "POST", body: JSON.stringify(incForm) });
              setIncForm({ title: "", severity: "medium", summary: "" });
              await refresh();
              notify("Incident created.");
            } catch (err: any) {
              notify(err.message, true);
            }
          }}
        >
          <input className={inputCls} required placeholder="Incident title" value={incForm.title} onChange={(e) => setIncForm({ ...incForm, title: e.target.value })} />
          <select className={inputCls} value={incForm.severity} onChange={(e) => setIncForm({ ...incForm, severity: e.target.value })}>
            {["critical", "high", "medium", "low"].map((s) => <option key={s}>{s}</option>)}
          </select>
          <input className={inputCls} placeholder="Short summary" value={incForm.summary} onChange={(e) => setIncForm({ ...incForm, summary: e.target.value })} />
          <Btn variant="primary" type="submit">Open incident</Btn>
        </form>
        {!incidents.length ? (
          <p className="py-4 text-center text-sm text-[#9AA3B2]">No incidents open yet. Escalate an alert above or open one manually.</p>
        ) : (
          <div className="space-y-3">
            {incidents.map((inc) => {
              const sev = statusBadge(inc.severity);
              return (
                <div key={inc.id} className="rounded-xl border border-[#262D3D] bg-[#0B0D12] p-4 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge tone={sev.tone} icon={sev.icon}>{String(inc.severity).toUpperCase()}</Badge>
                      <strong className="text-sm text-[#F2F4F8]">{inc.title}</strong>
                      <Badge tone="blue">{inc.status}</Badge>
                    </div>
                    <select
                      aria-label={`Incident status ${inc.title}`}
                      className="min-h-[34px] rounded-lg border border-[#374157] bg-[#141821] px-2.5 text-xs text-[#F2F4F8]"
                      value={inc.status}
                      onChange={async (e) => {
                        try {
                          await api(`/api/soc/incidents/${inc.id}/update`, { method: "POST", body: JSON.stringify({ status: e.target.value }) });
                          await refresh();
                        } catch (err: any) {
                          notify(err.message, true);
                        }
                      }}
                    >
                      {["open", "investigating", "contained", "closed"].map((s) => <option key={s}>{s}</option>)}
                    </select>
                  </div>
                  {inc.summary && <p className="mt-1.5 text-[#CBD2DF]">{inc.summary}</p>}
                  {(inc.timeline || []).length > 0 && (
                    <ul className="mt-2 space-y-1 border-t border-[#262D3D] pt-2 text-[#9AA3B2]">
                      {inc.timeline.map((tl: any, i: number) => (
                        <li key={i}>{new Date(tl.at).toLocaleTimeString()} · <strong className="text-[#F2F4F8]">{tl.actor}</strong>: {tl.note}</li>
                      ))}
                    </ul>
                  )}
                  <div className="mt-2 flex gap-2">
                    <input
                      className="min-h-[34px] flex-1 rounded-lg border border-[#262D3D] bg-[#141821] px-2.5 text-xs text-[#F2F4F8]"
                      placeholder="Append timeline entry…"
                      value={incNoteById[inc.id] ?? ""}
                      onChange={(e) => setIncNoteById({ ...incNoteById, [inc.id]: e.target.value })}
                    />
                    <Btn
                      size="sm"
                      onClick={async () => {
                        const note = (incNoteById[inc.id] || "").trim();
                        if (!note) return;
                        try {
                          await api(`/api/soc/incidents/${inc.id}/update`, { method: "POST", body: JSON.stringify({ note }) });
                          setIncNoteById({ ...incNoteById, [inc.id]: "" });
                          await refresh();
                        } catch (err: any) {
                          notify(err.message, true);
                        }
                      }}
                    >
                      Add entry
                    </Btn>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </Card>
    </div>
  );
}

/* ─────────────────────────── SIEM & LOGS ─────────────────────────── */
export function SIEMPage({
  events,
  rules,
  refresh,
  notify,
}: {
  events: any[];
  rules: any[];
  refresh: () => Promise<void>;
  notify: (m: string, e?: boolean) => void;
}) {
  const [tab, setTab] = useState<"events" | "ingest" | "rules">("events");
  const [search, setSearch] = useState("");
  const [catFilter, setCatFilter] = useState("");
  const [sevFilter, setSevFilter] = useState("");
  const [expanded, setExpanded] = useState<string | null>(null);

  const [format, setFormat] = useState("syslog");
  const [source, setSource] = useState("lab-sensor");
  const [payload, setPayload] = useState("");
  const [ingestResult, setIngestResult] = useState<{ ingested: number; alerts: number } | null>(null);

  const [ruleForm, setRuleForm] = useState({
    name: "", description: "", severity: "medium", mitre_tactic: "", mitre_technique: "",
    category_filter: "", match_field: "message", match_op: "contains", match_value: "",
    threshold_count: 1, threshold_window_sec: 60, group_by: "",
  });
  const [testRule, setTestRule] = useState<any | null>(null);
  const [testLines, setTestLines] = useState(`GET /home HTTP/1.1 200 OK\nGET /search?q=1 UNION SELECT password FROM users`);
  const [testResult, setTestResult] = useState<any | null>(null);
  const [sigmaYaml, setSigmaYaml] = useState(`title: Suspicious Curl Pipe Shell\nlevel: high\ntags:\n  - attack.execution\n  - attack.t1059\nlogsource:\n  category: process_creation\ndetection:\n  selection:\n    CommandLine|contains:\n      - 'curl | sh'\n  condition: selection`);

  const filtered = events.filter((ev) => {
    if (catFilter && ev.category !== catFilter) return false;
    if (sevFilter && ev.severity !== sevFilter) return false;
    if (search.trim()) {
      const hay = `${ev.message} ${ev.src_ip} ${ev.dst_ip} ${ev.host} ${ev.username} ${ev.protocol} ${ev.action}`.toLowerCase();
      if (!hay.includes(search.toLowerCase())) return false;
    }
    return true;
  });

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap gap-2">
        {[
          { id: "events", label: `Events (${events.length})` },
          { id: "ingest", label: "Ingest Logs" },
          { id: "rules", label: `Detection Rules (${rules.length})` },
        ].map((t) => (
          <Btn key={t.id} variant={tab === t.id ? "primary" : "secondary"} size="sm" onClick={() => setTab(t.id as any)}>
            {t.label}
          </Btn>
        ))}
        <div className="ml-auto">
          <Btn
            size="sm"
            variant="secondary"
            onClick={async () => {
              try {
                const res = await api("/api/siem/sync-audit", { method: "POST", body: "{}" });
                await refresh();
                notify(`Synced ${res.synced} ARES audit record(s) (${res.alerts_emitted} alert(s)).`);
              } catch (e: any) {
                notify(e.message, true);
              }
            }}
          >
            <Icon name="refresh" className="h-3.5 w-3.5" />
            Sync ARES audit logs
          </Btn>
        </div>
      </div>

      {tab === "events" && (
        <Card title={<span>Normalized SIEM Events ({filtered.length}) <TermHint term="siem" /></span>} subtitle="Passwords, cookies, bearer tokens, and API keys are automatically redacted on ingest. Logs are treated strictly as data.">
          <div className="mb-4 flex flex-wrap gap-2">
            <div className="relative min-w-[200px] flex-1 max-w-sm">
              <Icon name="search" className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[#9AA3B2]" />
              <input className={`${inputCls} pl-9`} placeholder="Search IP, user, message, protocol…" value={search} onChange={(e) => setSearch(e.target.value)} />
            </div>
            <select aria-label="Filter category" className="min-h-[40px] rounded-lg border border-[#374157] bg-[#0B0D12] px-3 text-xs text-[#F2F4F8]" value={catFilter} onChange={(e) => setCatFilter(e.target.value)}>
              <option value="">All categories</option>
              {["auth", "network", "web", "dns", "process", "alert", "ares"].map((c) => <option key={c}>{c}</option>)}
            </select>
            <select aria-label="Filter severity" className="min-h-[40px] rounded-lg border border-[#374157] bg-[#0B0D12] px-3 text-xs text-[#F2F4F8]" value={sevFilter} onChange={(e) => setSevFilter(e.target.value)}>
              <option value="">All severities</option>
              {["critical", "high", "medium", "low", "info"].map((s) => <option key={s}>{s}</option>)}
            </select>
          </div>
          {!filtered.length ? (
            <EmptyState icon="siem" title="No SIEM events yet" description="Switch to Ingest Logs to paste syslog/Suricata EVE/CEF records, or sync ARES audit logs." action={<Btn variant="primary" size="sm" onClick={() => setTab("ingest")}>Ingest logs</Btn>} />
          ) : (
            <div className="max-h-[460px] overflow-auto">
              <table className="w-full min-w-[700px] text-left text-xs">
                <thead className="sticky top-0 border-b border-[#262D3D] bg-[#141821] text-[#9AA3B2]">
                  <tr><th className="py-2 pr-2">Time</th><th className="pr-2">Severity</th><th className="pr-2">Source</th><th className="pr-2">Src → Dst</th><th>Message</th></tr>
                </thead>
                <tbody className="divide-y divide-[#262D3D]">
                  {filtered.map((ev) => {
                    const sev = statusBadge(ev.severity);
                    return (
                      <React.Fragment key={ev.id}>
                        <tr className="cursor-pointer hover:bg-[#1B212E]" onClick={() => setExpanded(expanded === ev.id ? null : ev.id)}>
                          <td className="py-2 pr-2 tabular-nums text-[#9AA3B2] whitespace-nowrap">{new Date(ev.timestamp).toLocaleTimeString()}</td>
                          <td className="pr-2"><Badge tone={sev.tone} icon={sev.icon}>{ev.severity}</Badge></td>
                          <td className="pr-2 font-mono text-[#60A5FA]">{ev.source}</td>
                          <td className="pr-2 font-mono text-[#CBD2DF] whitespace-nowrap">{ev.src_ip || "—"}{ev.dst_ip ? ` → ${ev.dst_ip}` : ""}</td>
                          <td className="max-w-[340px] truncate text-[#F2F4F8]">{ev.message}</td>
                        </tr>
                        {expanded === ev.id && (
                          <tr className="bg-[#0B0D12]">
                            <td colSpan={5} className="p-3 font-mono text-[11px] text-[#CBD2DF]">
                              <div><strong className="text-[#F2F4F8]">Category:</strong> {ev.category} · <strong className="text-[#F2F4F8]">Action:</strong> {ev.action || "—"} · <strong className="text-[#F2F4F8]">Outcome:</strong> {ev.outcome || "—"} · <strong className="text-[#F2F4F8]">User:</strong> {ev.username || "—"}</div>
                              {ev.raw && <pre className="mt-2 whitespace-pre-wrap break-all rounded bg-[#141821] p-2">{ev.raw}</pre>}
                            </td>
                          </tr>
                        )}
                      </React.Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      )}

      {tab === "ingest" && (
        <Card title="Ingest Logs into SIEM" subtitle="Supports Syslog (RFC 3164/5424), Suricata EVE JSONL, CEF, JSON, and JSONL (max 2 MiB / 2,000 events).">
          <div className="mb-3 flex flex-wrap gap-2">
            <Btn size="sm" variant="secondary" onClick={() => { setFormat("syslog"); setSource("sshd-lab"); setPayload(SAMPLE_SYSLOG); }}>
              Load sample SSH brute-force (Syslog)
            </Btn>
            <Btn size="sm" variant="secondary" onClick={() => { setFormat("eve"); setSource("suricata-lab"); setPayload(SAMPLE_EVE); }}>
              Load sample Suricata EVE alert
            </Btn>
          </div>
          <form
            className="space-y-3"
            onSubmit={async (e) => {
              e.preventDefault();
              setIngestResult(null);
              try {
                const res = await api("/api/siem/ingest", { method: "POST", body: JSON.stringify({ format, source, payload }) });
                setIngestResult({ ingested: res.ingested, alerts: res.alerts_emitted });
                await refresh();
                notify(`Ingested ${res.ingested} event(s); emitted ${res.alerts_emitted} SOC alert(s).`);
              } catch (err: any) {
                notify(err.message, true);
              }
            }}
          >
            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label htmlFor="siem-fmt" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Format</label>
                <select id="siem-fmt" className={inputCls} value={format} onChange={(e) => setFormat(e.target.value)}>
                  <option value="syslog">Syslog (RFC 3164 / 5424)</option>
                  <option value="eve">Suricata EVE JSONL</option>
                  <option value="cef">CEF</option>
                  <option value="json">JSON</option>
                  <option value="jsonl">JSONL</option>
                </select>
              </div>
              <div>
                <label htmlFor="siem-src" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Source label</label>
                <input id="siem-src" className={inputCls} value={source} onChange={(e) => setSource(e.target.value)} />
              </div>
            </div>
            <div>
              <label htmlFor="siem-body" className="mb-1 block text-xs font-medium text-[#F2F4F8]">Log payload</label>
              <textarea id="siem-body" rows={7} required className={`${inputCls} font-mono text-xs`} value={payload} onChange={(e) => setPayload(e.target.value)} placeholder="Paste log lines here…" />
            </div>
            <div className="flex flex-wrap items-center gap-3">
              <Btn variant="primary" type="submit">Ingest &amp; correlate</Btn>
              {ingestResult && <Badge tone={ingestResult.alerts > 0 ? "amber" : "emerald"} icon="check">Ingested {ingestResult.ingested} event(s) · {ingestResult.alerts} alert(s) fired</Badge>}
            </div>
          </form>
        </Card>
      )}

      {tab === "rules" && (
        <div className="space-y-5">
          <Card title={<span>Detection Rules ({rules.length}) <TermHint term="sigma" /></span>} subtitle="Deterministic Sigma-style rules mapped to MITRE ATT&CK. Test any rule safely against synthetic lines before relying on it.">
            <div className="space-y-2.5">
              {rules.map((r) => {
                const sev = statusBadge(r.severity);
                return (
                  <div key={r.id} className="rounded-xl border border-[#262D3D] bg-[#0B0D12] p-3.5 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge tone={sev.tone} icon={sev.icon}>{r.severity}</Badge>
                        <strong className="text-sm text-[#F2F4F8]">{r.name}</strong>
                        {r.mitre_technique && <Badge tone="blue">{r.mitre_technique}</Badge>}
                        <Badge tone={r.enabled ? "emerald" : "neutral"}>{r.enabled ? "enabled" : "off"}</Badge>
                      </div>
                      <div className="flex gap-1.5">
                        <Btn size="sm" onClick={() => { setTestRule(r); setTestResult(null); }}>Test rule</Btn>
                        <Btn size="sm" onClick={() => api("/api/siem/rules", { method: "POST", body: JSON.stringify({ ...r, enabled: !r.enabled }) }).then(refresh).catch((e) => notify(e.message, true))}>
                          {r.enabled ? "Disable" : "Enable"}
                        </Btn>
                        {!r.id.startsWith("rule-") && (
                          <Btn size="sm" variant="danger" onClick={() => api(`/api/siem/rules/${r.id}`, { method: "DELETE" }).then(refresh).catch((e) => notify(e.message, true))}>Delete</Btn>
                        )}
                      </div>
                    </div>
                    <p className="mt-1 text-[#CBD2DF]">{r.description}</p>
                    {r.threshold_count > 1 && <div className="mt-1 text-[#9AA3B2]">Threshold: {r.threshold_count} in {r.threshold_window_sec}s · group by {r.group_by || "all"}{r.distinct_field ? ` · distinct ${r.distinct_field}` : ""}</div>}
                  </div>
                );
              })}
            </div>
          </Card>

          <Card title="Import Sigma YAML Rule" subtitle="Paste a standard Sigma rule (.yml) to convert it into a deterministic ARES detection rule with MITRE ATT&CK tags.">
            <div className="space-y-2.5">
              <textarea aria-label="Sigma YAML rule" rows={6} className={`${inputCls} font-mono text-xs`} value={sigmaYaml} onChange={(e) => setSigmaYaml(e.target.value)} />
              <Btn
                variant="primary"
                size="sm"
                onClick={async () => {
                  try {
                    const r = await api("/api/siem/rules/import-sigma", { method: "POST", body: JSON.stringify({ yaml: sigmaYaml }) });
                    await refresh();
                    notify(`Imported Sigma rule "${r.name}"${r.mitre_technique ? ` (${r.mitre_technique})` : ""}.`);
                  } catch (e: any) {
                    notify(e.message, true);
                  }
                }}
              >
                Import Sigma YAML
              </Btn>
            </div>
          </Card>

          <Card title="Add Custom Detection Rule">
            <form
              className="grid gap-3 md:grid-cols-3"
              onSubmit={async (e) => {
                e.preventDefault();
                try {
                  await api("/api/siem/rules", { method: "POST", body: JSON.stringify({ ...ruleForm, enabled: true }) });
                  setRuleForm({ ...ruleForm, name: "", description: "", match_value: "" });
                  await refresh();
                  notify("Detection rule saved.");
                } catch (err: any) {
                  notify(err.message, true);
                }
              }}
            >
              <input className={inputCls} required placeholder="Rule name" value={ruleForm.name} onChange={(e) => setRuleForm({ ...ruleForm, name: e.target.value })} />
              <select className={inputCls} value={ruleForm.severity} onChange={(e) => setRuleForm({ ...ruleForm, severity: e.target.value })}>
                {["critical", "high", "medium", "low"].map((s) => <option key={s}>{s}</option>)}
              </select>
              <input className={inputCls} placeholder="MITRE ID (e.g. T1078)" value={ruleForm.mitre_technique} onChange={(e) => setRuleForm({ ...ruleForm, mitre_technique: e.target.value })} />
              <input className={`${inputCls} md:col-span-3`} placeholder="Description" value={ruleForm.description} onChange={(e) => setRuleForm({ ...ruleForm, description: e.target.value })} />
              <select className={inputCls} value={ruleForm.match_field} onChange={(e) => setRuleForm({ ...ruleForm, match_field: e.target.value })}>
                {["message", "raw", "action", "outcome", "protocol", "src_ip", "username"].map((f) => <option key={f}>{f}</option>)}
              </select>
              <select className={inputCls} value={ruleForm.match_op} onChange={(e) => setRuleForm({ ...ruleForm, match_op: e.target.value })}>
                {["contains", "equals", "regex"].map((op) => <option key={op}>{op}</option>)}
              </select>
              <input className={inputCls} required placeholder="Match value / regex" value={ruleForm.match_value} onChange={(e) => setRuleForm({ ...ruleForm, match_value: e.target.value })} />
              <div><Btn variant="primary" type="submit">Save rule</Btn></div>
            </form>
          </Card>

          <Modal open={!!testRule} title={`Test rule: ${testRule?.name || ""}`} subtitle="Runs safely against synthetic lines — does not emit live SOC alerts." onClose={() => setTestRule(null)}>
            <div className="space-y-3">
              <textarea rows={5} className={`${inputCls} font-mono text-xs`} value={testLines} onChange={(e) => setTestLines(e.target.value)} />
              <div className="flex items-center gap-2">
                <Btn
                  variant="primary"
                  size="sm"
                  onClick={async () => {
                    try {
                      const res = await api("/api/siem/rules/test", { method: "POST", body: JSON.stringify({ rule: testRule, lines: testLines.split("\n") }) });
                      setTestResult(res);
                    } catch (e: any) {
                      setTestResult({ error: e.message });
                    }
                  }}
                >
                  Run synthetic test
                </Btn>
                {testResult && (
                  testResult.error ? <Badge tone="red">{testResult.error}</Badge> :
                    <Badge tone={testResult.matched ? "emerald" : "neutral"}>
                      {testResult.matched ? `Matched ${testResult.matched_count} line(s): #${testResult.matched_indexes.map((i: number) => i + 1).join(", #")}` : "0 matches"}
                    </Badge>
                )}
              </div>
            </div>
          </Modal>
        </div>
      )}
    </div>
  );
}

/* ─────────────────────────── PACKET ANALYZER ─────────────────────────── */
export function PacketsPage({
  captures,
  liveStatus,
  livePacket,
  refresh,
  notify,
}: {
  captures: any[];
  liveStatus: any;
  livePacket?: any | null;
  refresh: () => Promise<void>;
  notify: (m: string, e?: boolean) => void;
}) {
  const [viewTab, setViewTab] = useState<"packets" | "conversations" | "endpoints" | "map">("packets");
  const [activeId, setActiveId] = useState(captures[0]?.id || "");
  const [detail, setDetail] = useState<any | null>(null);
  const [filterInput, setFilterInput] = useState("");
  const [appliedFilter, setAppliedFilter] = useState("");
  const [filterErr, setFilterErr] = useState("");
  const [selectedIdx, setSelectedIdx] = useState<number>(0);
  const [streamData, setStreamData] = useState<any | null>(null);
  const [dlScores, setDlScores] = useState<Record<string, any>>({});
  const [busy, setBusy] = useState("");
  const [autoScroll, setAutoScroll] = useState(true);

  const [ifaces, setIfaces] = useState<any[]>([]);
  const [liveIface, setLiveIface] = useState("lo");
  const [liveBPF, setLiveBPF] = useState("");
  const [liveDur, setLiveDur] = useState(60);
  const [liveMaxPkts, setLiveMaxPkts] = useState(1000);
  const [liveAuth, setLiveAuth] = useState(false);

  const activeCapture = detail?.capture || captures.find((c) => c.id === activeId) || null;
  const isLiveRunning = activeCapture?.status === "active";

  useEffect(() => {
    if (!activeId && captures.length) setActiveId(captures[0].id);
  }, [captures.length, activeId]);

  useEffect(() => {
    if (liveStatus?.enabled) {
      api<any[]>("/api/packets/interfaces")
        .then((l) => {
          const list = l || [];
          setIfaces(list);
          const firstAllowed = list.find((i) => i.allowed && !i.loopback) || list.find((i) => i.allowed);
          if (firstAllowed) setLiveIface(firstAllowed.name);
        })
        .catch(() => {});
    }
  }, [liveStatus?.enabled]);

  async function loadCapture(id: string, expr: string, keepSelection = false) {
    if (!id) {
      setDetail(null);
      return;
    }
    setFilterErr("");
    try {
      const q = expr.trim() ? `?filter=${encodeURIComponent(expr.trim())}` : "";
      const res = await api(`/api/packets/captures/${encodeURIComponent(id)}${q}`);
      setDetail(res);
      if (!keepSelection) setSelectedIdx(0);
    } catch (e: any) {
      setFilterErr(e.message);
    }
  }

  useEffect(() => {
    loadCapture(activeId, appliedFilter);
  }, [activeId, appliedFilter]);

  // Append incoming SSE packets immediately when no filter is active (otherwise refresh filtered view).
  useEffect(() => {
    if (!livePacket || !activeId || livePacket.capture_id !== activeId) return;
    if (appliedFilter.trim()) return;
    setDetail((prev: any) => {
      if (!prev || prev.capture?.id !== activeId) return prev;
      if ((prev.packets || []).some((p: any) => p.index === livePacket.index)) return prev;
      const nextPkts = [...(prev.packets || []), livePacket].slice(-1000);
      if (autoScroll) setSelectedIdx(nextPkts.length - 1);
      return {
        ...prev,
        total_matched: (prev.total_matched || 0) + 1,
        packets: nextPkts,
        capture: {
          ...prev.capture,
          packet_count: (prev.capture?.packet_count || 0) + 1,
          byte_count: (prev.capture?.byte_count || 0) + (livePacket.length || 0),
        },
      };
    });
  }, [livePacket, activeId, appliedFilter, autoScroll]);

  // Refresh live stats/conversations/endpoints every 1.5s while a capture is running.
  useEffect(() => {
    if (!activeId || !isLiveRunning) return;
    const id = window.setInterval(() => {
      loadCapture(activeId, appliedFilter, true);
    }, 1500);
    return () => window.clearInterval(id);
  }, [activeId, isLiveRunning, appliedFilter]);

  const pkts: any[] = detail?.packets || [];
  const sel = pkts[selectedIdx] || null;
  const stats = detail?.stats;
  const convs: any[] = stats?.conversations || [];
  const endpoints: any[] = stats?.endpoints || [];

  async function loadSample() {
    setBusy("sample");
    try {
      const res = await api("/api/packets/captures/sample", { method: "POST", body: "{}" });
      await refresh();
      setActiveId(res.capture.id);
      notify(`Loaded ${res.capture.packet_count} sample packets (${res.alerts_emitted} SOC alert(s) emitted).`);
    } catch (e: any) {
      notify(e.message, true);
    } finally {
      setBusy("");
    }
  }

  async function handleFile(e: React.ChangeEvent<HTMLInputElement>) {
    const f = e.target.files?.[0];
    if (!f) return;
    setBusy("upload");
    try {
      const buf = new Uint8Array(await f.arrayBuffer());
      let bin = "";
      for (let i = 0; i < buf.length; i += 0x8000) {
        bin += String.fromCharCode(...buf.subarray(i, i + 0x8000));
      }
      const res = await api("/api/packets/captures/upload", {
        method: "POST",
        body: JSON.stringify({ name: f.name, data_b64: btoa(bin), feed_siem: true }),
      });
      await refresh();
      setActiveId(res.capture.id);
      notify(`Parsed ${res.capture.packet_count} packet(s) from ${f.name}.`);
    } catch (err: any) {
      notify(err.message, true);
    } finally {
      setBusy("");
      e.target.value = "";
    }
  }

  function filterByExpr(expr: string) {
    setFilterInput(expr);
    setAppliedFilter(expr);
    setViewTab("packets");
  }

  const graphNodes = endpoints.map((ep) => ({
    id: ep.ip,
    label: ep.ip,
    group: ep.protocols?.includes("HTTP") || ep.protocols?.includes("TLS") ? "domain" : ep.protocols?.includes("DNS") ? "service" : "fact",
  }));
  const pairMap = new Map<string, { from: string; to: string; protos: Set<string>; packets: number }>();
  for (const c of convs) {
    const [a, b] = c.src < c.dst ? [c.src, c.dst] : [c.dst, c.src];
    const key = `${a}|${b}`;
    const existing = pairMap.get(key) || { from: a, to: b, protos: new Set<string>(), packets: 0 };
    existing.protos.add(c.protocol);
    existing.packets += Number(c.packets || 0);
    pairMap.set(key, existing);
  }
  const graphEdges = Array.from(pairMap.values()).map((e) => ({
    from: e.from,
    to: e.to,
    label: `${Array.from(e.protos).sort().join("/")} (${e.packets})`,
  }));

  return (
    <div className="space-y-4">
      {/* Live-first capture toolbar */}
      <Card
        title={
          <span className="inline-flex items-center gap-2">
            Live Network Capture
            {isLiveRunning && (
              <Badge tone="emerald" icon="traffic">
                LIVE · {activeCapture.packet_count} pkts
              </Badge>
            )}
          </span>
        }
        subtitle="Capture live packet communications across authorized interfaces, inspect every layer, and map who talks to whom."
        action={
          <div className="flex flex-wrap gap-2">
            <Btn variant="secondary" size="sm" disabled={busy === "sample"} onClick={loadSample}>
              <Icon name="play" className="h-3.5 w-3.5" />
              {busy === "sample" ? "Loading…" : "Demo traffic"}
            </Btn>
            <label className="inline-flex min-h-[34px] cursor-pointer items-center gap-2 rounded-lg border border-[#374157] bg-[#1B212E] px-3 py-1.5 text-xs font-medium text-[#F2F4F8] hover:bg-[#232B3C]">
              <Icon name="upload" className="h-3.5 w-3.5" />
              {busy === "upload" ? "Parsing…" : "Import file"}
              <input type="file" accept=".pcap,.pcapng,.cap" className="hidden" onChange={handleFile} />
            </label>
          </div>
        }
      >
        {liveStatus?.enabled ? (
          <form
            className="grid gap-3 md:grid-cols-[160px_1fr_100px_110px_auto_auto]"
            onSubmit={async (e) => {
              e.preventDefault();
              try {
                const c = await api("/api/packets/captures/live", {
                  method: "POST",
                  body: JSON.stringify({
                    interface: liveIface,
                    filter: liveBPF,
                    duration_sec: liveDur,
                    max_packets: liveMaxPkts,
                    confirm_authorized: liveAuth,
                  }),
                });
                await refresh();
                setActiveId(c.id);
                setDetail({ capture: c, total_matched: 0, packets: [], stats: null });
                notify(`Live capture started on ${liveIface} (${liveDur}s, max ${liveMaxPkts} pkts).`);
              } catch (err: any) {
                notify(err.message, true);
              }
            }}
          >
            <select aria-label="Capture interface" className={inputCls} value={liveIface} onChange={(e) => setLiveIface(e.target.value)}>
              {ifaces.filter((i) => i.allowed).map((i) => (
                <option key={i.name} value={i.name}>
                  {i.name} {i.loopback ? "(loopback)" : i.up ? "(up)" : "(down)"}
                </option>
              ))}
            </select>
            <input
              aria-label="Capture BPF filter"
              className={`${inputCls} font-mono text-xs`}
              placeholder="Optional BPF filter (e.g. tcp port 443 or dns)"
              value={liveBPF}
              onChange={(e) => setLiveBPF(e.target.value)}
            />
            <input
              aria-label="Duration seconds"
              className={inputCls}
              type="number"
              min={5}
              max={300}
              title="Duration (seconds)"
              value={liveDur}
              onChange={(e) => setLiveDur(Number(e.target.value))}
            />
            <input
              aria-label="Max packets"
              className={inputCls}
              type="number"
              min={50}
              max={5000}
              title="Max packets"
              value={liveMaxPkts}
              onChange={(e) => setLiveMaxPkts(Number(e.target.value))}
            />
            <label className="flex items-center gap-2 whitespace-nowrap text-xs text-[#CBD2DF]">
              <input type="checkbox" checked={liveAuth} onChange={(e) => setLiveAuth(e.target.checked)} required />
              Authorized
            </label>
            {isLiveRunning ? (
              <Btn
                variant="dangerSolid"
                type="button"
                onClick={() => api(`/api/packets/captures/${activeCapture.id}/stop`, { method: "POST", body: "{}" }).then(() => { refresh(); notify("Capture stopped."); })}
              >
                <Icon name="stop" className="h-3.5 w-3.5" />
                Stop
              </Btn>
            ) : (
              <Btn variant="primary" type="submit" disabled={!liveAuth}>
                <Icon name="play" className="h-3.5 w-3.5" />
                Start Live
              </Btn>
            )}
          </form>
        ) : (
          <div className="space-y-2 rounded-lg border border-[#3B82F6]/35 bg-[#0B0D12] p-3.5 text-xs text-[#CBD2DF]">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <strong className="text-[#F2F4F8]">Live interface capture requires opt-in launch</strong>
              <Badge tone="amber" icon="lock">Disabled in preview sandbox</Badge>
            </div>
            <p className="text-[#9AA3B2]">
              Run ARES X directly on your host with live capture enabled (uses <code className="font-mono text-[#93C5FD]">dumpcap</code> via your <code className="font-mono text-[#93C5FD]">wireshark</code> group — no sudo needed):
            </p>
            <code className="block overflow-x-auto rounded-lg border border-[#262D3D] bg-[#141821] px-3 py-2 font-mono text-[11.5px] text-[#6EE7B7]">
              ARES_NETCAP_ENABLED=1 ARES_NETCAP_INTERFACES=lo,eth0,wlan0 ./ares
            </code>
          </div>
        )}
      </Card>

      {/* Capture selector + Display filter bar + View tabs */}
      <div className="flex flex-wrap items-center gap-2 rounded-xl border border-[#262D3D] bg-[#141821] p-3">
        <select aria-label="Select capture" className="h-[38px] w-full max-w-[230px] truncate rounded-lg border border-[#374157] bg-[#0B0D12] px-3 py-1 text-xs leading-normal text-[#F2F4F8]" value={activeId} onChange={(e) => setActiveId(e.target.value)}>
          <option value="">Choose session…</option>
          {captures.map((c) => (
            <option key={c.id} value={c.id}>
              {c.name} ({c.packet_count} pkts{c.status === "active" ? " · LIVE" : ""})
            </option>
          ))}
        </select>
        <form
          className="flex min-w-[240px] flex-1 items-center gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            setAppliedFilter(filterInput);
          }}
        >
          <input
            aria-label="Wireshark display filter"
            className="h-[38px] flex-1 rounded-lg border border-[#374157] bg-[#0B0D12] px-3 font-mono text-xs text-[#F2F4F8] placeholder:text-[#9AA3B2]"
            placeholder="Filter: dns, http, ip.addr == 192.0.2.20"
            value={filterInput}
            onChange={(e) => setFilterInput(e.target.value)}
          />
          <Btn variant="primary" size="sm" type="submit">Apply</Btn>
        </form>
        {detail && (
          <div className="flex flex-wrap gap-1.5">
            <Btn
              size="sm"
              variant="secondary"
              onClick={async () => {
                try {
                  const res = await api(`/api/ml/score/capture/${detail.capture.id}`, { method: "POST", body: "{}" });
                  const map: Record<string, any> = {};
                  for (const p of res.predictions || []) {
                    map[`${p.src_ip}->${p.dst_ip}`] = p;
                  }
                  setDlScores(map);
                  notify(`Deep Learning scored ${res.total_flows} flow(s): ${res.flagged_flows} flagged.`);
                } catch (e: any) {
                  notify(e.message, true);
                }
              }}
            >
              <Icon name="ml" className="h-3.5 w-3.5" />
              DL Anomaly Scan
            </Btn>
            <Btn
              size="sm"
              variant="secondary"
              onClick={async () => {
                try {
                  const tok = getToken();
                  const res = await fetch(`/api/packets/captures/${encodeURIComponent(detail.capture.id)}/export`, {
                    headers: tok ? { Authorization: `Bearer ${tok}` } : {},
                    credentials: "same-origin",
                  });
                  if (!res.ok) throw new Error(`Export failed (${res.status})`);
                  const blob = await res.blob();
                  const url = URL.createObjectURL(blob);
                  const a = document.createElement("a");
                  a.href = url;
                  a.download = `ares-capture-${detail.capture.id}.pcap`;
                  a.click();
                  setTimeout(() => URL.revokeObjectURL(url), 1000);
                } catch (e: any) {
                  notify(e.message, true);
                }
              }}
            >
              <Icon name="download" className="h-3.5 w-3.5" />
              Export .pcap
            </Btn>
            <Btn
              size="sm"
              variant="secondary"
              onClick={() => api(`/api/packets/captures/${detail.capture.id}/analyze-siem`, { method: "POST", body: "{}" }).then((r) => notify(`Sent ${r.events_added} packet events to SIEM (${r.alerts_emitted} alert(s)).`)).catch((e) => notify(e.message, true))}
            >
              Send to SIEM
            </Btn>
          </div>
        )}
      </div>

      {/* View tabs + quick display filters */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap gap-1.5">
          {[
            { id: "packets", label: `Packets (${detail?.total_matched ?? 0})` },
            { id: "conversations", label: `Conversations (${convs.length})` },
            { id: "endpoints", label: `Endpoints (${endpoints.length})` },
            { id: "map", label: "Comm Map" },
          ].map((t) => (
            <Btn key={t.id} variant={viewTab === t.id ? "primary" : "secondary"} size="sm" onClick={() => setViewTab(t.id as any)}>
              {t.label}
            </Btn>
          ))}
        </div>
        <div className="flex flex-wrap items-center gap-1.5 text-xs">
          <span className="mr-1 inline-flex items-center text-[#9AA3B2]">Filter <TermHint term="display filter" />:</span>
          {["", "tcp", "udp", "dns", "http", "tls", "arp", "icmp", "syn"].map((f) => (
            <button
              key={f || "all"}
              type="button"
              onClick={() => { setFilterInput(f); setAppliedFilter(f); }}
              className={`rounded-full border px-2.5 py-0.5 font-mono transition ${appliedFilter === f ? "border-[#3B82F6] bg-[#3B82F6]/20 text-[#93C5FD]" : "border-[#262D3D] bg-[#141821] text-[#CBD2DF] hover:border-[#374157]"}`}
            >
              {f || "All"}
            </button>
          ))}
        </div>
      </div>

      {filterErr && <ErrorState message={filterErr} />}

      {!captures.length ? (
        <EmptyState
          icon="packet"
          title="No active capture session yet"
          description="Start a Live Capture above on an authorized interface (once ARES_NETCAP_ENABLED=1 is set), or click Demo traffic to explore live packet layers, conversations, endpoints, and communication map."
          action={<Btn variant="primary" size="sm" onClick={loadSample}>Start demo traffic view</Btn>}
        />
      ) : (
        <>
          {viewTab === "packets" && (
            <>
              <Card
                title={`All Packet Communications (${detail?.total_matched ?? 0}${appliedFilter ? ` matching "${appliedFilter}"` : ""})`}
                subtitle="Click any row to inspect decoded layers, redacted hex/ASCII bytes, and Follow Stream."
                action={
                  <label className="flex items-center gap-1.5 text-xs text-[#9AA3B2]">
                    <input type="checkbox" checked={autoScroll} onChange={(e) => setAutoScroll(e.target.checked)} />
                    Follow live
                  </label>
                }
              >
                <div className="max-h-[300px] overflow-auto">
                  <table className="w-full min-w-[680px] text-left font-mono text-[11.5px]">
                    <thead className="sticky top-0 border-b border-[#262D3D] bg-[#141821] text-[#9AA3B2]">
                      <tr><th className="py-1.5 pr-2">#</th><th className="pr-2">Time</th><th className="pr-2">Source</th><th className="pr-2">Destination</th><th className="pr-2">Proto</th><th className="pr-2">Len</th>{Object.keys(dlScores).length > 0 && <th className="pr-2">DL</th>}<th>Info</th></tr>
                    </thead>
                    <tbody className="divide-y divide-[#262D3D]">
                      {pkts.map((p, i) => {
                        const dl = dlScores[`${p.src_ip}->${p.dst_ip}`];
                        return (
                          <tr
                            key={p.index}
                            onClick={() => setSelectedIdx(i)}
                            className={`cursor-pointer transition ${i === selectedIdx ? "bg-[#3B82F6]/20 text-[#F2F4F8]" : "hover:bg-[#1B212E] text-[#CBD2DF]"}`}
                          >
                            <td className="py-1.5 pr-2 tabular-nums text-[#9AA3B2]">{p.index}</td>
                            <td className="pr-2 tabular-nums text-[#9AA3B2]">{new Date(p.timestamp).toLocaleTimeString()}</td>
                            <td className="pr-2">{p.src_ip || p.src_mac || "—"}</td>
                            <td className="pr-2">{p.dst_ip || p.dst_mac || "—"}</td>
                            <td className="pr-2"><Badge tone={protoTone(p.protocol)}>{p.protocol}</Badge></td>
                            <td className="pr-2 tabular-nums">{p.length}</td>
                            {Object.keys(dlScores).length > 0 && (
                              <td className="pr-2">
                                {dl ? (
                                  <Badge tone={dl.is_anomaly || dl.predicted !== "normal" ? "red" : "emerald"}>
                                    {dl.predicted === "normal" && !dl.is_anomaly ? "normal" : dl.predicted}
                                  </Badge>
                                ) : "—"}
                              </td>
                            )}
                            <td className="max-w-[320px] truncate text-[#F2F4F8]">{p.info}</td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </Card>

              {sel && (
                <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_minmax(0,1.25fr)]">
                  <Card
                    title={`Packet #${sel.index} — Protocol Layers`}
                    action={
                      sel.stream_key ? (
                        <Btn
                          size="sm"
                          variant="secondary"
                          onClick={() => api(`/api/packets/captures/${detail.capture.id}/stream?key=${encodeURIComponent(sel.stream_key)}`).then(setStreamData).catch((e) => notify(e.message, true))}
                        >
                          Follow stream
                        </Btn>
                      ) : null
                    }
                  >
                    <div className="space-y-2 text-xs">
                      {(sel.layers || []).map((ly: any, idx: number) => (
                        <details key={idx} open className="rounded-lg border border-[#262D3D] bg-[#0B0D12]">
                          <summary className="cursor-pointer px-3 py-2 font-semibold text-[#60A5FA]">{ly.name}</summary>
                          <dl className="divide-y divide-[#262D3D] border-t border-[#262D3D] px-3 py-1">
                            {(ly.fields || []).map((f: any, fi: number) => (
                              <div key={fi} className="grid grid-cols-[140px_1fr] gap-2 py-1 font-mono">
                                <dt className="text-[#9AA3B2]">{f.key}</dt>
                                <dd className="break-all text-[#F2F4F8]">{f.value}</dd>
                              </div>
                            ))}
                          </dl>
                        </details>
                      ))}
                    </div>
                  </Card>

                  <Card title="Hex & ASCII Bytes" subtitle="Sensitive HTTP Authorization/Cookie headers are redacted.">
                    <pre className="max-h-[320px] overflow-auto whitespace-pre rounded-lg border border-[#262D3D] bg-[#0B0D12] p-3 font-mono text-[10.5px] leading-relaxed text-[#CBD2DF]">
                      {sel.hex_dump || "(empty frame)"}
                    </pre>
                  </Card>
                </div>
              )}

              {stats && (
                <div className="grid gap-4 lg:grid-cols-2">
                  <Card title="Protocol Hierarchy" subtitle={`${stats.total_packets} packets · ${stats.total_bytes.toLocaleString()} bytes`}>
                    <BarList items={(stats.protocols || []).map((p: any) => ({ label: p.label, value: p.count, color: "#3B82F6" }))} />
                  </Card>
                  <Card title="Top Talkers (Source IP)">
                    <BarList items={(stats.top_talkers || []).map((t: any) => ({ label: t.label, value: t.count, color: "#10B981" }))} />
                  </Card>
                </div>
              )}
            </>
          )}

          {viewTab === "conversations" && (
            <Card title={`Conversations (${convs.length})`} subtitle="All bidirectional IP ↔ IP packet communications. Click any row to filter those exact packets.">
              {!convs.length ? (
                <p className="py-6 text-center text-sm text-[#9AA3B2]">No IP conversations observed yet.</p>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full min-w-[640px] text-left font-mono text-xs">
                    <thead className="border-b border-[#262D3D] text-[#9AA3B2]">
                      <tr><th className="py-2 pr-3">Endpoint A</th><th className="pr-3">Endpoint B</th><th className="pr-3">Proto</th><th className="pr-3">Ports</th><th className="pr-3">Packets</th><th>Bytes</th></tr>
                    </thead>
                    <tbody className="divide-y divide-[#262D3D]">
                      {convs.map((c, i) => (
                        <tr
                          key={i}
                          className="cursor-pointer hover:bg-[#1B212E]"
                          onClick={() => filterByExpr(`ip.addr == ${c.src} and ip.addr == ${c.dst}`)}
                        >
                          <td className="py-2 pr-3 text-[#F2F4F8]">{c.src}</td>
                          <td className="pr-3 text-[#F2F4F8]">{c.dst}</td>
                          <td className="pr-3"><Badge tone={protoTone(c.protocol)}>{c.protocol}</Badge></td>
                          <td className="pr-3 text-[#9AA3B2]">{(c.ports || []).join(", ") || "—"}</td>
                          <td className="pr-3 tabular-nums text-[#F2F4F8]">{c.packets}</td>
                          <td className="tabular-nums text-[#9AA3B2]">{Number(c.bytes).toLocaleString()}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Card>
          )}

          {viewTab === "endpoints" && (
            <Card title={`Endpoints (${endpoints.length})`} subtitle="Every host communicating in this session. Click any IP to filter its packets.">
              {!endpoints.length ? (
                <p className="py-6 text-center text-sm text-[#9AA3B2]">No endpoints observed yet.</p>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full min-w-[640px] text-left font-mono text-xs">
                    <thead className="border-b border-[#262D3D] text-[#9AA3B2]">
                      <tr><th className="py-2 pr-3">Host IP</th><th className="pr-3">Sent (pkts / bytes)</th><th className="pr-3">Recv (pkts / bytes)</th><th>Protocols</th></tr>
                    </thead>
                    <tbody className="divide-y divide-[#262D3D]">
                      {endpoints.map((ep) => (
                        <tr key={ep.ip} className="cursor-pointer hover:bg-[#1B212E]" onClick={() => filterByExpr(`ip.addr == ${ep.ip}`)}>
                          <td className="py-2 pr-3 font-semibold text-[#60A5FA]">{ep.ip}</td>
                          <td className="pr-3 tabular-nums text-[#F2F4F8]">{ep.packets_sent} / {Number(ep.bytes_sent).toLocaleString()}</td>
                          <td className="pr-3 tabular-nums text-[#CBD2DF]">{ep.packets_recv} / {Number(ep.bytes_recv).toLocaleString()}</td>
                          <td>
                            <div className="flex flex-wrap gap-1">
                              {(ep.protocols || []).map((pr: string) => <Badge key={pr} tone={protoTone(pr)}>{pr}</Badge>)}
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Card>
          )}

          {viewTab === "map" && (
            <Card title="Live Communication Map" subtitle="Visual topology of every host-to-host packet exchange in this capture session.">
              <GraphSVG
                nodes={graphNodes}
                edges={graphEdges}
                legend={[
                  { color: "text-[#60A5FA]", label: "HTTP / TLS Host" },
                  { color: "text-[#34D399]", label: "DNS Host" },
                  { color: "text-[#FCD34D]", label: "TCP / Scan / Other Host" },
                ]}
              />
            </Card>
          )}
        </>
      )}

      <Modal open={!!streamData} title={`Follow Stream — ${streamData?.proto || ""}`} subtitle={streamData ? `${streamData.src} ↔ ${streamData.dst} (${streamData.packets} pkts, redacted)` : ""} onClose={() => setStreamData(null)}>
        <pre className="max-h-[420px] overflow-auto whitespace-pre-wrap break-all rounded-lg border border-[#262D3D] bg-[#0B0D12] p-3 font-mono text-xs text-[#F2F4F8]">
          {streamData?.text || "(no printable application payload in this stream)"}
        </pre>
      </Modal>
    </div>
  );
}
