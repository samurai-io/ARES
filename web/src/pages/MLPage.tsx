import React, { useEffect, useState } from "react";
import { api } from "../api";
import { PageId } from "../lib/types";
import { Icon } from "../ui/icons";
import { Badge, Btn, Card, EmptyState, inputCls } from "../ui/primitives";

function LossSparkline({ values }: { values: number[] }) {
  if (!values || values.length < 2) return null;
  const w = 260;
  const h = 56;
  const pad = 6;
  const max = Math.max(...values, 0.001);
  const min = Math.min(...values, 0);
  const span = Math.max(max - min, 0.001);
  const pts = values
    .map((v, i) => {
      const x = pad + (i / (values.length - 1)) * (w - pad * 2);
      const y = h - pad - ((v - min) / span) * (h - pad * 2);
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .join(" ");
  return (
    <div className="space-y-1">
      <svg viewBox={`0 0 ${w} ${h}`} className="h-14 w-full rounded-lg border border-[#262D3D] bg-[#0B0D12]" role="img" aria-label="Training loss curve">
        <polyline points={pts} fill="none" stroke="#3B82F6" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
      <div className="flex justify-between font-mono text-[10px] text-[#9AA3B2]">
        <span>start/max: {max.toFixed(3)}</span>
        <span className="text-[#6EE7B7]">end: {values[values.length - 1].toFixed(3)}</span>
      </div>
    </div>
  );
}

export function MLPage({
  captures,
  refresh,
  notify,
  navigate,
}: {
  captures: any[];
  refresh: () => Promise<void>;
  notify: (m: string, e?: boolean) => void;
  navigate: (p: PageId) => void;
}) {
  const [models, setModels] = useState<any[]>([]);
  const [note, setNote] = useState("");
  const [presets, setPresets] = useState<any[]>([]);
  const [retrainCap, setRetrainCap] = useState("");
  const [scoreCap, setScoreCap] = useState(captures[0]?.id || "");
  const [flowRes, setFlowRes] = useState<any | null>(null);
  const [logLines, setLogLines] = useState(
    [
      "GET /api/health HTTP/1.1 200 OK",
      "GET /search?q=1 UNION SELECT password FROM users",
      "Failed password for invalid user admin from 203.0.113.5",
    ].join("\n"),
  );
  const [logRes, setLogRes] = useState<any | null>(null);
  const [busy, setBusy] = useState("");

  async function loadAll() {
    try {
      const [m, p] = await Promise.all([
        api("/api/ml/models"),
        api<any[]>("/api/ml/ollama-presets"),
      ]);
      setModels(m.models || []);
      setNote(m.note || "");
      setPresets(p || []);
    } catch (e: any) {
      notify(e.message, true);
    }
  }

  useEffect(() => {
    loadAll();
  }, []);

  useEffect(() => {
    if (!scoreCap && captures.length) setScoreCap(captures[0].id);
  }, [captures.length, scoreCap]);

  async function retrain() {
    setBusy("retrain");
    try {
      const res = await api("/api/ml/retrain", {
        method: "POST",
        body: JSON.stringify({ capture_id: retrainCap || undefined }),
      });
      setModels(res.models || []);
      notify(`Retrained all 3 neural networks on CPU${res.extra_benign_flows ? ` (+${res.extra_benign_flows} operator flows)` : ""}.`);
    } catch (e: any) {
      notify(e.message, true);
    } finally {
      setBusy("");
    }
  }

  async function rollback() {
    setBusy("rollback");
    try {
      const res = await api("/api/ml/rollback", { method: "POST", body: "{}" });
      setModels(res.models || []);
      notify("Rolled back to previous saved model snapshot.");
    } catch (e: any) {
      notify(e.message, true);
    } finally {
      setBusy("");
    }
  }

  async function runFlowScan() {
    if (!scoreCap) return;
    setBusy("flow");
    try {
      const res = await api(`/api/ml/score/capture/${encodeURIComponent(scoreCap)}`, { method: "POST", body: "{}" });
      setFlowRes(res);
      notify(`Scored ${res.total_flows} flow(s): ${res.flagged_flows} flagged.`);
    } catch (e: any) {
      notify(e.message, true);
    } finally {
      setBusy("");
    }
  }

  async function runLogScan(useRecent: boolean) {
    setBusy("log");
    try {
      const body = useRecent ? {} : { lines: logLines.split("\n") };
      const res = await api("/api/ml/score/logs", { method: "POST", body: JSON.stringify(body) });
      setLogRes(res);
      notify(`Scored ${res.total_events} log line(s): ${res.threats} threat(s) detected.`);
    } catch (e: any) {
      notify(e.message, true);
    } finally {
      setBusy("");
    }
  }

  async function connectOllama(preset: any) {
    setBusy(preset.model);
    try {
      await api("/api/llm/profiles", {
        method: "POST",
        body: JSON.stringify({
          name: preset.name,
          provider: preset.provider,
          base_url: preset.base_url,
          model: preset.model,
          enabled: true,
          priority: 10,
        }),
      });
      await refresh();
      notify(`Added local Ollama profile "${preset.model}". Note: allow 127.0.0.1:11434 via ARES_LLM_PRIVATE_ENDPOINTS when running locally.`);
    } catch (e: any) {
      notify(e.message, true);
    } finally {
      setBusy("");
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[#3B82F6]/40 bg-[#3B82F6]/10 px-4 py-3 text-xs text-[#BFDBFE]">
        <div className="flex items-start gap-2">
          <Icon name="shield" className="mt-0.5 h-4 w-4 shrink-0 text-[#60A5FA]" />
          <span>
            <strong>Pure-Go CPU Deep Learning Engine (zero external installs).</strong>{" "}
            {note || "Supplemental scores only — deterministic scope gates, SIEM rules, and human approvals always remain in charge."}
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <select aria-label="Optional benign capture for retraining" className="h-[34px] rounded-lg border border-[#374157] bg-[#0B0D12] px-2.5 py-1 text-xs leading-normal text-[#F2F4F8]" value={retrainCap} onChange={(e) => setRetrainCap(e.target.value)}>
            <option value="">Baseline synthetic data</option>
            {captures.map((c) => <option key={c.id} value={c.id}>+ {c.name}</option>)}
          </select>
          <Btn variant="secondary" size="sm" disabled={busy === "rollback"} onClick={rollback}>
            Rollback
          </Btn>
          <Btn variant="primary" size="sm" disabled={busy === "retrain"} onClick={retrain}>
            <Icon name="refresh" className="h-3.5 w-3.5" />
            {busy === "retrain" ? "Training…" : "Retrain models"}
          </Btn>
        </div>
      </div>

      {/* 3 Neural Network Architecture & Metric Cards */}
      <div className="grid gap-4 lg:grid-cols-3">
        {models.map((m) => (
          <Card
            key={m.id}
            title={m.name}
            subtitle={m.task}
            action={<Badge tone={m.kind === "autoencoder" ? "blue" : "emerald"}>{m.kind === "autoencoder" ? "Autoencoder" : "Deep MLP"}</Badge>}
          >
            <div className="space-y-3 text-xs">
              <div className="rounded-lg border border-[#262D3D] bg-[#0B0D12] px-3 py-2 font-mono text-[11px] text-[#93C5FD]">
                {m.architecture}
              </div>
              <LossSparkline values={m.loss_curve || []} />
              <div className="grid grid-cols-2 gap-2">
                <div className="rounded-lg border border-[#262D3D] bg-[#0B0D12] p-2">
                  <div className="text-[#9AA3B2]">Parameters</div>
                  <div className="mt-0.5 text-sm font-semibold tabular-nums text-[#F2F4F8]">{m.parameters.toLocaleString()}</div>
                </div>
                <div className="rounded-lg border border-[#262D3D] bg-[#0B0D12] p-2">
                  <div className="text-[#9AA3B2]">{m.kind === "autoencoder" ? "Threshold (MSE)" : "Val Accuracy"}</div>
                  <div className="mt-0.5 text-sm font-semibold tabular-nums text-[#6EE7B7]">
                    {m.kind === "autoencoder" ? Number(m.threshold).toFixed(3) : `${(Number(m.val_accuracy) * 100).toFixed(1)}%`}
                  </div>
                </div>
                <div className="rounded-lg border border-[#262D3D] bg-[#0B0D12] p-2">
                  <div className="text-[#9AA3B2]">Train / Val</div>
                  <div className="mt-0.5 font-mono text-[#F2F4F8]">{m.train_samples} / {m.val_samples}</div>
                </div>
                <div className="rounded-lg border border-[#262D3D] bg-[#0B0D12] p-2">
                  <div className="text-[#9AA3B2]">Train Time</div>
                  <div className="mt-0.5 font-mono text-[#F2F4F8]">{m.train_time_ms} ms</div>
                </div>
              </div>
              <div className="text-[11px] text-[#9AA3B2]">
                <div><strong className="text-[#CBD2DF]">Version:</strong> v{m.version || 1} · <strong className="text-[#CBD2DF]">Optimizer:</strong> {m.optimizer}</div>
                {m.kind === "mlp_classifier" && m.macro_f1 != null && (
                  <div><strong className="text-[#CBD2DF]">Macro-F1:</strong> <span className="text-[#6EE7B7]">{(Number(m.macro_f1) * 100).toFixed(1)}%</span> · <strong className="text-[#CBD2DF]">Val Loss:</strong> {Number(m.val_loss).toFixed(4)}</div>
                )}
                <div><strong className="text-[#CBD2DF]">Data:</strong> {m.dataset_source}</div>
              </div>
              {m.per_class && Object.keys(m.per_class).length > 0 && (
                <details className="rounded-lg border border-[#262D3D] bg-[#0B0D12] text-[11px]">
                  <summary className="cursor-pointer px-2.5 py-1.5 font-medium text-[#93C5FD]">Per-class Precision / Recall / F1</summary>
                  <table className="w-full border-t border-[#262D3D] font-mono text-[10.5px]">
                    <thead className="text-[#9AA3B2]">
                      <tr><th className="px-2 py-1 text-left">Class</th><th className="text-right">P</th><th className="text-right">R</th><th className="px-2 text-right">F1</th></tr>
                    </thead>
                    <tbody className="divide-y divide-[#262D3D] text-[#CBD2DF]">
                      {Object.entries(m.per_class).map(([cls, cm]: [string, any]) => (
                        <tr key={cls}><td className="px-2 py-1 text-[#F2F4F8]">{cls}</td><td className="text-right">{cm.precision}</td><td className="text-right">{cm.recall}</td><td className="px-2 text-right text-[#6EE7B7]">{cm.f1}</td></tr>
                      ))}
                    </tbody>
                  </table>
                </details>
              )}
            </div>
          </Card>
        ))}
      </div>

      {/* Live Inference: Flow Anomaly & Attack Classifier */}
      <Card
        title="Score Network Capture (Autoencoder + Flow MLP)"
        subtitle="Runs both deep neural networks across every directional IP → IP flow inside a capture."
        action={
          <div className="flex flex-wrap gap-2">
            <select aria-label="Capture to score" className="h-[34px] max-w-[230px] truncate rounded-lg border border-[#374157] bg-[#0B0D12] px-2.5 text-xs text-[#F2F4F8]" value={scoreCap} onChange={(e) => setScoreCap(e.target.value)}>
              <option value="">Choose capture…</option>
              {captures.map((c) => <option key={c.id} value={c.id}>{c.name} ({c.packet_count} pkts)</option>)}
            </select>
            <Btn variant="primary" size="sm" disabled={!scoreCap || busy === "flow"} onClick={runFlowScan}>
              {busy === "flow" ? "Scoring…" : "Run DL flow scan"}
            </Btn>
          </div>
        }
      >
        {!captures.length ? (
          <EmptyState
            icon="packet"
            title="No packet capture available yet"
            description="Open Packet Analyzer to start a live capture or load demo traffic first."
            action={<Btn variant="primary" size="sm" onClick={() => navigate("packets")}>Open Packet Analyzer</Btn>}
          />
        ) : !flowRes ? (
          <p className="py-4 text-center text-sm text-[#9AA3B2]">Select a capture and click <strong>Run DL flow scan</strong> to score every flow.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[640px] text-left font-mono text-xs">
              <thead className="border-b border-[#262D3D] text-[#9AA3B2]">
                <tr><th className="py-2 pr-3">Flow (Src → Dst)</th><th className="pr-3">Pkts</th><th className="pr-3">Anomaly Score</th><th className="pr-3">MSE / Thresh</th><th className="pr-3">Predicted Class</th><th>Confidence</th></tr>
              </thead>
              <tbody className="divide-y divide-[#262D3D]">
                {(flowRes.predictions || []).map((p: any, i: number) => (
                  <tr key={i}>
                    <td className="py-2 pr-3 text-[#F2F4F8]">{p.src_ip} → {p.dst_ip}</td>
                    <td className="pr-3 tabular-nums text-[#CBD2DF]">{p.packet_count}</td>
                    <td className="pr-3">
                      <Badge tone={p.is_anomaly ? "red" : p.anomaly_score >= 35 ? "amber" : "emerald"} icon={p.is_anomaly ? "alert" : "check"}>
                        {p.anomaly_score}/100
                      </Badge>
                    </td>
                    <td className="pr-3 tabular-nums text-[#9AA3B2]">{p.recon_error} / {p.threshold}</td>
                    <td className="pr-3">
                      <Badge tone={p.predicted === "normal" ? "emerald" : "red"}>{p.predicted}</Badge>
                    </td>
                    <td className="tabular-nums text-[#F2F4F8]">{(p.confidence * 100).toFixed(1)}%</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      {/* Live Inference: Log Threat MLP */}
      <Card
        title="Score SIEM Logs (Log Threat MLP)"
        subtitle="Classifies logs into benign, brute_force, injection, shell_exec, or dns_exfil (secrets redacted before feature extraction)."
        action={
          <div className="flex flex-wrap gap-2">
            <Btn variant="secondary" size="sm" disabled={busy === "log"} onClick={() => runLogScan(true)}>Score latest SIEM events</Btn>
            <Btn variant="primary" size="sm" disabled={busy === "log"} onClick={() => runLogScan(false)}>Score lines below</Btn>
          </div>
        }
      >
        <textarea rows={3} className={`${inputCls} mb-3 font-mono text-xs`} value={logLines} onChange={(e) => setLogLines(e.target.value)} />
        {logRes && (
          <div className="space-y-2 text-xs">
            {(logRes.predictions || []).slice(0, 12).map((p: any, i: number) => (
              <div key={i} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#262D3D] bg-[#0B0D12] px-3 py-2">
                <span className="min-w-0 flex-1 truncate font-mono text-[#F2F4F8]">{p.message}</span>
                <div className="flex shrink-0 items-center gap-2">
                  <Badge tone={p.is_threat ? "red" : "emerald"} icon={p.is_threat ? "alert" : "check"}>{p.predicted}</Badge>
                  <span className="w-12 text-right font-mono tabular-nums text-[#9AA3B2]">{(p.confidence * 100).toFixed(0)}%</span>
                </div>
              </div>
            ))}
          </div>
        )}
      </Card>

      {/* Pre-installed local Ollama models */}
      <Card title="Local Ollama LLM Models (detected on host)" subtitle="One-click connect your local Ollama models — zero cloud API calls or data egress.">
        <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
          {presets.map((pr) => (
            <div key={pr.model} className="flex flex-col justify-between rounded-xl border border-[#262D3D] bg-[#0B0D12] p-3.5 text-xs">
              <div>
                <div className="font-semibold text-[#F2F4F8]">{pr.name}</div>
                <div className="mt-0.5 font-mono text-[#60A5FA]">{pr.model}</div>
                <div className="mt-1 text-[#9AA3B2]">{pr.note}</div>
              </div>
              <div className="mt-3">
                <Btn variant="secondary" size="sm" disabled={busy === pr.model} onClick={() => connectOllama(pr)}>
                  {busy === pr.model ? "Adding…" : "Add to LLM Models"}
                </Btn>
              </div>
            </div>
          ))}
        </div>
      </Card>
    </div>
  );
}
