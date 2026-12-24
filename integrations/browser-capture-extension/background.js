const DEFAULTS = {
  enabled: false,
  recorderUrl: "http://127.0.0.1:8791",
  token: "",
  scope: "",
  captureBodies: true,
};

const CAPTURE_SCRIPT_ID = "ares-x-capture-main";
const BRIDGE_SCRIPT_ID = "ares-x-bridge-isolated";
const ALL_SITE_ORIGINS = ["http://*/*", "https://*/*"];

async function loadConfig() {
  const cfg = await chrome.storage.local.get(DEFAULTS);
  return {
    enabled: Boolean(cfg.enabled),
    recorderUrl: String(cfg.recorderUrl || DEFAULTS.recorderUrl).replace(/\/+$/, ""),
    token: String(cfg.token || "").trim(),
    scope: String(cfg.scope || ""),
    captureBodies: cfg.captureBodies !== false,
  };
}

async function unregisterScripts() {
  try {
    const existing = await chrome.scripting.getRegisteredContentScripts();
    const ids = existing
      .map((s) => s.id)
      .filter((id) => id === CAPTURE_SCRIPT_ID || id === BRIDGE_SCRIPT_ID);
    if (ids.length) await chrome.scripting.unregisterContentScripts({ ids });
  } catch (_) {}
}

async function syncScripts() {
  const cfg = await loadConfig();
  if (!cfg.enabled || !cfg.token || !cfg.scope.split(/[\s,]+/).filter(Boolean).length) {
    await unregisterScripts();
    return { registered: false, reason: "disabled" };
  }
  const granted = await chrome.permissions.contains({ origins: ALL_SITE_ORIGINS });
  if (!granted) {
    await unregisterScripts();
    return { registered: false, reason: "missing_host_permission" };
  }
  await unregisterScripts();
  await chrome.scripting.registerContentScripts([
    {
      id: CAPTURE_SCRIPT_ID,
      matches: ALL_SITE_ORIGINS,
      js: ["inject.js"],
      runAt: "document_start",
      world: "MAIN",
      allFrames: true,
    },
    {
      id: BRIDGE_SCRIPT_ID,
      matches: ALL_SITE_ORIGINS,
      js: ["content.js"],
      runAt: "document_start",
      world: "ISOLATED",
      allFrames: true,
    },
  ]);
  return { registered: true };
}

function parseScope(raw) {
  return String(raw || "")
    .split(/[\s,]+/)
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
}

function hostInScope(hostname, scope) {
  const host = String(hostname || "").toLowerCase().replace(/\.$/, "");
  if (!host || host.includes("*")) return false;
  for (const entry of scope) {
    if (!entry || entry === "*") continue;
    if (entry.startsWith("*.")) {
      const suffix = entry.slice(1); // ".example.org"
      if (suffix.length > 1 && host.endsWith(suffix) && host.length > suffix.length) return true;
    } else if (entry.includes("/")) {
      // CIDR scope is enforced server-side; the extension conservatively matches exact IP literals only.
      if (host === entry) return true;
    } else if (host === entry) {
      return true;
    }
  }
  return false;
}

async function handleCapture(payload) {
  const cfg = await loadConfig();
  if (!cfg.enabled || !cfg.token) return { skipped: "disabled" };
  if (!/^https?:\/\//i.test(cfg.recorderUrl)) return { skipped: "invalid_recorder_url" };
  let url;
  try {
    url = new URL(String(payload.url || payload.target || ""));
  } catch (_) {
    return { skipped: "invalid_url" };
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") return { skipped: "invalid_scheme" };
  const scope = parseScope(cfg.scope);
  if (!scope.length || !hostInScope(url.hostname, scope)) return { skipped: "out_of_scope" };

  const headers = {};
  if (payload.reqHeaders && typeof payload.reqHeaders === "object") {
    let count = 0;
    for (const [key, value] of Object.entries(payload.reqHeaders)) {
      if (count >= 48) break;
      headers[String(key).slice(0, 128)] = String(value).slice(0, 1024);
      count++;
    }
  }
  const receipt = {
    protocol: url.protocol.replace(":", ""),
    method: String(payload.method || "GET").toUpperCase().slice(0, 16),
    target: url.toString(),
    status_code: Number(payload.status) || 0,
    headers,
    request_body: cfg.captureBodies ? String(payload.reqBody || "").slice(0, 32768) : "",
    response_body: cfg.captureBodies ? String(payload.respBody || "").slice(0, 32768) : "",
    source: "browser_extension",
  };
  try {
    const response = await fetch(`${cfg.recorderUrl}/ingest`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Authorization": `Bearer ${cfg.token}`,
      },
      body: JSON.stringify(receipt),
    });
    if (!response.ok) {
      console.warn("[ARES X Capture] recorder ingest returned HTTP", response.status);
    }
    return { status: response.status };
  } catch (err) {
    console.warn("[ARES X Capture] recorder unreachable:", String(err));
    return { error: String(err) };
  }
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (!message) return false;
  if (message.type === "ares_sync") {
    syncScripts()
      .then(sendResponse)
      .catch((err) => sendResponse({ registered: false, error: String(err) }));
    return true;
  }
  if (message.type !== "ares_capture") return false;
  handleCapture(message.payload || {})
    .then(sendResponse)
    .catch((err) => sendResponse({ error: String(err) }));
  return true;
});

chrome.runtime.onInstalled.addListener(() => {
  syncScripts().catch(() => {});
});
chrome.runtime.onStartup.addListener(() => {
  syncScripts().catch(() => {});
});
syncScripts().catch(() => {});
