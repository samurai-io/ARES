const DEFAULTS = {
  enabled: false,
  recorderUrl: "http://127.0.0.1:8791",
  token: "",
  scope: "",
  captureBodies: true,
};
const ALL_SITE_ORIGINS = ["http://*/*", "https://*/*"];

const $ = (id) => document.getElementById(id);

async function requestSitePermission(enable) {
  if (!enable) return true;
  try {
    if (await chrome.permissions.contains({ origins: ALL_SITE_ORIGINS })) return true;
    return await chrome.permissions.request({ origins: ALL_SITE_ORIGINS });
  } catch (_) {
    return false;
  }
}

async function syncBackground() {
  return new Promise((resolve) => {
    chrome.runtime.sendMessage({ type: "ares_sync" }, (response) => {
      void chrome.runtime.lastError;
      resolve(response || { registered: false });
    });
  });
}

async function load() {
  const cfg = await chrome.storage.local.get(DEFAULTS);
  $("enabled").checked = Boolean(cfg.enabled);
  $("recorderUrl").value = cfg.recorderUrl || DEFAULTS.recorderUrl;
  $("token").value = cfg.token || "";
  $("scope").value = cfg.scope || "";
  $("captureBodies").checked = cfg.captureBodies !== false;
}

$("save").addEventListener("click", async () => {
  const status = $("status");
  const recorderUrl = $("recorderUrl").value.trim().replace(/\/+$/, "") || DEFAULTS.recorderUrl;
  let parsed;
  try {
    parsed = new URL(recorderUrl);
  } catch (_) {
    status.textContent = "Recorder URL must be an http(s) URL.";
    return;
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    status.textContent = "Recorder URL must be http or https.";
    return;
  }
  const scopeEntries = $("scope").value
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  if (scopeEntries.some((entry) => entry === "*")) {
    status.textContent = "Wildcard-only scope * is not allowed; list explicit hosts.";
    return;
  }
  const token = $("token").value.trim();
  const enable = $("enabled").checked;
  if (enable && (!token || !scopeEntries.length)) {
    status.textContent = "Enable requires an ingest token and at least one scope entry.";
    return;
  }
  if (enable && !(await requestSitePermission(true))) {
    $("enabled").checked = false;
    status.textContent = "All-site host permission is required to capture in-scope requests. Nothing was enabled.";
    return;
  }
  await chrome.storage.local.set({
    enabled: enable,
    recorderUrl,
    token,
    scope: scopeEntries.join(","),
    captureBodies: $("captureBodies").checked,
  });
  const sync = await syncBackground();
  if (enable && !sync.registered) {
    status.textContent = `Saved, but capture script registration failed: ${sync.reason || sync.error || "unknown"}.`;
    return;
  }
  status.textContent = enable
    ? "Saved. Reload already-open tabs to start capturing; only listed in-scope hosts are sent."
    : "Saved. Browser capture is disabled and content scripts are unregistered.";
});

$("test").addEventListener("click", async () => {
  const status = $("status");
  const recorderUrl = ($("recorderUrl").value.trim() || DEFAULTS.recorderUrl).replace(/\/+$/, "");
  try {
    const res = await fetch(`${recorderUrl}/healthz`);
    const text = await res.text();
    status.textContent = `Recorder HTTP ${res.status}: ${text.slice(0, 300)}`;
  } catch (err) {
    status.textContent = `Recorder unreachable: ${String(err)}`;
  }
});

load();
