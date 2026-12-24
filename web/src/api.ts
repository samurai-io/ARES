export function getToken(): string {
  return localStorage.getItem("ares_token") ?? "";
}

export function setToken(token: string) {
  if (token) localStorage.setItem("ares_token", token);
  else localStorage.removeItem("ares_token");
}

export async function api<T = any>(path: string, init: RequestInit = {}): Promise<T> {
  const token = getToken();
  const headers = new Headers(init.headers);
  if (token) headers.set("Authorization", `Bearer ${token}`);
  if (init.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  const res = await fetch(path, { ...init, headers, credentials: "same-origin" });
  const text = await res.text();
  let data: any = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = text;
  }
  if (!res.ok) {
    throw new Error(data?.error || `${res.status} ${res.statusText}`);
  }
  return data as T;
}

export async function downloadReport(taskId: string, format: "md" | "json" | "csv") {
  const token = getToken();
  const res = await fetch(`/api/reports/${encodeURIComponent(taskId)}?format=${format}`, {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
    credentials: "same-origin",
  });
  if (!res.ok) throw new Error(`Export failed (${res.status})`);
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `ares-report-${taskId}.${format}`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
