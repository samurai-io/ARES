(() => {
  if (window.__aresXCaptureInstalled) return;
  window.__aresXCaptureInstalled = true;
  const MAX_BODY = 16384;

  function post(payload) {
    try {
      window.postMessage({
        source: "ares-x-capture",
        payload: { ...payload, page_url: location.href, captured_at: new Date().toISOString() },
      }, "*");
    } catch (_) {}
  }

  function headersToObject(headers) {
    const out = {};
    try {
      if (!headers) return out;
      if (typeof headers.forEach === "function") {
        headers.forEach((value, key) => { out[String(key)] = String(value); });
      } else if (Array.isArray(headers)) {
        for (const pair of headers) {
          if (Array.isArray(pair) && pair.length >= 2) out[String(pair[0])] = String(pair[1]);
        }
      } else if (typeof headers === "object") {
        for (const key of Object.keys(headers)) out[String(key)] = String(headers[key]);
      }
    } catch (_) {}
    return out;
  }

  async function readLimited(response, limit) {
    if (!response.body || typeof response.body.getReader !== "function") {
      const text = await response.text();
      return text.slice(0, limit);
    }
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let text = "";
    let taken = 0;
    try {
      while (taken < limit) {
        const { done, value } = await reader.read();
        if (done) break;
        const remaining = limit - taken;
        const slice = value.length > remaining ? value.slice(0, remaining) : value;
        text += decoder.decode(slice, { stream: true });
        taken += value.length;
        if (taken >= limit) break;
      }
    } finally {
      try { await reader.cancel(); } catch (_) {}
    }
    text += decoder.decode();
    return text.slice(0, limit);
  }

  const originalFetch = window.fetch;
  if (typeof originalFetch === "function") {
    window.fetch = function (input, init) {
      const meta = { method: "GET", url: "", reqHeaders: {}, reqBody: "" };
      try {
        meta.url = typeof input === "string" ? input : (input && input.url) || String(input);
        meta.method = String((init && init.method) || (input && input.method) || "GET").toUpperCase();
        meta.reqHeaders = headersToObject((init && init.headers) || (input && input.headers));
        if (init && typeof init.body === "string") meta.reqBody = init.body.slice(0, MAX_BODY);
      } catch (_) {}
      return originalFetch.apply(this, arguments).then((response) => {
        try {
          const contentType = response.headers.get("content-type") || "";
          const textual = /json|text|xml|javascript|html|form-urlencoded/i.test(contentType);
          const base = {
            method: meta.method,
            url: response.url || meta.url,
            reqHeaders: meta.reqHeaders,
            reqBody: meta.reqBody,
            status: response.status,
            respHeaders: headersToObject(response.headers),
          };
          if (textual) {
            readLimited(response.clone(), MAX_BODY)
              .then((text) => post({ ...base, respBody: text }))
              .catch(() => post(base));
          } else {
            post({ ...base, respBody: `[binary response omitted: ${contentType || "unknown"}]` });
          }
        } catch (_) {}
        return response;
      }, (err) => {
        post({ ...meta, error: String(err) });
        throw err;
      });
    };
  }

  const origOpen = XMLHttpRequest.prototype.open;
  const origSend = XMLHttpRequest.prototype.send;
  const origSetHeader = XMLHttpRequest.prototype.setRequestHeader;
  XMLHttpRequest.prototype.open = function (method, url) {
    this.__aresCapture = {
      method: String(method || "GET").toUpperCase(),
      url: String(url),
      reqHeaders: {},
      reqBody: "",
    };
    return origOpen.apply(this, arguments);
  };
  XMLHttpRequest.prototype.setRequestHeader = function (key, value) {
    if (this.__aresCapture) {
      try { this.__aresCapture.reqHeaders[String(key)] = String(value); } catch (_) {}
    }
    return origSetHeader.apply(this, arguments);
  };
  XMLHttpRequest.prototype.send = function (body) {
    const xhr = this;
    const meta = xhr.__aresCapture;
    if (meta) {
      try {
        if (typeof body === "string") meta.reqBody = body.slice(0, MAX_BODY);
      } catch (_) {}
      xhr.addEventListener("loadend", () => {
        try {
          let respBody = "";
          if (!xhr.responseType || xhr.responseType === "text") {
            respBody = String(xhr.responseText || "").slice(0, MAX_BODY);
          } else if (xhr.responseType === "json") {
            respBody = JSON.stringify(xhr.response).slice(0, MAX_BODY);
          }
          const respHeaders = {};
          for (const line of String(xhr.getAllResponseHeaders() || "").trim().split(/[\r\n]+/)) {
            const idx = line.indexOf(":");
            if (idx > 0) respHeaders[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
          }
          post({
            method: meta.method,
            url: xhr.responseURL || meta.url,
            reqHeaders: meta.reqHeaders,
            reqBody: meta.reqBody,
            status: xhr.status,
            respHeaders,
            respBody,
          });
        } catch (_) {}
      });
    }
    return origSend.apply(this, arguments);
  };
})();
