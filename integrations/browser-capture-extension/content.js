window.addEventListener("message", (event) => {
  if (event.source !== window) return;
  const data = event.data;
  if (!data || data.source !== "ares-x-capture" || !data.payload) return;
  try {
    chrome.runtime.sendMessage({ type: "ares_capture", payload: data.payload }, () => {
      // Ignore "receiving end does not exist" when the worker is restarting.
      void chrome.runtime.lastError;
    });
  } catch (_) {}
});
