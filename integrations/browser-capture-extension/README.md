# ARES X Browser Capture Extension

Consent-based Chromium MV3 extension that records in-scope browser `fetch` and
`XMLHttpRequest` traffic through the local ARES X recorder. It is intended for
dedicated authorized-testing browser profiles only.

## Install (unpacked, Chromium/Chrome/Edge)

1. Start the recorder with an explicit scope, ingest token, and ARES ingest
   credentials (see [docs/RECORDER.md](../../docs/RECORDER.md)).
2. Open `chrome://extensions`, enable **Developer mode**, click **Load unpacked**,
   and select this directory.
3. Open the extension options, enter the recorder URL (default
   `http://127.0.0.1:8791`), the shared `ARES_RECORDER_INGEST_TOKEN`, and the
   explicit host/CIDR scope.
4. Enable capture and grant the all-sites host permission when prompted. The
   extension dynamically registers its MAIN-world capture script only while
   enabled; disabling capture unregisters it.
5. Reload an already-open tab after enabling. Use a separate browser profile
   that does not hold unrelated credentials.

## Security behavior and limits

- **Fail-closed scope:** matches only hosts listed in `ARES_RECORDER_SCOPE`
  (`example.org`, `*.example.org` subdomains only, IP/CIDR literals client-side).
  The recorder re-validates scope and rejects anything else with 400.
- **Server-side redaction:** the extension forwards raw request/response bodies
  and headers to the local recorder, which redacts Authorization/Cookie/API-key
  headers, secret JSON/form fields, bearer tokens, and sensitive query values
  before posting receipts to `/api/traffic`. Sensitive data still crosses the
  loopback connection to the recorder, so keep the recorder bound to
  `127.0.0.1` and trust the local host.
- **Authenticated ingest:** `POST /ingest` requires
  `Authorization: Bearer <ARES_RECORDER_INGEST_TOKEN>`; if the token is unset
  the endpoint is disabled (503).
- **Bypass/hook limits:** page scripts can call native saved references or
  workers/service workers before the document hook is installed; cross-origin
  iframes and WebSocket/WebRTC bodies are not captured. This extension is a
  convenience capture path, not a tamper-proof network tap. Use the recorder
  HTTP/HTTPS proxy when complete in-scope browser traffic is required.
- **No automatic CA installation:** extension traffic is sent directly to the
  recorder `/ingest`; it does not require installing the recorder CA. For proxy
  capture, install only the public `ca.crt` in a dedicated profile and remove it
  when the engagement ends.
- **API changes:** the extension mirrors the recorder `/ingest` receipt schema
  and must be updated if that schema changes.
