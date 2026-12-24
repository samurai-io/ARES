# Evidence Capture Recorder, CA & Browser Extension

`cmd/ares-recorder` is an optional, consent-based HTTP/HTTPS capture proxy and
local certificate authority for **explicitly authorized** testing. It records
redacted request/response receipts into the ARES X hash-chained traffic ledger
through the authenticated `POST /api/traffic` API.

> **Authorization required.** Configure `ARES_RECORDER_SCOPE` with only hosts,
> subdomains, IPs, or CIDRs you are authorized to test. The recorder fails
> closed without a scope and rejects out-of-scope HTTP requests/CONNECTs with
> 403. It is not a stealth or evasion tool; operators remain responsible for
> test windows, traffic volume, and target rules of engagement.

## What runs where

- **Recorder (`cmd/ares-recorder`):** generates/stores a local ECDSA P-256 CA
  (`ca.crt` public, `ca.key` mode 0600) in its data directory, terminates
  in-scope HTTP and CONNECT/HTTPS traffic, mints short-lived leaf certificates,
  redacts receipts, and posts them to ARES as source `recorder`.
- **ARES API (`/api/traffic`):** requires a `write`-capable role (`analyst` or
  `admin`) via login credentials or a supplied JWT. The server seals receipts
  into the existing hash chain.
- **Browser extension (`integrations/browser-capture-extension`):** optional
  Chromium MV3 extension that captures page `fetch`/`XMLHttpRequest` responses
  and posts them to the recorder's authenticated `POST /ingest` endpoint as
  source `browser_extension`. It does not need the CA, but is only a page-level
  hook, not a complete network tap.
- **Dashboard/UI:** the standard Evidence & Traffic view shows captured
  receipts and hash-chain verification.

The recorder is **not** the sandbox egress proxy and does **not** use the
application egress governor or `ARES_EGRESS_ALLOWLIST`. Its only destination
control is `ARES_RECORDER_SCOPE`; it intentionally dials in-scope hosts
directly, including private/IP/CIDR targets listed in scope. Do not use broad
CIDRs or expose the recorder beyond loopback.

## Start with Docker Compose (opt-in profile)

The recorder is behind the `recorder` Compose profile and is not started by
default.

1. In `.env`, set at least:
   ```env
   ARES_RECORDER_SCOPE=example.org,*.example.org
   # Use either a write-capable account or a JWT:
   ARES_RECORDER_USERNAME=recorder
   ARES_RECORDER_PASSWORD=change-me
   ARES_RECORDER_TOKEN=
   # Optional: enables browser-extension POST /ingest
   ARES_RECORDER_INGEST_TOKEN=change-me-shared-token
   # Optional: associate captured receipts with an existing task
   ARES_RECORDER_TASK_ID=
   ARES_RECORDER_CAPTURE_BYTES=65536
   ```
   Scope supports exact hostnames (`example.org`), wildcard subdomains
   (`*.example.org`, which does **not** match the apex), IPs (`10.0.0.5`), and
   CIDRs (`10.0.0.0/24`). A raw `*` is rejected. `ARES_RECORDER_URL` can be left
   blank in Compose (defaults to `http://ares-platform:8790`); for a host-run
   recorder set it to `http://127.0.0.1:8790`.
2. Start the platform and recorder:
   ```bash
   docker compose up -d
   docker compose --profile recorder up -d recorder
   docker compose logs -f recorder
   curl -fsS http://127.0.0.1:8791/healthz
   ```
   The recorder binds to `127.0.0.1:8791` on the host by default. The CA and
   key persist in the `ares_recorder_data` volume; the container runs
   read-only/non-root with all capabilities dropped.
3. Fetch the public CA and install it only in a dedicated testing browser
   profile (or per-command with `curl --cacert`):
   ```bash
   curl -o ares-capture-ca.crt http://127.0.0.1:8791/ca.crt
   curl http://127.0.0.1:8791/install
   ```
   - Firefox: Settings → Privacy & Security → Certificates → View Certificates
     → Authorities → Import → check "Trust this CA to identify websites".
   - Chrome/Chromium NSS DB:
     `certutil -d sql:$HOME/.pki/nssdb -A -t "C,," -n "ARES X Capture CA" -i ares-capture-ca.crt`
   - macOS: import into only the dedicated user/keychain, not system-wide if
     avoidable.
4. Set the browser HTTP/HTTPS proxy to `127.0.0.1:8791` (or use a dedicated
   proxy profile/extension) and browse only authorized in-scope hosts. Remove
   the CA and close the profile when the engagement ends.

### Run directly on the host

```bash
export ARES_RECORDER_SCOPE='example.org,*.example.org'
export ARES_RECORDER_DATA="$PWD/private/recorder"
export ARES_RECORDER_URL='http://127.0.0.1:8790'
export ARES_RECORDER_USERNAME='recorder'
export ARES_RECORDER_PASSWORD='change-me'
export ARES_RECORDER_INGEST_TOKEN='change-me-shared-token'
export ARES_RECORDER_LISTEN='127.0.0.1:8791'
go run ./cmd/ares-recorder
```

Host mode is useful for private lab networks and avoids exposing the recorder
container to the Compose `outbound` network. Keep the data directory out of
git and backups you do not control; never commit `ca.key`.

## Browser extension

1. In Chrome/Chromium/Edge, open `chrome://extensions`, enable Developer mode,
   and load `integrations/browser-capture-extension` unpacked.
2. Open the extension options, set recorder URL, shared ingest token
   (`ARES_RECORDER_INGEST_TOKEN`), and explicit scope. Enabling capture prompts
   for all-site host permission; the extension dynamically registers its
   content scripts only while enabled and unregisters them when disabled.
3. Reload already-open tabs after enabling. Requests on hosts outside the
   configured scope are skipped client-side and rejected by the recorder.
4. Received receipts are still redacted server-side by the recorder before
   ingest. The raw bodies/headers cross loopback to the recorder; only run it on
   a host you trust and keep port 8791 bound to loopback.

See [integrations/browser-capture-extension/README.md](../integrations/browser-capture-extension/README.md)
for extension limitations (page-level hook bypass, no WebSocket/WebRTC capture,
no service-worker interception).

## Configuration reference

| Variable | Default | Meaning |
|---|---|---|
| `ARES_RECORDER_LISTEN` | `127.0.0.1:8791` | Proxy + CA/ingest listener; Compose sets `0.0.0.0:8791` inside the container. |
| `ARES_RECORDER_DATA` | `/var/lib/ares/recorder` | Stores `ca.crt`, `ca.key` (0600), and `INSTALL.md`. |
| `ARES_RECORDER_SCOPE` (or `ARES_SCOPE`) | empty (fatal) | Comma-separated exact hosts, `*.subdomains`, IPs, CIDRs. Never `*`. |
| `ARES_RECORDER_URL` (or `ARES_URL`) | `http://127.0.0.1:8790` | ARES API base URL for ingest. |
| `ARES_RECORDER_USERNAME` / `ARES_RECORDER_PASSWORD` (fallbacks `ARES_USERNAME` / `ARES_PASSWORD`) | empty | Account for `/api/auth/login`; needs `analyst` or `admin` role. |
| `ARES_RECORDER_TOKEN` | empty | Optional pre-issued JWT alternative to login. |
| `ARES_RECORDER_INGEST_TOKEN` | empty | Enables browser extension `POST /ingest` bearer auth; empty disables endpoint. |
| `ARES_RECORDER_TASK_ID` | empty | Optional task ID attached to receipts. |
| `ARES_RECORDER_CAPTURE_BYTES` | `65536` | Per request/response captured body cap; hard maximum 1 MiB. |

Endpoints on the recorder listener: `GET /healthz`, `GET /ca.crt`,
`GET /install`, `POST /ingest` (bearer token), plus proxy HTTP/HTTPS traffic.
Only `/ca.crt`/`/install`/`/healthz` are unauthenticated and contain no secret
material; still restrict the listener to loopback.

## Redaction, retention, and known limits

**What is redacted before receipts leave the recorder:** headers whose names
contain `authorization`, `cookie`, `token`, `secret`, `password`, `passwd`,
`api-key`, `apikey`, or `session`; sensitive query parameters (`token`,
`access_token`, `id_token`, `api_key`, `key`, `password`, `pwd`, `secret`,
`session`, `sig`, `signature`, `auth`, `code`, etc.); Bearer tokens; cookie
header lines; JSON/form-like secret fields; and non-UTF-8/control-heavy bodies
are replaced with a binary summary. URLs drop userinfo and fragments; captured
bodies are truncated to `ARES_RECORDER_CAPTURE_BYTES` with a truncation note.

**Where redaction is not a guarantee:**

- Redaction is pattern/key-name based, not semantic DLP. Secrets in
  unrecognized field names, nested encodings, compressed/encrypted payloads, or
  free text can remain; review captured traffic before exporting evidence.
- The recorder terminates TLS and sees plaintext before redaction. The CA key
  in `ARES_RECORDER_DATA` can mint trusted certificates for any host to anyone
  who can read it or use the recorder; protect the data volume and install the
  CA only in a dedicated profile.
- Browser trust is per-profile and persistent until removed; other apps in the
  same profile/OS trust store may also trust the CA.
- The recorder bypasses the application egress governor and worker egress
  allow-list. Scope is the destination boundary; out-of-scope CONNECT is
  rejected before upstream dial, and per-request host/SNI is re-checked, but an
  operator-listed IP/CIDR can reach private/link-local services inside that
  scope. Keep scopes narrow.
- There is no proxy authentication, no built-in rate limiting, no quota, and no
  automatic capture rotation. Restart/purge the data volume to rotate the CA;
  reinstall the new public CA in the test profile.
- The `/ingest` endpoint caps payloads at 2 MiB and validates target scheme,
  method, status, scope, and headers; it relies on the shared bearer token and
  loopback binding, not user-level auth. Rotate the token if it leaks.
- The recorder does not capture host-level traffic, non-proxy-aware apps, QUIC
  (unless the client falls back/uses proxy), or encrypted payloads after a
  pinned connection that bypasses the proxy. It is not a full packet capture
  substitute.
- Ingest requires a JWT/login for `write` role; if the account lacks permission
  or ARES is down, captured receipts are dropped after a logged ingest error
  (no durable local spool). Monitor recorder logs and `GET /api/traffic`.
- No task binding is enforced when `ARES_RECORDER_TASK_ID` is empty; receipts
  are still stored, but cross-task reports/evidence linking may require manual
  task association. Set `ARES_RECORDER_TASK_ID` where possible.
