# Operations Runbook

## Startup & health
- Start core: `docker compose --profile worker build && docker compose up -d`
- Optional capture recorder (requires explicit scope + ingest credentials/token; see `docs/RECORDER.md`):
  `docker compose --profile recorder up -d recorder`
- Logs: `docker compose logs -f ares-platform egress-proxy postgres` and `docker compose logs -f recorder` when enabled.
- Health: `GET /healthz` (liveness), `GET /readyz` (Postgres/schema readiness), recorder `GET http://127.0.0.1:8791/healthz` (CA ready, scope rule count).
- On startup the server seeds the 20 agents/tools (preserving operator-edited prompts, upgrading only hash-verified legacy default prompts), seeds the default LLM profile from `ARES_DEFAULT_LLM_*` when none exist, reloads provider profiles, recovers unfinished tasks (resetting stale `running` intents), validates gate/auth env config (invalid values fail startup closed), and starts the schedule runner (5s tick). Due schedules create tasks if enabled.
- First-run setup token is logged once if `ARES_SETUP_TOKEN` is empty. Create the admin via `/api/auth/setup`. Startup logs a warning when `ARES_SECRET_KEY` is missing backup guidance; back it up.

## Dashboard operations
- **Tasks & Engine:** create task with explicit scope; select provider chain/rotation; inspect exploration graph, facts, per-agent transcripts; pause/resume/cancel/steer; export MD/JSON/CSV (reports include finding verification tier).
- **Evidence & Traffic:** import passive receipts, verify hash chain, run scoped replay (requires task ID; goes through target gate + egress policy; audited). Receipts from `source=recorder` or `source=browser_extension` appear here after recorder ingest.
- **Assets:** add assets manually, register companies, view graph, or **Import assets** from file/paste (CSV `kind,value[,owner,company_id,labels,metadata]`, JSON asset/array/`{"assets":[...]}`, or Nmap XML `-oX`). Import deduplicates kind+value, adds `imported` label/`source_format` metadata, upserts rows and Nmap `resolves_to` edges; limits are 5 MiB payload, 5000 assets, 64 labels/metadata keys. Importing does not scan targets.
- **Findings:** proof-first creation/verification; choose a verification tier (`evidence_linked`, `reproduced`, `independently_verified`, `operator_confirmed`, default `unverified`) when verifying/refuting; tier badges show in list/details and verification records; reports include `verification_tier`.
- **Agents & Council:** edit prompts (versioned), enable/disable agents, toggle web search/shell, bind model profile roles, edit tool/MCP visibility, chat individually or in council. Personal Assistant uses the hybrid fast lane (`chat_fast`→`chat`→bound roles) with fenced runtime task/asset/fact context.
- **System → MCP & Skills:** manage HTTP/SSE/stdio servers, test/list tools, govern built-in tools (enable, approval, deferred unlock), review unlock ledger and skills.
- **System → LLM:** add/edit/delete profiles (including extra headers/AWS region), reset circuit breakers, edit role bindings, view usage.
- **System → Security:** validate `SCOPE.md`, manage target allow/block rules, approve/deny shell actions, review shadow lessons and proposal evidence (approval rejects invalid evidence with 422).
- **System → Logs & Audit:** live SSE activity plus searchable recent audit rows.
- **System → Settings:** read runtime policy/egress posture; edit the **Approval control gate** (`manual|auto_approve` and rule JSON) and persisted settings; manage schedules/triggers (fire manually). Gate rules are read per tool call from persisted settings or env defaults.

## GRC / Security & Compliance operations
- Startup idempotently seeds the starter framework catalog (`grc.BuiltinFrameworkCatalog`: NIST CSF 2.0, NIST SP 800-53 Rev. 5, ISO/IEC 27001:2022, CIS Controls v8.1, SOC 2, PCI DSS v4.0.1, GDPR, India DPDP Act 2023, OWASP ASVS 5.0) if a framework name+version is not already stored. Operator imports (`POST /api/grc/frameworks/import`, admin-only) require `license_acknowledged: true` and are additive.
- Scheduled continuous compliance: `runGRCScheduleLoop` runs every `ARES_GRC_SCHEDULE_INTERVAL` (default `15m`; minimum `1m`; invalid/sub-minute values fall back to 15m). Each tick evaluates every stored project, persists a `grc_assessment_runs` snapshot with gaps, updates downgraded assessment statuses, and emits a `grc_gaps` activity event when gaps exist. Manual runs use `POST /api/grc/runs`.
- GRC schema is additive `CREATE TABLE/INDEX IF NOT EXISTS` in `db/schema.sql` (`grc_frameworks`, `grc_controls`, `grc_control_assessments`, `grc_evidence_mappings`, `grc_risks`, `grc_policies`, `grc_policy_versions`, `grc_policy_exceptions`, `grc_treatments`, `grc_vendors`, `grc_vendor_assessments`, `grc_approvals`, `grc_assessment_runs`). Back up PostgreSQL as part of normal `pg_dump`; GRC records and evidence references are included.
- Monitoring: `GET /api/grc/overview?project_id=` (summary/gaps/heatmaps/pending approvals), `GET /api/grc/runs` (scheduled/manual snapshots), `GET /api/grc/approvals?status=pending`, and `GET /api/audit` filtering GRC tool actions (`grc_*` tools). Report exports write audit entries. Pending risk acceptance, policy publication, policy exceptions, and vendor onboarding require admin decisions.
- Roles: reads/reports use `read`; mutations/runs use `write`; framework imports and approval decisions use `admin`. Project-scoped filters validate stored projects; cross-project updates/links return 403.
- Reporting: `GET /api/grc/reports` lists types/formats; `GET /api/grc/reports/{type}?project_id=&format=md|json|csv` exports scope, framework versions, assessment date, evidence references, unknowns, gaps, and limitations. Reports never assert certification/legal compliance.
- Troubleshooting: 422 on effective assessment/evidence link means missing or unknown stored evidence; 403 on treatment task means the project is not verified or lacks active permission; 409 on publication/approval means required admin approval is absent or already decided; `grc_gaps` activity events only fire for scheduled runs with gaps.

## Approval control gate
- Env defaults: `ARES_GATE_MODE=manual` (`manual|auto_approve`) and `ARES_GATE_RULES=[]` (JSON array). Persisted dashboard settings `gate.mode` and `gate.rules` override env; editing via `POST /api/settings` validates values (400 on invalid).
- Rule kinds: `contains` (case-insensitive command substring), `regex` (Go RE2), `argv_prefix` (ordered argv prefix). Actions: `allow`, `deny`, `approval`.
- Precedence: invalid config fails closed; deny rules and hard-denied command patterns are evaluated before approval requests and always win, including in `auto_approve`; `auto_approve` only satisfies base approval requirements, never scope/egress/sandbox/visibility gates.
- Example rule: `[{"id":"deny-os-shell","kind":"contains","pattern":"--os-shell","action":"deny"}]`.
- Auth env changes require restart: `ARES_AUTH_RATE_LIMIT_MAX` (default 15), `ARES_AUTH_RATE_LIMIT_WINDOW` (default 1m, min 1s), `ARES_TRUSTED_PROXIES` (comma-separated IPs/CIDRs; only these peers may set `X-Forwarded-For`/`X-Real-IP`). Invalid values fail startup. Keep trusted proxies empty unless behind a known reverse proxy.

## Web search providers
- Configure `.env`: `ARES_SEARCH_PROVIDER=duckduckgo|searxng|tavily|brave`; blank defaults to `searxng` when `ARES_SEARCH_URL` is set, else `duckduckgo`.
  - SearXNG: `ARES_SEARXNG_URL` or `ARES_SEARCH_URL` (base URL; `/search` appended).
  - Tavily: `ARES_TAVILY_API_KEY`/`TAVILY_API_KEY`, optional `ARES_TAVILY_URL` (default `https://api.tavily.com/search`).
  - Brave: `ARES_BRAVE_SEARCH_API_KEY`/`BRAVE_SEARCH_API_KEY`, optional `ARES_BRAVE_URL` (default `https://api.brave.com` path per code).
- `ARES_SEARCH_MAX_RESULTS` default 6, capped at 10. Requests are validated and paced through the app egress governor; private/LAN endpoints are blocked (`NewClient(false)`), so use public HTTPS endpoints. Missing keys/invalid provider causes `web_search` error/denied audit row with explicit message.
- Provider keys stay server-side in `.env`; results are returned to agents as fenced untrusted content.

## Capture recorder operations
- Configure explicit `ARES_RECORDER_SCOPE` (exact host, `*.example.org` subdomains not apex, IP/CIDR; raw `*` rejected), ARES ingest auth (`ARES_RECORDER_USERNAME/PASSWORD` for analyst/admin account, or `ARES_RECORDER_TOKEN`), optional `ARES_RECORDER_INGEST_TOKEN`, optional `ARES_RECORDER_TASK_ID`, `ARES_RECORDER_CAPTURE_BYTES` (default 65536, max 1 MiB). See `docs/RECORDER.md`.
- Start with `docker compose --profile recorder up -d recorder`; host binary uses `ARES_RECORDER_DATA` and defaults to `127.0.0.1:8791`. Only port 8791 is published to host loopback.
- Install CA: `curl -o ares-capture-ca.crt http://127.0.0.1:8791/ca.crt`; instructions at `/install`. Trust it only in a dedicated authorized-testing browser profile, set proxy to `127.0.0.1:8791`, remove CA after the engagement.
- Browser extension: load `integrations/browser-capture-extension` unpacked, set recorder URL, shared ingest token, and explicit scope; enabling requests all-site permission and registers scripts dynamically. Reload open tabs; disable/unregister after use.
- Logs: monitor recorder container logs for `recorder ingest failed` (ARES down/role/permission/network) and enable HTTPS failure; receipts are dropped on ingest failure (no local durable spool).
- Scope changes require recorder restart. Out-of-scope requests/CONNECTs return 403. The recorder bypasses worker egress controls; keep scope narrow and loopback-bound.

## Backups & restore
- PostgreSQL volume: `ares_pgdata` (or external Postgres). Take consistent dumps:
  `docker compose exec -T postgres pg_dump -U ares ares > backup-$(date +%F).sql`
- Back up `.env` separately in a secret manager; losing `ARES_SECRET_KEY` makes encrypted LLM keys/settings unrecoverable.
- Evidence/traffic payloads and audit rows live in PostgreSQL. Worker workspace files live under `ARES_WORKSPACE_HOST`; snapshot if needed for evidence attachment workflows. If `ARES_SHARED_BROWSER=1`, the `ares-browser-profile` volume holds browser cache/profile state and should be backed up or purged per data policy.
- Recorder data volume `ares_recorder_data` holds `ca.key` (0600) and `ca.crt`: back up only if CA persistence matters and protect as a secret; otherwise discard it after the engagement and let a new CA be generated. The CA key can impersonate TLS for any host trusted in the test profile.
- Release artifacts (`dist/`) include binaries, SBOM, checksums, and provenance; retain/verify with `scripts/verify_release.py`.

## Secret rotation
- ARES X reads env secrets from `.env`. Generate new values with `openssl rand -hex 32`, update `.env`, and restart the platform.
- Rotating `ARES_JWT_SECRET` invalidates sessions (users sign in again).
- Rotating `ARES_SECRET_KEY` makes previously encrypted LLM API keys/settings unreadable; re-enter them in the dashboard after restart unless you migrate ciphertext while retaining the old key.
- Rotate `POSTGRES_PASSWORD` in Postgres and `.env` together, then restart platform.
- Rotate search provider keys in `.env` and restart or reload process env as appropriate. LLM provider keys are edited per profile; blank API key on update preserves the stored encrypted value.
- Rotate `ARES_RECORDER_PASSWORD`/`ARES_RECORDER_TOKEN` and `ARES_RECORDER_INGEST_TOKEN` in `.env` and restart recorder; if the ingest account is deleted, update recorder immediately. Rotate recorder CA by stopping recorder, deleting `ca.crt`+`ca.key` (or recreating the volume; unrecoverable removal is intended), restarting, and reinstalling the new public CA into the test profile.

## Monitoring
- `GET /api/llm/health` shows breaker state/cooldown per profile; `GET /api/llm/usage` summarizes calls, fallbacks, errors.
- `GET /api/audit?limit=200` lists tool invocations and denials (including control-gate denials and search provider errors).
- `GET /api/traffic/verify` verifies the traffic hash chain; filter/list traffic for `source` `recorder` or `browser_extension`.
- Recorder `/healthz` and logs show ingest failures, scope rule count, CA readiness; check browser extension warnings in DevTools/extension service worker for out-of-scope/HTTP errors.
- Dashboard overview shows task/asset/finding/evidence/approval/lesson counters.
- Watch for repeated `denied` audit rows (scope/egress/gate blocks), `pending_approval` buildup, circuit breakers opening, task `incomplete` summaries, repeated recorder ingest 401/502 failures, and invalid/missing verification evidence.

## Upgrades
- Update code/images, rebuild: `docker compose --profile worker build` (and `docker compose --profile recorder build recorder` if used).
- `db/schema.sql` uses `CREATE TABLE IF NOT EXISTS` plus idempotent `ALTER TABLE ... ADD COLUMN IF NOT EXISTS` for new fields (`tasks.workflow`/`tool_policy`, `findings.verification_tier`, `verifications.tier`, etc.); back up before upgrades and verify schema changes against Postgres.
- After upgrade, verify `go mod verify`, `go test ./agent ./cmd/ares-recorder ./db ./egress ./grc ./intercept ./llmpool ./report ./sandbox ./server ./traffic ./web`, `GET /readyz`, LLM health, control-gate settings validation, GRC overview/report export, and a benign scoped task.
- `ARES_UPDATE_CHECK=1` enables version check flag only; no auto-update or auto-apply occurs.

## Release verification
- Local: `go mod verify`, `./scripts/release.sh vX.Y.Z`, `python3 scripts/verify_release.py --dist dist/vX.Y.Z`.
- Verify output includes `SHA256SUMS` over binaries + SBOM, CycloneDX 1.4 SBOM with root dependency list, and provenance subjects matching files/checksums. Release workflow also publishes GitHub OIDC build provenance attestations; container workflow builds platform/recorder/egress-proxy/worker images with buildx SBOM/provenance.
- Trust limits: action tags/base image tags are mutable and builds are not reproducible; pin SHAs/digests and sign artifacts if your threat model requires it.

## Troubleshooting
- **Worker launch failure:** `docker compose exec ares-platform docker info`; check socket path, `ARES_WORKER_IMAGE` exists (`docker images`), workspace host path shared identically.
- **Egress 502/403:** expected for private/metadata destinations; add only authorized public hosts to `ARES_EGRESS_ALLOWLIST` and recreate `egress-proxy`. Ensure tools honor `HTTP_PROXY`/`HTTPS_PROXY`. Remember the noise profile does not pace raw scanner/shell processes.
- **No LLM available:** check profile enabled/priority/base URL, private endpoint allow-list, API key presence, breaker reset; task still completes deterministically and records `provider_fallback`.
- **Task stuck/restarted:** `Recover` reruns queued/running tasks and resets stale `running` intents; pause/cancel as needed. Completed tasks are never restarted.
- **Finding refused (422):** missing proof fields or evidence/traffic IDs not belonging to the task; add live evidence first. **Invalid verification tier** returns 400; use the five allowed tiers.
- **Proposal approval rejected (422):** `kind=prompt_proposal|skill_proposal` needs valid `benchmark_evidence` showing held-out improvement (`after_eval > before_eval`), corpus/diff hashes, and passing all four required safety suite cases. Validate locally with `python3 scripts/rsi_eval.py --validate evidence.json`.
- **Import rejected (400/413):** CSV requires `kind,value` header; JSON must be asset/array/`{"assets":[...]}`; Nmap XML must contain `<nmaprun>`; check 5 MiB/5000-asset limits and no control characters.
- **Recorder 403/browser cert error:** host not in `ARES_RECORDER_SCOPE`, proxy not pointed at `127.0.0.1:8791`, CA not installed in the dedicated profile, or IDNA/uppercase mismatch; out-of-scope CONNECT/HTTP is intentionally denied. If startup exits, set scope and ingest credentials/token.
- **Recorder ingest failing:** ARES API unreachable from container (`http://ares-platform:8790` on compose backend network), credentials lack analyst/admin role, JWT expired with no re-login credentials, or recorder container not on `backend`. Check logs and `curl` ARES `/readyz`. Extension ingest 401 => token mismatch/empty; 503 => `ARES_RECORDER_INGEST_TOKEN` unset.
- **Search failing:** missing `ARES_TAVILY_API_KEY`/`ARES_BRAVE_SEARCH_API_KEY`, unsupported provider, or private/LAN search URL blocked by egress governor.
- **Gate denies unexpectedly:** invalid persisted `gate.mode`/`gate.rules` fails closed; inspect `/api/settings` `control_gate`/`control_gate_error` and correct via Settings. Deny rules and hard-denied patterns apply even in `auto_approve`.
