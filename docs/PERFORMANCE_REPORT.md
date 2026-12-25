# Performance Report

**ARES X — Most scanners detect. ARES proves.**

Date: 2026-12-24. Scope: local baseline of the Go platform binary
(`cmd/ares`) running with the built-in in-memory store, no external network
calls, no LLM provider traffic, no live packet capture, and no background task
load. Raw results: `/tmp/opencode/perf-results.json`, server log:
`/tmp/opencode/perf-server.log`, harness: `/tmp/opencode/perf_check.py`.

These are **local baseline measurements**, not production capacity claims.
They were taken on an isolated loopback port in the audit workspace after the
audit fixes, with the embedded frontend build present.

## 1. Environment and methodology

| Item | Value |
| --- | --- |
| Binary | `/tmp/opencode/ares-audit-bin`, built from the audited working tree (`web/dist` embedded) |
| Listen address | `127.0.0.1:18790` (loopback, plain HTTP) |
| Store | In-memory (`DATABASE_URL` unset; startup log: `running with in-memory store (non-persistent)`) |
| Sandbox mode | Default `required` (startup log: `sandbox=required, egress=enforced`) |
| Workspace | `/tmp/opencode/ares-perf-ws` (temporary, isolated from repo `data/`) |
| Auth | One admin created via `POST /api/auth/setup` with an ephemeral setup token; JWT bearer for benchmarked requests |
| Rate limit override | `ARES_AUTH_RATE_LIMIT_MAX=10000` so 30 login calls measure bcrypt/HTTP cost rather than the default auth rate limiter |
| Startup metric | Time from process spawn to first successful `GET /healthz` (200) |
| Endpoint metric | One warm-up request, then 30 sequential requests per endpoint; p50/p95 reported from wall-clock client latency including local HTTP overhead |
| Resource metric | `/proc/<pid>/status` (`VmRSS`, `VmHWM`, `Threads`) and `/proc/<pid>/stat` CPU time before and after the benchmark |
| Shutdown | `SIGTERM`, then wait up to 15 s; startup log recorded `ARES shutdown complete.` with exit code `0` |

Caveats:

- Loopback and in-memory store avoid PostgreSQL, TLS, proxy, network, and
  disk contention; production timings will differ.
- p95 over 30 sequential samples is an **indicative local percentile**, not a
  statistically robust tail-latency measurement.
- The benchmark ran no concurrent load, no soak test, no large dataset, no
  report generation, no SIEM ingestion, no packet parsing, and no worker/Docker
  execution. Those paths have correctness tests only, not measured throughput.
- `POST /api/auth/login` includes bcrypt password verification by design
  (~84 ms p50 on this machine); this is the dominant observed cost.

## 2. Startup, memory, CPU

| Metric | Observed |
| --- | --- |
| Startup to `/healthz` 200 | **17.3 ms** |
| RSS after startup | **19,000 kB** |
| Peak RSS (HWM) after startup | 19,000 kB |
| Threads after startup | 8 |
| CPU time after startup | 0.08 s |
| RSS after benchmark | **22,276 kB** |
| Peak RSS (HWM) after benchmark | 22,348 kB |
| Threads after benchmark | 10 |
| CPU time total after benchmark | 2.92 s |
| Shutdown | exit code 0; `ARES shutdown complete.` |

The ~3.3 MB RSS growth after the benchmark includes the admin setup request
(bcrypt + in-memory store seeding of defaults/session) and the benchmarked
requests (agents/tools/SIEM rules/GRC overview etc., some lazily initialized
in-memory maps). This is a single short run, not a leak/soak assessment.

## 3. Endpoint latency (30 sequential requests each, local loopback)

| Endpoint | Method | p50 (ms) | p95 (ms) | Max (ms) | Mean (ms) |
| --- | --- | ---: | ---: | ---: | ---: |
| `/healthz` | GET | 0.471 | 0.551 | 0.569 | 0.479 |
| `/readyz` | GET | 0.457 | 0.582 | 0.602 | 0.474 |
| `/api/auth/status` | GET | 0.526 | 0.801 | 5.402 | 0.700 |
| `/api/dashboard` | GET | 0.566 | 0.962 | 0.986 | 0.629 |
| `/api/grc/overview` | GET | 1.183 | 2.108 | 2.110 | 1.319 |
| `/api/agents` | GET | 1.039 | 1.132 | 1.162 | 1.048 |
| `/api/tools` | GET | 0.759 | 0.858 | 0.863 | 0.767 |
| `/api/siem/rules` | GET | 0.626 | 0.663 | 0.678 | 0.634 |
| `/api/soc/summary` | GET | 0.524 | 0.580 | 0.598 | 0.530 |
| `/api/ml/models` | GET | 0.704 | 0.803 | 1.016 | 0.725 |
| `/api/tasks` | GET | 0.529 | 0.587 | 0.595 | 0.529 |
| `/api/projects` | GET | 0.524 | 0.611 | 0.676 | 0.534 |
| `/api/llm/profiles` | GET | 0.516 | 0.585 | 0.593 | 0.524 |
| `/api/auth/login` | POST | 84.188 | 102.273 | 103.516 | 86.376 |

Observations:

- Empty/small in-memory read endpoints are sub-millisecond to ~1 ms locally;
  `/api/grc/overview` is highest (~1.2 ms p50) because it performs deterministic
  evaluation/heatmap/gap computation over seeded/default state. No large dataset
  was loaded, so GRC evaluation scaling at volume is **untested**.
- `/api/auth/login` is dominated by intentional bcrypt hashing
  (`golang.org/x/crypto/bcrypt` default cost in `server/auth.go`). Auth endpoint
  rate limiting is separately covered by `TestAuthRateLimitTrustedProxies`.
- `/api/auth/status` maximum 5.4 ms is a single warm-up-adjacent outlier; p95 is
  0.801 ms.

## 4. Resource-control implementation inspected

These controls exist in code/tests; the benchmark did not stress them:

- Task/intent budgets and zero-budget handling (`sandbox/sandbox.go`,
  `agent/engine.go`; `TestBudgetTracker`, `TestPauseResumeCancelAndZeroBudgets`).
- Auth limiter map bounded/cleaned (4096-key threshold) in `server/auth.go`.
- SIEM ingest size/count bounds and redaction (`server/soc.go`,
  `siem/parser.go`; `TestParseFormatsAndRedaction`).
- Packet capture size caps and sample capture bounds (`netcap/`; netcap tests).
- GRC/API pagination (`limit` max 500, default 100) with validation tests.
- Background retention loop in `server/server.go` (retention settings/policy);
  long-duration pruning behavior is not soak-tested.
- Sandbox container args include resource limits/no-new-privileges/cap drops
  (`sandbox/sandbox.go`; `TestContainerArgsHardeningAndSharedBrowser`). Actual
  worker container memory/CPU behavior was not benchmarked.

## 5. Gaps / recommended follow-up

- PostgreSQL-backed latency/throughput (especially GRC evaluation, SIEM ingest,
  dashboard/report generation) has not been measured.
- No concurrency, load-shedding, or long-running soak (memory growth, goroutine
  leaks, retention/cleanup, scheduled GRC loop) test was run.
- Packet analysis, PCAPNG parsing, Sigma import, report rendering (Markdown/
  JSON/CSV), MCP transports, and Docker worker execution have no performance
  numbers.
- The benchmark used a single local process with the in-memory store; results
  should not be quoted as production SLOs.

## 6. Verdict

Local startup, baseline memory, shutdown, and sequential read-path latency are
healthy for the measured in-memory configuration; login latency reflects
intentional bcrypt cost. There is no evidence here of a startup or idle-memory
problem. **Production performance under PostgreSQL, concurrent load, large
datasets, and background/scheduled workloads remains unverified.**
