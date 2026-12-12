# Architecture

## Current deployment

ARES X is a modular monolith with separate web, API, worker, database, cache, and edge containers. Web and API communicate over a private Compose network. PostgreSQL and Redis have no host-published ports; Caddy is the public edge in the server profile.

```text
Browser ─HTTPS─> Caddy ─> Nginx/React web ─private─> FastAPI
                                                      ├── PostgreSQL
                                                      ├── Redis rate limits
                                                      ├── Celery advisory analysis worker
                                                      └── persistent evidence volume
```

The API owns authentication, tenant context, policy checks for record changes and task enqueueing, persistence, event creation, and audit records. The browser never invokes scanners or shells. SSE replays persisted PostgreSQL events. Redis supports rate limits, Celery transport, and expiring worker heartbeats; PostgreSQL remains the durable task record.

## Security boundaries

- Random expiring session value in an HttpOnly, SameSite=Strict cookie; only the digest is stored.
- CSRF token cookie must be echoed in a custom request header.
- Server derives workspace ownership from the authenticated account. API queries use explicit tenant predicates; PostgreSQL RLS additionally protects tenant-owned tables using transaction-local `ares.tenant_id`.
- The `users` table is excluded from RLS so the first-run and email-based login flows can operate. User-management routes still apply explicit workspace filters. `sessions` is identity data and has no tenant column.
- Scope entries are validated and tenant/engagement-bound. Asset registration requires unexpired second-person-approved authorization and an include match with no exclusion.
- Evidence file keys are generated UUID names; input content is bounded UTF-8 text, never a path. A hash is recomputed on read.
- Findings start unverified and require a different human account to review the finding and evidence hash. Human confirmation records a review note; it is not a claim that an automated scanner independently reproduced the issue.
- Container API/worker are non-root, read-only, capability-dropped, and only receive the evidence volume they need. No tool runner is present.

## Deliberate deviations / future modules

The model worker can only review saved finding and evidence text. It cannot invoke tools, access targets, change authorization, or verify findings. No LangGraph, external object store, OIDC, scanner integrations, proxy, traffic capture, research execution, reporting engine, or monitoring stack is enabled in this milestone. Broader agent workflows require separately tested data contracts and stronger worker isolation before deployment.
