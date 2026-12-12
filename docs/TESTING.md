# Testing and verification

## Current checks

- `npm test` runs the retained Node/SQLite prototype integration tests.
- `npm run web:build` type-checks and bundles the React/Vite browser application.
- Backend tests run with Python 3.12 from `apps/api` using `python -m pytest`; the included integration tests use SQLite and FastAPI's test client.
- `python -m ruff check ares_api tests migrations` checks backend style and common errors.
- Compose acceptance checks require Docker: `docker compose config --quiet`, `docker compose up --build -d`, then `bash scripts/server-health.sh`.
- Production deployment checks require a configured `.env.production` and managed secrets: `bash scripts/production-preflight.sh`, followed by `bash scripts/server-health.sh`.

## Required server acceptance flow

On an isolated deployment/test environment, create two administrator users, create an engagement, add include and exclude scope, request written authorization, approve it with the second administrator, add an in-scope asset, store evidence, create an unverified finding, inspect and review it as another account, then verify the audit stream. Test expired authorization, out-of-scope assets, cross-tenant access, missing CSRF, login throttling, and tampered evidence.

Do not use a third-party target. No scanner test is possible until an isolated lab and approved tool adapter are implemented.

## Status

On this authoring machine, `npm test` passed (2 tests), `npm run web:build` passed, backend `pytest` passed (9 tests), and Ruff passed. Agent tests mock the shared model runtime and verify queued state, offline status, bounded output validation, and heartbeat registration. Compose files parse as YAML, but Docker Compose validation is not available here. PostgreSQL RLS behavior, container image builds, real Celery/Ollama execution, TLS issuance, and restore exercises still need a Linux Docker host. See [implementation status](IMPLEMENTATION_STATUS.md) for the limits.
