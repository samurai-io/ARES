# Changelog

## 0.2.0 — 2026-11-09

- Added a separate React/TypeScript web application and FastAPI backend while retaining the original local prototype.
- Added PostgreSQL models and versioned migration, tenant context and row-level security policies, Redis-backed authentication limits, and a Celery worker container.
- Implemented server-backed authentication, engagement scope, two-person authorization review, operator-entered assets, evidence hashing, findings with separate human review, audit records, and persisted event streaming.
- Added Compose development and production stacks, private database/cache networking, Caddy HTTPS ingress, production secret generation, health checks, and Linux backup/restore scripts.
- Added API workflow tests and rewrote deployment, setup, architecture, security, and implementation-status documentation.
- Added ten role-specific advisory prompts on a shared Celery worker, Ollama model gateway, live worker/model heartbeats, durable tenant-scoped task history, and a review request flow from saved findings. Model output cannot change verification state.
- Recorded the limit: this release does not execute security tools. The Compose production stack, PostgreSQL RLS behavior, and actual model inference still require staging-server validation.

## 0.1.0 — 2026-11-09

- Created the initial local-first ARES X prototype.
- Added password authentication, roles, tenant-filtered records, scope and approval workflow, asset inventory, evidence hashing, findings, audit, event stream, JSON report, and command-center UI.
- Added user-triggered local Ollama analysis with persisted task lifecycle and strict advisory output schema.
- Added Windows/Linux setup, Docker profiles, security and architecture notes, and API workflow coverage.
- Recorded limitations: no Python/FastAPI, PostgreSQL, Redis, LangGraph, model inference, tool execution, or production-tested deployment.
