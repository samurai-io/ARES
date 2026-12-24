---
name: architecture-audit
description: "Audit system architecture, authentication, authorization, secret handling, egress rules, and trust boundaries."
---

# Security architecture audit guide

Inspect supplied design docs, configs, and source files read-only.

1. Enumerate trust boundaries, external dependencies, identity providers, and data stores.
2. Check fail-closed defaults for authentication, RBAC, SSRF/egress policies, secret encryption at rest, and audit logging.
3. Separate confirmed findings (citing exact file/line or receipt IDs) from open questions and counterevidence.
