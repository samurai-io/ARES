# Policy and authorization boundary

Implemented policy controls in this milestone:

- API uses the logged-in user's tenant; clients cannot submit a tenant ID to create records.
- Engagement scope entries must be explicit include/exclude values. Domain/hostname, IP/CIDR, and HTTP(S) URL formats receive basic validation.
- Target asset registration requires a second-person-approved authorization that has not expired, then checks include scope and lets exclusions override includes.
- Evidence must belong to the same tenant and engagement as a finding. The finding remains unverified.
- A different human account with review permission must inspect integrity-checked evidence before confirming or rejecting a finding.
- Privileged changes produce persisted audit records. PostgreSQL row-level security is enabled for tenant-owned business tables.

Limitations: these are record-management guards. There is no scanner, proxy, network request, scheduler, or tool execution route, so there is not yet a complete execution policy. Do not configure a worker with scanner binaries or expose a generic shell. Before adding an executor, define action classes, per-tool restrictions, authorization expiry, scope matching, approval expiry, cancel/timeout behavior, isolated resource limits, and tests for cross-tenant and out-of-scope denial.
