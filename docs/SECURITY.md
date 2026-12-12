# Security model and known limitations

## Boundaries implemented

- Argon2id password hashing, 14-character minimum with mixed character classes, random expiring session values, server-side session revocation, and HttpOnly/SameSite cookies.
- CSRF token cookie echoed in a custom header for unsafe authenticated API requests.
- Redis-backed rate limit for bootstrap and login; sign-in fails closed if Redis is unavailable.
- Role checks in the API. Authorization approval and finding review require a different user from the requester/author.
- Tenant IDs derive from the session. API queries include workspace filters; PostgreSQL RLS is enabled and forced on business tables containing tenant ownership.
- Production API and worker services use the non-superuser `ares_app` database role; migrations retain the database-owner role. Keep the two database passwords separate.
- Evidence content is bounded text, stored under a generated key, and integrity-checked on read. User-provided paths and artifacts are not executed.
- Optional packet captures require a separate reviewer, exact alert-derived endpoint filters, duration and byte limits, AES-GCM encryption, integrity checks, and automatic expiry. Capture stays disabled unless explicitly configured.
- Optional Entra OIDC authentication maps to pre-provisioned ARES accounts in one configured Entra tenant. MFA is supplied by Entra Conditional Access, not asserted or enforced by the ARES API.
- Optional Entra SCIM provisions/deactivates accounts and synchronizes group memberships for one configured workspace. Explicit group Object ID mappings grant supported tenant roles; `platform_admin` remains local-only.
- Optional Defender XDR sync uses separate Microsoft Graph read-only application permissions and imports incidents/standalone alerts into analyst cases. ARES does not perform response actions or confirm external incidents automatically.
- Detection lab submissions are audit logged and workspace isolated. They are operator-reported; ARES does not execute Atomic Red Team or independently certify the detection result.
- Restic encrypts off-host backup snapshots through an append-only repository endpoint. Keep its encryption password and upload credentials separately protected; grant repository deletion rights only to the separate trusted maintenance host. Loki/Tempo monitoring volumes remain local until configured with protected object storage.
- Caddy terminates TLS. PostgreSQL, Redis, and Ollama do not publish host ports. API/worker run non-root with a read-only container filesystem, dropped Linux capabilities, and no-new-privileges.
- Nginx emits a restrictive Content-Security-Policy and common browser security headers.

## Risks and gaps

- Entra OIDC/SCIM are optional and each ARES deployment is configured for one Entra/workspace. ARES does not itself enforce MFA; Conditional Access, recovery, break-glass accounts, and Entra application lifecycle remain administrator responsibilities.
- The `users` table is not under RLS; user management is tenant-filtered in application queries, and email is globally unique. Add tested identity/RLS handling before supporting multiple independent tenants.
- Local ordinary evidence and database volumes rely on host/Docker storage encryption and access controls; the Restic off-host copy is application-encrypted only when configured. The off-host provider and restore path still need staging validation.
- Monitoring and restore-drill tooling are included but have not been exercised on a Linux deployment. OpenTelemetry logs/traces persist in local Loki/Tempo volumes; host-loss resilience for telemetry is not configured.
- No dependency/image security scan, penetration test, independent security review, or centralized audit export has been completed.
- No scanner or tool execution is present. Do not install tools into the API image or expose a general shell interface.
- The initial Alembic downgrade drops the schema. Use forward migrations in production.

## Deployment practices

Use a private `.env.production` file with mode 0600 and a restricted secret-file directory or provider-rendered Compose secrets. Encrypt off-host backups, restrict SSH and outbound network access, monitor disk and container updates, and use a separate staging host for restore and upgrade exercises. Never share secrets in tickets or commit them.

## Reporting

For a security concern, avoid posting exploit details publicly. Contact the ARES X project owner through the private channel used to provision this deployment. No public vulnerability intake address has been configured.
