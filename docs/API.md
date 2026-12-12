# API reference

FastAPI serves JSON under `/api/v1`; interactive OpenAPI is at `/docs`. The browser uses same-origin cookies. Mutating authenticated routes require the readable CSRF cookie to be echoed in `X-Ares-CSRF`. Errors use FastAPI's `{"detail": ...}` shape. UUIDs identify resources.

## Health and identity

| Method | Route | Purpose |
|---|---|---|
| GET | `/health` | API liveness |
| GET | `/ready` | PostgreSQL and Redis readiness; returns 503 if either is unavailable |
| GET | `/auth/bootstrap-status` | Whether the first administrator is still required |
| POST | `/auth/bootstrap` | Creates the first tenant and platform administrator |
| POST | `/auth/login` | Starts an expiring HttpOnly session |
| POST | `/auth/logout` | Revokes the current session |
| GET | `/auth/me` | Current user, role, and workspace |
| GET/POST | `/users` | List or create users in the current workspace |

Bootstrap and login are rate limited through Redis. Passwords use Argon2id. Session tokens are random and only their SHA-256 digests are stored.

## Engagement workflows

| Method | Route | Purpose |
|---|---|---|
| GET/POST | `/engagements` | List or create a tenant-owned engagement |
| GET | `/engagements/{id}` | Read an engagement |
| GET/POST | `/engagements/{id}/scope` | Read or add explicit include/exclude boundaries |
| POST | `/engagements/{id}/authorization-request` | Record a written reference/expiry and request review |
| GET | `/approvals` | List tenant approval requests |
| POST | `/approvals/{id}/decision` | Different platform/security admin approves or rejects |
| GET/POST | `/engagements/{id}/assets` | List or add operator-entered assets; creation checks current approval and scope |
| GET/POST | `/engagements/{id}/evidence` | List or store bounded UTF-8 text evidence |
| GET | `/evidence/{id}/content` | Read an artifact after recomputing its integrity hash |
| GET/POST | `/engagements/{id}/findings` | List findings or create an evidence-linked unverified finding |
| POST | `/findings/{id}/verify` | A different human reviewer checks evidence integrity and confirms/rejects |
| GET/POST/PATCH | `/cases` and `/cases/{id}` | Tenant-scoped investigation cases and review state |
| GET/POST | `/cases/{id}/comments` | Read or add case activity notes |
| GET/POST | `/network/suppressions` | List active or create expiring detection suppressions |
| GET/POST | `/captures` | List or request a separately approved bounded packet capture |
| POST | `/captures/{id}/decision` | Second analyst approves or rejects capture |
| GET | `/captures/{id}/artifact` | Download a retained capture for authorized review |
| POST | `/ingest/sysmon` | Ingest a bounded authenticated Windows event batch |
| GET | `/telemetry/sysmon` | List normalized tenant-scoped Sysmon events |
| GET | `/telemetry/zeek` | List tenant-scoped connection, DNS, TLS, and notice metadata |
| GET | `/integrations/kev/status` | Read CISA KEV catalog sync status |
| GET/POST | `/detection-tests/runs` | List or record tenant-scoped Sigma/Atomic Red Team lab results |
| GET | `/integrations/defender-xdr` | Read Defender XDR integration status |
| POST | `/integrations/defender-xdr/sync` | Read recent Defender incidents and ungrouped alerts into analyst cases |
| GET | `/scim/v2/ServiceProviderConfig`, `/Schemas`, `/ResourceTypes` | Entra SCIM discovery endpoints |
| GET/POST/PATCH/PUT/DELETE | `/scim/v2/Users` and `/scim/v2/Users/{id}` | Authenticated SCIM user provisioning and deactivation |
| GET/POST/PATCH/PUT/DELETE | `/scim/v2/Groups` and `/scim/v2/Groups/{id}` | Authenticated SCIM group and membership synchronization |
| GET | `/summary` | Persisted workspace counts and latest events |
| GET | `/agents` | Role registry and live worker/model heartbeat status |
| POST | `/agents/analyze` | Queue a role-specific advisory review of a saved finding and hash-checked evidence |
| GET | `/agents/tasks` | Latest 50 tenant-scoped persisted analysis tasks |
| GET | `/events/stream` | Tenant-filtered, persisted event replay via Server-Sent Events |
| GET | `/audit` | Paginated audit entries for administrators/auditors |

Asset/evidence/finding operations are record management only. Agent tasks analyze stored evidence as bounded text and do not contact targets or invoke tools. Model output cannot change scope, integrity state, or finding verification. There are no scan, proxy, report, or tool execution routes. Packet capture is disabled unless explicitly enabled; the separate analyzer routes require its service credential and are not browser endpoints. Unknown groups from the master brief are intentionally not presented as working endpoints.

SCIM routes are disabled by default and use a separate bearer token. SCIM can manage users/groups only for the configured workspace; group role mapping never grants `platform_admin`. The Entra app's provisioning base URL is `https://<ARES_DOMAIN>/scim/v2`; set the provisioning secret token to `ARES_SCIM_TOKEN` and map Entra group Object IDs through `ARES_SCIM_GROUP_ROLE_MAP`.
