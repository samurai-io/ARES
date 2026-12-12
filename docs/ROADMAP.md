# Roadmap

## Built foundation

- React/TypeScript interface and FastAPI API with PostgreSQL migrations, Redis-backed sign-in limits, tenant-aware records, sessions, and audit events.
- Engagement scope, two-person authorization review, operator-entered assets, evidence integrity checks, and separate human finding review.
- Client-side assessment report export as self-contained printable HTML, with evidence metadata only and explicit human-review limitations.
- Docker Compose packaging for the web app, API, PostgreSQL, Redis, migration job, and worker, with a production Caddy HTTPS ingress.
- Linux deployment, secret generation, health, backup, and guarded restore instructions.
- Enterprise account onboarding with verified-email signup, MFA when SMTP is configured (including initial administrator bootstrap), administrator approval, and server-side denial of pending accounts' access to workspace data. Signup fails closed when a multi-workspace destination is ambiguous.
- Wazuh alert forwarding into deduplicated, tenant-scoped cases; read-only Microsoft Defender XDR synchronization; passive Suricata/Zeek telemetry; and offline Sigma replay history.
- Production API fails closed unless SMTP is configured for MFA-verified initial administrator bootstrap. Dependency audits are included in CI.

## Remaining milestones

1. Run all profiles on an isolated Linux staging host and exercise PostgreSQL row-level security, tenant isolation, migrations, and Celery recovery against real services.
2. Complete separate-host backup restoration, certificate renewal, account recovery, and incident-response drills before production customer data is stored.
3. Add organization-managed secrets and storage, tested image scanning/signing, and independent security review/penetration testing.
4. Build any active assessment runner only as an isolated, allowlisted, cancellable service with signed written authorization, independent approval, strict rate and impact limits, immutable raw-output provenance, and a kill switch. Until then, ARES supports evidence review, passive defense, and lab/offline simulations; it does not probe external targets or exploit systems.
5. Measure the configured model's resource use and assess advisory quality against a curated, human-reviewed test set.
6. Add server-side risk aggregation and reporting with clear data provenance and independent review.

Milestones must report only capabilities exercised in the environment. An installed tool, code path, or model endpoint check is not a tested end-to-end integration. Security scanning and external target execution remain disabled until their isolated runners and enforcement controls exist.
