# Contributing to ARES X

Thanks for your interest in improving ARES X. This project handles offensive and defensive security workflows, so contributions must preserve the authorization, scope, approval, and isolation controls.

## Safety and authorization first

- **Only contribute behavior that respects explicit authorization.** Never weaken scope checks, project ownership verification, approval gates, Beginner Mode, command blocklists, egress policy, or untrusted-content fencing.
- **Do not add default-offensive behavior.** Destructive, denial-of-service, credential-dumping, persistence, lateral-movement, and bulk-exfiltration actions must remain blocked or explicitly approval-gated.
- **Keep controls fail-closed.** Invalid security configuration, missing scope, unavailable sandboxing, and unverified projects should reject or stop execution safely.
- **Preserve the exact 20-agent registry** (8 core + 12 specialized roles) unless a maintainer-approved issue explicitly changes that contract. Existing tests enforce this invariant.
- **Never commit secrets, evidence, or personal data.** This includes `.env` files, API keys, private certificates/keys, tokens, captured traffic, real customer findings, database dumps, and local runtime directories (`data/`, `keys/`, `private/`).

If you are unsure whether a change affects a security boundary, open an issue or contact the maintainers privately before implementing it.

## Reporting vulnerabilities

Do **not** open a public issue for security vulnerabilities. Follow [SECURITY.md](SECURITY.md) and provide reproduction steps, configuration, and impact through a private channel.

## Development setup

Requirements: Go 1.26+, Node 22+, and optionally PostgreSQL 16 and Docker/Podman.

```bash
# Dashboard
cd web
npm ci
npm run build
cd ..

# Run the server locally (see INSTALL.md for lab-mode requirements)
go run ./cmd/ares
```

The server supports an in-memory store for tests and local runs. Production deployments require Docker/Podman for hardened worker execution.

## Testing and quality checks

Run formatting, vetting, and tests with explicit package paths. Avoid recursive commands that might traverse local runtime directories such as `data/` or `keys/`.

```bash
gofmt -l agent cmd db egress intercept llmpool llmrec mcphttp ml netcap report sandbox server siem traffic web/embed.go

go vet ./agent ./cmd/ares ./cmd/ares-egress-proxy ./cmd/ares-recorder \
  ./db ./egress ./intercept ./llmpool ./llmrec ./mcphttp ./ml ./netcap \
  ./report ./sandbox ./server ./siem ./traffic ./web

go test -count=1 ./agent ./cmd/ares ./cmd/ares-egress-proxy ./cmd/ares-recorder \
  ./db ./egress ./intercept ./llmpool ./llmrec ./mcphttp ./ml ./netcap \
  ./report ./sandbox ./server ./siem ./traffic ./web

python3 scripts/test_rsi_eval.py
```

Useful targeted checks:

- **Security/API changes:** add tests in `agent/`, `server/`, `intercept/`, `sandbox/`, or `db/` as appropriate.
- **Dashboard changes:** `cd web && npm run build` must pass TypeScript checking and bundle successfully. Add no new npm dependencies without maintainer discussion.
- **New skill or workflow:** update `skills/` or `agent/workflows.go` and add validation tests.
- **SOC/SIEM or packet analysis:** add parser/correlation/filter tests and keep default live capture disabled.
- **Recorder/CA or extension changes:** update `docs/RECORDER.md` and keep fail-closed scope and redaction tests.

## Code and documentation style

- Write idiomatic Go, run `gofmt`, and keep packages cohesive.
- Keep UI changes accessible: keyboard navigation, visible focus states, labels alongside color, and no unsafe HTML injection.
- Prefer standard-library solutions; avoid unnecessary dependencies and never add opaque binaries or unverified update scripts.
- Keep comments focused on why a control exists or what invariant it preserves.
- Update `README.md`, `INSTALL.md`, `.env.example`, `SECURITY.md`, and `docs/` when behavior, configuration, or security posture changes.
- Keep default-deny behavior for authorization, approvals, and untrusted content.

## Pull request process

1. Open an issue first for substantial changes or design decisions.
2. Create a focused branch and keep each pull request scoped to one problem or feature.
3. Add or update tests and documentation.
4. Fill out the pull request template, including the security-impact checklist.
5. Confirm all required checks pass locally and in review.
6. Respond to review feedback; security-sensitive changes require maintainer approval before merge.

Please do not force-push over active review branches or commit generated secrets, release bundles, or local environment files.

## Commit messages

Use concise, imperative commit subjects (for example, `server: validate scope rules before dispatch`). Group related changes together and avoid unrelated formatting churn.

## License

By contributing, you agree that your contributions are licensed under the GNU Affero General Public License v3.0 (AGPL-3.0), consistent with [LICENSE](LICENSE).
