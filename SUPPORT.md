# Support

## Read this first

- **Installation and configuration:** [INSTALL.md](INSTALL.md) and [.env.example](.env.example)
- **Operations, backups, and troubleshooting:** [docs/OPS.md](docs/OPS.md)
- **Sandbox and egress behavior:** [docs/SANDBOX.md](docs/SANDBOX.md)
- **Capture recorder and browser extension:** [docs/RECORDER.md](docs/RECORDER.md)
- **Dashboard and known gaps:** [UI_PLAN.md](UI_PLAN.md)
- **REST/SSE integration contracts:** [automation/API.md](automation/API.md)
- **Security model and residual risk:** [SECURITY.md](SECURITY.md) and [THREAT_MODEL.md](THREAT_MODEL.md)

## Getting help

Use the repository issue tracker for:

- Reproducible bugs in ARES X itself
- Documentation errors or unclear setup steps
- Feature requests and design proposals (describe the problem and constraints)

When filing an issue, include:

- ARES X version or commit, OS, Go/Node versions, and whether you use Docker Compose or a host runtime
- Relevant non-secret configuration (redact `.env`, tokens, hostnames, and customer data)
- Clear reproduction steps, expected behavior, and actual behavior
- Sanitized logs or error messages
- Whether Beginner Mode, the approval control gate, or sandbox/egress hardening was changed from defaults

Please use the provided issue templates and search existing issues first.

## Security reports

**Do not open a public issue for a vulnerability.** Follow the private reporting process in [SECURITY.md](SECURITY.md). Include impact, affected configuration, and reproduction details, and never test against systems you do not own or have written authorization to test.

## Scope of support

ARES X is a self-hosted project maintained on a best-effort basis. Maintainers can help with:

- Setup and configuration problems in supported deployment paths
- Bugs in included Go packages, dashboard, recorder, and integrations
- Clarifying documented security controls and limitations

Maintainers generally cannot provide:

- Authorization or legal advice for engagements
- Debugging custom third-party tools, custom worker images, or private network setups
- Emergency incident response or guaranteed response-time SLAs
- Support for systems you are not authorized to test

## Contributing fixes

If you have a fix, see [CONTRIBUTING.md](CONTRIBUTING.md) and open a focused pull request. Security-sensitive changes should be discussed with maintainers before implementation.
