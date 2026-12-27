<div align="center">

<img src="assets/banner.svg" alt="ARES X: self-hosted, human-governed, proof-first security platform" width="100%">

# ARES X

### Most scanners detect. ARES proves.

**Self-hosted, human-governed security assessment and defensive operations.**

![Go](https://img.shields.io/badge/Go-1.26+-22E4FF?style=for-the-badge&logo=go&logoColor=white&labelColor=070A18)
![React](https://img.shields.io/badge/React-19-22E4FF?style=for-the-badge&logo=react&logoColor=white&labelColor=070A18)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-backed-22E4FF?style=for-the-badge&logo=postgresql&logoColor=white&labelColor=070A18)
![Docker](https://img.shields.io/badge/Docker-Compose_v2-22E4FF?style=for-the-badge&logo=docker&logoColor=white&labelColor=070A18)
[![License](https://img.shields.io/badge/License-AGPL--3.0-FF2E88?style=for-the-badge&labelColor=070A18)](LICENSE)

[**Quick start**](#-quick-start) &nbsp;•&nbsp;
[**Tour**](#-tour) &nbsp;•&nbsp;
[**Features**](#-features) &nbsp;•&nbsp;
[**Architecture**](#-architecture) &nbsp;•&nbsp;
[**Limitations**](#-limitations) &nbsp;•&nbsp;
[**Docs**](#-documentation)

<br>

<img src="assets/screenshots/desktop/01-home-dashboard.png" alt="ARES X home dashboard" width="92%">

</div>

> [!WARNING]
> **Authorization required.** Use ARES X only against systems you own or have explicit written permission to test. Do not weaken scope, approval, egress or sandbox controls in production.

---

## ✨ Why ARES X

<table>
<tr>
<td width="33%" valign="top">

### 🧾 Proof first
A finding needs a tested route, live evidence, measured impact and counterevidence. **Zero confirmed findings is a valid result.**

</td>
<td width="33%" valign="top">

### 🧑‍⚖️ Human governed
Beginner Mode is on by default. Exploitation and approval decisions stay explicit and audited.

</td>
<td width="33%" valign="top">

### 📦 Contained
Workers run in disposable containers with dropped capabilities, resource limits and a validating egress proxy.

</td>
</tr>
<tr>
<td valign="top">

### 🎯 Scope aware
Project ownership checks and allow/block rules apply across tasks, tools, MCP and replay.

</td>
<td valign="top">

### ⚔️ Red and blue
Assessment playbooks, SOC triage, detection engineering and packet analysis in one runtime.

</td>
<td valign="top">

### 🔍 Honest
Unsupported features and residual risks are written down, not hidden.

</td>
</tr>
</table>

<div align="center">
<img src="assets/pipeline.svg" alt="A tool action passes scope, control gate, sandbox, egress proxy and evidence" width="100%">
</div>

## 🚀 Quick start

**You need:** Docker Engine 24+ with Compose v2 (or compatible Podman) and 4 GB RAM (8 GB+ for local models or browser workloads).

```bash
# 1. Configure
cp .env.example .env && chmod 600 .env
openssl rand -hex 32   # ARES_SECRET_KEY
openssl rand -hex 32   # ARES_JWT_SECRET
openssl rand -hex 24   # POSTGRES_PASSWORD

# 2. Put those values in .env, then create the worker workspace
sudo install -d -o 10002 -g 10002 -m 0770 /var/lib/ares/workspace

# 3. Build and launch
docker compose --profile worker build
docker compose up -d

# 4. Grab the one-time setup token
docker compose logs ares-platform | grep -i "Setup token"
```

Open **http://127.0.0.1:8790**, enter the token and create your administrator account.

<details>
<summary><b>🦙 Run a local model with Ollama</b></summary>

```bash
docker compose --profile ollama up -d
docker compose exec ollama ollama pull qwen3.5:4b
```

Set `ARES_DEFAULT_LLM_BASE_URL=http://ollama:11434/v1` in `.env` and restart the platform.

</details>

<details>
<summary><b>🧾 Enable the evidence recorder</b></summary>

Set a narrow scope and credentials in `.env`:

```env
ARES_RECORDER_SCOPE=example.org,*.example.org
ARES_RECORDER_USERNAME=recorder
ARES_RECORDER_PASSWORD=change-me
```

```bash
docker compose --profile recorder up -d recorder
curl -o ares-capture-ca.crt http://127.0.0.1:8791/ca.crt
```

Install the CA only in a dedicated testing browser profile and remove it afterward. See [docs/RECORDER.md](docs/RECORDER.md).

</details>

<details>
<summary><b>🛠️ Local development</b></summary>

Requires Go 1.26+ and Node 22+.

```bash
cd web && npm ci && npm run build && cd ..
go run ./cmd/ares
```

Running without a Docker socket needs the explicit local lab mode described in [INSTALL.md](INSTALL.md).

</details>

## 🖼 Tour

<table>
<tr>
<td width="50%" align="center"><img src="assets/screenshots/desktop/02-personal-assistant.png" alt="Personal Assistant"><br><b>Personal Assistant</b></td>
<td width="50%" align="center"><img src="assets/screenshots/desktop/12-verified-findings.png" alt="Verified Findings"><br><b>Verified Findings</b></td>
</tr>
<tr>
<td align="center"><img src="assets/screenshots/desktop/15-soc-dashboard.png" alt="SOC and Alerts"><br><b>SOC &amp; Alerts</b></td>
<td align="center"><img src="assets/screenshots/desktop/20-grc-overview.png" alt="GRC Dashboard"><br><b>Security &amp; Compliance</b></td>
</tr>
<tr>
<td align="center"><img src="assets/screenshots/desktop/08-asset-graph.png" alt="Asset Graph"><br><b>Asset Graph</b></td>
<td align="center"><img src="assets/screenshots/desktop/18-packet-analyzer.png" alt="Packet Analyzer"><br><b>Packet Analyzer</b></td>
</tr>
</table>

<div align="center">

**🎬 Watch:** [Full demo](assets/videos/ARES-X-Full-Demo.mp4) (3m 16s) · [GRC walkthrough](assets/videos/ARES-X-GRC-Demo.mp4) (1m 51s) · [Trailer](assets/videos/ARES-X-Launch-Trailer.mp4) (1m 13s) · [Social reel](assets/videos/ARES-X-Social-Reel.mp4) (36s)

[Browse all desktop screenshots →](assets/screenshots/desktop)

<sub>Captured from an isolated local deployment using synthetic demonstration data only.</sub>

</div>

## 🧩 Features

<details open>
<summary><b>🤖 Agents and tools</b></summary>

- **20 bounded agents** (8 core, 12 specialized) with versioned prompts, per-role model bindings and audit logging.
- **Multi-provider LLM gateway** with failover and circuit breakers.
- **50-entry tool catalog** plus MCP over HTTP, SSE and stdio. Some scanners (Nuclei, SQLMap, Ghidra and others) need a custom worker image.
- **16 local skills**, including the MIT-licensed Claude-Red collection of 79 playbooks.
- **Asset import** from CSV, JSON and Nmap XML.

</details>

<details>
<summary><b>⚔️ Offensive workflows</b></summary>

- Staged playbooks from reconnaissance to independent verification and reporting.
- Explicit authorization for exploitation, with approval for every proof-of-concept payload.
- A control gate with `allow`, `deny` and `approval` rules. Deny always wins.

</details>

<details>
<summary><b>🛡️ Defense: SOC, SIEM, packets and ML</b></summary>

- Ingests syslog, CEF, Suricata EVE, JSON and JSONL with secret redaction.
- Deterministic correlation, custom rules and Sigma import.
- Containment proposals never auto-execute.
- Pure-Go PCAP/PCAPNG analysis. Live capture is off by default.
- Three lightweight neural models for supplemental triage.

</details>

<details>
<summary><b>🧭 Governance, risk and compliance</b></summary>

- Risk register, heatmaps, treatment plans, vendor risk and policy lifecycle.
- Starter catalog covering NIST CSF 2.0, ISO/IEC 27001:2022, SOC 2, PCI DSS v4.0.1, GDPR and more.
- Missing or expired evidence is never promoted to passing. AI suggestions require human review.

</details>

<details>
<summary><b>📊 Evidence and reporting</b></summary>

- Markdown, JSON and CSV reports linked to evidence.
- Graded verification tiers and a hash-chained traffic ledger.
- Self-improvement proposals stay in shadow mode until an admin approves them.
- Release tooling with SBOM, checksums and provenance.

</details>

## 🏗 Architecture

```mermaid
flowchart LR
    UI["React dashboard"] --> API["REST + SSE server"]
    API --> ENG["Task engine"]
    API --> DB[("PostgreSQL")]
    ENG --> GATE{"Control gate"}
    GATE --> BOX["Sandboxed worker"]
    BOX --> EGR["Egress proxy"]
    ENG --> LLM["LLM providers"]
```

<details>
<summary><b>📁 Repository layout</b></summary>

| Path | Purpose |
| --- | --- |
| `cmd/` | Platform, egress proxy and recorder binaries |
| `agent`, `server`, `db` | Task engine, API and persistence |
| `sandbox`, `egress`, `intercept` | Isolation, outbound policy and control gate |
| `siem`, `netcap`, `ml`, `grc` | Defensive and compliance modules |
| `llmpool`, `llmrec`, `mcphttp` | Model providers and MCP client |
| `traffic`, `report` | Evidence ledger and reporting |
| `web` | React, TypeScript and Tailwind dashboard |
| `skills`, `integrations`, `scripts` | Playbooks, extensions and tooling |

</details>

## ⚙️ Configuration

Settings live in `.env` (never commit it). [.env.example](.env.example) and [INSTALL.md](INSTALL.md) list every option.

| Variable | Purpose |
| --- | --- |
| `ARES_SANDBOX=required` | Run tools in disposable workers |
| `EGRESS_MODE=enforced` | Enforce outbound destination policy |
| `ARES_GATE_MODE` | `manual` or `auto_approve` |
| `ARES_SEARCH_PROVIDER` | DuckDuckGo, SearXNG, Tavily or Brave |
| `ARES_NETCAP_ENABLED=0` | Live packet capture (off by default) |

## ✅ Verify your install

```bash
curl -fsS http://127.0.0.1:8790/healthz
curl -fsS http://127.0.0.1:8790/readyz
```

## ⚠️ Limitations

> [!IMPORTANT]
> - **Containers are not VMs.** Use dedicated hosts or VMs for hostile workloads.
> - **The Docker socket is high-trust.** Protect the host and admin credentials.
> - **Rate pacing is partial.** Shell commands, scanners, browsers and the recorder are not globally rate-limited.
> - **The recorder sees plaintext** before redaction and bypasses worker egress controls.
> - **Beginner Mode is not a sandbox.**
> - **ML and verification tiers are not proof.** Human review remains authoritative.
> - **GRC is not a certification** or legal compliance assessment, and does not enforce four-eyes approval.
> - **Test coverage is scoped.** Browser E2E, live LLM providers, real Docker-worker launches, live capture and long load tests are not automated.

See [SECURITY.md](SECURITY.md), [THREAT_MODEL.md](THREAT_MODEL.md) and [UI_PLAN.md](UI_PLAN.md) for residual risks and missing features.

## 📚 Documentation

| Get started | Security | Deep dives |
| --- | --- | --- |
| [Installation](INSTALL.md) | [Security policy](SECURITY.md) | [GRC workspace](docs/GRC.md) |
| [Operations](docs/OPS.md) | [Threat model](THREAT_MODEL.md) | [GRC API](docs/GRC_API.md) |
| [Sandbox](docs/SANDBOX.md) | [Security audit](docs/SECURITY_AUDIT.md) | [REST/SSE API](automation/API.md) |
| [Recorder](docs/RECORDER.md) | [Release readiness](docs/RELEASE_READINESS.md) | [RSI governance](RSI.md) |

## 🤝 Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md) first. Preserve the safety boundaries, add tests and never commit secrets or captured evidence.

**Found a vulnerability?** Report it privately as described in [SECURITY.md](SECURITY.md).

## 👥 Contributors

- [@samurai-io](https://github.com/samurai-io) — Project creator and maintainer.
- [@Harini-0111](https://github.com/Harini-0111) — Offline evidence-validation benchmark ([#5](https://github.com/samurai-io/ARES/pull/5)).

Thank you to everyone who helps improve ARES X.

[View GitHub contributors](https://github.com/samurai-io/ARES/graphs/contributors).

## 📄 License

[AGPL-3.0](LICENSE). Bundled Claude-Red playbooks are [MIT licensed](skills/claude-red/LICENSE) ([attribution](skills/claude-red/UPSTREAM.md)).

---

<div align="center">

<img src="assets/logo.svg" alt="ARES X logo" width="90">

**No proof, no finding. No permission, no test.**

⭐ If ARES X is useful to you, [star the repository](https://github.com/samurai-io/ARES).

</div>
