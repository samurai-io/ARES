<h1 align="center">ARES X — AI Cybersecurity Platform</h1>

<div align="center">

<img src="assets/banner.svg" alt="ARES X: self-hosted, human-governed, proof-first security platform" width="100%">

**Self-hosted, human-governed, proof-first security assessment and defensive operations.**

![Go](https://img.shields.io/badge/Go-1.26+-22E4FF?style=for-the-badge&logo=go&logoColor=white&labelColor=070A18)
![React](https://img.shields.io/badge/React-19-22E4FF?style=for-the-badge&logo=react&logoColor=white&labelColor=070A18)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-backed-22E4FF?style=for-the-badge&logo=postgresql&logoColor=white&labelColor=070A18)
![Docker](https://img.shields.io/badge/Docker-Compose_v2-22E4FF?style=for-the-badge&logo=docker&logoColor=white&labelColor=070A18)
[![License](https://img.shields.io/badge/License-AGPL--3.0-FF2E88?style=for-the-badge&labelColor=070A18)](LICENSE)

[![GitHub stars](https://img.shields.io/github/stars/samurai-io/ARES?style=social)](https://github.com/samurai-io/ARES/stargazers)

**Most scanners detect. ARES proves.**

[Showcase](#product-showcase) · [Demo videos](#demo-videos) · [Quick start](#quick-start) · [Capabilities](#core-capabilities) · [Architecture](#architecture) · [Limitations](#important-limitations) · [Docs](#documentation)

</div>

> [!NOTE]
> **ARES X — Most scanners detect. ARES proves.**

ARES X is a Go + PostgreSQL platform for **explicitly authorized** security testing, SOC triage, and defensive investigation. It combines a bounded 20-agent runtime, multi-provider LLM gateway, scoped tool execution, human approval gates, sandboxed workers, a local skill library, SIEM/detection tooling, a pure-Go packet analyzer, lightweight ML triage, evidence capture, an integrated GRC / Security & Compliance workspace (risk register, versioned controls, policy lifecycle, treatments, vendors, continuous compliance), and an embedded React/Tailwind dashboard.

> [!WARNING]
> **Authorization required.** Use ARES X only against systems you own or have explicit written permission to test. Scope allows/blocks, project ownership verification, approval gates, egress policy, and sandbox controls are enforced by design. Do not weaken them in production.

<img src="assets/pipeline.svg" alt="A tool action passes scope, control gate, sandbox, egress proxy, and evidence" width="100%">

<img src="assets/divider.svg" alt="" width="100%">

## Table of contents

- [Why ARES X](#why-ares-x)
- [Product Showcase](#product-showcase)
- [Demo Videos](#demo-videos)
- [Core capabilities](#core-capabilities)
- [Architecture](#architecture)
- [Quick start](#quick-start)
- [Configuration](#configuration)
- [Verifying an install](#verifying-an-install)
- [Important limitations](#important-limitations)
- [Documentation](#documentation)
- [Contributing](#contributing)
- [Security](#security)
- [License](#license)

## Why ARES X

| | Principle | What it means |
| :-: | --- | --- |
| 🧾 | **Proof-first findings** | A finding requires a tested route, preconditions, live evidence reference, observable outcome, measured impact, counterevidence, confidence rationale, and explicit test bounds. **Zero confirmed findings is a valid result** when evidence is absent. |
| 🧑‍⚖️ | **Human-governed by default** | Beginner Mode is enabled by default and restricts execution to safe workflows and non-destructive checks. Exploitation, approval, tool-policy, and control-gate decisions remain explicit and auditable. |
| 🎯 | **Authorization-aware scope** | Project ownership verification, task-scoped allow/block rules, target gates, and command/approval gates apply across tasks, tools, MCP, and replay. |
| 📦 | **Sandboxed execution** | Workers run in disposable containers with dropped capabilities, no-new-privileges, resource limits, and an internal-only egress network behind a validating egress proxy. |
| ⚔️ | **Defensive + offensive coverage** | The same runtime supports authorized assessment playbooks, SOC alert triage, SIEM detection engineering, packet analysis, and local ML-assisted scoping. |
| 🔍 | **Honest posture** | Known limitations, unsupported features, and residual risk are documented instead of hidden. See [SECURITY.md](SECURITY.md), [THREAT_MODEL.md](THREAT_MODEL.md), and [Important limitations](#important-limitations). |

<img src="assets/divider.svg" alt="" width="100%">

## Product Showcase

<img src="assets/screenshots/desktop/01-home-dashboard.png" alt="ARES X Home Dashboard — Safe Mode banner, live activity, quick actions, and Stop All" width="100%">

<p align="center"><sub><b>Home Dashboard</b> — Safe Mode status, live activity, quick actions, and emergency Stop All</sub></p>

> [!NOTE]
> All screenshots and videos below are genuine captures from an isolated local demo deployment using **synthetic demonstration data only** (`.invalid` domains, RFC 5737 TEST-NET IPs, fictional vendors, and benign local fixtures). No external targets or real credentials appear in any capture.

<table width="100%">
  <tr>
    <td width="50%" align="center">
      <img src="assets/screenshots/desktop/02-personal-assistant.png" alt="ARES X Personal Assistant" width="100%">
      <br><sub><b>Personal Assistant</b> — Unified console grounded in stored workspace data</sub>
    </td>
    <td width="50%" align="center">
      <img src="assets/screenshots/desktop/04-agent-activity.png" alt="ARES X Agent Activity and Audit Log" width="100%">
      <br><sub><b>Agent Activity</b> — Live task progress and audit trail</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="assets/screenshots/desktop/08-asset-graph.png" alt="ARES X Asset Graph" width="100%">
      <br><sub><b>Asset Graph</b> — Discovered assets and relationships</sub>
    </td>
    <td width="50%" align="center">
      <img src="assets/screenshots/desktop/11-security-assessment.png" alt="ARES X Security Assessment Templates" width="100%">
      <br><sub><b>Security Assessment</b> — Staged assessment workflow templates</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="assets/screenshots/desktop/12-verified-findings.png" alt="ARES X Verified Findings" width="100%">
      <br><sub><b>Verified Findings</b> — Proof-first candidates and graded verification tiers</sub>
    </td>
    <td width="50%" align="center">
      <img src="assets/screenshots/desktop/15-soc-dashboard.png" alt="ARES X SOC and Alerts" width="100%">
      <br><sub><b>SOC &amp; Alerts</b> — Deterministic MITRE ATT&amp;CK alerts and human containment</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="assets/screenshots/desktop/16-siem-events.png" alt="ARES X SIEM Events" width="100%">
      <br><sub><b>SIEM Events</b> — Ingested, redacted events and correlation</sub>
    </td>
    <td width="50%" align="center">
      <img src="assets/screenshots/desktop/18-packet-analyzer.png" alt="ARES X Packet Analyzer" width="100%">
      <br><sub><b>Packet Analyzer</b> — Pure-Go PCAP dissection, filters, and streams</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="assets/screenshots/desktop/20-grc-overview.png" alt="ARES X GRC Dashboard" width="100%">
      <br><sub><b>GRC Dashboard</b> — Security &amp; Compliance overview, heatmaps, and gaps</sub>
    </td>
    <td width="50%" align="center">
      <img src="assets/screenshots/desktop/21-risk-register.png" alt="ARES X Risk Register" width="100%">
      <br><sub><b>Risk Register</b> — Inherent/residual scoring and treatment tracking</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="assets/screenshots/desktop/23-compliance-frameworks.png" alt="ARES X Compliance Frameworks" width="100%">
      <br><sub><b>Compliance</b> — Versioned frameworks and evidence-grounded controls</sub>
    </td>
    <td width="50%" align="center">
      <img src="assets/screenshots/desktop/26-policy-management.png" alt="ARES X Policy Management" width="100%">
      <br><sub><b>Policy Management</b> — Draft-to-publish lifecycle and review dates</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="assets/screenshots/desktop/28-vendor-risk.png" alt="ARES X Vendor Risk" width="100%">
      <br><sub><b>Vendor Risk</b> — Third-party inventory, assessments, and approvals</sub>
    </td>
    <td width="50%" align="center">
      <img src="assets/screenshots/desktop/43-skills-library.png" alt="ARES X Skills Library" width="100%">
      <br><sub><b>Skills Library</b> — Local skill guides and Claude-Red playbooks</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="assets/screenshots/mobile/40-mobile-dashboard.png" alt="ARES X Mobile Dashboard" width="220">
      <br><sub><b>Mobile Interface — Dashboard</b> (`390×844`, `40-mobile-dashboard.png`)</sub>
    </td>
    <td width="50%" align="center">
      <img src="assets/screenshots/mobile/39-mobile-assistant.png" alt="ARES X Mobile Personal Assistant" width="220">
      <br><sub><b>Mobile Interface — Personal Assistant</b> (`390×844`, `39-mobile-assistant.png`)</sub>
    </td>
  </tr>
</table>

<details>
<summary><b>Browse all 43 desktop screenshots (1920×1080)</b></summary>

#### Start & Work
| Screenshot | Screenshot |
| :---: | :---: |
| ![Login screen](assets/screenshots/desktop/00-login-screen.png)<br><sub>`00-login-screen.png`</sub> | ![Home Dashboard](assets/screenshots/desktop/01-home-dashboard.png)<br><sub>`01-home-dashboard.png`</sub> |
| ![Personal Assistant](assets/screenshots/desktop/02-personal-assistant.png)<br><sub>`02-personal-assistant.png`</sub> | ![Assistant Response](assets/screenshots/desktop/03-assistant-response.png)<br><sub>`03-assistant-response.png`</sub> |
| ![Agent Activity and Audit Log](assets/screenshots/desktop/04-agent-activity.png)<br><sub>`04-agent-activity.png`</sub> | ![Task Management](assets/screenshots/desktop/05-task-management.png)<br><sub>`05-task-management.png`</sub> |
| ![Live Task Progress](assets/screenshots/desktop/06-live-task-progress.png)<br><sub>`06-live-task-progress.png`</sub> | ![Asset Inventory](assets/screenshots/desktop/07-asset-inventory.png)<br><sub>`07-asset-inventory.png`</sub> |
| ![Asset Graph](assets/screenshots/desktop/08-asset-graph.png)<br><sub>`08-asset-graph.png`</sub> | ![Exploration Graph](assets/screenshots/desktop/09-exploration-graph.png)<br><sub>`09-exploration-graph.png`</sub> |
| ![Security Assessment Templates](assets/screenshots/desktop/11-security-assessment.png)<br><sub>`11-security-assessment.png`</sub> | ![Verified Findings](assets/screenshots/desktop/12-verified-findings.png)<br><sub>`12-verified-findings.png`</sub> |
| ![Evidence Viewer](assets/screenshots/desktop/13-evidence-viewer.png)<br><sub>`13-evidence-viewer.png`</sub> | ![Report Generation](assets/screenshots/desktop/31-report-generation.png)<br><sub>`31-report-generation.png`</sub> |
| ![Traffic Hash Chain](assets/screenshots/desktop/41-traffic-hash-chain.png)<br><sub>`41-traffic-hash-chain.png`</sub> | |
| ![Reverse Engineering](assets/screenshots/desktop/42-reverse-engineering.png)<br><sub>`42-reverse-engineering.png`</sub> | |

#### Defense & Teams
| Screenshot | Screenshot |
| :---: | :---: |
| ![Red Team](assets/screenshots/desktop/10-red-team.png)<br><sub>`10-red-team.png`</sub> | ![Blue Team](assets/screenshots/desktop/14-blue-team.png)<br><sub>`14-blue-team.png`</sub> |
| ![SOC Dashboard](assets/screenshots/desktop/15-soc-dashboard.png)<br><sub>`15-soc-dashboard.png`</sub> | ![SIEM Events](assets/screenshots/desktop/16-siem-events.png)<br><sub>`16-siem-events.png`</sub> |
| ![Incident Management](assets/screenshots/desktop/17-incident-management.png)<br><sub>`17-incident-management.png`</sub> | ![Packet Analyzer](assets/screenshots/desktop/18-packet-analyzer.png)<br><sub>`18-packet-analyzer.png`</sub> |
| ![ML Triage](assets/screenshots/desktop/19-ml-triage.png)<br><sub>`19-ml-triage.png`</sub> | |

#### Security & Compliance (GRC)
| Screenshot | Screenshot |
| :---: | :---: |
| ![GRC Overview](assets/screenshots/desktop/20-grc-overview.png)<br><sub>`20-grc-overview.png`</sub> | ![Risk Register](assets/screenshots/desktop/21-risk-register.png)<br><sub>`21-risk-register.png`</sub> |
| ![Risk Heatmap](assets/screenshots/desktop/22-risk-heatmap.png)<br><sub>`22-risk-heatmap.png`</sub> | ![Compliance Frameworks](assets/screenshots/desktop/23-compliance-frameworks.png)<br><sub>`23-compliance-frameworks.png`</sub> |
| ![Control Assessment](assets/screenshots/desktop/24-control-assessment.png)<br><sub>`24-control-assessment.png`</sub> | ![Control Evidence](assets/screenshots/desktop/25-control-evidence.png)<br><sub>`25-control-evidence.png`</sub> |
| ![Policy Management](assets/screenshots/desktop/26-policy-management.png)<br><sub>`26-policy-management.png`</sub> | ![Risk Treatment](assets/screenshots/desktop/27-risk-treatment.png)<br><sub>`27-risk-treatment.png`</sub> |
| ![Vendor Risk](assets/screenshots/desktop/28-vendor-risk.png)<br><sub>`28-vendor-risk.png`</sub> | ![Continuous Compliance](assets/screenshots/desktop/29-continuous-compliance.png)<br><sub>`29-continuous-compliance.png`</sub> |
| ![Audit Evidence](assets/screenshots/desktop/30-audit-evidence.png)<br><sub>`30-audit-evidence.png`</sub> | |

#### Automation & System
| Screenshot | Screenshot |
| :---: | :---: |
| ![Agent Management](assets/screenshots/desktop/32-agent-management.png)<br><sub>`32-agent-management.png`</sub> | ![LLM Settings](assets/screenshots/desktop/33-llm-settings.png)<br><sub>`33-llm-settings.png`</sub> |
| ![Tools and MCP](assets/screenshots/desktop/34-tools-and-mcp.png)<br><sub>`34-tools-and-mcp.png`</sub> | ![Memory](assets/screenshots/desktop/35-memory.png)<br><sub>`35-memory.png`</sub> |
| ![Schedules and Triggers](assets/screenshots/desktop/36-schedules.png)<br><sub>`36-schedules.png`</sub> | ![Scope and Approvals](assets/screenshots/desktop/37-scope-and-approvals.png)<br><sub>`37-scope-and-approvals.png`</sub> |
| ![Security Settings](assets/screenshots/desktop/38-security-settings.png)<br><sub>`38-security-settings.png`</sub> | ![Skills Library](assets/screenshots/desktop/43-skills-library.png)<br><sub>`43-skills-library.png`</sub> |
| ![Help and Glossary](assets/screenshots/desktop/44-help-glossary.png)<br><sub>`44-help-glossary.png`</sub> | |

</details>

<img src="assets/divider.svg" alt="" width="100%">

## Demo Videos

Click any thumbnail to open the genuine `.mp4` recording from `assets/videos/`. GitHub READMEs do not reliably autoplay relative MP4 files inline; for inline players, drag-and-drop these files into the GitHub web editor.

<table width="100%">
  <tr>
    <td width="50%" align="center">
      <a href="assets/videos/ARES-X-Full-Demo.mp4">
        <img src="assets/screenshots/desktop/01-home-dashboard.png" alt="Play ARES X Full Demo video" width="100%">
      </a>
      <br><b>ARES-X-Full-Demo.mp4</b> — Complete platform walkthrough<br>
      <sub>1920×1080 (16:9) · H.264 30fps · 3m 16s · 10.6 MB · Silent (VO-ready)</sub>
    </td>
    <td width="50%" align="center">
      <a href="assets/videos/ARES-X-Launch-Trailer.mp4">
        <img src="assets/screenshots/desktop/08-asset-graph.png" alt="Play ARES X Launch Trailer" width="100%">
      </a>
      <br><b>ARES-X-Launch-Trailer.mp4</b> — Launch trailer<br>
      <sub>1920×1080 (16:9) · H.264 30fps · 1m 13s · 5.5 MB · Ambient synth (AAC)</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <a href="assets/videos/ARES-X-GRC-Demo.mp4">
        <img src="assets/screenshots/desktop/20-grc-overview.png" alt="Play ARES X GRC Demo video" width="100%">
      </a>
      <br><b>ARES-X-GRC-Demo.mp4</b> — 6-module GRC walkthrough<br>
      <sub>1920×1080 (16:9) · H.264 30fps · 1m 51s · 4.8 MB · Silent (VO-ready)</sub>
    </td>
    <td width="50%" align="center">
      <a href="assets/videos/ARES-X-Social-Reel.mp4">
        <img src="assets/screenshots/mobile/40-mobile-dashboard.png" alt="Play ARES X Social Reel" width="220">
      </a>
      <br><b>ARES-X-Social-Reel.mp4</b> — Vertical social reel<br>
      <sub>1080×1920 (9:16) · H.264 30fps · 35.8s · 2.2 MB · Ambient synth (AAC)</sub>
    </td>
  </tr>
</table>

<img src="assets/divider.svg" alt="" width="100%">

## Core capabilities

<details open>
<summary><b>🤖 20-agent bounded runtime</b></summary>

- **8 core roles:** Main, Planner, Worker, Goal Decomposer, Auto, Penetration Testing, Report Writer, Vulnerability Retest.
- **12 specialized roles:** Personal Assistant, Researcher, Code Developer, Data Analyst, Security Auditor, Training Coordinator, Web Browser, Orchestrator, Red Team, Blue Team, Reverse Engineering, Independent Verification Assistant.
- Versioned prompts, per-agent LLM role bindings, tool/MCP visibility, web-search and shell toggles, deferred-tool unlocks, and full audit logging.
- Local skill library includes the MIT-licensed **Claude-Red** 79-playbook offensive collection under `skills/claude-red/`, discoverable and readable by agents through `skill_search`; scope, approval, sandbox, and egress rules still take precedence. See `skills/claude-red/UPSTREAM.md` for attribution.
- Default prompts cover OSCP/PWK offensive methodology, SOC/NIST 800-61 operations, MITRE ATT&CK, CWE/CVSS reasoning, and repository skills. Upgrades preserve operator-edited prompts.

</details>

<details>
<summary><b>⚔️ Offensive workflow and approval control</b></summary>

- Staged playbooks: Reconnaissance, Vulnerability Discovery, Exploitation & Impact Proof, Independent Verification, and Evidence-Backed Reporting.
- Presets cover Web Recon, API Assessment, Vulnerability Discovery & Triage, Exploitation & Impact Proof, Red Team, Finding Verification & Retest, Reverse Engineering, and Blue Team.
- Exploitation and Red Team dispatch requires explicit authorization confirmation and a task-level tool policy enforced on every worker tool call.
- The bounded `exploit_poc` tool is deferred, approval-required per payload, scope/command-gated, rejects destructive/DoS/lateral-movement/persistence payloads, and captures output as linked evidence.
- **Control gate:** `manual` and `auto_approve` modes; `contains`, `regex`, and `argv_prefix` rules with `allow`, `deny`, and `approval` actions. Deny rules and hard-denied patterns always win, including in `auto_approve`; invalid configuration fails closed.

</details>

<details>
<summary><b>🎯 Scope, projects, permissions, and auth hardening</b></summary>

- Task scope allow/block rules; wildcards match subdomains, not apex. Block rules take precedence; empty scope fails closed.
- Project ownership verification via DNS TXT record, well-known file upload, or local repository marker (`.ares-verify`).
- Recorded written permission metadata with optional expiry; tasks are tied to verified projects.
- Auth rate limiting (`ARES_AUTH_RATE_LIMIT_MAX` / `ARES_AUTH_RATE_LIMIT_WINDOW`) and trusted reverse-proxy handling (`ARES_TRUSTED_PROXIES`) with right-to-left `X-Forwarded-For` processing. Forwarding headers from untrusted peers are ignored.

</details>

<details>
<summary><b>🟢 Beginner Mode and beginner-friendly dashboard</b></summary>

- Beginner Mode defaults to **on** and fails closed. It allows only safe workflow presets (`safe_website_check`, `safe_code_review`, `safe_retest`), a strict read-only/recon tool allowlist, and GET/HEAD web fetches. It blocks shell/python tool access, exploitation, brute force, DoS patterns, intrusive scanner tags, deferred unlocks, and destructive actions.
- Disabling Beginner Mode requires an admin setting change with explicit confirmation token `I_UNDERSTAND_DISABLE_BEGINNER_MODE`, and remains audited.
- The embedded dashboard provides 26 workspaces grouped under Start, Work, Defense, Teams, Automation, and System: Home/Dashboard, Personal Assistant, Tasks, Assets, Exploration Graph, Findings, Reports & Evidence, Security & Compliance, Traffic, SOC & Alerts, SIEM & Logs, Packet Analyzer, AI/ML Models, Red Team, Blue Team, Reverse Engineering, Agents, Tools & MCP, Skills, Memory, Schedules & Triggers, LLM Models, Logs, Scope & Approvals, Settings, and Help.
- The **Personal Assistant** supports a hybrid fast lane (`chat_fast` → `chat` → bound roles), fenced runtime context (time, active task scope/goals/facts/findings, assets, tools, skills), and a deterministic fallback when no LLM is available.
- Safe Mode banner, emergency **Stop All**, plain-English glossary, and checked "Not available yet" states are shown in the UI. See [UI_PLAN.md](UI_PLAN.md).

</details>

<details>
<summary><b>🧰 Tools, MCP, search, and asset import</b></summary>

- The 50-entry built-in tool catalog includes shell/Bash, Git, Python, Nmap, Nuclei, HTTPx, Subfinder, Katana, FFUF, SQLMap, Dalfox, Ghidra, Playwright browser, web search/fetch, graph/evidence helpers, MCP invocation, and finding/evidence proposals.
- **MCP:** register HTTP, SSE, and stdio servers; test connectivity and list tools. HTTP/SSE calls use the governed egress client; stdio runs as one-shot sandboxed processes.
- **Scanner availability is image-dependent.** The default worker image (`Dockerfile.worker`) includes `nmap`, Chromium, Python 3, Node/npm, git, curl, jq, dig, and OpenSSL. Other built-in scanner tools (`nuclei`, `httpx`, `subfinder`, `katana`, `ffuf`, `sqlmap`, `dalfox`, Playwright, Ghidra) are wired in the agent tool catalog but require those binaries/templates to be installed in a custom worker image or layered image; they are not bundled in the default worker image.
- **Named web search providers:** DuckDuckGo (default), SearXNG, Tavily, and Brave via `ARES_SEARCH_PROVIDER`; requests validate URLs and run through the paced egress governor. Provider keys stay server-side in `.env`.
- **Asset import:** `POST /api/assets/import` and the Assets UI accept CSV (`kind,value,...`), JSON arrays/objects, and Nmap XML. Import deduplicates kind+value, adds `imported` labels, creates Nmap `resolves_to` edges, and enforces size/count/field limits.

</details>

<details>
<summary><b>🧩 Local skills engine and Claude-Red</b></summary>

- **16 top-level skills:** 15 ARES-authored guides under `skills/*/SKILL.md` plus the MIT-licensed **Claude-Red** collection packaged as the single `claude-red` skill (`skills/claude-red/SKILL.md`), preserving 79 nested playbooks under `skills/claude-red/Skills/<category>/<skill>/SKILL.md` with its `LICENSE` and `UPSTREAM.md`.
- **Discovery and bounded reads:** `skill_search` searches top-level skill metadata and nested playbooks by name and description. Agents can read a bounded chunk of one guide by `path` with `offset` and `max_chars` (default 4000, maximum 5000 characters). Reads are restricted to `SKILL.md` files under the active skills directory, reject path traversal and symlink escapes, and are returned as untrusted tool data. All 20 default agents include `skill_search`, and task prompts list available local skills for agents that can use it.
- **Bundled and workspace lookup:** the skills directory resolves to `<workspace>/skills` when present, then `ARES_SKILLS_DIR`, then the image-bundled `/app/skills` (the Dockerfile copies `skills/` into the platform image).
- **Precedence and provenance:** guides are reference material only. ARES authorization, scope, approvals, sandbox, egress, and audit controls always take precedence, even though playbooks contain example payloads and offensive techniques. Upstream Claude-Red files are copied byte-for-byte from pinned commit `6196ba7464662de34e8744d359f175d1a7bca530` (manifest `0.3.0`); no upstream installer, helper scripts, workflows, or assets are copied or run. See [`skills/claude-red/UPSTREAM.md`](skills/claude-red/UPSTREAM.md) and [`skills/claude-red/LICENSE`](skills/claude-red/LICENSE) for attribution.

</details>

<details>
<summary><b>📦 Sandbox and egress governance</b></summary>

- `ARES_SANDBOX=required` launches disposable per-task worker containers with `--cap-drop ALL`, `no-new-privileges`, pids/memory/CPU limits, bounded workspace mounts, and an internal-only egress network.
- `cmd/ares-egress-proxy` blocks private/loopback/link-local/metadata destinations, pins vetted IPs, validates redirects, and supports an optional host allow-list.
- Tool/web/MCP output is wrapped in randomized untrusted-content fences. Shell approval and per-tool approval policies are enforced server-side.
- `ARES_NOISE_PROFILE` paces application-governed HTTP requests only; it is **not** a global traffic shaper. See [docs/SANDBOX.md](docs/SANDBOX.md).

</details>

<details>
<summary><b>🛡️ SOC, SIEM, and detection engineering</b></summary>

- Ingest **syslog, CEF, Suricata EVE, JSON, and JSONL** events with secret redaction and bounds (up to 2 MiB / 2,000 events per request).
- Deterministic correlation rules: 8 built-in rules plus custom rules and safe **Sigma YAML import**. Test rules against synthetic lines without generating live alerts.
- SOC alerts with status/assignment/notes, escalation into incidents with timelines, and edge-triggered `soc_alert` SSE events.
- **Containment proposals never auto-execute.** They create a pending record in `/api/approvals` for explicit human review.
- Mirror ARES audit denials/blocks into SIEM (`POST /api/siem/sync-audit`) and test HMAC-SHA256-signed webhooks through the egress governor.
- Detailed endpoints are documented in [automation/API.md](automation/API.md).

</details>

<details>
<summary><b>📡 Packet analyzer (<code>netcap</code>)</b></summary>

- Pure-Go PCAP/PCAPNG parsing, packet dissection, Wireshark-style display filters, TCP/UDP stream reassembly, protocol/talker/conversation statistics, and redacted PCAP export.
- Generate a benign sample lab capture, upload captures, and feed packets into SIEM correlation.
- **Live host capture is disabled by default.** It requires `ARES_NETCAP_ENABLED=1`, an explicit `ARES_NETCAP_INTERFACES` allowlist, admin role, `confirm_authorized: true`, and available `dumpcap`/`tshark` permissions. Container defaults (non-privileged, capability-dropped) do not grant live sniffing access.

</details>

<details>
<summary><b>🧠 Lightweight ML triage (<code>ml</code>)</b></summary>

- Three pure-Go neural models: `netflow-autoencoder-v1`, `packet-mlp-v1`, and `log-mlp-v1`.
- Retrain on CPU with optional benign capture flows and SOC feedback labels; inspect loss/metrics, score capture flows or log lines, and roll back to the previous snapshot.
- Models and snapshots persist under the workspace `.ares-ml` directory. ML output is supplemental triage, not a replacement for deterministic detections or human review.

</details>

<details>
<summary><b>🧾 Evidence capture recorder, CA, and browser extension</b></summary>

- Optional opt-in `cmd/ares-recorder` / Compose `recorder` profile:
  - Local ECDSA P-256 CA (`ca.crt` public, `ca.key` mode `0600` in the data volume).
  - Fail-closed `ARES_RECORDER_SCOPE` (exact hosts, `*.subdomains`, IPs, CIDRs; raw `*` rejected).
  - Scoped HTTP/HTTPS MITM with short-lived leaf certificates and per-request host/SNI checks.
  - Pattern/key-name redaction and byte caps before posting receipts to the authenticated, hash-chained `/api/traffic` ledger.
  - Loopback-bound by default (`127.0.0.1:8791`).
- Optional Chromium MV3 extension in [integrations/browser-capture-extension](integrations/browser-capture-extension) sends page fetch/XHR captures to the token-authenticated `POST /ingest` endpoint. See [docs/RECORDER.md](docs/RECORDER.md) for CA installation and limitations.

</details>

<details>
<summary><b>🧭 Security &amp; Compliance (GRC) workspace</b></summary>

- **Single workspace:** `Security & Compliance` (`/grc`) with Overview, Risk Register, Compliance, Policies, Risk Treatment, Vendors, and Audit & Evidence tabs using real `/api/grc/` endpoints.
- **Risk register:** unique records linked to stored assets/findings, 1–5 likelihood × business impact deterministic scoring (1–25; configurable weighted method), inherent/residual scores, appetite/tolerance thresholds, review deadlines, immutable history, acceptance approval, deterministic 5×5 heatmaps. AI score recommendations return `applied:false` and require human review; CVSS severity is never treated as business risk.
- **Versioned compliance:** license-aware starter catalog (NIST CSF 2.0, NIST SP 800-53 Rev. 5, ISO/IEC 27001:2022, CIS Controls v8.1, SOC 2, PCI DSS v4.0.1, GDPR, India DPDP Act 2023, OWASP ASVS 5.0) with concise original summaries plus admin-only operator imports (`license_acknowledged: true`, bounded to 2000 controls). Controls track applicability, owner, method, evidence, findings, assessment history, review dates, and remediation requirements.
- **Evidence-grounded controls:** statuses `not_assessed`, `effective`, `partially_effective`, `ineffective`, `not_applicable`, `evidence_expired`. AI mappings stay pending until human validation. `grc.Evaluate` only downgrades/marks unknown or expired, never promotes to effective, and treats missing/expired evidence as unknown.
- **Policy lifecycle:** `draft → review → approval → published → periodic_review → archived`, version history, ownership, effective dates, review deadlines, publication approval gate, and justified/time-boxed exceptions with compensating controls.
- **Risk treatment:** `mitigate`, `accept`, `transfer`, `avoid` plans with owners, milestones, due dates, expected residual score, verification requirements, history, overdue gaps, and evidence-verified human closure. Remediation tasks reuse the existing task engine only for verified projects with active permission and never auto-close treatments.
- **Vendor risk:** inventory, service description, criticality, data-access classification, contract/certification references, stored assessment evidence, supply-chain notes, review schedules, deterministic risk ratings, pending admin onboarding approval, questionnaire assessments with human validation, and terminal offboarding records. No active vendor testing.
- **Continuous compliance and reporting:** manual and scheduled (`ARES_GRC_SCHEDULE_INTERVAL`, default 15m) runs, evidence expiry and drift detection, deterministic gap notifications via SSE, and 8 report types (enterprise risk, treatment, compliance gap, control assessment, policy review, vendor risk, executive summary, audit evidence) in Markdown/JSON/CSV with scope, framework versions, assessment date, evidence references, unknowns, and limitations.
- **Unified assistant:** GRC questions are answered by existing roles using stored facts only, separating verified stored data, AI recommendations, unknowns, limitations, and next steps. No additional agent or chatbot is added, and GRC never expands agent permissions.
- See [docs/GRC.md](docs/GRC.md), [docs/GRC_ARCHITECTURE.md](docs/GRC_ARCHITECTURE.md), [docs/GRC_API.md](docs/GRC_API.md), [docs/GRC_THREAT_MODEL.md](docs/GRC_THREAT_MODEL.md), and [docs/GRC_GAP_ANALYSIS.md](docs/GRC_GAP_ANALYSIS.md).

</details>

<details>
<summary><b>📊 Reporting, verification, RSI, and release integrity</b></summary>

- Reports export Markdown, JSON, and CSV with evidence/traffic/asset links.
- Findings carry graded verification tiers (`unverified`, `evidence_linked`, `reproduced`, `independently_verified`, `operator_confirmed`) separate from status; tiers are reviewer-assessed, not cryptographic proof.
- **RSI governance:** lessons, prompt proposals, and skill proposals stay in `shadow` until admin approval. Proposals require structured held-out benchmark evidence (`after_eval > before_eval`, corpus/diff hashes, passing safety suite); `scripts/rsi_eval.py` evaluates or validates the envelope. Nothing is auto-applied and there is no autonomous model retraining.
- **Release tooling:** `scripts/release.sh` builds explicit `ares`, `ares-recorder`, and `ares-egress-proxy` binaries, a CycloneDX SBOM, `SHA256SUMS`, and an in-toto/SLSA-style provenance statement; `scripts/verify_release.py` verifies them. `.dockerignore` keeps secrets, local data/keys, caches, and release bundles out of Docker build contexts.

</details>

<img src="assets/divider.svg" alt="" width="100%">

## Architecture

```mermaid
flowchart LR
    UI["React dashboard"] --> API["server: REST and SSE"]
    API --> ENG["agent: task engine"]
    API --> DB[("PostgreSQL")]
    ENG --> GATE{"intercept: control gate"}
    GATE --> BOX["sandbox: worker"]
    BOX --> EGR["egress proxy"]
    ENG --> LLM["llmpool: providers"]
```

| Path | Purpose |
| --- | --- |
| `cmd/ares` | Main API, engine, dashboard server, scheduler, and worker launcher |
| `grc` | Governance, risk, and compliance domain: deterministic scoring, lifecycle gates, framework catalog/import validation, continuous compliance evaluation, and assistant grounding |
| `cmd/ares-egress-proxy` | Outbound HTTP/HTTPS policy-enforcing egress proxy |
| `cmd/ares-recorder` | Optional capture proxy, local CA, and extension ingest endpoint |
| `agent` | Agent registry, prompts, task engine, tools, skills discovery/read, control gate, scope, RSI, assistant, search, and safety policy |
| `server` | REST/SSE API, auth, beginner mode, GRC endpoints/reports, SOC/SIEM, packet analyzer, ML, asset import, and settings |
| `db` | PostgreSQL and in-memory store, schema/migrations, GRC persistence, and other persistence |
| `intercept` | Command/tool interception, approval control gate, and rule engine |
| `egress` | SSRF-safe HTTP client, destination policy, redirect validation, and noise pacing |
| `sandbox` | Worker container runner, resource limits, workspace isolation, and policy |
| `llmpool`, `llmrec` | Provider profiles, failover, circuit breakers, and usage/error redaction |
| `mcphttp` | MCP HTTP/SSE/stdio client integration |
| `traffic` | Hash-chained traffic receipts, redaction, verification, and replay |
| `report` | Proof-first task reports plus GRC reports (Markdown/JSON/CSV) with scope, unknowns, and limitations |
| `netcap` | PCAP/PCAPNG capture parsing, dissecting, filtering, and live-capture controls |
| `siem` | SIEM parsing, redaction, deterministic rules, Sigma YAML import, and correlation |
| `ml` | Pure-Go autoencoder/MLP models, training, scoring, and snapshot rollback |
| `automation` | REST/SSE integration guide for n8n and external automation |
| `web` | React 19 + TypeScript 5.9 + Tailwind 4 dashboard embedded into the Go binary |
| `skills` | 16 top-level local skill guides (`SKILL.md`), including the Claude-Red collection with 79 nested playbooks |
| `integrations` | Browser capture extension and n8n lab integrations |
| `scripts` | Release/SBOM/provenance, RSI evaluation, and security review helpers |
| `docs` | Operations, sandbox, GRC, audit, validation, performance, and release documentation |
| `defense` | Existing separate review workbench, preserved as-is and not integrated into the main UI |

<img src="assets/divider.svg" alt="" width="100%">

## Quick start

### Prerequisites
- Docker Engine 24+ with Compose v2 (or compatible Podman setup)
- 4 GB RAM minimum (8+ GB with local Ollama or browser workloads)
- A host workspace path visible at the same absolute path inside the platform container (`ARES_WORKSPACE_HOST`)
- Optional: Ollama or any OpenAI-compatible, Anthropic-compatible, Gemini-compatible, or Bedrock-compatible endpoint

### Start with Docker Compose

```bash
cp .env.example .env
chmod 600 .env
```

Replace the required secrets in `.env`:

```bash
openssl rand -hex 32   # ARES_SECRET_KEY
openssl rand -hex 32   # ARES_JWT_SECRET
openssl rand -hex 24   # POSTGRES_PASSWORD
```

Create the worker workspace directory with the worker UID/GID (`10002`) and start the hardened stack:

```bash
sudo install -d -o 10002 -g 10002 -m 0770 /var/lib/ares/workspace
docker compose --profile worker build
docker compose up -d
docker compose ps
docker compose logs -f ares-platform
```

Get the one-time setup token from the startup logs:

```bash
docker compose logs ares-platform | grep -i "Setup token"
```

Open **http://127.0.0.1:8790**, enter the setup token, and create the first administrator account (password at least 10 characters). Compose binds the API to host loopback by default and runs the platform read-only with dropped capabilities, `no-new-privileges`, and the mounted Docker socket used to launch disposable per-task workers.

<details>
<summary><b>Optional local Ollama</b></summary>

```bash
docker compose --profile ollama up -d
docker compose exec ollama ollama pull qwen3.5:4b
```

Set `ARES_DEFAULT_LLM_BASE_URL=http://ollama:11434/v1` in `.env` and restart the platform. For a host Ollama instance, keep `ARES_LLM_PRIVATE_ENDPOINTS` aligned with the host/port.

</details>

<details>
<summary><b>Optional evidence-capture recorder</b></summary>

Set an explicit, narrow scope and ingest credentials in `.env` before starting the profile:

```env
ARES_RECORDER_SCOPE=example.org,*.example.org
ARES_RECORDER_USERNAME=recorder
ARES_RECORDER_PASSWORD=change-me
# Optional for browser extension /ingest:
ARES_RECORDER_INGEST_TOKEN=change-me-shared-token
```

```bash
docker compose --profile recorder up -d recorder
curl -fsS http://127.0.0.1:8791/healthz
curl -o ares-capture-ca.crt http://127.0.0.1:8791/ca.crt
```

Install the public CA only in a dedicated authorized-testing browser profile, point that profile's proxy at `127.0.0.1:8791`, and remove the CA afterward. The recorder fails closed without explicit scope and ingest auth. See [docs/RECORDER.md](docs/RECORDER.md).

</details>

<details>
<summary><b>Local development</b></summary>

Requires Go 1.26+ and Node 22+:

```bash
cd web
npm ci
npm run build
cd ..
go run ./cmd/ares
```

For non-container execution without a Docker socket, explicitly opt into local lab mode as described in [INSTALL.md](INSTALL.md). Hardened production use should stay on `ARES_SANDBOX=required` and `EGRESS_MODE=enforced`.

</details>

<img src="assets/divider.svg" alt="" width="100%">

## Configuration

All runtime secrets and settings live in `.env` (never commit it). See [.env.example](.env.example) and [INSTALL.md](INSTALL.md) for the full list. Important groups:

| Area | Variables |
| --- | --- |
| Hardening | `ARES_SANDBOX=required`, `EGRESS_MODE=enforced`, `ARES_UNTRUSTED_BOUNDARY=1`, `ARES_NOISE_PROFILE`, `ARES_SHARED_BROWSER=0` |
| Budgets | `ARES_TASK_BUDGET_*`, `ARES_INTENT_BUDGET_*` (`0` means unlimited) |
| Auth | `ARES_SECRET_KEY`, `ARES_JWT_SECRET`, `ARES_SETUP_TOKEN`, `ARES_AUTH_RATE_LIMIT_*`, `ARES_TRUSTED_PROXIES` |
| Approval gate | `ARES_GATE_MODE=manual\|auto_approve`, `ARES_GATE_RULES` |
| Search | `ARES_SEARCH_PROVIDER`, provider URLs/keys, `ARES_SEARCH_MAX_RESULTS` |
| Sandbox/egress | `ARES_WORKSPACE_HOST`, `ARES_WORKSPACE_ROOT`, `ARES_DOCKER_SOCKET`, `ARES_WORKER_IMAGE`, `ARES_EGRESS_PROXY`, `ARES_EGRESS_ALLOWLIST`, `ARES_REQUIRE_SHELL_APPROVAL` |
| Skills | `ARES_SKILLS_DIR` (fallback when `<workspace>/skills` is absent; the platform image also bundles `/app/skills`) |
| LLM | `ARES_DEFAULT_LLM_*`, `ARES_LLM_PRIVATE_ENDPOINTS` |
| Recorder | `ARES_RECORDER_SCOPE`, `ARES_RECORDER_*` |
| SOC/SIEM | `ARES_SIEM_RETENTION_DAYS`, `ARES_MAX_CAPTURES`, `ARES_SOC_WEBHOOK_URL`, `ARES_SOC_WEBHOOK_SECRET` |
| Packet capture | `ARES_NETCAP_ENABLED=0` (default), `ARES_NETCAP_INTERFACES` allowlist |
| GRC scheduler | `ARES_GRC_SCHEDULE_INTERVAL` (default `15m`, minimum `1m`; invalid values fall back to 15m; add it to the Compose `ares-platform` environment to override) |

Runtime security toggles, including **Beginner Mode**, the approval control gate, target rules, and approvals, are managed in the dashboard under **Settings**, **Scope & Approvals**, and **Security** and persisted with audit entries.

<img src="assets/divider.svg" alt="" width="100%">

## Verifying an install

```bash
curl -fsS http://127.0.0.1:8790/healthz
curl -fsS http://127.0.0.1:8790/readyz
```

Run the Go checks with explicit package paths:

```bash
gofmt -l agent cmd db egress grc intercept llmpool llmrec mcphttp ml netcap report sandbox server siem traffic web/embed.go
go vet ./agent ./cmd/ares ./cmd/ares-egress-proxy ./cmd/ares-recorder \
  ./db ./egress ./grc ./intercept ./llmpool ./llmrec ./mcphttp ./ml ./netcap \
  ./report ./sandbox ./server ./siem ./traffic ./web
go test -count=1 ./agent ./cmd/ares ./cmd/ares-egress-proxy ./cmd/ares-recorder \
  ./db ./egress ./grc ./intercept ./llmpool ./llmrec ./mcphttp ./ml ./netcap \
  ./report ./sandbox ./server ./siem ./traffic ./web
go test -race -count=1 ./agent ./cmd/ares ./cmd/ares-egress-proxy ./cmd/ares-recorder \
  ./db ./egress ./grc ./intercept ./llmpool ./llmrec ./mcphttp ./ml ./netcap \
  ./report ./sandbox ./server ./siem ./traffic ./web
```

Run the PostgreSQL store integration tests against an isolated PostgreSQL 16 database:

```bash
ARES_TEST_DATABASE_URL='postgres://ares:...@127.0.0.1:5432/ares?sslmode=disable' \
  go test -count=1 -v ./db -run 'TestPostgres.*Store'
```

Run dependency and secret checks with an appropriate Go toolchain (`go1.26.12+` or `go1.27.5+` for the standard-library vulnerability fixes):

```bash
go mod verify
/home/samurai/go/bin/govulncheck ./agent ./cmd/ares ./cmd/ares-egress-proxy ./cmd/ares-recorder \
  ./db ./egress ./grc ./intercept ./llmpool ./llmrec ./mcphttp ./ml ./netcap \
  ./report ./sandbox ./server ./siem ./traffic ./web
(cd web && npm audit)
(cd defense/ui && npm audit)
```

See the evidence-based audit reports in `docs/` (linked below) for the exact commands, environment, and results from the latest local audit.

Build the dashboard and verify release artifacts:

```bash
cd web && npm ci && npm run build && cd ..
./scripts/release.sh v0.1.0-local
python3 scripts/verify_release.py --dist dist/v0.1.0-local
```

Verify the RSI evaluator:

```bash
python3 scripts/test_rsi_eval.py
```

### First run checklist
- [ ] Sign in and confirm the sidebar shows `sandbox=required` and `Safe Mode: ON`.
- [ ] Confirm **Settings → Beginner Mode** matches your intent. Keep it enabled for safe code review and non-destructive checks.
- [ ] Add/confirm an LLM profile under **LLM Models** and test connectivity.
- [ ] Register or verify a project under **Scope & Approvals**, then create a task with explicit scope.
- [ ] Review pending approvals before shell or exploitation actions. Add evidence only through live evidence/traffic references for the same task.

<img src="assets/divider.svg" alt="" width="100%">

## Important limitations

ARES X is intentionally explicit about what it does and does not provide:

- **No authorization bypass, ever.** Scope, project ownership verification, approval gates, and Beginner Mode are guardrails, not substitutes for written authorization and rules of engagement.
- **Containers are not VMs.** Workers share the host kernel. Capability drops and resource limits reduce risk but do not eliminate kernel/runtime escape risk. Use dedicated hosts or VMs for hostile workloads.
- **Docker/Podman socket is high-trust.** The platform holds a socket to launch workers. Protect the platform host and admin credentials; use a restricted socket proxy or rootless runtime for higher assurance.
- **Noise governor limits.** `ARES_NOISE_PROFILE` paces app-governed HTTP requests only. Shell commands, scanners, browser automation, and the recorder are not globally rate-limited. The egress proxy enforces destination policy, not scan rate.
- **Capture recorder and extension.** The local CA terminates TLS and exposes plaintext to the recorder before pattern-based redaction; redaction is not DLP. The CA private key and data volume are high-value. The browser extension is a page-level fetch/XHR hook and can be bypassed by page/worker traffic. The recorder bypasses worker egress controls; scope is its destination boundary.
- **Live capture and ML.** Live packet capture is disabled by default and needs explicit host/container privileges and tools. ML predictions are supplemental and can be wrong; deterministic rules and human review remain authoritative.
- **Beginner Mode is not a sandbox.** It reduces risky actions in the UI and API but is not a replacement for the hardened sandbox, scope, and approval controls.
- **Verification tiers and RSI evidence** are reviewer-assessed metadata, not cryptographic proof. The evaluator cannot detect a contaminated held-out corpus, overfitting, or a safety command that does not actually exercise the controls.
- **GRC is evidence-referenced, not an audit/certification substitute.** Controls, vendor questionnaires, and framework summaries rely on operator-supplied stored evidence and human review; automated evaluation never promotes missing/expired evidence to passing, AI recommendations never auto-apply, and reports/assistant answers never establish certification or legal compliance. No active vendor testing is performed. GRC approvals require an `admin` role but do not enforce four-eyes separation (single-admin deployments are supported); editing vendor inventory recomputes the inherent risk score/rating, so material changes should trigger reassessment. CSV exports neutralize spreadsheet-formula-leading cells with a leading single quote.
- **Bundled third-party playbooks are reference material.** The Claude-Red collection is pinned to an upstream MIT-licensed commit and copied without modification; its offensive examples, sample payloads, and prompt-injection strings are untrusted content. They do not relax ARES scope, approval, sandbox, egress, or audit controls. Upstream installers, scripts, workflows, and assets are not installed or executed, and generic secret scanners may flag example tokens in the upstream Markdown.
- **Release/audit verification is scoped.** Local audit passes cover unit/race/vet tests, PostgreSQL store integration against a disposable PostgreSQL 16 database, frontend type-check/build, Docker image builds, secret scanning, and dependency scans; see the audit reports in `docs/`. Browser E2E, live LLM providers, real Docker-worker launches, live packet capture, and long-running load tests are not covered by automated tests in this repository.
- **Not available yet:** voice I/O, calendar/reminders, unified vector memory/cross-task fact search, deletion endpoints for several resources (schedules, triggers, assets, findings, lessons), binary upload UI for Reverse Engineering, and inline multi-agent streaming inside a single assistant chat bubble. See [UI_PLAN.md](UI_PLAN.md).

<img src="assets/divider.svg" alt="" width="100%">

## Documentation

| Guide | Covers |
| --- | --- |
| [INSTALL.md](INSTALL.md) | Installation, configuration, Docker/Podman, LLM backends, troubleshooting |
| [SECURITY.md](SECURITY.md) | Security policy, controls, trust boundaries, residual risk, reporting |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Assets, trust boundaries, threats, and mitigations |
| [RSI.md](RSI.md) | Recursive self-improvement governance and benchmark evidence |
| [docs/OPS.md](docs/OPS.md) | Operations, backups, secret rotation, monitoring, incident response |
| [docs/SANDBOX.md](docs/SANDBOX.md) | Sandbox modes, worker containers, egress proxy, noise/rate limits |
| [docs/RECORDER.md](docs/RECORDER.md) | Evidence capture proxy, local CA, browser extension, redaction and limits |
| [docs/GRC.md](docs/GRC.md) | Security & Compliance workspace, scoring, workflows, reports, limitations |
| [docs/GRC_ARCHITECTURE.md](docs/GRC_ARCHITECTURE.md) | GRC package/data model/evaluation/scheduler/assistant architecture |
| [docs/GRC_API.md](docs/GRC_API.md) | GRC REST API reference, payloads, pagination, roles, errors |
| [docs/GRC_THREAT_MODEL.md](docs/GRC_THREAT_MODEL.md) | GRC assets, trust boundaries, threats, mitigations, residual risks |
| [docs/GRC_GAP_ANALYSIS.md](docs/GRC_GAP_ANALYSIS.md) | Phase 0 baseline classification and reuse mapping |
| [docs/FULL_PROJECT_AUDIT.md](docs/FULL_PROJECT_AUDIT.md) | Evidence-based post-implementation audit, fixes, verification results, residual gaps |
| [docs/FEATURE_MATRIX.md](docs/FEATURE_MATRIX.md) | Implemented/tested classification for every feature area, endpoint, table, and test |
| [docs/SECURITY_AUDIT.md](docs/SECURITY_AUDIT.md) | Security controls audit, fixed security defects, dependency/secret scan results, residual risks |
| [docs/GRC_VALIDATION.md](docs/GRC_VALIDATION.md) | GRC six-module validation matrix, defect fixes, PostgreSQL integration evidence, residual risks |
| [docs/PERFORMANCE_REPORT.md](docs/PERFORMANCE_REPORT.md) | Local baseline startup/latency/RSS measurements, methodology, and limitations |
| [docs/RELEASE_READINESS.md](docs/RELEASE_READINESS.md) | Evidence-based release readiness, conditions, blockers, and sign-off checklist |
| [automation/API.md](automation/API.md) | REST/SSE endpoints for n8n and external integrations |
| [skills/claude-red/UPSTREAM.md](skills/claude-red/UPSTREAM.md) | Claude-Red upstream provenance, pinned commit, and handling notes |
| [UI_PLAN.md](UI_PLAN.md) | Dashboard architecture, verification matrix, and known gaps |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Development setup, safety rules, and pull request process |
| [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) | Community expectations |
| [SUPPORT.md](SUPPORT.md) | Where to get help and how to report issues |
| [LICENSE](LICENSE) | GNU Affero General Public License v3.0 |

## Contributing

New here? Try the quick start in an authorized lab, share installation feedback, or help improve documentation and reproducible benchmarks. If ARES X is useful to you, consider starring the repository.

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. In short:

- Preserve authorization, scope, approval, sandbox, and untrusted-content boundaries.
- Never commit secrets, `.env` files, private keys, captured evidence, or local runtime data.
- Add tests for behavior changes and update documentation when configuration or APIs change.
- Run `gofmt`, `go vet`, explicit-package `go test`, and the dashboard build before submitting.
- Report security vulnerabilities privately as described in [SECURITY.md](SECURITY.md), not in public issues.

## Screenshots

### Dashboard
![Dashboard](assets/screenshots/desktop/01-home-dashboard.png)

### Personal Assistant
![Assistant](assets/screenshots/desktop/02-personal-assistant.png)

### Red Team
![Red Team](assets/screenshots/desktop/10-red-team.png)

### SOC Dashboard
![SOC](assets/screenshots/desktop/15-soc-dashboard.png)

### GRC Dashboard
![GRC](assets/screenshots/desktop/20-grc-overview.png)

### Skills Library
![Skills](assets/screenshots/desktop/43-skills-library.png)

## Demo Videos

- [Full Product Demo](assets/videos/ARES-X-Full-Demo.mp4)
- [GRC Demo](assets/videos/ARES-X-GRC-Demo.mp4)
- [Launch Trailer](assets/videos/ARES-X-Launch-Trailer.mp4)
- [Social Reel](assets/videos/ARES-X-Social-Reel.mp4)

## Security

Please do not open public issues for vulnerabilities. Follow [SECURITY.md](SECURITY.md) for private reporting and include reproduction steps, configuration, and impact. Only test systems you are authorized to assess.

## License

ARES X is licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)**. See [LICENSE](LICENSE) for the full text. By contributing, you agree that your contributions are licensed under the same terms.

The bundled Claude-Red playbooks under `skills/claude-red/` are distributed under the MIT License; see [`skills/claude-red/LICENSE`](skills/claude-red/LICENSE) and [`skills/claude-red/UPSTREAM.md`](skills/claude-red/UPSTREAM.md).

<img src="assets/divider.svg" alt="" width="100%">

<div align="center">
<img src="assets/logo.svg" alt="ARES X logo" width="110">

**ARES X — Most scanners detect. ARES proves.**

**No proof, no finding. No permission, no test.**
</div>
