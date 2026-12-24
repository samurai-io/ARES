---
name: oscp-methodology
description: "OSCP/PWK-aligned authorized offensive assessment workflow: scoping, recon/enumeration, vulnerability analysis, bounded exploitation proof, privilege escalation assessment, evidence and reporting."
---

# OSCP-aligned offensive assessment methodology

Use only within explicit written authorization and the task's scope allow-list. The
target gate, command gate, approval layer, and sandbox always apply.

## Phases
1. **Scope & rules of engagement** — confirm in-scope hosts/CIDRs/domains, test window,
   excluded production paths, emergency contact, and stop conditions.
2. **Reconnaissance** — passive or low-noise discovery with `subfinder`, `httpx`, DNS,
   and evidence capture. Record every discovered asset with `asset_upsert`/`fact_record`.
3. **Enumeration** — `nmap` service/version scanning, `httpx` fingerprinting, `katana`
   crawling, `ffuf` content discovery only with bounded wordlists/rate.
4. **Vulnerability analysis** — correlate versions, headers, and routes with `web_search`
   advisories/CVEs; classify with CWE semantics and record candidate findings only with
   live evidence/traffic references.
5. **Controlled exploitation proof** — use the least invasive `exploit_poc` or bounded
   scanner check (e.g. `sqlmap --batch --level=1 --risk=1`, non-destructive `nuclei`
   template, `dalfox` PoC), unlocked and operator-approved per payload. Capture output as
   evidence and state exact test bounds (single request/minimal marker).
6. **Privilege escalation assessment** — document plausible paths from evidence; only test
   with explicit operator approval and never persist, dump credentials, or move laterally.
7. **Verification & reporting** — independent verification agent challenges each candidate;
   record verified/refuted/inconclusive with verification tier, counterevidence, remediation,
   and test bounds. Zero confirmed findings is a valid successful outcome.

## Tool mapping
- Discovery: `subfinder`, `nmap`, `httpx`, `katana`, `ffuf`
- Vulnerability checks: `nuclei`, `sqlmap` (bounded), `dalfox`, `exploit_poc`
- Web/session capture: `browser` (Playwright; pair with the named capture proxy/extension)
- Artifacts: `workspace_read`, `evidence_attach`, `finding_propose`, `graph_query`,
  `traffic_lookup`, `skill_search`, `tool_unlock`
- Reverse engineering: `ghidra` on authorized workspace binaries only
