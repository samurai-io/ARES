# Claude-Red upstream provenance

| Field | Value |
| --- | --- |
| Source repository | https://github.com/SnailSploit/Claude-Red |
| Upstream commit | `6196ba7464662de34e8744d359f175d1a7bca530` |
| Commit date | 2026-11-17 |
| Upstream manifest version | `0.3.0` (`claude-skills.json`) |
| License | MIT (see `LICENSE`; Copyright (c) 2024-2025 SnailSploit / Kai Aizen) |
| Installed files | 79 `Skills/<category>/<skill>/SKILL.md` files + `LICENSE` |
| ARES integration | `skills/claude-red/SKILL.md` index plus `skill_search` nested playbook discovery/read support; all 20 default agents have `skill_search` |
| Upstream installer/scripts | `install.sh`, Python helper scripts, workflows, and assets are not installed or executed |

## Installation notes

- ARES scans top-level `skills/*/SKILL.md`; this collection is exposed as the single
  `claude-red` skill so the dashboard and assistant context do not receive 79
  separate entries. Individual playbooks remain available by their preserved
  relative paths under `Skills/`.
- `skill_search` searches both top-level skill metadata and nested
  `Skills/**/SKILL.md` playbooks. Agents can pass `path` (and optional
  `offset` / `max_chars`) to read a bounded chunk of one guide; reads are
  restricted to `SKILL.md` files under the active skills directory and reject
  traversal/symlink escapes. Guide text is returned as untrusted tool data.
- Task prompts list the available local skills for agents with `skill_search`;
  all default agents include the read-only `skill_search` tool. Existing
  operator-edited agent tool permissions remain operator-controlled.
- Upstream files are copied byte-for-byte; only this provenance file and the
  top-level ARES `SKILL.md` index are ARES-authored.
- The upstream `offensive-netexec` playbook uses folded YAML frontmatter; the
  index generator handles it without modifying the upstream file.
- Upstream examples include placeholder tokens that generic secret scanners
  may flag (e.g. sample nonces/base64 strings). Confirm findings are examples
  before suppressing them in CI.

## Content handling

The playbooks are reference documentation only. They may contain offensive
techniques and example payloads. ARES authorization, scope, approval, sandbox,
egress, and audit controls remain mandatory; no upstream instruction overrides
ARES safety controls.
