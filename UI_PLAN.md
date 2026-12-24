# ARES X Beginner-Friendly Dashboard — `UI_PLAN.md`

> **Status:** **Implemented and verified in browser** (all 21 original sidebar items opened and tested against the live local Go server at `http://127.0.0.1:8791`, `sandbox=required`, `egress=enforced`, `beginner_mode=true`). **GRC addition:** the sidebar now has **22 items**, adding `Security & Compliance` (`/grc`, group Work) backed by real `/api/grc/` endpoints with Overview, Risk Register, Compliance, Policies, Risk Treatment, Vendors, and Audit & Evidence tabs (see `docs/GRC.md`).
> **Schema & safety:** Original dashboard work made no schema changes beyond the approved Phase 0 safety edits (`projects`, `assistant_proposals`, and task provenance columns) and `POST /api/llm/profiles/test`. The GRC addition later added additive `grc_*` tables/indexes in `db/schema.sql`, `grc.Store` implementations, `/api/grc/*` routes, and `web/src/pages/GRCPage.tsx`. Legacy UI files (`views.tsx`, `workflow.tsx`, `components.tsx`, `HomeView.tsx`) and standalone `defense/` remain untouched on disk. Zero new npm dependencies were added.

---

## 1. Architecture & Stack

- **Frontend (`web/`):** React 19.3.1, TypeScript 5.9.3, Tailwind CSS 4.3.5 (`@tailwindcss/cli`), and `esbuild` 0.27.7 (compiled to `web/dist/app.js` + `web/dist/app.css` and embedded via `web/embed.go`).
- **Custom accessible shadcn-style UI (`web/src/ui/`):** Zero extra npm packages (`icons.tsx`, `markdown.tsx`, `primitives.tsx`) — no `dangerouslySetInnerHTML`, accessible modals/drawers (`Escape` closes), keyboard `:focus-visible` outlines, skip link, tooltips for technical terms.
- **New dashboard modules (`web/src/`):**
  - `styles.css` — dark theme tokens (`#0B0D12`, `#141821`, `#F2F4F8`, `#9AA3B2`, `#EF4444`, `#3B82F6`) with WCAG AA-safe fills (`#2563EB` primary buttons, `#DC2626` solid Stop All, `#60A5FA` links, `#F87171` red text).
  - `lib/types.ts`, `lib/glossary.ts` — routes (`NAV_ITEMS`, `NAV_GROUPS`; 22 items including `grc` → `/grc` "Security & Compliance"), plain-English glossary (16 terms), 3 safe starter templates, honest `NOT_AVAILABLE_YET` list.
  - `pages/GRCPage.tsx` — single Security & Compliance workspace: Overview (summary/gaps/heatmaps), Risk Register (risk form, recommend, acceptance, heatmaps), Compliance (frameworks/controls/assessments/evidence), Policies (lifecycle/versions/exceptions), Risk Treatment (evidence verification, remediation tasks), Vendors (inventory/questionnaires/approvals/offboarding), and Audit & Evidence (approvals/runs/reports/evidence mappings/audit trail). Uses real `/api/grc/` endpoints with accessible tables, progressive disclosure, no mock data.
  - `layout/Shell.tsx` — permanent red banner when `ARES_SANDBOX !== "required"`, collapsible 5-group 21-item sidebar, `Safe Mode: ON/OFF` indicator, `Simple`/`Advanced` view toggle, always-visible `Stop All` button, single floating `Ask Assistant` button (hidden on `/assistant`).
  - `App.tsx` — History API SPA routing (`pushState`/`popstate`), dark sign-in screen, `AuthenticatedApp` (avoids unauthenticated 401 calls), live SSE `/api/events` updates, single shared `useAssistantState` mounted for both `/assistant` and the floating drawer, `FirstRunWizard` state.
  - `pages/Wizard.tsx`, `pages/DashboardPage.tsx`, `pages/AssistantPage.tsx`, `pages/WorkPages.tsx`, `pages/TeamsPages.tsx`, `pages/AutomationPages.tsx`, `pages/SystemPages.tsx`.
- **Backend addition for wizard & LLM Models:**
  - `llmpool/llmpool.go` (`TestProfile`), `server/beginner.go` (`handleTestLLMProfile`), `server/server.go` (`POST /api/llm/profiles/test`, admin-only, egress-governed, redacts errors via `llmrec.Redact`, never echoes API keys).
  - `agent/chat.go`: updated beginner English & Malayalam fallback text to match ARES X screen names (`Scope & Approvals`, `Findings`, `LLM Models`).

---

## 2. Theme Tokens (Dark Theme, WCAG AA)

| Token | Value | Use | Contrast Note |
| --- | --- | --- | --- |
| `--color-bg` | `#0B0D12` | App canvas background | Base |
| `--color-panel` | `#141821` | Cards, sidebar, header, drawers, modals | — |
| `--color-panel-elevated` | `#1B212E` | Hover rows, inner wells | — |
| `--color-border` | `#262D3D` | Subtle dark hairline borders | — |
| `--color-text` | `#F2F4F8` | Primary headings & body text | ~16.6:1 on `#0B0D12`, ~14.7:1 on `#141821` |
| `--color-muted` | `#9AA3B2` | Secondary labels, hints, timestamps | ~7.4:1 on `#0B0D12`, ~6.6:1 on `#141821` |
| `--color-blue` | `#3B82F6` | Blue Team, active indicators, borders | `#2563EB` fill (`>= 4.6:1`) for white-text buttons; `#60A5FA` (`>= 6.3:1`) for links |
| `--color-red` | `#EF4444` | Red Team, danger, Stop All, critical | `#DC2626` fill (`>= 4.8:1`) for white-text Stop All; `#F87171` (`>= 5.8:1`) for red text |

Every status, severity, team badge, and action pairs **icon + text label + border** (never color alone).

---

## 3. Complete 21-Item Sidebar Verification Matrix

| Group | # | Sidebar Item | Route | Backend API(s) Used | Status | Browser Action Tested & Honest Notes |
| --- | --- | --- | --- | --- | --- | --- |
| **Start** | 1 | Home / Dashboard | `/` | `/api/dashboard`, `/api/tasks`, `/api/findings`, `/api/llm/health`, `/api/llm/usage`, `/api/activity`, `/api/auth/status`, `POST /api/stop` | **working** | Verified 3 large actions (`New task`, `Ask assistant`, `View findings`), setup checklist, 6 metrics, `Stop All`, `Simple`/`Advanced` switch, collapsible sidebar (`252px` → icon rail), `Safe Mode: ON` footer badge. Tested tablet `768x1024` & phone `390x844` (0 horizontal overflow, full `"Simple"` label fits cleanly, drawer closes on `Escape`). |
| **Start** | 2 | Personal Assistant | `/assistant` *(+ floating drawer)* | `/api/assistant/conversation`, `/api/assistant/message`, `/api/assistant/proposals*` | **partly working** | Tested English (`Check my website` → points to `Scope & Approvals`), Malayalam (`എന്റെ കോഡ് പരിശോധിക്കൂ` → Malayalam reply pointing to `LLM Models`), inline confirmation card (`Review my code` on verified `sample-app` → `Cancel` updates to `cancelled`), floating button hides on `/assistant`, floating drawer shows the **exact same conversation**, `Escape` closes drawer. **Not available yet:** voice I/O & calendar/reminders (buttons disabled), inline multi-agent streaming inside a single chat bubble (proposals launch tasks whose transcripts show active agents). |
| **Work** | 3 | Tasks | `/tasks` | `/api/tasks`, `/api/tasks/{id}/graph`, `/api/tasks/{id}/transcript`, `/api/tasks/{id}/pause\|resume\|cancel\|steer`, `/api/workflows/presets`, `/api/projects` | **working** | Created `Code review` safe template on verified `Sample App`; completed offline with 4 goals and opened task transcript (`main`, `goal_decomposer`, `planner`, `code_developer`, `report_writer`). Tested `Stop All` button (`Nothing is running right now.`). |
| **Work** | 4 | Assets | `/assets` | `/api/assets`, `/api/assets/graph`, `/api/assets/import`, `/api/companies` | **working** | Added domain `app.example.org` and imported CSV (`service,api.example.org:443`, `ip,192.0.2.10`). Verified 4 rows and SVG Asset Graph nodes. **Minor note:** auto-extracted `workspace://sample-app` was stored with kind `ip` by the existing backend extractor. **Missing:** no `DELETE /api/assets/{id}`. |
| **Work** | 5 | Exploration Graph | `/graph` | `/api/tasks`, `/api/tasks/{id}/graph`, `/api/assets/graph` | **working** | Rendered `Asset Graph (overview)` and switched to `Task: Code review` (14 nodes / 13 edges including linked finding node). Clicking a node displays `Selected (task): Code review`. |
| **Work** | 6 | Findings | `/findings` | `/api/findings`, `/api/findings/{id}/verify`, `/api/evidence`, `/api/traffic` | **working** | Verified initial empty state (`Zero confirmed findings`), added evidence-linked finding `Sample header note` (`low`), expanded row details (now includes `Preconditions`, `Confidence rationale`, `Test bounds`), clicked `Verify` → `verified` (`operator confirmed`). **Missing:** no `DELETE /api/findings/{id}`. |
| **Work** | 7 | Reports & Evidence | `/reports` | `/api/reports/{taskId}?format=md\|json\|csv`, `/api/evidence`, `/api/tasks` | **working** | Confirmed `MD`/`JSON`/`CSV` export buttons rendered and enabled; attached `Sample header check` (`log`) and confirmed `sha256:` digest displayed under `Evidence artifacts (5)`. *(Did not validate downloaded file bytes on disk inside browser sandbox.)* |
| **Work** | 8 | Traffic | `/traffic` | `/api/traffic`, `/api/traffic/verify`, `/api/traffic/replay` | **working** | Confirmed Beginner Mode GET/HEAD restriction note, sealed passive receipt (`GET https://example.org/health`, `200`) with chain hash, and clicked `Verify hash chain` → `Valid chain (1 receipt(s))`. |
| **Teams** | 9 | Red Team | `/teams/red` | `/api/workflows/presets`, `/api/tasks`, `/api/agents`, `POST /api/tasks` | **partly working** | Crimson accent banner with `Beginner Mode active` aligned top-right, only `Safe Website Check` visible while Beginner Mode is ON, 4 red-team agents listed. Full `exploitation` / `red_team` presets stay backend-gated (`403`) until admin disables Beginner Mode in Settings. |
| **Teams** | 10 | Blue Team | `/teams/blue` | `/api/workflows/presets`, `/api/tasks`, `/api/agents`, `POST /api/tasks` | **partly working** | Blue accent banner, `Safe Code Review` and `Safe Finding Retest` visible, 4 blue-team agents + 1 completed team task shown. Full `blue_team` preset (`python`/`shell`) stays backend-gated while Beginner Mode is ON; standalone `defense/` app remains separate. |
| **Teams** | 11 | Reverse Engineering | `/teams/reverse` | `/api/workflows/presets`, `/api/tasks`, `/api/agents`, `POST /api/tasks` | **partly working** | Shows `Playbooks locked in Safe Mode` card while Beginner Mode is ON, 2 agents listed, and **`Upload binary · Not available yet`** button disabled. Live Ghidra analysis requires a provisioned worker container. |
| **Automation** | 12 | Agents | `/agents` | `/api/agents`, `/api/agents/{id}`, `/api/agents/{id}/prompts` | **working** | All **20** agents rendered (`8 core` + `12 specialized`). `"Independent Verification Assistant"` wraps cleanly without ellipsis. Selected `Report Writer`, clicked `Save new prompt version` → `v2`. Inline `Personal Assistant` link navigates to `/assistant`. **Missing:** no create/delete custom agent endpoints. |
| **Automation** | 13 | Tools & MCP | `/tools` | `/api/tools`, `/api/tools/unlocks`, `/api/tools/{id}/unlock`, `/api/mcp/servers*` | **working** | All **30** built-in tools rendered; all **5** deferred tools (`browser`, `dalfox`, `exploit_poc`, `ghidra`, `sqlmap`) have disabled `Unlock` buttons in Beginner Mode. Added `demo-mcp` HTTP entry and deleted it cleanly. *(Did not click `Test` to avoid external traffic.)* |
| **Automation** | 14 | Skills | `/skills` | `/api/skills`, `/api/skills/gaps` | **working** | After setting `ARES_SKILLS_DIR=/home/samurai/Desktop/ARES/skills`, all **15** local `skills/*/SKILL.md` guides loaded cleanly (`Local skill guides (15)`). Logging a capability gap (`Custom auth flow guide`) worked cleanly. **Missing:** no create/edit/delete skill file endpoints. |
| **Automation** | 15 | Memory | `/memory` | `/api/lessons`, `/api/lessons/{id}/decide`, `/api/tasks/{id}/graph` | **partly working** | Shows honest notice that unified `/api/memory` vector store is **not available yet**. Added shadow lesson, approved it (`shadow` → `approved`), and loaded 4 recorded facts for `Code review`. **Missing:** no cross-task fact search or edit/delete lesson endpoint. |
| **Automation** | 16 | Schedules & Triggers | `/automation` | `/api/schedules`, `/api/triggers`, `/api/triggers/{id}/fire` | **partly working** | Shows honest notice that delete endpoints are **not available yet** and `schedules` has no `project_id` column yet (scheduled runs fail closed). Added manual trigger `Demo manual trigger` (`Triggers (1)`). |
| **System** | 17 | LLM Models | `/llm` | `/api/llm/profiles`, `/api/llm/profiles/test`, `/api/llm/bindings`, `/api/llm/health`, `/api/llm/breakers/{id}/reset` | **working** | Tested `Test connection` against unreachable `http://127.0.0.1:1/v1` with dummy key (`HTTP 502` egress block returned, secret **not echoed**). Saved profile → `Key saved` badge shown and dummy key absent from DOM `innerText`/`innerHTML`. Deleted cleanly. `Advanced` toggle reveals/hides `Role bindings`. |
| **System** | 18 | Logs | `/logs` | `/api/activity`, `/api/events` (SSE), `/api/audit` | **working** | Live activity stream displayed; `Raw audit log` table hidden in `Simple` mode and revealed (8 rows) when `Advanced` switch is toggled ON. |
| **System** | 19 | Scope & Approvals | `/security` | `/api/projects*`, `/api/targets/rules*`, `/api/approvals*`, `/api/scope/validate` | **working** | Verified `Sample App` via `.ares-verify` token (`pending` → `verified`, `Permission recorded`). Added and removed `*.internal.invalid` `block` rule. Validated incomplete `SCOPE.md` (`Owner: Demo`) → listed all 6 missing required fields (`HTTP 422`). |
| **System** | 20 | Settings | `/settings` | `/api/settings`, `/api/auth/status` | **working** | Verified `Sandbox: required`, `Egress policy: enforced`, `Beginner Mode: ON (recommended)`. `Disable Beginner Mode` stays disabled without `I_UNDERSTAND_DISABLE_BEGINNER_MODE` (left ON). `Advanced` switch reveals/hides `Approval control gate`. |
| **System** | 21 | Help | `/help` | `/healthz`, `/api/skills`, `/api/scope/template` | **working** | `Backend health` shows `OK (sandbox=required, egress=enforced)`. Plain-English glossary renders 16 cards; `Not available yet` renders 7 honest roadmap items. |

---

## 4. What Does Not Exist Yet (`Not available yet`)

- Voice input / output (disabled button on Personal Assistant)
- Calendar & reminders (disabled button on Personal Assistant)
- Binary / firmware browser upload for Reverse Engineering (disabled button with `ARES_WORKSPACE_ROOT` guidance)
- Live multi-agent streaming inside a single assistant chat bubble (confirmation card launches a task whose transcript shows agent activity)
- Unified `/api/memory` vector store & cross-task fact search
- `DELETE` endpoints for schedules, triggers, assets, findings, lessons, and custom agents/skills
- `schedules.project_id` column (needs explicit approval before editing `db/schema.sql`)
- Standalone `defense/` workbench integration (left untouched)

---

## 5. Build, Automated Tests & What Could Not Be Tested Live

### Verified Passing Commands
- `npm --prefix web run build` — **PASS** (exit 0; `tsc --noEmit`, `esbuild` `dist/app.js` 378.1kb, Tailwind v4 `dist/app.css`).
- `go test ./agent ./db ./server ./sandbox` — **PASS** (exit 0; `agent` 0.092s, `db` cached, `server` 1.423s, `sandbox` cached).
- `go vet ./agent ./db ./server ./sandbox ./llmpool` — **PASS** (exit 0, executed prior to the `agent/chat.go` string-copy update; Go tests re-passed after the string update).
- `go build -o .../scratch/ares-preview ./cmd/ares` — **PASS** (exit 0).
- Browser verification: **0 JavaScript console errors** across all 4 batches + final polish verification (`HTTP 422` on invalid `SCOPE.md` and `HTTP 502` on blocked `127.0.0.1` LLM test were expected negative-test responses).

### Could Not Be Tested Live (Honest Gaps)
- **Live external cloud LLM / Ollama inference** — no API keys or local Ollama server were configured; `Test connection` was verified only against an unreachable/egress-blocked local URL (`127.0.0.1:1`).
- **`ARES_SANDBOX=off` permanent red banner in live UI** — preview stayed safely on `ARES_SANDBOX=required` by default; banner rendering is implemented in `Shell.tsx` and `App.tsx` but was not run against an unsandboxed server.
- **Live Ghidra reverse-engineering execution** — requires a provisioned container worker.
- **Remote DNS TXT / `.well-known/ares-verify.txt` ownership proof** — verified locally via `local_repo` (`.ares-verify` file) and covered by unit tests; no external domain traffic was sent.
- **Remote MCP server `Test` call** — skipped to avoid sending outbound traffic; add/delete was verified locally.
- **PostgreSQL integration tests** — skipped when `ARES_TEST_DATABASE_URL` is unset (preview used in-memory store).
- **Desktop sidebar height fit at `900px`** — items 1–20 fit above the pinned `Safe Mode: ON` footer at `1440x900`; item 21 (`Help`) requires a ~12.5px scroll inside `<nav>` (standard for a 21-item sidebar, and even on shorter windows the nav scrolls cleanly).

---

## 6. Verified Browser Evidence Screenshots

Host-verified screenshots captured in this conversation's artifact folder:
- Desktop Home / Dashboard (`1440x900`): `browser_evidence/21b73a4f-99ba-4b4c-a7da-eba29f301d98/final_step_57.png`
- Desktop Exploration Graph (`Task: Code review`, 14 nodes / 13 edges): `browser_evidence/21b73a4f-99ba-4b4c-a7da-eba29f301d98/final_step_98.png`
- Desktop Red Team (`Beginner Mode active`): `browser_evidence/21b73a4f-99ba-4b4c-a7da-eba29f301d98/final_step_122.png`
- Mobile Home / Dashboard (`390x844`, pre-polish `"Sim"` label before `"Simple"` fix): `browser_evidence/21b73a4f-99ba-4b4c-a7da-eba29f301d98/final_step_153.png`
- Desktop Skills (`1440x900`, final polished build showing all **15** local skill guides): `browser_evidence/21b73a4f-99ba-4b4c-a7da-eba29f301d98/final_step_171.png`
