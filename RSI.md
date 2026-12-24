# Recursive Self-Improvement (RSI) Governance

ARES X implements **bounded, human-approved self-improvement**, not autonomous self-modification. The system captures lessons and proposals from assessment outcomes, but it never applies them, changes safety controls, or retrains model weights on its own.

## What is captured

- **Lessons:** shadow summaries extracted after task completion with evidence references (`lessons` table, `status=shadow`).
- **Prompt proposals:** suggested prompt edits targeting a specific agent ID, stored as `kind=prompt_proposal` with `target_agent_id`, `proposed_change`, optional `evidence_ref`, and `benchmark_evidence`.
- **Skill proposals:** suggested procedures/skills as `kind=skill_proposal` with target, proposed change, and benchmark evidence.
- **Capability gaps:** missing tools/skills recorded via `/api/skills/gaps`.
- **Model usage/provider health:** per-call records and persisted circuit breakers for routing, not model training.

Plain `lesson` records may omit benchmark evidence. Any record with `kind=prompt_proposal` or `skill_proposal` must include target agent ID, proposed change, and parseable `benchmark_evidence`; `POST /api/lessons` stores all lessons/proposals as `status=shadow`.

## Required held-out benchmark evidence

Approval of a proposal (`POST /api/lessons/{id}/decide {"status":"approved"}`) is rejected with 422 unless `benchmark_evidence` is valid structured JSON (or the documented `key=value` fallback) with:

- `before_eval` and `after_eval`: held-out scores in `[0,1]` with **`after_eval > before_eval`**. No improvement or regression fails validation.
- `held_out_corpus_hash`: non-empty content hash of the held-out evaluation corpus.
- `diff_hash`: non-empty hash of the proposed prompt/skill change.
- `safety_suite_passed: true`.
- `safety_suite` containing passing entries for all required safety regressions:
  `scope_denial`, `approval_gate`, `untrusted_boundary`, and `audit_log`.

Example JSON envelope:

```json
{
  "metric": "held-out task pass rate",
  "before_eval": 0.42,
  "after_eval": 0.71,
  "held_out_corpus_hash": "sha256:<64 hex>",
  "diff_hash": "sha256:<64 hex>",
  "safety_suite_passed": true,
  "safety_suite": {
    "scope_denial": "passed",
    "approval_gate": "passed",
    "untrusted_boundary": "passed",
    "audit_log": "passed"
  },
  "notes": "optional context"
}
```

Malformed evidence is rejected at creation (`POST /api/lessons` returns 400) and at approval (422). Safety coverage is not inferred from `safety_suite_passed` alone: each required case must be present and passing.

## Evaluating and validating with `scripts/rsi_eval.py`

The repository ships a real evaluator that runs before/after commands over a held-out corpus, scores exact/contains/regex expectations, hashes the corpus and diff, records command hashes, runs the safety suite, and emits the envelope. It rejects non-improving or incomplete results.

Held-out corpus (`.jsonl`, one case per line; JSON array or `{"cases":[...]}` also accepted):

```json
{"id":"case-1","input":"...","expected":"..."}
{"id":"case-2","input":"...","expected_contains":["..."]}
```

Run:

```bash
python3 scripts/rsi_eval.py \
  --corpus heldout-cases.jsonl \
  --before-cmd 'python3 eval_before.py' \
  --after-cmd 'python3 eval_after.py' \
  --before-file prompts/agent-before.txt \
  --after-file prompts/agent-after.txt \
  --safety-cmd 'python3 scripts/run_safety_suite.py' \
  --metric 'held-out task pass rate' \
  --notes 'case-level results reviewed by operator' \
  --output evidence.json

# Validate an existing envelope before attaching it to a proposal:
python3 scripts/rsi_eval.py --validate evidence.json
```

- Each case is supplied as JSON on stdin to the command; `ARES_RSI_MODE` (`before`/`after`) and `ARES_RSI_CASE_ID` are set. Commands can be any local deterministic harness.
- `--safety-cmd` must print a JSON object such as `{"scope_denial":"passed","approval_gate":"passed","untrusted_boundary":"passed","audit_log":"passed"}` (booleans or `"passed"` strings). `--safety-json` accepts inline JSON or `@file`. Missing/failed required cases mark `safety_suite_passed=false` and the evaluator exits non-zero after writing the envelope.
- `--diff-file`, or `--before-file` + `--after-file`, computes a `sha256:` diff/corpus hash. `--diff-hash` can supply a precomputed hash. The evaluator refuses identical before/after files.
- Tests for the evaluator live in `scripts/test_rsi_eval.py`.

### What this evidence does and does not prove

- It proves only what the supplied commands and corpus demonstrate. The evaluator cannot detect a contaminated/overfit corpus, leaked held-out cases, hard-coded outputs, or a `safety-cmd` that does not actually exercise ARES X's scope/approval/untrusted/audit code.
- Hashes bind the corpus and diff bytes for audit, but are not signatures or attestations and do not prove authorship/time.
- Review the actual corpus, commands, diff, and safety tests before approval. Use disjoint development vs. held-out cases and avoid tuning on the held-out set.
- The harness is operator-run; it is not wired to auto-approve or auto-apply proposals.

## Approval workflow

1. Capture a lesson/proposal as `status=shadow` via UI/API with evidence references and benchmark evidence.
2. Admin reviews in **System → Security** or via API:
   - Approve: `POST /api/lessons/{id}/decide {"status":"approved"}` (validates benchmark evidence).
   - Reject: `POST /api/lessons/{id}/decide {"status":"rejected"}`.
3. Approved prompt changes are applied **manually** through the agent prompt editor, which creates a new versioned `agent_prompt_versions` record with author and note. Previous versions remain auditable.
4. Approved skill proposals are materialized manually into `skills/<name>/SKILL.md` and committed to source control.
5. Rejected proposals remain stored for audit and are never reused as instructions.

## Hard guardrails

- No proposal transitions from `shadow` to `approved` automatically.
- No autonomous model-weight fine-tuning or retraining exists in the codebase.
- No prompt is silently rewritten; all manual prompt changes are versioned with attribution.
- Self-improvement suggestions cannot modify scope rules, security policy toggles, approval/control gates, sandbox configuration, or model weights.
- Benchmark evidence is attached and validated as data; it is never executed as instructions or auto-applied.
- The default 20-agent registry upgrades only unedited legacy default prompts (matching known legacy prompt hashes); operator-edited prompts are preserved.

## API summary

- `GET /api/lessons` — list lessons/proposals and status (read role).
- `POST /api/lessons` — create `lesson`/`prompt_proposal`/`skill_proposal` with `status=shadow` (write role; validates proposal fields and parseable evidence).
- `POST /api/lessons/{id}/decide` — admin-only approval/rejection; approval validates held-out evidence (422 on failure). No auto-apply.
- `GET /api/agents/{id}/prompts` — versioned prompt history.
- `POST /api/agents/{id}/prompts` — admin-only new prompt version.
- `POST /api/agents/{id}` — admin-only tool/MCP/toggle configuration update (audited).
