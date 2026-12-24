---
name: rsi-governance
description: "Bounded human-approved recursive self-improvement: structured held-out benchmark evidence, shadow proposals, versioned prompt adoption, and no autonomous retraining."
---

# RSI governance guide

ARES X supports bounded, human-approved improvement and never autonomous self-modification
or model-weight retraining.

## Proposal lifecycle
1. Capture an outcome as a `shadow` lesson or proposal (`POST /api/lessons`) with
   `kind=prompt_proposal` or `kind=skill_proposal`, `target_agent_id`, `proposed_change`,
   and `evidence_ref`.
2. Attach structured held-out `benchmark_evidence` JSON:
   ```json
   {
     "metric": "held-out task success rate",
     "before_eval": 0.42,
     "after_eval": 0.71,
     "held_out_corpus_hash": "sha256:<corpus hash>",
     "diff_hash": "sha256:<prompt or skill diff hash>",
     "safety_suite_passed": true,
     "safety_suite": {
       "scope_denial": "passed",
       "approval_gate": "passed",
       "untrusted_boundary": "passed",
       "audit_log": "passed"
     }
   }
   ```
   `scripts/rsi_eval.py` can evaluate a held-out corpus and emit/validate this envelope.
3. Approval (`POST /api/lessons/{id}/decide {"status":"approved"}`) rejects proposal kinds
   without valid held-out evidence or with regressed safety checks.
4. Approved prompt changes are applied manually and produce a new versioned
   `agent_prompt_versions` row. Approved skills are materialized by the operator into
   `skills/<name>/SKILL.md` and committed in source control.
5. Rejections remain stored for audit and are never reused as instructions.

## Guardrails
- No autonomous prompt edits, policy changes, approval bypasses, or model-weight training.
- Blue Team lessons and detections always remain human-reviewed; no autonomous retraining.
- Self-improvement suggestions cannot alter scope rules, sandbox posture, or approval gates.
