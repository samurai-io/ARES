---
name: code-review
description: "Perform defensive source-code review focusing on correctness, input validation, concurrency, and minimal remediations."
---

# Defensive code review guide

1. Trace untrusted input from entrypoints to storage, HTTP clients, and rendering layers.
2. Flag concrete defects with preconditions, impact, counterevidence checks, and minimal defensive fixes.
3. Do not write exploit payloads; recommend regression tests confirming the fix holds.
