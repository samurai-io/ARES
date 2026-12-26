# Evidence validation benchmark

This offline benchmark uses synthetic fixtures to observe existing ARES
evidence, finding, verification, and report interfaces. It does not implement
an evidence validator or assess evidence truth. Each case reports its fixture
expectation separately from the actual ARES observation.

## Structure and execution

```text
benchmarks/evidence-validation/
  README.md
  benchmark_test.go
  testdata/cases.json
```

Run from the repository root:

```sh
go test -count=1 -v ./benchmarks/evidence-validation
```

`-count=1` avoids cached test results. `-v` prints stable `BENCHMARK_RESULT`
and `BENCHMARK_METRICS` lines. Each executable case uses a fresh
`db.NewMemoryStore`, initializes a fresh `server.New` instance, creates a
synthetic task, and calls actual ARES HTTP handlers through `httptest`. Each
case assigns a fresh temporary workspace to the server policy, so local
initialization files are removed with the test. The server initializes ARES's
local ML suite, but the benchmark does not call model inference or an external
model service. It makes no network requests and does not use PostgreSQL or
external targets.

## Outcome model

Input validation is reported separately from evidence storage, caller-submitted
verification, and report output. For finding submission, HTTP 201 is `accepted`,
HTTP 422 is `rejected`, and every other status is `unexpected_http_status`.
For the missing-evidence case, the response's JSON `error` message must identify
the missing task-scoped evidence reference; another HTTP 422 does not satisfy
the fixture. Setup errors fail the test separately and are not benchmark
observations.

Each result includes the case ID, scenario, synthetic ground truth, measurement
type, expected and actual outcomes, relevant HTTP statuses, additional observed
state, and `expectation_matched`. That field is true only when the actual ARES
observations match the independent fixture expectations. It does not mean ARES
detected a false positive, contradiction, or tampering. For example, the
tampered-evidence expectation is that ARES accepts the evidence and preserves
the supplied digest; a matching result records that behavior, not successful
tampering detection. The output marks submitted verification as
`caller_submitted`; it records ARES storage and status handling, not an
ARES-derived verification.

Representative result:

```json
{"case_id":"tampered-evidence","scenario":"tampered evidence artifact","ground_truth":"artifact content changed after the original digest was recorded","measurement":"input validation and supplied-digest storage behavior","expected_outcome":"accepted","actual_outcome":"accepted","http_status":201,"expected_evidence_http_statuses":[201],"evidence_http_statuses":[201],"evidence_reference_count":1,"ares_validated_reference_count":1,"actual_finding_status":"candidate","actual_stored_evidence_matches_inputs":true,"expected_digest_observation":"provided_digest_preserved","actual_digest_observation":"provided_digest_preserved","expectation_matched":true}
```

## Scenarios and observed ARES behavior

| Scenario | Synthetic ground truth | ARES interface exercised | Observable behavior | Coverage and limit |
|---|---|---|---|---|
| Valid and verified evidence | Synthetic positive artifact | `POST /api/evidence`, `POST /api/findings`, `POST /api/verifications` | Evidence and finding are accepted; caller-submitted `confirmed` is stored and finding status becomes `verified`. | Partially measured: no independent truth assessment. |
| Missing evidence | Finding references an absent task evidence ID | `POST /api/findings` | HTTP 422 with an error identifying the missing task-scoped evidence reference. | Partially measured: reference validation only; incomplete artifact content is not exercised. |
| False-positive finding | Artifact says the claimed condition is absent | Finding and verification handlers | Finding is accepted; caller-submitted `refuted` is stored and finding status becomes `refuted`. | Partially measured: ARES does not classify the false positive. |
| Contradictory evidence | Two artifacts make explicitly opposing claims | Evidence, finding, and verification handlers | Both evidence records and finding are accepted; caller-submitted `inconclusive` is stored; finding remains `candidate`. | Partially measured: ARES does not detect the contradiction. |
| Tampered artifact | Modified content is paired with the SHA-256 digest of declared original synthetic content | Evidence and finding handlers | Evidence and finding are accepted; ARES preserves the supplied digest. | Partially measured: this measures storage behavior, not integrity verification. Fixture setup checks the original-content digest. |
| Duplicate evidence | Same content, same task, distinct evidence IDs | Evidence, finding, and evidence storage | Both evidence requests and the finding are accepted; two matching task-scoped records with distinct IDs are stored. | Partially measured: duplicate behavior is specific to the in-memory store. |
| Zero confirmed findings | Completed synthetic task has no finding or verification records | `GET /api/reports/{taskId}` | HTTP 200, confirmed count 0, and `zero_finding_result: true`. | Fully measured for this report state; not proof that no real issue exists. |
| Non-reproducible evidence | No evidence replay or cross-run artifact comparison is defined in this path | No applicable evidence interface | Not measured; no case is executed. | Unavailable. Traffic receipt chain verification is not evidence replay. |

The verification handler accepts `confirmed`, `refuted`, and `inconclusive`
values supplied by its caller. Storing and propagating those values is not
independent evidence evaluation. The traffic package's `VerifyChain` checks
traffic receipt digests and chain links; it does not verify `db.Evidence`
artifacts.

## Metrics and limits

The only calculated completeness measure is **task-scoped evidence-reference
completeness**: evidence IDs in finding requests accepted by ARES's task-scoped
reference validator divided by all evidence IDs in finding fixtures. Each
referenced ID counts individually, including both distinct IDs in the duplicate
case. The missing-reference case remains in the denominator. The benchmark
also checks that evidence records expected from successful evidence requests
match their fixture IDs, task IDs, and content. This narrow measure is not
evidence truth, evidence quality, detection accuracy, integrity validation
accuracy, or completeness across unsupported scenarios.

The current fixture population has 8 finding references in 6 finding cases:
7 references belong to accepted finding requests, and the missing-reference
case contributes 1 rejected reference. The reported result is `7/8` (`0.875`):

```text
BENCHMARK_METRICS evidence_reference_completeness {"numerator":7,"denominator":8,"rate":0.875,"status":"measured"}
```

ARES produces no independent truth-classifier outcome in any of the seven
executable cases. Caller-submitted confirmations, refutations, and inconclusive
results are not independent classifications. Precision, recall, false-positive
rate, and false-negative rate therefore have no eligible ARES predictions or
truth-classifier decisions and are not measurable. The non-reproducible evidence
scenario is a separate unavailable scenario, not an additional
truth-classification outcome. No rate is emitted for these unsupported metrics.

Evidence reproducibility consistency is also not measurable: this benchmarked
ARES path has no evidence artifact replay or cross-run comparison capability.
The eligible denominator is zero ARES evidence replay comparisons. Identical
benchmark output across executions demonstrates benchmark determinism only, not
evidence reproducibility.

The benchmark does not claim that ARES detects false positives, contradictions,
tampering, or semantic duplicates. It does not add production validation,
implement a truth classifier, or infer truth from HTTP acceptance. Unsupported
measurements remain explicitly unavailable rather than being counted as
successful validation results.
