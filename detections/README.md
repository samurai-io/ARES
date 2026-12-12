# Detection engineering

Sigma rule sources in `detections/sigma/` are reviewed and versioned with application releases. Rules in `status: test` are examples and are not automatically active ARES detections. Rule tags use the Sigma `attack.*` namespace to map coverage to MITRE ATT&CK.

Pull requests and pushes to `main` run the pinned Sigma CLI validator and replay bounded synthetic positive, negative, and known-benign events from `.github/workflows/sigma-validation.yml`. The replay report includes the rule ID, Git revision, ATT&CK technique IDs, detection counts, and known false-positive count. Each ARES detection test record also includes the operator-reported Git commit or release tag for the rule so later rule changes do not silently rewrite test history.

## Safe validation workflow

1. Convert and validate rules with the official Sigma CLI and the backend/pipeline used by your log platform. For example, install `sigma-cli`, install the selected backend plugin, and use its Sysmon pipeline when converting Windows process-creation rules. Review the generated query before deploying it.
2. The CI replay uses synthetic JSON and never executes commands. For endpoint behavior, exercise a rule only on a disposable, isolated lab endpoint with Sysmon configured to capture the rule's required fields. Review the exact Atomic Red Team test and its effects before running it. Do not run tests on production endpoints.
3. Replay both a known positive event and a representative benign dataset against the deployed detection. Record events evaluated, detections generated, false positives, test source, rule ID, ATT&CK technique IDs, and a protected evidence reference in ARES under **Detection coverage**.
4. Keep the rule in `test` until a reviewer has examined results. The repository replay supports a deliberately small Sigma selection subset (`contains`, `endswith`, exact field values, and named selections joined with `and`/`or`/`not`); CI fails closed for other constructs. It is a fixture regression check, not a substitute for replaying against the actual log backend. ARES stores operator-reported results and does not execute Atomic tests or independently certify detections.

The current starter rule `proc_creation_win_powershell_encoded_command.yml` is intentionally marked `test`; it may alert on legitimate management tooling and needs environment-specific tuning. ARES coverage records are tenant isolated and audit logged.
