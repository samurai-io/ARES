# Integration status

The production foundation includes optional passive telemetry and read-only integrations. Active scanning and response adapters are not implemented. A configured service is not evidence that it sees every network path or that a host is safe.

| Integration | Current status |
|---|---|
| Ollama / Qwen3 | Optional private Ollama container and settings exist; no ARES model gateway or confirmed model call |
| Nmap | Not implemented |
| Nuclei | Not implemented |
| OWASP ZAP | Not implemented |
| Semgrep | Not implemented |
| Trivy | Not implemented |
| Gitleaks | Not implemented |
| Suricata | Optional passive IDS container; disabled by default. Reads one explicitly configured Linux host interface and stores alert/anomaly metadata only. |
| Zeek | Optional passive connection/DNS/TLS/notice metadata ingestion; disabled by default. |
| Sigma / ATT&CK detection coverage | Versioned `status: test` starter rule, pinned CLI validation in CI, and tenant-scoped operator results tied to a rule commit/tag. ARES does not execute Atomic Red Team tests. |
| Microsoft Defender XDR | Optional, disabled-by-default, read-only Graph sync for one configured ARES workspace; Celery beat uses persisted update watermarks and overlapping deduplication, with stale/failure alerts. |
| Wazuh | Optional, read-only custom integration that imports selected manager alerts as deduplicated ARES cases; it does not send response commands. |
| OpenTelemetry / Prometheus / Grafana | Optional monitoring overlay with API/worker telemetry and persistent local Loki/Tempo volumes; disabled unless configured. |
| Restic off-host backups | Encrypted uploads use a separate append-only REST repository; trusted backup-host maintenance validates integrity and applies retention. Server and repository credentials must be configured separately. |
| Loki/Tempo object storage | Not configured; the current monitoring data volumes remain on the host. |

The current API accepts operator-entered assets and text evidence. It does not run offensive scanners, proxy requests, or active response. The Suricata sensor passively inspects traffic visible on its selected interface, emits EVE JSON alerts, and does not retain packet payloads. See [network monitoring](NETWORK_MONITORING.md) for its limits and server setup. Do not infer integration health from an executable being present. Future adapters must run in isolated containers with narrow inputs, timeouts, resource limits, cancellation, sanitized output, and an audit trail.

The Wazuh integration is a push-only custom integration. It forwards bounded alert metadata and omits `full_log`; each accepted alert becomes a case for analyst review. ARES maps Wazuh rule levels to case severity for triage only. A configured receiver is not proof that Wazuh is forwarding, and imported alerts are not independently validated. See [production operations](PRODUCTION_OPERATIONS.md#wazuh-linux-alerts) for setup.
