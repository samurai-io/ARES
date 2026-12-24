---
name: secure-code-review
description: Use when asked to audit code for vulnerabilities, or before merging changes that touch auth, input handling, files, queries or secrets.
---
# Secure code review
Check, in order:
1. Access control: every route checks identity AND object ownership.
2. Injection: SQL, command, template, path traversal, SSRF, XSS.
3. Authentication and sessions: password hashing, token expiry, cookie flags, rate limits.
4. Secrets and cryptography: hardcoded keys, weak algorithms, disabled TLS checks.
5. Uploads and deserialization.
6. Error handling and logging: no sensitive data leaked.
7. LLM features: prompt injection, over-privileged tools, unchecked model output.
Run scanners if installed (semgrep, gitleaks, trivy, npm audit, pip-audit). Ask before installing.
Report each finding: severity, file:line, why it is reachable, fix, regression test.
Separate confirmed findings from suspected ones. Do not report a scanner hit without reading the code.
