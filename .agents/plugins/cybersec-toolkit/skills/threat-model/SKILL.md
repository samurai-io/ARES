---
name: threat-model
description: Use when designing or reviewing architecture, a new feature or a data flow, to list threats and mitigations.
---
# Threat model
1. Read the code, configs and docs. List assets, entry points, roles and trust boundaries.
2. Draw the data flow as a Mermaid diagram.
3. Apply STRIDE (spoofing, tampering, repudiation, information disclosure, denial of service, elevation of privilege) at each boundary.
4. Rate each threat: likelihood and impact (low, medium, high).
5. Write THREAT_MODEL.md: threat, location, rating, mitigation, status.
Mark assumptions clearly.
