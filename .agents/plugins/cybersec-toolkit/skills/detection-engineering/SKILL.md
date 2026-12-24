---
name: detection-engineering
description: Use when adding logging, alerts or detection rules for an application or its infrastructure.
---
# Detection engineering
1. List the attacker behaviors that matter from THREAT_MODEL.md and map them to MITRE ATT&CK.
2. Check the needed events are logged (login, access denied, role change, admin action) with time, user, source IP and request ID.
3. Write detections as Sigma rules in detections/.
4. Test each with synthetic log lines, both malicious-looking and normal.
5. Record false-positive causes and the response step for each alert.
