"""Count known fields in exported records without forwarding raw records."""
import json
from collections import Counter

STATUSES = {
    "alerts": {"new", "acknowledged", "investigating", "resolved", "closed"},
    "controls": {"planned", "in_progress", "implemented", "active", "tested", "disabled"},
    "requirements": {"not_assessed", "in_progress", "compliant", "partial",
                     "non_compliant", "not_applicable", "passed", "failed"},
}
LEVELS = {"critical", "high", "medium", "low", "info", "informational"}
MAX_BYTES = 5 * 1024 * 1024
SOURCES = ("ares", "defender", "sentinel", "entra", "jira", "suricata")


def counts(rows, key, allowed):
    totals = Counter()
    for row in rows:
        value = row.get(key)
        label = value.strip().lower() if isinstance(value, str) else ""
        totals[label if label in allowed else "other_or_missing"] += 1
    return dict(sorted(totals.items()))


def summarize(data):
    if not isinstance(data, dict) or len(data.keys() & STATUSES.keys()) != 1:
        raise ValueError("Expected a single ARES alerts, controls or requirements list")
    kind = next(iter(data.keys() & STATUSES.keys()))
    rows = objects(data[kind])
    result = {"source": kind, "rows": len(rows), "status": counts(rows, "status", STATUSES[kind])}
    if kind == "controls":
        coverage = [row.get("coverage") for row in rows]
        valid = [v for v in coverage if type(v) is int and 0 <= v <= 100]
        result["coverage_missing_or_invalid"] = len(rows) - len(valid)
        result["coverage_below_100_percent"] = sum(v < 100 for v in valid)
    else:
        key = "severity" if kind == "alerts" else "risk"
        result[key] = counts(rows, key, LEVELS)
        result["without_evidence_reference"] = sum(
            not isinstance(row.get("evidence_ids"), list)
            or not any(isinstance(v, str) and v.strip() for v in row["evidence_ids"])
            for row in rows
        )
    return result


def objects(rows):
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise ValueError("Expected a list of record objects")
    return rows


def nested(rows, *fields):
    for field in fields:
        rows = [v if isinstance(v, dict) else {} for v in (row.get(field) for row in rows)]
    return rows


def vendor_counts(source, data):
    if source not in SOURCES[1:] or not isinstance(data, dict):
        raise ValueError("Expected a supported export object")
    key = {"jira": "issues", "suricata": "events"}.get(source, "value")
    rows = objects(data.get(key))
    result = {"source": source, "rows": len(rows)}
    if source == "suricata":
        alerts = nested([row for row in rows if row.get("event_type") == "alert"], "alert")
        result["alerts"] = len(alerts)
        result["alert_action"] = counts(alerts, "action", {"allowed", "blocked"})
    elif source == "entra":
        result["enabled"] = sum(row.get("accountEnabled") is True for row in rows)
        result["disabled"] = sum(row.get("accountEnabled") is False for row in rows)
        result["missing_account_state"] = len(rows) - result["enabled"] - result["disabled"]
    elif source == "jira":
        categories = nested(rows, "fields", "status", "statusCategory")
        result["status_category"] = counts(categories, "key", {"new", "indeterminate", "in-flight", "done"})
    else:
        if source == "sentinel":
            rows = nested(rows, "properties")
            statuses = {"new", "active", "closed"}
        else:
            statuses = {"unknown", "new", "inprogress", "resolved"}
        result["status"] = counts(rows, "status", statuses)
        result["severity"] = counts(rows, "severity", LEVELS)
    if data.get("@odata.nextLink") or data.get("nextLink") or data.get("nextPageToken"):
        result["more_pages_indicated"] = True
    return result


def read_export(path, source="ares"):
    if not path.is_file():
        raise ValueError("Provide a regular JSON export file")
    with path.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("The export exceeds 5 MiB")
    if source == "suricata":
        events = [json.loads(line) for line in raw.splitlines() if line.strip()]
        return vendor_counts(source, {"events": events})
    data = json.loads(raw)
    return summarize(data) if source == "ares" else vendor_counts(source, data)
