#!/usr/bin/env python3
"""Send a staging-only test alert and confirm Alertmanager's webhook got a 2xx response."""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request
import uuid
from datetime import UTC, datetime, timedelta

ALERTMANAGER = "http://127.0.0.1:9093"
DELIVERY_TIMEOUT_SECONDS = 120


def _counter(name: str) -> float:
    with urllib.request.urlopen(f"{ALERTMANAGER}/metrics", timeout=5) as response:
        metrics = response.read().decode("utf-8")
    total = 0.0
    for line in metrics.splitlines():
        if not line.startswith(f"{name}{{"):
            continue
        labels = line.split("{", 1)[1].split("}", 1)[0]
        if not re.search(r'(?:^|,)integration="webhook"(?:,|$)', labels):
            continue
        try:
            total += float(line.rsplit(" ", 1)[1])
        except (IndexError, ValueError) as exc:
            raise RuntimeError(f"Could not parse Alertmanager metric {name}") from exc
    return total


def _post_alert(alert: dict[str, object]) -> None:
    body = json.dumps([alert]).encode("utf-8")
    request = urllib.request.Request(
        f"{ALERTMANAGER}/api/v2/alerts",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            if response.status not in (200, 202):
                raise RuntimeError(
                    f"Alertmanager rejected the staging test alert: {response.status}"
                )
    except urllib.error.HTTPError as exc:
        raise RuntimeError(
            f"Alertmanager rejected the staging test alert: HTTP {exc.code}"
        ) from exc


def main() -> None:
    before_total = _counter("alertmanager_notifications_total")
    before_failed = _counter("alertmanager_notifications_failed_total")
    before_successful = before_total - before_failed
    now = datetime.now(UTC)
    labels = {
        "alertname": f"ARESStagingWebhookTest_{uuid.uuid4().hex[:12]}",
        "service": "staging-acceptance",
        "severity": "warning",
    }
    alert: dict[str, object] = {
        "labels": labels,
        "annotations": {
            "summary": "TEST: ARES staging notification delivery check",
            "description": "Safe staging test. No incident or production action is required.",
        },
        "startsAt": now.isoformat(),
        "endsAt": (now + timedelta(minutes=2)).isoformat(),
        "generatorURL": "https://ares-staging.invalid/acceptance/alertmanager",
    }
    _post_alert(alert)

    deadline = time.monotonic() + DELIVERY_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        successful = _counter("alertmanager_notifications_total") - _counter(
            "alertmanager_notifications_failed_total"
        )
        if successful > before_successful:
            resolved = dict(alert)
            resolved["endsAt"] = datetime.now(UTC).isoformat()
            _post_alert(resolved)
            print(
                "PASS: the staging test notification received a successful webhook response."
            )
            return
        time.sleep(2)

    raise RuntimeError(
        "Alertmanager did not record a successful webhook notification within "
        f"{DELIVERY_TIMEOUT_SECONDS} seconds. Check the staging receiver and delivery logs."
    )


if __name__ == "__main__":
    main()
