import json
import os
from pathlib import Path

webhook_path = os.environ.get("ARES_ALERT_WEBHOOK_URL_FILE", "")
if webhook_path:
    try:
        url = Path(webhook_path).read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise SystemExit("The incident webhook secret file is missing or unreadable.") from exc
else:
    url = os.environ.get("ARES_ALERT_WEBHOOK_URL", "").strip()
if not url.startswith("https://"):
    raise SystemExit("The incident webhook must use HTTPS")
config = {
    "route": {
        "receiver": "ares-operations",
        "group_by": ["alertname", "service"],
        "group_wait": "30s",
        "group_interval": "5m",
        "repeat_interval": "4h",
    },
    "receivers": [
        {
            "name": "ares-operations",
            "webhook_configs": [{"url": url, "send_resolved": True}],
        }
    ],
}
Path("/out/alertmanager.yml").write_text(json.dumps(config), encoding="utf-8")
