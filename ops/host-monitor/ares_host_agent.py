#!/usr/bin/env python3
"""Send bounded OS health metrics to ARES; does not inspect processes or execute commands."""
import json
import os
import platform
import shutil
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

URL = os.environ["ARES_HOST_HEALTH_URL"].rstrip("/")
TOKEN = os.environ["ARES_HOST_HEALTH_TOKEN"]
HOST = os.environ.get("ARES_HOST_NAME", platform.node())[:253]
INTERVAL = max(30, int(os.environ.get("ARES_HOST_HEALTH_INTERVAL", "60")))
VERSION = "1.0"


def cpu_percent():
    def read():
        fields = [int(v) for v in Path("/proc/stat").read_text().splitlines()[0].split()[1:]]
        return sum(fields), fields[3] + (fields[4] if len(fields) > 4 else 0)
    first = read(); time.sleep(0.2); second = read()
    total, idle = second[0] - first[0], second[1] - first[1]
    return round(100 * (total - idle) / total, 1) if total else 0.0


def send():
    memory = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        key, value = line.split(":", 1); memory[key] = int(value.strip().split()[0])
    memory_pct = 100 * (1 - memory["MemAvailable"] / memory["MemTotal"])
    disk = shutil.disk_usage("/")
    payload = {"host_name": HOST, "platform": f"{platform.system()} {platform.release()}"[:80], "agent_version": VERSION,
               "cpu_percent": cpu_percent(), "memory_percent": round(memory_pct, 1),
               "disk_percent": round(100 * disk.used / disk.total, 1), "heartbeat_at": datetime.now(timezone.utc).isoformat()}
    request = urllib.request.Request(URL, data=json.dumps(payload).encode(), headers={"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(request, timeout=10) as response:
        if response.status != 202: raise RuntimeError(f"Unexpected ARES response: {response.status}")

while True:
    try: send()
    except Exception as exc: print(f"host health send failed: {type(exc).__name__}: {exc}", flush=True)
    time.sleep(INTERVAL)
