#!/usr/bin/env python3
"""Run only separately approved, tuple-limited packet captures."""

import base64
import json
import os
import re
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

API_URL = os.environ.get("ARES_CAPTURE_API_URL", "").rstrip("/")
AGENT_KEY = os.environ.get("ARES_CAPTURE_AGENT_KEY", "")
ENCRYPTION_KEY = base64.b64decode(
    os.environ.get("ARES_CAPTURE_ENCRYPTION_KEY", ""), validate=True
)
INTERFACE = os.environ.get("ARES_SENSOR_INTERFACE", "")
HEADERS = {"Authorization": f"Bearer {AGENT_KEY}"}

if not API_URL.startswith("https://") or not AGENT_KEY or len(ENCRYPTION_KEY) != 32:
    raise SystemExit(
        "Bounded capture requires an HTTPS ARES URL and configured agent/encryption keys"
    )
if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", INTERFACE):
    raise SystemExit("A valid authorized sensor interface is required")


def api_request(
    path: str, data: bytes | None = None, headers: dict[str, str] | None = None
):
    request_headers = dict(HEADERS)
    if headers:
        request_headers.update(headers)
    request = urllib.request.Request(API_URL + path, data=data, headers=request_headers)
    return urllib.request.urlopen(request, timeout=20)


def report_failure(capture_id: str) -> None:
    try:
        with api_request(f"/api/v1/captures/agent/{capture_id}/failure", data=b""):
            pass
    except Exception:
        pass


def capture_one(task: dict[str, object]) -> None:
    capture_id = str(task.get("id", ""))
    duration = max(1, min(60, int(task.get("duration_seconds", 1))))
    byte_limit = max(4096, min(10_485_760, int(task.get("byte_limit", 4096))))
    filter_text = str(task.get("bpf_filter", ""))
    if not re.fullmatch(r"[A-Za-z0-9_.: ()]+", filter_text) or not re.fullmatch(
        r"[0-9a-f-]{36}", capture_id
    ):
        raise ValueError("Capture request did not pass local bounds checks")
    with tempfile.TemporaryDirectory(prefix="ares-capture-") as directory:
        pcap_path = os.path.join(directory, "capture.pcapng")
        max_kilobytes = max(1, (byte_limit - 2048) // 1000)
        command = [
            "dumpcap",
            "-i",
            INTERFACE,
            "-f",
            filter_text,
            "-a",
            f"duration:{duration}",
            "-a",
            f"filesize:{max_kilobytes}",
            "-s",
            "1024",
            "-q",
            "-w",
            pcap_path,
        ]
        result = subprocess.run(
            command, check=False, timeout=duration + 15, capture_output=True
        )
        if result.returncode != 0:
            raise RuntimeError("Packet capture utility exited with an error")
        with open(pcap_path, "rb") as capture_file:
            plaintext = capture_file.read(byte_limit + 1)
        if (
            not plaintext
            or len(plaintext) > byte_limit
            or not plaintext.startswith(b"\x0a\x0d\x0d\x0a")
        ):
            raise ValueError("Capture output was empty, oversized, or not PCAPNG")
        nonce = os.urandom(12)
        ciphertext = AESGCM(ENCRYPTION_KEY).encrypt(
            nonce, plaintext, capture_id.encode("ascii")
        )
        with api_request(
            f"/api/v1/captures/agent/{capture_id}/artifact",
            data=ciphertext,
            headers={
                "Content-Type": "application/octet-stream",
                "X-Capture-Nonce": base64.b64encode(nonce).decode("ascii"),
            },
        ):
            pass


while True:
    try:
        with api_request("/api/v1/captures/agent/next") as response:
            task = json.loads(response.read()) if response.status == 200 else None
        if task:
            capture_id = str(task.get("id", ""))
            try:
                capture_one(task)
            except Exception:
                report_failure(capture_id)
    except urllib.error.HTTPError as error:
        if error.code != 204:
            time.sleep(10)
    except Exception:
        time.sleep(10)
    time.sleep(5)
