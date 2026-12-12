#!/usr/bin/env python3
"""Decode a bounded approved capture in an unprivileged, internal-only container."""

import base64
import csv
import hashlib
import io
import json
import os
import re
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

API_URL = os.environ.get("ARES_CAPTURE_ANALYZER_URL", "http://api:8000").rstrip("/")
ANALYZER_KEY = os.environ.get("ARES_CAPTURE_ANALYZER_KEY", "")
ENCRYPTION_KEY = base64.b64decode(
    os.environ.get("ARES_CAPTURE_ENCRYPTION_KEY", ""), validate=True
)
HEADERS = {"Authorization": f"Bearer {ANALYZER_KEY}"}
MAX_CAPTURE_BYTES = 10_485_760

if API_URL != "http://api:8000" or not ANALYZER_KEY or len(ENCRYPTION_KEY) != 32:
    raise SystemExit(
        "Capture analysis requires the internal ARES API and configured keys"
    )


def api_request(
    path: str, body: bytes | None = None, headers: dict[str, str] | None = None
):
    request_headers = dict(HEADERS)
    if headers:
        request_headers.update(headers)
    request = urllib.request.Request(API_URL + path, data=body, headers=request_headers)
    return urllib.request.urlopen(request, timeout=20)


def report_failure(capture_id: str) -> None:
    if not re.fullmatch(r"[0-9a-f-]{36}", capture_id):
        return
    try:
        with api_request(f"/api/v1/captures/analyzer/{capture_id}/failure", body=b""):
            pass
    except Exception:
        pass


def analyze(
    ciphertext: bytes, capture_id: str, nonce_text: str, expected_hash: str
) -> dict[str, object]:
    nonce = base64.b64decode(nonce_text, validate=True)
    if len(nonce) != 12 or len(ciphertext) > MAX_CAPTURE_BYTES + 16:
        raise ValueError("Capture artifact exceeded analysis bounds")
    plaintext = AESGCM(ENCRYPTION_KEY).decrypt(
        nonce, ciphertext, capture_id.encode("ascii")
    )
    if (
        not plaintext
        or len(plaintext) > MAX_CAPTURE_BYTES
        or not plaintext.startswith(b"\x0a\x0d\x0d\x0a")
        or hashlib.sha256(plaintext).hexdigest() != expected_hash
    ):
        raise ValueError("Capture integrity validation failed")

    with tempfile.TemporaryDirectory(prefix="ares-packet-analysis-") as directory:
        path = os.path.join(directory, "approved-capture.pcapng")
        with open(path, "xb") as output:
            output.write(plaintext)
        os.chmod(path, 0o600)
        command = [
            "tshark",
            "-n",
            "-r",
            path,
            "-c",
            "100",
            "-T",
            "fields",
            "-E",
            "separator=|",
            "-E",
            "quote=d",
            "-E",
            "occurrence=f",
            "-e",
            "frame.number",
            "-e",
            "_ws.col.Protocol",
            "-e",
            "ip.src",
            "-e",
            "ipv6.src",
            "-e",
            "tcp.srcport",
            "-e",
            "udp.srcport",
            "-e",
            "ip.dst",
            "-e",
            "ipv6.dst",
            "-e",
            "tcp.dstport",
            "-e",
            "udp.dstport",
            "-e",
            "_ws.col.Info",
        ]
        result = subprocess.run(command, check=False, timeout=45, capture_output=True)
        if result.returncode != 0:
            raise RuntimeError(
                "The isolated packet decoder could not read this capture"
            )
        lines = result.stdout.decode("utf-8", errors="replace")
        rows = list(csv.reader(io.StringIO(lines), delimiter="|", quotechar='"'))[:100]
        protocol_names: set[str] = set()
        output_lines = []
        for row in rows:
            values = (row + [""] * 11)[:11]
            (
                frame,
                protocol,
                src_ip,
                src_ip6,
                src_tcp,
                src_udp,
                dst_ip,
                dst_ip6,
                dst_tcp,
                dst_udp,
                info,
            ) = values
            protocol = " ".join(
                "".join(char for char in protocol if char.isprintable()).split()
            )[:64]
            if protocol:
                protocol_names.add(protocol)
            source = src_ip or src_ip6 or "?"
            source_port = src_tcp or src_udp
            destination = dst_ip or dst_ip6 or "?"
            destination_port = dst_tcp or dst_udp
            source_endpoint = f"{source}:{source_port}" if source_port else source
            destination_endpoint = (
                f"{destination}:{destination_port}" if destination_port else destination
            )
            safe_info = " ".join(
                "".join(char for char in info if char.isprintable()).split()
            )[:300]
            output_lines.append(
                f"{frame or '?'} · {protocol or 'Unknown'} · {source_endpoint} → "
                f"{destination_endpoint} · {safe_info}"
            )
        summary = "\n".join(output_lines)[:20_000]
        if len(rows) == 100:
            summary += "\nSample capped at the first 100 packets."
        return {
            "packet_count": len(rows),
            "protocols": sorted(protocol_names)[:32],
            "summary": summary or "No decodable packets were present in this capture.",
        }


while True:
    try:
        with api_request("/api/v1/captures/analyzer/next") as response:
            if response.status == 204:
                task = None
            else:
                task = {
                    "id": response.headers.get("X-Capture-Id", ""),
                    "nonce": response.headers.get("X-Capture-Nonce", ""),
                    "hash": response.headers.get("X-Capture-Hash", ""),
                    "data": response.read(MAX_CAPTURE_BYTES + 17),
                }
        if task:
            capture_id = task["id"]
            try:
                payload = analyze(task["data"], capture_id, task["nonce"], task["hash"])
                body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
                with api_request(
                    f"/api/v1/captures/analyzer/{capture_id}/result",
                    body=body,
                    headers={"Content-Type": "application/json"},
                ):
                    pass
            except Exception:
                report_failure(capture_id)
    except urllib.error.HTTPError as error:
        if error.code != 204:
            time.sleep(10)
    except Exception:
        time.sleep(10)
    time.sleep(5)
