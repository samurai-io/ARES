#!/usr/bin/env python3
"""Create or verify a nonsecret challenge for the packet-capture encryption key."""

import argparse
import base64
import hashlib
import hmac
import json
from pathlib import Path

MESSAGE = b"ARES-X packet-capture encryption key recovery check v1"


def load_key(path: Path) -> bytes:
    key = base64.b64decode(path.read_text(encoding="utf-8").strip(), validate=True)
    if len(key) != 32:
        raise SystemExit("Packet-capture encryption key must decode to 32 bytes.")
    return key


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("create", "verify"))
    parser.add_argument("key_file", type=Path)
    parser.add_argument("challenge_file", type=Path)
    args = parser.parse_args()
    key = load_key(args.key_file)
    signature = hmac.new(key, MESSAGE, hashlib.sha256).hexdigest()

    if args.mode == "create":
        payload = {
            "version": 1,
            "purpose": "ARES packet-capture encryption key recovery check",
            "mac_sha256": signature,
        }
        args.challenge_file.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        args.challenge_file.chmod(0o440)
        print("Created the packet-capture key recovery challenge.")
        return 0

    try:
        payload = json.loads(args.challenge_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SystemExit("The packet-capture key recovery challenge is missing or invalid.") from exc
    if (
        payload.get("version") != 1
        or payload.get("purpose") != "ARES packet-capture encryption key recovery check"
        or not hmac.compare_digest(str(payload.get("mac_sha256", "")), signature)
    ):
        raise SystemExit("The recovered packet-capture encryption key does not match the backup challenge.")
    print("PASS: the recovered packet-capture encryption key matches the off-host recovery challenge.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
