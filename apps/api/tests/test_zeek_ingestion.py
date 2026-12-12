import json
from datetime import UTC, datetime
from pathlib import Path

from ares_api.zeek_ingestion import MAX_LINE_BYTES, parse_zeek_event


def test_parse_zeek_connection_keeps_bounded_metadata() -> None:
    event = parse_zeek_event(
        Path("conn.log"),
        json.dumps(
            {
                "ts": 1_798_000_000.5,
                "uid": "C0ffee123456789",
                "id.orig_h": "192.0.2.10",
                "id.orig_p": 51515,
                "id.resp_h": "198.51.100.20",
                "id.resp_p": 443,
                "proto": "tcp",
                "service": "ssl",
                "duration": "3.5",
                "orig_bytes": "1024",
                "resp_bytes": "2048",
                "missed_bytes": 999,
            }
        ).encode(),
    )

    assert event is not None
    assert event["event_type"] == "conn"
    assert event["source_ip"] == "192.0.2.10"
    assert event["destination_ip"] == "198.51.100.20"
    assert event["captured_at"] == datetime.fromtimestamp(1_798_000_000.5, tz=UTC)
    assert event["details"] == {
        "duration_seconds": 3.5,
        "originator_bytes": 1024,
        "responder_bytes": 2048,
    }
    assert len(event["event_hash"]) == 64


def test_parse_zeek_dns_and_sanitizes_control_characters() -> None:
    event = parse_zeek_event(
        Path("dns.log"),
        b'{"ts":"2026-11-09T12:00:00Z","id.orig_h":"192.0.2.1",'
        b'"id.resp_h":"192.0.2.53","query":"bad\\n.example","qtype_name":"A"}',
    )

    assert event is not None
    assert event["event_type"] == "dns"
    assert event["details"]["dns_query"] == "bad .example"
    assert event["details"]["dns_type"] == "A"
    assert "\\n" not in event["summary"]


def test_parse_zeek_rejects_unknown_logs_malformed_and_oversized_lines() -> None:
    assert parse_zeek_event(Path("weird.log"), b'{"ts":1}') is None
    assert parse_zeek_event(Path("conn.log"), b"{bad json}") is None
    assert parse_zeek_event(Path("conn.log"), b"{" + b" " * MAX_LINE_BYTES) is None
