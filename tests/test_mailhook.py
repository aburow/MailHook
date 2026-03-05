# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Anthony Burow <https://github.com/aburow>

import email
import email.policy
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import mailhook
from mailhook import FilterConfig, fetch_event, fetch_recent_events, init_db, log_webhook_attempt, parse_phpipam_event


def build_config() -> FilterConfig:
    return FilterConfig(
        relay_host="smtp.example.net",
        relay_port=587,
        relay_tls_mode="starttls",
        relay_username=None,
        relay_password=None,
        relay_allow_invalid_cert=False,
        webhook_url="https://example.net/hook",
        webhook_timeout=5.0,
        webhook_secret=None,
        webhook_token=None,
        webhook_verify_tls=True,
        phpipam_sender_pattern=r"ipam@example\.net$",
        phpipam_header_name=None,
        phpipam_header_pattern=None,
        listen_all_mail=False,
        relay_original_phpipam_mail=True,
        hostname="test-host",
        capture_dir=None,
    )


def test_parse_real_phpipam_address_change_event():
    raw = b"""From: Ferny Hills IPAM <ipam@example.net>\nTo: admin@example.net\nSubject: Address change notification\nDate: Tue, 03 Mar 2026 15:15:32 +0000\nMessage-ID: <msg@example.net>\nContent-Type: multipart/alternative; boundary=\"b1\"\n\n--b1\nContent-Type: text/plain; charset=us-ascii\n\nObject type: address\nObject details: 198.51.100.90 ( hostname host-01, subnet: 198.51.100.0/24)- id 302\nUser: phpIPAM Admin (Admin)\nAction: edit\nDate: 2026-03-03 15:15:32\n\n--------------------\n\n[state]: dd_fixed_manual => dd_fixed_dhcp\n[section]: 1 => 0\n\n--b1--\n"""
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    cfg = build_config()

    payload = parse_phpipam_event(msg, raw, cfg)

    assert payload is not None
    assert payload["type"] == "phpipam.changelog.ip_addr.edited"
    assert payload["data"]["classification"]["object_type"] == "ip_addr"
    assert payload["data"]["phpipam"]["object_type_raw"] == "address"
    assert payload["data"]["phpipam"]["action_raw"] == "edit"
    assert payload["data"]["phpipam"]["object_details"].startswith("198.51.100.90")
    assert payload["data"]["phpipam"]["changes"]["state"]["old"] == "dd_fixed_manual"
    assert payload["data"]["phpipam"]["changes"]["state"]["new"] == "dd_fixed_dhcp"


def test_parse_ip_request_event_still_works():
    raw = b"""From: Ferny Hills IPAM <ipam@example.net>\nTo: admin@example.net\nSubject: IP request submitted\nDate: Tue, 03 Mar 2026 11:23:45 +1000\nMessage-ID: <request@example.net>\nContent-Type: text/plain; charset=utf-8\n\nRequest IP: 198.51.100.90\n"""
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    cfg = build_config()

    payload = parse_phpipam_event(msg, raw, cfg)

    assert payload is not None
    assert payload["type"] == "phpipam.ip_request.submitted"


def test_webhook_event_log_round_trip(tmp_path):
    original_db_path = mailhook.DB_PATH
    try:
        mailhook.DB_PATH = tmp_path / "state.db"
        conn = init_db()
        payload = {
            "id": "evt-1",
            "type": "phpipam.changelog.ip_addr.edited",
            "data": {
                "mail": {"subject": "Address change notification"},
                "classification": {"object_type": "ip_addr"},
                "phpipam": {"object_details": "198.51.100.70 - id 306"},
            },
        }
        log_webhook_attempt(
            conn,
            payload,
            queue_id="QUEUE1",
            envelope_sender="ipam@example.net",
            envelope_recipients=["admin@example.net"],
            webhook_url="https://example.net/hook",
            delivery_status="delivered",
            response_status=202,
            response_body='{"accepted":true}',
        )

        rows = fetch_recent_events(10)
        assert len(rows) == 1
        assert rows[0]["queue_id"] == "QUEUE1"
        detail = fetch_event(rows[0]["id"])
        assert detail is not None
        assert detail["event_id"] == "evt-1"
        assert detail["response_status"] == 202
        assert '"accepted":true' in detail["response_body"]
    finally:
        mailhook.DB_PATH = original_db_path
