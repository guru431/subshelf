import json

import pytest

from factory import PRIV, PUB, inbound, server_inbounds
from subs.model import client_emails, parse_inbounds, snapshot_from_json, snapshot_to_json, x25519_public
from subs.transports import TRANSPORTS, classify, client_email

ALL = {t.key for t in TRANSPORTS}


def test_x25519_public_matches_rfc7748():
    assert x25519_public(PRIV) == PUB


def test_x25519_public_rejects_short_key():
    with pytest.raises(ValueError):
        x25519_public("AAAA")


def test_parse_classifies_all_eight_and_skips_service_inbound():
    snap = parse_inbounds(server_inbounds())
    assert set(snap) == ALL
    assert snap["tcp-tls"].inbound_id == 1
    assert snap["ws"].inbound_id == 8


def test_parse_reality_fields_and_paths():
    snap = parse_inbounds(server_inbounds())
    r = snap["xhttp-reality"]
    assert (r.sni, r.sid, r.pbk, r.path) == ("xhttp.example.org", "19411945", PUB, "/vless-xhttp-vpn")
    assert snap["grpc-tls"].path == "vless-grpc-vpn"
    assert snap["tcp-tls"].pbk == ""


def test_parse_collects_clients_by_email():
    e = client_email("family", "tcp-reality")
    snap = parse_inbounds(server_inbounds(
        {"tcp-reality": [(e, "u-1"), ("cl_old_VLESS-tcp-reality", "u-old")]}))
    assert snap["tcp-reality"].clients == {e: "u-1", "cl_old_VLESS-tcp-reality": "u-old"}


def test_parse_accepts_legacy_json_strings():  # Review Focus 1
    ibs = server_inbounds()
    for ib in ibs:
        ib["settings"] = json.dumps(ib["settings"])
        ib["streamSettings"] = json.dumps(ib["streamSettings"])
    assert set(parse_inbounds(ibs)) == ALL


def test_parse_skips_disabled_and_unknown():
    ibs = [inbound(1, 1, "tcp", "tls"), inbound(2, 2, "tcp", "none")]
    ibs[0]["enable"] = False
    assert parse_inbounds(ibs) == {}


def test_client_emails_includes_disabled_inbound_and_string_settings():
    e1, e2 = client_email("fam", "tcp-reality"), client_email("fam", "ws")
    ibs = server_inbounds({"tcp-reality": [(e1, "u")], "ws": [(e2, "u")]})
    for ib in ibs:
        if ib["id"] == 2:
            ib["enable"] = False  # выключенный вход парсер пропускает
        if ib["id"] == 8:
            ib["settings"] = json.dumps(ib["settings"])  # старый формат: строка JSON
    assert parse_inbounds(ibs).get("tcp-reality") is None
    assert {e1, e2} <= client_emails(ibs)


def test_parse_bad_private_key_gives_empty_pbk():
    ibs = server_inbounds()
    ibs[2]["streamSettings"]["realitySettings"]["privateKey"] = "not-a-key"
    assert parse_inbounds(ibs)["tcp-reality"].pbk == ""


def test_snapshot_roundtrip():
    snap = parse_inbounds(server_inbounds({"ws": [("cl_g-a_VLESS-ws", "u")]}))
    assert snapshot_from_json(snapshot_to_json(snap)) == snap


def test_classify_ws_without_tls_needs_abstract_listen():
    assert classify(inbound(1, 80, "ws", "none", listen="0.0.0.0")) is None


def test_client_email_format():
    assert client_email("family", "tcp-reality") == "cl_g-family_VLESS-tcp-reality"


def test_scalar_reality_lists_isolate_one_inbound():
    from factory import server_inbounds
    from subs.model import parse_inbounds
    rows = server_inbounds()
    rows[2]["streamSettings"]["realitySettings"].update(serverNames="tcp.example.org", shortIds="1234")
    invalid = []
    assert len(parse_inbounds(rows, invalid)) == 7
    assert invalid == ["tcp-reality (serverNames, shortIds)"]
