from dataclasses import replace
import json

import pytest

from factory import server_inbounds
from subs.links import ServerView, build_link, flag, group_links, remark
from subs.model import Endpoint, parse_inbounds, snapshot_from_json
from subs.transports import BY_KEY, classify, client_email

U = "11111111-2222-3333-4444-555555555555"
D = "pl01.nodes.example.org"


def ep(key, **kw):
    return Endpoint(**{"transport": key, "inbound_id": 1, **kw})


R = dict(pbk="PBK", sid="19411945")
GOLDEN = {  # формат vps/_vps-install.sh gen-clients-3x-ui.sh; fp=firefox — замер 2026-10-02 (runbook 4.1a)
    "tcp-reality": (ep("tcp-reality", sni="tcp.example.org", **R),
                    f"vless://{U}@vtr.{D}:443/?type=tcp&encryption=none&flow=xtls-rprx-vision&security=reality&pbk=PBK&sni=tcp.example.org&sid=19411945&fp=firefox#n"),
    "xhttp-reality": (ep("xhttp-reality", sni="xhttp.example.org", path="/vless-xhttp-vpn", **R),
                      f"vless://{U}@vxr.{D}:443/?type=xhttp&encryption=none&security=reality&pbk=PBK&sni=xhttp.example.org&sid=19411945&fp=firefox&path=%2Fvless-xhttp-vpn#n"),
    "grpc-reality": (ep("grpc-reality", sni="grpc.example.org", path="vless-grpc-vpn", **R),
                     f"vless://{U}@vgr.{D}:443/?type=grpc&encryption=none&security=reality&pbk=PBK&sni=grpc.example.org&sid=19411945&fp=firefox&serviceName=vless-grpc-vpn#n"),
    "tcp-tls": (ep("tcp-tls"),
                f"vless://{U}@vtt.{D}:443/?type=tcp&encryption=none&flow=xtls-rprx-vision&security=tls&fp=firefox#n"),
    "xhttp-tls": (ep("xhttp-tls", path="/vless-xhttp-vpn"),
                  f"vless://{U}@vxt.{D}:443/?type=xhttp&encryption=none&security=tls&fp=firefox&path=%2Fvless-xhttp-vpn#n"),
    "grpc-tls": (ep("grpc-tls", path="vless-grpc-vpn"),
                 f"vless://{U}@vgt.{D}:443/?type=grpc&encryption=none&security=tls&fp=firefox&serviceName=vless-grpc-vpn#n"),
    "ws-tls": (ep("ws-tls", path="/vless-ws-vpn"),
               f"vless://{U}@vwt.{D}:443/?type=ws&encryption=none&path=%2Fvless-ws-vpn&security=tls&fp=firefox#n"),
    "ws": (ep("ws", path="/vless-ws-vpn"),
           f"vless://{U}@xr.{D}:443/?type=ws&encryption=none&path=%2Fvless-ws-vpn&security=tls&fp=firefox#n"),
}


@pytest.mark.parametrize("key", sorted(GOLDEN))
def test_link_format_matches_gen_clients(key):
    endpoint, expected = GOLDEN[key]
    assert build_link(D, endpoint, U, "n") == expected


@pytest.mark.parametrize("stored", [False, True])
def test_server_alpn_preserves_existing_tls_links(stored):
    keys = [key for key, transport in BY_KEY.items() if transport.security == "tls"]
    rows = server_inbounds()
    if stored:
        endpoints = {key: dict(transport=key, inbound_id=ep.inbound_id, path=ep.path,
                               unsupported=["tlsSettings.alpn"])
                     for key, ep in parse_inbounds(rows).items() if key in keys}
        snap = snapshot_from_json(json.dumps(endpoints))
    else:
        for row in rows:
            if classify(row) in keys:
                row["streamSettings"]["tlsSettings"] = {"alpn": ["h3", "h2", "http/1.1"]}
        snap = parse_inbounds(rows)
    for key in keys:
        assert build_link(D, snap[key], U, "n") == GOLDEN[key][1]


def test_every_link_carries_firefox_fingerprint():
    # пустой fp ядро Xray (Happ) превращает в chrome, а его ТСПУ замораживает от 3 параллельных соединений
    for endpoint, _ in GOLDEN.values():
        assert build_link(D, endpoint, U, "n").count("&fp=firefox") == 1


@pytest.mark.parametrize("missing", ["pbk", "sni", "sid"])
def test_reality_without_param_is_not_built(missing):
    kw = dict(sni="tcp.example.org", pbk="PBK", sid="19411945")
    kw[missing] = ""
    assert build_link(D, ep("tcp-reality", **kw), U, "n") is None


def test_transport_without_path_is_not_built():
    assert build_link(D, ep("xhttp-tls", path=""), U, "n") is None


def test_flag_and_remark():
    assert flag("pl") == "🇵🇱"
    assert flag("") == "" and flag("RUS") == ""
    assert remark("pl01", "PL", "tcp-reality") == "🇵🇱 pl01 · TCP Reality"
    assert remark("x", "", "ws") == "x · WS"


def test_remark_is_percent_encoded():
    link = build_link(D, GOLDEN["tcp-tls"][0], U, "🇵🇱 pl01 · TCP TLS")
    assert link.endswith("#%F0%9F%87%B5%F0%9F%87%B1%20pl01%20%C2%B7%20TCP%20TLS")


def snapshot(slug, uuid):
    return {k: replace(e, clients={client_email(slug, k): uuid}) for k, (e, _) in GOLDEN.items()}


def test_group_links_orders_tls_before_reality_and_counts_expected():
    view = ServerView("pl01", D, "PL", snapshot("fam", U))
    links, problems, expected = group_links("fam", U, [view], ["ws", "grpc-reality", "tcp-reality", "tcp-tls"])
    assert expected == 4 and problems == []
    assert [link.split("@")[1].split(".")[0] for link in links] == ["vtt", "vtr", "vgr", "xr"]


def test_group_links_skips_server_without_data_and_foreign_uuid():
    good = ServerView("pl01", D, "PL", snapshot("fam", U))
    nodata = ServerView("de02", "de02.nodes.example.org", "DE", None)
    other = ServerView("se02", "se02.nodes.example.org", "SE", snapshot("fam", "another"))
    links, problems, expected = group_links("fam", U, [good, nodata, other], ["tcp-reality"])
    assert len(links) == 1 and expected == 3
    assert any("de02" in p for p in problems) and any("se02" in p for p in problems)
