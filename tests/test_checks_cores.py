import pytest

from subs.checks.cores import BY_CLIENT, build_config, singbox_config, supports, xray_config
from subs.checks.parse import parse_vless
from subs.links import build_link, remark
from subs.model import Endpoint

U = "0b9e7c1e-1111-4222-8333-944455556666"
D = "es02.nodes.example.org"
XR_IN = {"tag": "in", "listen": "127.0.0.1", "port": 20000, "protocol": "socks",
         "settings": {"auth": "password", "accounts": [{"user": "u", "pass": "p"}], "udp": False}}
SB_IN = {"type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": 20000,
         "users": [{"username": "u", "password": "p"}]}


def spec(transport, extra="", **kw):
    # без fp из подписки: здесь проверяется контракт «что в ссылке, то в конфиге», fp задаёт extra
    line = build_link(D, Endpoint(transport, 1, **kw), U, remark("es02", "EE", transport)).replace("&fp=firefox", "")
    if extra:
        line = line.replace("?", "?" + extra + "&", 1)
    return parse_vless(line)


def xr(s, kind="direct", address=""):
    return xray_config(s, kind, address, 20000, "u", "p")


def sb(s, kind="direct", address=""):
    return singbox_config(s, kind, address, 20000, "u", "p")


@pytest.mark.parametrize("kind", ["http", "https"])
def test_http_proxy_detour_matches_both_core_formats(kind):
    address = f"{kind}://operator:p%40ss@proxy.example.org:8443"
    xray, xray_detour = xr(spec("tcp-tls"), kind, address)["outbounds"]
    singbox, singbox_detour = sb(spec("tcp-tls"), kind, address)["outbounds"]
    assert xray["streamSettings"]["sockopt"]["dialerProxy"] == singbox["detour"] == "channel"
    assert xray_detour["protocol"] == singbox_detour["type"] == "http"
    assert xray_detour["settings"] == {"address": "proxy.example.org", "port": 8443,
                                     "user": "operator", "pass": "p@ss"}
    assert (singbox_detour["server"], singbox_detour["server_port"],
            singbox_detour["username"], singbox_detour["password"]) == ("proxy.example.org", 8443, "operator", "p@ss")
    if kind == "https":
        assert xray_detour["streamSettings"]["tlsSettings"]["serverName"] == "proxy.example.org"
        assert singbox_detour["tls"] == {"enabled": True, "server_name": "proxy.example.org"}
    else:
        assert "streamSettings" not in xray_detour and "tls" not in singbox_detour


def test_xray_tcp_tls_direct_exact():
    assert xr(spec("tcp-tls")) == {
        "log": {"loglevel": "warning"},
        "inbounds": [XR_IN],
        "outbounds": [{
            "tag": "proxy", "protocol": "vless",
            "settings": {"vnext": [{"address": "vtt." + D, "port": 443,
                                    "users": [{"id": U, "encryption": "none", "flow": "xtls-rprx-vision"}]}]},
            "streamSettings": {"network": "tcp", "security": "tls",
                               "tlsSettings": {"serverName": "vtt." + D}}}]}


def test_reality_without_sni_does_not_substitute_the_endpoint():
    s = parse_vless(f"vless://{U}@node.example.org:443?security=reality&pbk=P&sid=1")
    assert xr(s)["outbounds"][0]["streamSettings"]["realitySettings"]["serverName"] == ""
    assert sb(s)["outbounds"][0]["tls"]["server_name"] == ""


def test_xray_reality_via_socks_channel_has_no_fingerprint():
    cfg = xr(spec("tcp-reality", sni="tcp.example.org", sid="19411945", pbk="PBK"), "socks", "192.0.2.20:43132")
    proxy, channel = cfg["outbounds"]
    ss = proxy["streamSettings"]
    assert ss["realitySettings"] == {"serverName": "tcp.example.org", "publicKey": "PBK", "shortId": "19411945"}
    assert ss["sockopt"] == {"dialerProxy": "channel"}
    assert channel == {"tag": "channel", "protocol": "socks",
                       "settings": {"servers": [{"address": "192.0.2.20", "port": 43132}]}}


def test_xray_fp_from_link_is_passed_through():
    tls = xr(spec("tcp-tls", extra="fp=random"))["outbounds"][0]["streamSettings"]["tlsSettings"]
    assert tls["fingerprint"] == "random"


def test_xray_bind_channel_sets_source_address():
    out = xr(spec("ws", path="/vless-ws-vpn"), "bind", "192.0.2.21")["outbounds"]
    assert len(out) == 1 and out[0]["sendThrough"] == "192.0.2.21"


def test_xray_transport_settings():
    def ss(s):
        return xr(s)["outbounds"][0]["streamSettings"]
    assert ss(spec("xhttp-tls", path="/vless-xhttp-vpn"))["xhttpSettings"] == {"path": "/vless-xhttp-vpn"}
    assert ss(spec("grpc-tls", path="vless-grpc-vpn"))["grpcSettings"] == {"serviceName": "vless-grpc-vpn"}
    assert ss(spec("ws-tls", path="/vless-ws-vpn"))["wsSettings"] == {"path": "/vless-ws-vpn"}


def test_singbox_tcp_tls_without_fp_has_no_utls():
    assert sb(spec("tcp-tls")) == {
        "log": {"level": "warn"},
        "inbounds": [SB_IN],
        "outbounds": [{"type": "vless", "tag": "proxy", "server": "vtt." + D, "server_port": 443,
                       "uuid": U, "flow": "xtls-rprx-vision",
                       "tls": {"enabled": True, "server_name": "vtt." + D}}],
        # 1.12 предупреждает, 1.14 не запустится без резолвера для исходящего с именем сервера
        "dns": {"servers": [{"type": "local", "tag": "local"}]},
        "route": {"final": "proxy", "default_domain_resolver": "local"}}


def test_singbox_reality_gets_default_utls_and_detour():
    s = spec("grpc-reality", sni="grpc.example.org", sid="19411945", pbk="PBK", path="vless-grpc-vpn")
    proxy, channel = sb(s, "socks", "192.0.2.26:43132")["outbounds"]
    assert proxy["tls"] == {"enabled": True, "server_name": "grpc.example.org",
                            "reality": {"enabled": True, "public_key": "PBK", "short_id": "19411945"},
                            "utls": {"enabled": True, "fingerprint": "chrome"}}
    assert proxy["transport"] == {"type": "grpc", "service_name": "vless-grpc-vpn"}
    assert proxy["detour"] == "channel"
    assert channel == {"type": "socks", "tag": "channel", "server": "192.0.2.26", "server_port": 43132,
                       "version": "5"}


def test_singbox_fp_from_link_wins_and_bind():
    p = sb(spec("tcp-tls", extra="fp=random"), "bind", "192.0.2.242")["outbounds"][0]
    assert p["tls"]["utls"] == {"enabled": True, "fingerprint": "random"}
    assert p["inet4_bind_address"] == "192.0.2.242"


def test_nekobox_does_not_support_xhttp():
    s = spec("xhttp-reality", sni="xhttp.example.org", sid="1", pbk="P", path="/x")
    assert not supports(BY_CLIENT["nekobox"], s) and supports(BY_CLIENT["happ"], s)
    with pytest.raises(ValueError):
        sb(s)


def test_build_config_dispatches_by_core():
    s = spec("tcp-tls")
    assert build_config(BY_CLIENT["happ"], s, "direct", "", 1, "u", "p")["outbounds"][0]["protocol"] == "vless"
    assert build_config(BY_CLIENT["nekobox"], s, "direct", "", 1, "u", "p")["outbounds"][0]["type"] == "vless"


def test_subscription_fingerprint_reaches_both_cores():
    # ссылки подписки несут fp=firefox (subs.links.FINGERPRINT) — ядра проверки должны слать тот же ClientHello
    for transport in ("tcp-tls", "tcp-reality"):
        s = parse_vless(build_link(D, Endpoint(transport, 1, sni="tcp.example.org", pbk="P", sid="1"), U, "n"))
        stream = xr(s)["outbounds"][0]["streamSettings"]
        assert (stream.get("tlsSettings") or stream.get("realitySettings"))["fingerprint"] == "firefox"
        assert sb(s)["outbounds"][0]["tls"]["utls"] == {"enabled": True, "fingerprint": "firefox"}
