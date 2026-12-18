import base64

import pytest

from subs.checks.cores import IGNORED
from subs.checks.parse import identify, parse_vless, split_subscription
from subs.links import build_link, remark
from subs.model import Endpoint

U = "0b9e7c1e-1111-4222-8333-944455556666"
D = "es02.nodes.example.org"
DOMAINS = {D: "es02", "dashboard.example.org": "localnode"}


def link(transport, **kw):
    return build_link(D, Endpoint(transport, 1, **kw), U, remark("es02", "EE", transport)).replace("&fp=firefox", "")


def test_reality_link_params_come_back_exactly():
    s = parse_vless(link("tcp-reality", sni="tcp.example.org", sid="19411945", pbk="PBK"))
    assert (s.uuid, s.host, s.port) == (U, "vtr." + D, 443)
    assert s.params == {"type": "tcp", "encryption": "none", "flow": "xtls-rprx-vision", "security": "reality",
                        "pbk": "PBK", "sni": "tcp.example.org", "sid": "19411945"}
    assert s.network == "tcp" and s.security == "reality" and s.unknown() == []


def test_percent_encoded_path_and_emoji_name_are_decoded():
    s = parse_vless(link("xhttp-tls", path="/vless-xhttp-vpn"))
    assert s.params["path"] == "/vless-xhttp-vpn"
    assert s.name == "🇪🇪 es02 · XHTTP TLS"


def test_no_fp_in_link_means_no_fp_key():
    s = parse_vless(link("tcp-tls"))
    assert "fp" not in s.params
    assert s.shown()["fp"] == ""


def test_shown_shortens_pbk_and_names_service():
    s = parse_vless(link("grpc-reality", sni="grpc.example.org", sid="19411945", pbk="ABCDEFGHIJKL", path="vless-grpc-vpn"))
    assert s.shown() == {"fp": "", "sni": "grpc.example.org", "sid": "19411945", "pbk": "ABCDEFGH…",
                         "path": "vless-grpc-vpn"}


def test_unknown_param_is_reported_not_dropped():
    s = parse_vless(link("tcp-tls").replace("?type=", "?newthing=1&type=", 1))
    assert s.params["newthing"] == "1" and s.unknown() == ["newthing"]


def test_shown_warns_about_unknown_and_ignored_params():
    # spec §5 п.2: проверка не должна молча мерить «не ту» ссылку
    s = parse_vless(link("grpc-reality", sni="grpc.example.org", sid="1", pbk="P", path="svc")
                    .replace("?type=", "?newthing=1&headerType=none&mode=multi&type=", 1))
    xr, sb = s.shown(IGNORED["xray"]), s.shown(IGNORED["sing-box"])
    assert xr["unknown"] == sb["unknown"] == "newthing"
    assert xr["ignored"] == "headerType" and sb["ignored"] == "headerType,mode"
    plain = parse_vless(link("tcp-tls")).shown(IGNORED["sing-box"])
    assert "unknown" not in plain and "ignored" not in plain


def test_split_subscription_base64_and_plain():
    lines = [link("tcp-tls"), link("ws", path="/vless-ws-vpn")]
    body = base64.b64encode("\n".join(lines).encode()).decode()
    assert split_subscription(body) == lines
    assert split_subscription("\n".join(lines) + "\n") == lines


def test_split_subscription_rejects_page_without_links():
    with pytest.raises(ValueError):
        split_subscription("<html>403 Forbidden</html>")


def test_identify_by_host_prefix_and_domain():
    s = parse_vless(link("grpc-reality", sni="grpc.example.org", sid="1", pbk="P", path="svc"))
    assert identify(s, DOMAINS) == ("es02", "grpc-reality")
    other = parse_vless(link("tcp-tls").replace(D, "other.example"))
    assert identify(other, DOMAINS) is None


def test_key_ignores_profile_name():
    a = parse_vless(link("tcp-tls"))
    b = parse_vless(link("tcp-tls").split("#")[0] + "#другое")
    assert a.key() == b.key()
    assert a.key() != parse_vless(link("tcp-tls").replace("security=tls", "security=tls&fp=random")).key()


def test_not_vless_raises():
    with pytest.raises(ValueError):
        parse_vless("vmess://abc")
