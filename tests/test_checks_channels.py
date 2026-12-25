import json
from unittest.mock import Mock

import pytest

from subs.checks.channels import (SocksError, check_egress, curl_route, expect_matches, fetch_subscription,
                                  normalize_address, parse_egress, socks5_connect)
from subs.checks.proxy import http_proxy

IPINFO = json.dumps({"ip": "198.51.100.151", "org": "AS64496 MTS PJSC"})
IPSB = json.dumps({"ip": "198.51.100.207", "asn": 64497, "asn_organization": "JSC ER-Telecom Holding"})


class Curl:
    def __init__(self, answers):
        self.answers, self.calls, self.stdins = answers, [], []

    def __call__(self, args, timeout, stdin=""):
        self.calls.append(args)
        self.stdins.append(stdin)
        for needle, answer in self.answers:
            if needle in args[-1] + stdin:
                return answer
        return 7, "", "Failed to connect", 0.1


def test_curl_route():
    assert curl_route("socks", "192.0.2.20:43132") == ["--proxy", "socks5h://192.0.2.20:43132"]
    assert curl_route("bind", "192.0.2.21") == ["--interface", "192.0.2.21"]
    assert curl_route("direct", "") == []


@pytest.mark.parametrize(("kind", "address"), [
    ("http", "http://operator:p%40ss%3Aword@proxy.example.org:3128"),
    ("https", "https://operator:p%40ss%3Aword@[2001:db8::8]:8443"),
])
def test_http_proxy_egress_and_subscription_use_proxy_credentials_on_stdin(kind, address, documentation_egress):
    curl = Curl([("ipinfo", (0, IPINFO, "", 0.1)), ("subscriptions.example.org", (0, "body", "", 0.1))])
    assert check_egress(curl, kind, address, "ip:198.51.100.151").ok
    assert fetch_subscription(curl, kind, address, "https://subscriptions.example.org/token", "Happ") == ("body", "")
    for args, stdin in zip(curl.calls, curl.stdins):
        assert "--proxytunnel" in args and args[args.index("--noproxy") + 1] == ""
        assert not any("operator" in arg or "p%40ss" in arg for arg in args)
        assert f'proxy = "{kind}://{http_proxy(kind, address).endpoint}"' in stdin
        assert 'proxy-user = "operator:p@ss:word"' in stdin and address not in stdin
    assert http_proxy(kind, address).password == "p@ss:word"


@pytest.mark.parametrize("address", [
    "http://proxy.example.org", "proxy.example.org:0", "proxy.example.org/extra", "u:bad%0A@proxy.example.org",
    "u%3Ax:pass@proxy.example.org", "user:pass@[invalid]:443",
])
def test_https_proxy_rejects_invalid_addresses_without_echoing_them(address):
    with pytest.raises(ValueError) as error:
        normalize_address("https", address)
    assert address not in str(error.value)


@pytest.mark.parametrize(("host", "encoded"), [
    ("192.0.2.5", b"\x01\xc0\x00\x02\x05"),
    ("[::1]", b"\x04" + b"\x00" * 15 + b"\x01"),
    ("täst.example", b"\x03\x13xn--tst-qla.example"),
])
def test_socks_connect_encodes_target_by_address_type(host, encoded):
    sock = Mock()
    sock.recv.side_effect = [b"\x05\x00", b"\x05\x00\x00\x01", b"\x00" * 6]
    socks5_connect(sock, host, 443)
    assert sock.sendall.call_args.args == (b"\x05\x01\x00" + encoded + b"\x01\xbb",)


@pytest.mark.parametrize("host", ["a" * 64 + ".test", ".".join(["a" * 63] * 5)])
def test_socks_connect_rejects_unencodable_domain_before_writing(host):
    sock = Mock()
    with pytest.raises(SocksError):
        socks5_connect(sock, host, 443)
    sock.sendall.assert_not_called()


def test_expect_matches():
    assert expect_matches("ip:198.51.100.17", "198.51.100.17", "AS64498")
    assert not expect_matches("ip:198.51.100.17", "198.51.100.85", "AS64498")   # site2 в той же сети AS64498
    assert expect_matches("asn:AS64496", "198.51.100.151", "AS64496")
    assert not expect_matches("asn:", "192.0.2.43", "")                         # backup до включения


def test_parse_egress_both_services():
    assert parse_egress(IPINFO) == ("198.51.100.151", "AS64496", "AS64496 MTS PJSC")
    assert parse_egress(IPSB) == ("198.51.100.207", "AS64497", "JSC ER-Telecom Holding")


def test_partial_egress_needs_asn_for_same_address(documentation_egress):
    first = ("ipinfo", (0, '{"ip":"198.51.100.207"}', "", 0.1))
    assert check_egress(Curl([first, ("ip.sb", (0, IPSB, "", 0.1))]), "direct", "", "asn:AS64497").ok
    mismatch = Curl([first, ("ip.sb", (0, IPINFO, "", 0.1))])
    assert "нет данных об ASN" in check_egress(mismatch, "direct", "", "asn:AS64496").detail


def test_egress_falls_back_and_checks_expectation(documentation_egress):
    curl = Curl([("ip.sb", (0, IPSB, "", 0.2))])
    e = check_egress(curl, "socks", "192.0.2.22:43132", "ip:198.51.100.207")
    assert e.ok and e.asn == "AS64497" and len(curl.calls) == 2 and "--proxy" in curl.calls[0]
    wrong = check_egress(Curl([("ipinfo", (0, IPINFO, "", 0.2))]), "socks", "x:1", "asn:AS64500")
    assert not wrong.ok and "ожидался asn:AS64500" in wrong.detail
    dead = check_egress(Curl([]), "direct", "", "ip:192.0.2.44")
    assert not dead.ok and "ipinfo" in dead.detail and "ip.sb" in dead.detail


YANDEX_IP = '"198.51.100.21"'
MEGAFON = json.dumps({"ip": "198.51.100.21", "org": "AS64501 PJSC MegaFon"})


def test_egress_in_whitelist_zone_takes_ip_from_yandex_and_asn_directly(documentation_egress):
    # backup, 2026-10-12: в зоне «белых списков» ipinfo.io и api.ip.sb через канал молчат, Яндекс отвечает
    curl = Curl([("yandex.ru/internet", (0, YANDEX_IP, "", 0.2)), ("ipinfo.io/198.51.100.21", (0, MEGAFON, "", 0.2))])
    e = check_egress(curl, "socks", "192.0.2.23:34032", "asn:AS64501")
    assert e.ok and (e.ip, e.asn, e.org) == ("198.51.100.21", "AS64501", "AS64501 PJSC MegaFon")
    by_url = {a[-1]: a for a in curl.calls}
    assert "--proxy" in by_url["https://yandex.ru/internet/api/v0/ip"]         # адрес — через канал
    assert "--proxy" not in by_url["https://ipinfo.io/198.51.100.21/json"]    # чей он — напрямую, мимо канала
    wrong = check_egress(curl, "socks", "192.0.2.23:34032", "asn:AS64496")
    assert not wrong.ok and wrong.ip == "198.51.100.21" and "ожидался asn:AS64496" in wrong.detail


def test_egress_in_whitelist_zone_without_asn_lookup(documentation_egress):
    # адрес известен, а чей он — узнать не вышло: ip-ожидание сверяется, asn-ожидание — отказ с причиной
    curl = Curl([("yandex.ru/internet", (0, YANDEX_IP, "", 0.2))])
    assert check_egress(curl, "socks", "x:1", "ip:198.51.100.21").ok
    e = check_egress(curl, "socks", "x:1", "asn:AS64501")
    assert not e.ok and e.ip == "198.51.100.21" and "ipinfo.io/198.51.100.21" in e.detail
    for junk in ('{"ip": "192.0.2.43"}', "5", '"не адрес"', "<html>"):           # не строка с адресом — не выход
        dead = check_egress(Curl([("yandex.ru/internet", (0, junk, "", 0.2))]), "socks", "x:1", "asn:AS64501")
        assert not dead.ok and not dead.ip and "yandex.ru" in dead.detail


def test_fetch_subscription_sends_user_agent_through_channel():
    curl = Curl([("subscriptions.example.org", (0, "dmxlc3M6Ly8=", "", 0.3))])
    body, _ = fetch_subscription(curl, "bind", "192.0.2.21", "https://subscriptions.example.org/T", "Happ/4.12.0/Android")
    args = curl.calls[0]
    assert body == "dmxlc3M6Ly8=" and 'user-agent = "Happ/4.12.0/Android"' in curl.stdins[0]
    assert "--interface" in args and "--fail" in args


def test_subscription_token_never_in_curl_argv():
    # токен _My даёт все ссылки владельца: argv curl виден всем через /proc/*/cmdline
    curl = Curl([("subscriptions.example.org", (0, "dmxlc3M6Ly8=", "", 0.3))])
    fetch_subscription(curl, "socks", "192.0.2.20:43132", "https://subscriptions.example.org/SECRETTOKEN", "Happ/4.12.0")
    assert not any("SECRETTOKEN" in a or "Happ" in a for a in curl.calls[0])
    assert 'url = "https://subscriptions.example.org/SECRETTOKEN"' in curl.stdins[0] and "--proxy" in curl.calls[0]
    body, err = fetch_subscription(Curl([]), "direct", "", "https://subscriptions.example.org/T", "x")
    assert body is None and "rc=7" in err


def test_egress_uses_fail_and_skips_answer_without_ip(documentation_egress):
    limited = json.dumps({"error": {"title": "Rate limit exceeded"}})
    curl = Curl([("ipinfo", (0, limited, "", 0.1)), ("ip.sb", (0, IPSB, "", 0.2))])
    e = check_egress(curl, "socks", "192.0.2.22:43132", "ip:198.51.100.207")
    assert e.ok and len(curl.calls) == 2 and all("--fail" in a for a in curl.calls)


def test_fallback_keeps_the_proxy_and_looks_up_only_the_observed_public_ip():
    curl = Curl([
        ("yandex.ru/internet", (0, '"127.0.0.1"', "", 0.1)),
        ("checkip.amazonaws.com", (0, "1.1.1.1\n", "", 0.1)),
        ("ipinfo.io/1.1.1.1/", (0, '{"ip":"1.1.1.1","org":"AS64496 Example"}', "", 0.1)),
    ])
    address = "https://operator:private@proxy.example.org:3128"
    e = check_egress(curl, "https", address, "asn:AS64496")
    assert e.ok and (e.ip, e.asn) == ("1.1.1.1", "AS64496")
    assert all("--proxytunnel" in args for args in curl.calls[:-1])
    assert all("proxy-user" in config for config in curl.stdins[:-1])
    assert not curl.stdins[-1] and "--proxytunnel" not in curl.calls[-1]
    assert not any("127.0.0.1" in call[-1] or "private" in str(call) for call in curl.calls)


@pytest.mark.parametrize("ip", ["::1", "::ffff:127.0.0.1", "10.1.2.3", "100.64.0.1", "224.0.0.1", "fe80::a%eth0"])
def test_non_public_egress_never_confirms_an_operator_or_leaves_the_channel(ip):
    curl = Curl([
        ("ipinfo.io/json", (0, json.dumps({"ip": ip, "org": "AS64496 Example"}), "", 0.1)),
        ("yandex.ru/internet", (0, json.dumps(ip), "", 0.1)),
        ("checkip.amazonaws.com", (0, ip, "", 0.1)),
        ("ifconfig.me/ip", (0, "<html>error</html>", "", 0.1)),
    ])
    e = check_egress(curl, "socks", "192.0.2.2:1080", "asn:AS64496")
    assert not e.ok and not e.ip and not e.asn
    assert all("--proxy" in args for args in curl.calls)


def test_egress_budget_includes_the_last_ip_service_and_asn_lookup(monkeypatch):
    from subs.checks import channels

    elapsed = 0.0
    monkeypatch.setattr(channels.time, "monotonic", lambda: elapsed)

    def curl(args, timeout, stdin):
        nonlocal elapsed
        url = args[-1]
        assert elapsed + timeout <= 35
        if url == "https://ifconfig.me/ip":
            assert "--interface" in args
            elapsed += 0.1
            return 0, "1.1.1.1\n", "", 0.1
        if url == "https://api.ip.sb/geoip/1.1.1.1":
            assert "--interface" not in args
            return 0, '{"ip":"1.1.1.1","asn":64497}', "", 0.1
        spent = min(timeout, float(args[args.index("--max-time") + 1]))
        elapsed += spent
        return 28, "", "timeout", spent

    e = check_egress(curl, "bind", "192.0.2.2", "asn:AS64496")
    assert not e.ok and e.asn == "AS64497" and e.ip == "1.1.1.1"
