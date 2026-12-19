import math
import shutil
from dataclasses import replace
from unittest.mock import Mock

import pytest

from subs import db as sdb
from subs.checks import db as cdb
from subs.checks import names
from subs.checks.parse import LinkSpec
from subs.model import Endpoint, snapshot_to_json


def srv(name, country, enabled=True):
    return sdb.Server(name=name, panel_url="https://h:1/p", api_token="t", domain=f"{name}.nodes.example.org",
                      country=country, enabled=enabled)


HOME = cdb.Channel("home", "Дом", "direct", "", "ip:198.51.100.17", "wired")
MTS = cdb.Channel("mts", "МТС", "socks", "192.0.2.20:43132", "asn:AS64496", "mobile", position=1)


def test_normalize_names_takes_pasted_urls_and_dedupes():
    text = "https://Strm.sample.example.org/path?x=1\n strm.sample.example.org \n\nsite.example.org:443\nmail.example.org.\nuser@api-maps.sample.example.org"
    assert names.normalize_names(text) == ["strm.sample.example.org", "site.example.org", "mail.example.org", "api-maps.sample.example.org"]


def test_target_requires_enabled_wired_direct_and_deletion_keeps_verdict():
    mobile = replace(HOME, name="mobile", klass="mobile")
    assert names.direct_channel([mobile, replace(HOME, enabled=False)]) is None
    assert names.direct_channel([mobile, HOME]) == "home"
    c = cdb.connect(":memory:")
    try:
        for ch in [HOME, MTS]:
            cdb.upsert_channel(c, ch)
        plan = names.plan_cells(["test.example.org"], ["pl01"], [HOME, MTS])
        tid = cdb.create_name_test(c, ["test.example.org"], ["pl01"], "all", {}, plan, "2026-12-01")
        for name in ("mts", "home"):
            cdb.take_name_cells(c, name)
        for item in cdb.name_cells(c, tid):
            status = "blocked" if item["channel"] == "mts" else "ok"
            cdb.finish_name_cell(c, item["id"], status, "", {}, "2026-12-01")
        cdb.close_finished_name_tests(c, "2026-12-01")
        cdb.delete_channel(c, "mts")
        assert names.verdict(cdb.name_cells(c, tid), {})["test.example.org"]["kind"] == "bad"
    finally:
        c.close()


@pytest.mark.parametrize("bad", ["localhost", "192.0.2.4", "-a.example.org", "a_b.ru", "ya..ru", "[::1]", "a.123"])
def test_normalize_names_rejects_non_hostnames(bad):
    with pytest.raises(ValueError, match="не имя хоста"):
        names.normalize_names(f"site.example.org\n{bad}")


def test_normalize_names_limits():
    with pytest.raises(ValueError, match="хотя бы одно"):
        names.normalize_names(" \n ")
    with pytest.raises(ValueError, match="не больше 20"):
        names.normalize_names("\n".join(f"n{i}.example.org" for i in range(21)))


def test_scope_servers_by_country():
    servers = [srv("ru01", "RU"), srv("es02", "EE"), srv("localnode", "ru"), srv("off", "RU", enabled=False)]
    assert names.scope_servers(servers, "ru") == ["ru01", "localnode"]
    assert names.scope_servers(servers, "foreign") == ["es02"]
    assert names.scope_servers(servers, "all") == ["ru01", "es02", "localnode"]
    with pytest.raises(ValueError):
        names.scope_servers(servers, "eu")


def test_plan_cells_target_only_on_direct_channel_and_server_batches():
    cells = names.plan_cells(["a.example.org", "b.example.org"], ["ru01", "ru02"], [HOME, MTS])
    assert cells[:4] == [("target", "home", "ru01", "a.example.org"), ("target", "home", "ru01", "b.example.org"),
                         ("dpi", "home", "ru01", "a.example.org"), ("dpi", "home", "ru01", "b.example.org")]
    assert len(cells) == 2 * 2 * 2 + 2 * 2           # dpi на двух каналах + target на «Доме»
    assert not [c for c in cells if c[0] == "target" and c[1] != "home"]


def test_pair_cost():
    assert names.pair_cost([HOME, MTS]) == {"cells": 3, "seconds": 4.5, "mobile_mb": pytest.approx(0.06)}
    assert names.pair_cost([MTS])["cells"] == 1


def fake_curl(handshake=(0, "404 280", ""), volume=None, calls=None):
    """Объём — с конфигом -K на stdin (по url = … на запрос)."""
    def curl(args, timeout, stdin=""):
        if calls is not None:
            calls.append((args, stdin))
        n = stdin.count("url = ")
        if not n:
            return (*handshake, 0.2)
        if volume is not None:
            return (*volume(n), 3.0)
        return 0, "404 280 1\n" + "404 280 0\n" * (n - 1), "", 3.0
    return curl


def test_run_dpi_ok_one_connection_socks5_and_resolve():
    calls = []
    res = names.run_dpi(fake_curl(calls=calls), "socks", "192.0.2.24:34032", "strm.sample.example.org", "198.51.100.108")
    assert res.status == "ok" and "соединений 1" in res.detail and set(res.timings) == {"handshake", "volume"}
    (hs, _), (vol, conf) = calls
    assert "socks5://192.0.2.24:34032" in hs and "strm.sample.example.org:443:198.51.100.108" in hs
    assert hs[-1] == "https://strm.sample.example.org/x0"
    assert conf.count("url = ") == math.ceil(48 * 1024 / 280) + 1
    assert 'resolve = "strm.sample.example.org:443:198.51.100.108"' in conf
    assert "--parallel" not in vol and "-Z" not in vol and "socks5://192.0.2.24:34032" in vol


def test_run_dpi_pins_connect_target_for_https_proxy():
    calls = []
    address = "https://operator:p%40ss@proxy.example.org:8443"
    result = names.run_dpi(fake_curl(calls=calls), "https", address, "target.example.org", "192.0.2.10")
    assert result.status == "ok"
    (hs, hs_conf), (vol, vol_conf) = calls
    target = "target.example.org:443:192.0.2.10:443"
    assert hs[hs.index("--connect-to") + 1] == target
    assert hs[-1] == "https://target.example.org/x0"
    assert f'connect-to = "{target}"' in vol_conf and 'url = "https://target.example.org/x1"' in vol_conf
    assert all('proxy-user = "operator:p@ss"' in conf and address not in conf for conf in (hs_conf, vol_conf))
    assert all("p%40ss" not in arg for arg in hs + vol)


@pytest.mark.parametrize("rc,status", [(28, "blocked"), (35, "reset"), (56, "reset"), (7, "skipped"),
                                       (97, "skipped")])
def test_run_dpi_handshake_failures(rc, status):
    res = names.run_dpi(fake_curl(handshake=(rc, "", "boom")), "direct", "", "cdn.example.org", "192.0.2.4")
    assert res.status == status and f"rc={rc}" in res.detail


def test_run_dpi_volume_cut_is_frozen():
    def cut(n):
        return 56, "404 280 1\n" * 40 + "000 0 0\n", "Recv failure"
    res = names.run_dpi(fake_curl(volume=cut), "direct", "", "a.example.org", "192.0.2.4")
    assert res.status == "frozen" and "ответов 40 из" in res.detail


def test_run_dpi_empty_body_cannot_measure_volume():
    res = names.run_dpi(fake_curl(handshake=(0, "204 0", "")), "direct", "", "a.example.org", "192.0.2.4")
    assert res.status == "skipped" and "объём не измерить" in res.detail


def test_dpi_route_direct_and_bind():
    assert names.dpi_route("direct", "") == []
    assert names.dpi_route("bind", "192.0.2.21") == ["--interface", "192.0.2.21"]


@pytest.mark.parametrize("rc,out,status,text", [
    (0, "2 200", "ok", "h2, HTTP 200"), (0, "1.1 200", "fail", "нет h2"), (35, "", "fail", "rc=35")])
def test_classify_target(rc, out, status, text):
    res = names.classify_target(rc, out, "err", 0.3)
    assert res.status == status and text in res.detail


SPEC = LinkSpec("0b9e7c1e-1111-4222-8333-944455556666", "vtr.ru01.nodes.example.org", 443,
                {"type": "tcp", "security": "reality", "sni": "site.example.org", "pbk": "P", "sid": "1", "fp": "firefox",
                 "flow": "xtls-rprx-vision"})


def test_pick_transport_prefers_working_cell():
    specs = {("ru01", "tcp-tls"): "TLS", ("ru01", "tcp-reality"): "TR"}
    states = {("home", "happ", "ru01", "tcp-tls"): {"status": "fail"},
              ("home", "happ", "ru01", "tcp-reality"): {"status": "ok"}}
    assert names.pick_transport(specs, states, "home", "ru01") == ("tcp-reality", "TR")
    assert names.pick_transport(specs, {}, "home", "ru01") == ("tcp-tls", "TLS")
    assert names.pick_transport(specs, {}, "home", "ru02") == (None, None)


class Core:
    def __init__(self, ready=True):
        self.ready, self.stopped = ready, False

    def wait_ready(self, port, timeout):
        return self.ready

    def log_tail(self):
        return "xray: failed"

    def stop(self):
        self.stopped = True


class TargetEx:
    def __init__(self, replies, core=None):
        self.replies, self.core, self.calls, self.configs = replies, core or Core(), [], []

    def start(self, core, config):
        self.configs.append((core, config))
        return self.core

    def curl(self, args, timeout, stdin=""):
        self.calls.append((args, stdin))
        return (*self.replies.get(args[-1], (0, "2 200", "")), 0.4)


def test_run_target_one_core_socks5h_and_x25519():
    ex = TargetEx({"https://mail.sample.example.org/": (0, "1.1 200", "")})
    res = names.run_target(ex, SPEC, "direct", "", ["strm.sample.example.org", "mail.sample.example.org"], "https://cp/generate_204")
    assert res["strm.sample.example.org"].status == "ok" and res["mail.sample.example.org"].status == "fail"
    assert len(ex.configs) == 1 and ex.configs[0][0] == "xray" and ex.core.stopped
    assert all("socks5h://" in stdin for _, stdin in ex.calls)           # имя резолвит сервер
    assert ex.calls[0][0][-1] == "https://cp/generate_204"                # сначала контроль туннеля
    assert "--curves" in ex.calls[1][0] and "X25519" in ex.calls[1][0] and "--tlsv1.3" in ex.calls[1][0]


def test_run_target_broken_tunnel_is_not_names_fault():
    ex = TargetEx({"https://cp/generate_204": (97, "", "socks fail")})
    res = names.run_target(ex, SPEC, "direct", "", ["a.example.org"], "https://cp/generate_204")
    assert res["a.example.org"].status == "skipped" and "туннель сервера не работает" in res["a.example.org"].detail


def test_run_target_core_not_ready():
    ex = TargetEx({}, Core(ready=False))
    res = names.run_target(ex, SPEC, "direct", "", ["a.example.org"], "https://cp/x")
    assert res["a.example.org"].status == "skipped" and "xray: failed" in res["a.example.org"].detail and ex.core.stopped


def test_dig_uses_path_and_reports_missing_executable(monkeypatch, caplog):
    run = Mock(return_value=Mock(stdout="192.0.2.1\n"))
    monkeypatch.setattr(names.subprocess, "run", run)
    monkeypatch.setattr(shutil, "which", lambda name: "/opt/tools/" + name)
    assert names.dig("A", "node.example.org") == ["192.0.2.1"]
    assert run.call_args.args[0][0] == "/opt/tools/dig"
    monkeypatch.setattr(shutil, "which", lambda name: None)
    assert names.dig("A", "node.example.org") == []
    assert "dig" in caplog.text and "PATH" in caplog.text and run.call_count == 1


def test_parse_cymru():
    assert names.parse_cymru_origin('"13238 64499 | 198.51.100.0/24 | RU | ripencc | 2008-02-15"') == "AS13238"
    assert names.parse_cymru_origin("") == ""
    assert names.parse_cymru_name('"13238 | RU | ripencc | 2004-04-07 | YANDEX, RU"') == "YANDEX"


def test_whitelist_status():
    wl = {"site.example.org", "sample.example.org", "api-maps.sample.example.org"}
    assert names.whitelist_status("site.example.org", wl) == "да"
    assert names.whitelist_status("strm.sample.example.org", wl) == "родитель в списке"
    assert names.whitelist_status("social.example.org", wl) == "нет"


def snap_server(name, sni_by_transport):
    eps = {k: Endpoint(k, i, sni=v) for i, (k, v) in enumerate(sni_by_transport.items())}
    return replace(srv(name, "RU"), snapshot=snapshot_to_json(eps))


def test_used_by_from_snapshots():
    servers = [snap_server("ru01", {"tcp-reality": "site.example.org", "xhttp-reality": "strm.sample.example.org"}),
               snap_server("ru02", {"xhttp-reality": "strm.sample.example.org"}), srv("es02", "EE")]
    assert names.used_by("strm.sample.example.org", servers) == ["ru01: xhttp-reality", "ru02: xhttp-reality"]
    assert names.used_by("social.example.org", servers) == []


def lookup(a=None, wl=frozenset({"ya.ru"})):
    def whitelist():
        if wl is None:
            raise OSError("нет кэша")
        return set(wl)

    def txt(q):
        return ['"13238 | 198.51.100.0/24 | RU"'] if "origin" in q else ['"13238 | RU | ripencc | 2004 | YANDEX, RU"']
    return names.Lookup(a=a or (lambda n: ["198.51.100.27"]), txt=txt, whitelist=whitelist)


def test_gather_info_asn_rule_rpz_and_failures(monkeypatch):
    monkeypatch.setattr(names, "is_private", lambda addr: addr.startswith("10."))
    info = names.gather_info(["ya.ru", "mc.yandex.ru", "xhttp.example.org"], [],
                             lookup(a=lambda n: ["10.0.0.27"] if n == "mc.yandex.ru" else ["198.51.100.27"]), True)
    assert (info["ya.ru"]["asn"], info["ya.ru"]["as_name"], info["ya.ru"]["rule_ok"]) == ("AS13238", "YANDEX", True)
    assert info["ya.ru"]["whitelist"] == "да" and info["ya.ru"]["rpz"] is False
    assert info["mc.yandex.ru"]["rpz"] is True and info["mc.yandex.ru"]["asn"] == "?"
    assert info["xhttp.example.org"]["rule_ok"] is False                         # не .ru
    broken = names.gather_info(["a.ru"], [], lookup(a=lambda n: 1 / 0, wl=None), False)
    assert broken["a.ru"]["whitelist"] == "?" and broken["a.ru"]["rpz"] is None and broken["a.ru"]["rule_ok"] is None


def test_load_whitelist_caches_for_a_day(tmp_path):
    cache, calls = tmp_path / "wl.txt", []

    def curl(args, timeout, stdin=""):
        calls.append(args)
        return 0, "# list\nsite.example.org\nsample.example.org\n", "", 0.1

    def failing(args, timeout, stdin=""):
        return 22, "", "404", 0.1
    assert names.load_whitelist(cache, curl, now_ts=0.0) == {"site.example.org", "sample.example.org"}     # кэша нет — качает
    mtime = cache.stat().st_mtime
    names.load_whitelist(cache, curl, now_ts=mtime + 60)
    assert len(calls) == 1                                                           # кэш свежий
    assert names.load_whitelist(cache, failing, now_ts=mtime + 86401) == {"site.example.org", "sample.example.org"}  # старый кэш
    with pytest.raises(OSError):
        names.load_whitelist(tmp_path / "none.txt", failing, now_ts=0.0)


def cell(name, part, channel, server, status, state="done", detail=""):
    return {"name": name, "part": part, "channel": channel, "server": server, "state": state,
            "status": status, "detail": detail}


TITLES = {"home": "Дом", "megafon": "МегаФон", "mts": "МТС"}


def test_verdict_groups_reasons_by_channel():
    cells = ([cell("cdn.example.org", "dpi", "megafon", s, "blocked") for s in ["localnode", "node2", "node3", "site2"]]
             + [cell("cdn.example.org", "dpi", "home", "localnode", "ok"),
                cell("cdn.example.org", "target", "home", "localnode", "ok"),
                cell("strm.sample.example.org", "dpi", "megafon", "localnode", "ok"),
                cell("strm.sample.example.org", "target", "home", "localnode", "ok")])
    v = names.verdict(cells, TITLES)
    assert v["cdn.example.org"] == {"kind": "bad", "reasons": ["МегаФон: срезано на рукопожатии (4 серв.)"]}
    assert v["strm.sample.example.org"] == {"kind": "ok", "reasons": []}


def test_verdict_target_failure_partial_and_running():
    v = names.verdict([
        cell("mail.sample.example.org", "target", "home", "ru01", "fail", detail="нет h2: ответ по HTTP/1.1 (через tcp-reality)"),
        cell("a.example.org", "dpi", "mts", "ru01", "skipped"), cell("a.example.org", "dpi", "home", "ru01", "ok"),
        cell("b.example.org", "dpi", "mts", "ru01", "", state="queued"), cell("b.example.org", "dpi", "home", "ru01", "ok"),
        cell("c.example.org", "dpi", "mts", "ru01", "frozen"), cell("c.example.org", "dpi", "home", "ru01", "", state="queued")],
        TITLES)
    assert v["mail.sample.example.org"] == {"kind": "bad", "reasons": ["цель: нет h2 (ru01)"]}
    assert v["a.example.org"]["kind"] == "partial" and "не выполнено ячеек: 1" in v["a.example.org"]["reasons"][0]
    assert v["b.example.org"] == {"kind": "running", "reasons": []}
    assert v["c.example.org"] == {"kind": "bad", "reasons": ["МТС: замерзает на объёме (ru01)"]}   # отказ виден сразу


def test_run_dpi_volume_timeout_is_not_freeze():
    calls = []

    def curl(args, timeout, stdin=""):
        calls.append((args, timeout))
        if not stdin:
            return 0, "302 331", "", 0.2
        return 28, "", "curl не уложился в 105 с", 105.0
    res = names.run_dpi(curl, "direct", "", "a.example.org", "192.0.2.4")
    assert res.status == "skipped" and "объём не измерен" in res.detail
    vol, timeout = calls[1]
    assert "--fail-early" in vol and vol[vol.index("--max-time") + 1] == "10" and timeout > 75


def keepalive_out(first, total, size=331):
    """Строки -w объёма: новое соединение на строке first (сервер закрыл keep-alive)."""
    return "".join(f"302 {size} {1 if i in (0, first) else 0}\n" for i in range(total))


def test_run_dpi_counts_bytes_of_first_connection():
    def curl_for(first):
        def curl(args, timeout, stdin=""):
            if not stdin:
                return 0, "302 331", "", 0.2
            return 0, keepalive_out(first, stdin.count("url = ")), "", 3.0
        return curl
    ok = names.run_dpi(curl_for(101), "direct", "", "a.example.org", "192.0.2.4")     # Apache: MaxKeepAliveRequests 100
    assert ok.status == "ok" and "в первом 32 КБ" in ok.detail
    short = names.run_dpi(curl_for(50), "direct", "", "a.example.org", "192.0.2.4")
    assert short.status == "skipped" and "после 16 КБ" in short.detail


def test_gather_info_stops_lookups_after_budget(monkeypatch):
    monkeypatch.setattr(names, "is_private", lambda addr: addr.startswith("10."))
    t, calls = {"now": 0.0}, []

    def a(n):
        calls.append(n)
        t["now"] += 8.0
        return ["198.51.100.27"]
    info = names.gather_info(["a.example.org", "b.example.org", "c.example.org", "d.example.org"], [], lookup(a=a), False, budget=20.0,
                             clock=lambda: t["now"])
    assert info["a.example.org"]["asn"] == "AS13238" and info["d.example.org"]["asn"] == "?" and "d.example.org" not in calls


def test_load_whitelist_failure_keeps_old_cache_quiet_for_a_day(tmp_path):
    cache, calls = tmp_path / "wl.txt", []
    cache.write_text("site.example.org\n", encoding="utf-8")
    old = cache.stat().st_mtime

    def failing(args, timeout, stdin=""):
        calls.append(args)
        return 22, "", "404", 0.1
    assert names.load_whitelist(cache, failing, now_ts=old + 86401) == {"site.example.org"}
    assert names.load_whitelist(cache, failing, now_ts=old + 86401 + 60) == {"site.example.org"}
    assert len(calls) == 1                         # GitHub недоступен — следующая форма не ждёт его снова


def test_verdict_without_target_part_is_partial():
    v = names.verdict([cell("a.example.org", "dpi", "mts", "ru01", "ok")], TITLES)
    assert v["a.example.org"]["kind"] == "partial" and "цель не проверялась" in v["a.example.org"]["reasons"][0]
