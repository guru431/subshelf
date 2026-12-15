import json
import socket
import threading
import time

from subs.checks.reach import (CONTROLS, Reach, Target, probe_all, report, summary, targets, tls_probe,
                               verdict, write_status)
from subs.checks.runner import Stage

SERVERS = [("ru01", "ru01.nodes.example.org"), ("es02", "es02.nodes.example.org"), ("нетдомена", "")]


class Probe:
    """Подменяет tls_probe: проходит только то, что в passing."""

    def __init__(self, passing):
        self.passing, self.calls = set(passing), []

    def __call__(self, kind, address, host, port, timeout=6.0):
        self.calls.append((kind, address, host, port))
        ok = host in self.passing
        return Stage(ok, 0.05, "" if ok else f"TCP до {host}:{port} не проходит: таймаут")


def test_targets_skips_servers_without_domain():
    t = targets(SERVERS)
    assert [x.name for x in t if x.role == "server"] == ["ru01", "es02"]   # «нетдомена» выпал
    assert [x.role for x in t[-2:]] == ["open", "closed"]
    assert all(x.port == 443 for x in t)
    assert [x.port for x in targets(SERVERS, 8443) if x.role == "server"] == [8443, 8443]


def test_verdict_three_outcomes():
    def res(open_ok, closed_ok):
        return [Reach(c, open_ok if c.role == "open" else closed_ok, 0.1) for c in CONTROLS]

    assert verdict(res(False, False)) == "dead"      # не прошёл даже белый контроль
    assert verdict(res(True, True)) == "open"        # прошёл заведомо «чёрный» — фильтра нет
    assert verdict(res(True, False)) == "zone"       # белый прошёл, чёрный нет — зона
    assert verdict(res(False, True)) == "dead"       # мёртвый канал важнее: про зону говорить нечего


def test_probe_all_passes_channel_and_collects():
    p = Probe({"ru01.nodes.example.org", "ya.ru"})
    out = probe_all(p, "socks", "192.0.2.23:34032", targets(SERVERS))
    assert {(c[0], c[1]) for c in p.calls} == {("socks", "192.0.2.23:34032")}
    assert {r.target.name: r.ok for r in out} == {
        "ru01": True, "es02": False, "контроль ya.ru": True, "контроль ipinfo.io": False}


def _server(handler) -> tuple[str, int, socket.socket]:
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    threading.Thread(target=handler, args=(srv,), daemon=True).start()
    return "127.0.0.1", srv.getsockname()[1], srv


def test_tls_probe_needs_an_answer_not_just_a_connect():
    """Открытое соединение без ответа на ClientHello — это не «проходит»: ровно так врёт SOCKS модема."""
    def silent(srv):
        conn, _ = srv.accept()
        import time as t
        t.sleep(2)          # принял и молчит
        conn.close()

    host, port, srv = _server(silent)
    try:
        s = tls_probe("direct", "", host, port, timeout=0.4)
        assert not s.ok and "ответа на ClientHello нет" in s.detail
    finally:
        srv.close()


def test_tls_probe_counts_any_reply_as_reachable():
    """Ответ не по правилам TLS всё равно доказывает, что путь есть."""
    def rude(srv):
        conn, _ = srv.accept()
        conn.sendall(b"nope\r\n")
        conn.close()

    host, port, srv = _server(rude)
    try:
        s = tls_probe("direct", "", host, port, timeout=0.4)
        assert s.ok and s.detail          # причина указана, но адрес считается достижимым
    finally:
        srv.close()


def test_tls_probe_reports_closed_port():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    srv.close()                 # порт никто не слушает
    s = tls_probe("direct", "", "127.0.0.1", port, timeout=0.4)
    assert not s.ok and "не открылось" in s.detail


def socks_server(reply=0, answer=b"", hang=False):
    """SOCKS5 канала на одно соединение: отвечает кодом reply и шлёт answer; без answer — принял и молчит."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def serve():
        with srv:                       # слушатель закрывает сам поток: тест на него не ссылается (-W error)
            conn, _ = srv.accept()
        with conn:
            if not hang:
                conn.recv(3)
                conn.sendall(b"\x05\x00")
                conn.recv(300)
                conn.sendall(bytes([5, reply, 0, 1]) + socket.inet_aton("127.0.0.1") + (80).to_bytes(2, "big"))
                if answer:
                    conn.recv(4096)
                    conn.sendall(answer)
                    return
            time.sleep(2)
    threading.Thread(target=serve, daemon=True).start()
    return f"127.0.0.1:{srv.getsockname()[1]}"


def test_tls_probe_does_not_trust_socks_reply():
    """Модем в зоне «белых списков»: SOCKS ответил «успех», а сервер молчит — на этом стадия net была слепа."""
    s = tls_probe("socks", socks_server(), "vtt.es02.nodes.example.org", 443, timeout=0.4)
    assert not s.ok and "ответа на ClientHello нет" in s.detail
    assert tls_probe("socks", socks_server(answer=b"nope\r\n"), "vtt.es02.nodes.example.org", 443, timeout=0.4).ok


def test_tls_probe_reports_socks_refusal_and_hung_proxy():
    r = tls_probe("socks", socks_server(reply=4), "vtr.local.example.org", 443, timeout=0.4)
    assert not r.ok and "узел недоступен" in r.detail
    t0 = time.monotonic()
    r = tls_probe("socks", socks_server(hang=True), "vtt.es02.nodes.example.org", 443, timeout=0.4)
    assert not r.ok and "не открылось" in r.detail and time.monotonic() - t0 < 2


def test_summary_counts_only_servers():
    out = probe_all(Probe({"ru01.nodes.example.org", "ya.ru"}), "socks", "x:1", targets(SERVERS))
    d = summary("backup", out, "2026-10-12T21:30:00")
    assert d["verdict"] == "zone" and d["servers_total"] == 2 and d["servers_passed"] == 1
    assert d["passed"] == ["ru01"] and d["failed"] == ["es02"]


def test_write_status_one_file_per_channel(tmp_path):
    d = summary("backup", probe_all(Probe({"ya.ru"}), "socks", "x:1", targets(SERVERS)), "2026-10-12T21:30:00")
    path = write_status(tmp_path / "status", d)
    assert path.name == "reach-backup.json"
    assert json.loads(path.read_text(encoding="utf-8"))["servers_passed"] == 0
    assert [p.name for p in path.parent.iterdir()] == ["reach-backup.json"]   # tmp не остался


def test_report_shows_verdict_and_reason():
    out = probe_all(Probe({"ya.ru"}), "socks", "x:1", targets(SERVERS))
    text = report(summary("backup", out, "2026-10-12T21:30:00"), out)
    assert "зона «белых списков» включена" in text and "прошло 0 из 2" in text
    assert "- ru01" in text and "не проходит" in text and "+ контроль ya.ru" in text
