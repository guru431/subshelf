import json
from contextlib import suppress
import socket
import ssl
import threading
import time
from datetime import datetime, timezone
from ipaddress import ip_address
from unittest.mock import Mock

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from subs.checks.reach import (CONTROLS, Reach, probe_all, report, summary, targets, tls_probe,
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
    assert [x.role for x in t[-3:]] == ["open", "closed", "closed"]
    assert all(x.port == 443 for x in t)
    assert [x.port for x in targets(SERVERS, 8443) if x.role == "server"] == [8443, 8443]


def test_verdict_three_outcomes():
    def res(open_ok, closed_ok):
        return [Reach(c, open_ok if c.role == "open" else closed_ok, 0.1) for c in CONTROLS]

    assert verdict(res(False, False)) == "dead"      # не прошёл даже белый контроль
    assert verdict(res(True, True)) == "open"        # прошёл заведомо «чёрный» — фильтра нет
    assert verdict(res(True, False)) == "zone"       # белый прошёл, чёрный нет — зона
    assert verdict(res(False, True)) == "unknown"


def test_probe_all_passes_channel_and_collects():
    p = Probe({"ru01.nodes.example.org", "ya.ru"})
    out = probe_all(p, "socks", "192.0.2.23:34032", targets(SERVERS))
    assert {(c[0], c[1]) for c in p.calls} == {("socks", "192.0.2.23:34032")}
    assert {r.target.name: r.ok for r in out} == {
        "ru01": True, "es02": False, "контроль ya.ru": True, "контроль ipinfo.io": False, "контроль api.ip.sb": False}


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
        with conn:
            with suppress(ConnectionResetError):
                while conn.recv(4096):
                    pass

    host, port, srv = _server(silent)
    try:
        s = tls_probe("direct", "", host, port, timeout=0.4)
        assert not s.ok and s.issue == "timeout"
    finally:
        srv.close()


def test_tls_probe_recognizes_alert_without_reason(monkeypatch):
    sock = Mock()
    monkeypatch.setattr("subs.checks.reach._connect", lambda *args: sock)
    monkeypatch.setattr(ssl.SSLContext, "wrap_socket", Mock(side_effect=ssl.SSLError("tlsv1 alert protocol version")))
    result = tls_probe("direct", "", "target.example.org", 443)
    assert result.ok and "alert protocol version" in result.detail
    sock.close.assert_called_once()


def test_tls_probe_rejects_early_eof():
    def rude(srv):
        conn, _ = srv.accept()
        conn.recv(4096)
        conn.close()

    host, port, srv = _server(rude)
    try:
        s = tls_probe("direct", "", host, port, timeout=0.4)
        assert not s.ok and s.issue == "tls"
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
            with suppress(ConnectionResetError):
                while conn.recv(4096):
                    pass
    threading.Thread(target=serve, daemon=True).start()
    return f"127.0.0.1:{srv.getsockname()[1]}"


def test_tls_probe_does_not_trust_socks_reply():
    """Модем в зоне «белых списков»: SOCKS ответил «успех», а сервер молчит — на этом стадия net была слепа."""
    s = tls_probe("socks", socks_server(), "vtt.es02.nodes.example.org", 443, timeout=0.4)
    assert not s.ok and s.issue in {"timeout", "proxy"}
    alert = b"\x15\x03\x03\x00\x02\x02\x28"
    assert tls_probe("socks", socks_server(answer=alert), "vtt.es02.nodes.example.org", 443, timeout=0.4).ok


def test_tls_probe_reports_socks_refusal_and_hung_proxy():
    r = tls_probe("socks", socks_server(reply=4), "vtr.local.example.org", 443, timeout=0.4)
    assert not r.ok and "узел недоступен" in r.detail
    t0 = time.monotonic()
    r = tls_probe("socks", socks_server(hang=True), "vtt.es02.nodes.example.org", 443, timeout=0.4)
    assert not r.ok and "не открылось" in r.detail and time.monotonic() - t0 < 2


@pytest.fixture
def proxy_tls(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "proxy.example.org")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(datetime(2024, 1, 1, tzinfo=timezone.utc))
            .not_valid_after(datetime(2100, 1, 1, tzinfo=timezone.utc))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip_address("127.0.0.1"))]), False)
            .sign(key, hashes.SHA256()))
    certfile, keyfile = tmp_path / "proxy.pem", tmp_path / "proxy.key"
    certfile.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    keyfile.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(certfile, keyfile)
    return server, ssl.create_default_context(cafile=str(certfile))


@pytest.mark.parametrize(("kind", "reply", "trusted"), [
    ("http", 200, True), ("https", 200, True), ("http", 407, True), ("https", 200, False),
])
def test_tls_probe_through_http_connect(kind, reply, trusted, proxy_tls, monkeypatch):
    server, client = proxy_tls
    if kind == "https" and trusted:
        monkeypatch.setattr(ssl, "create_default_context", lambda: client)
    captured = {}

    def serve(listener):
        conn, _ = listener.accept()
        with conn:
            conn.settimeout(0.75)
            try:
                proxy_socket = server.wrap_socket(conn, server_side=True) if kind == "https" else conn
            except OSError:
                if trusted:
                    raise
                return
            with proxy_socket, proxy_socket.makefile("rb") as request:
                captured["connect"] = request.readline().strip()
                headers = {}
                for line in iter(request.readline, b"\r\n"):
                    if not line:
                        return
                    key, _, value = line.partition(b":")
                    headers[key.lower()] = value.strip()
                captured["authorization"] = headers.get(b"proxy-authorization")
                proxy_socket.sendall(f"HTTP/1.1 {reply} Proxy\r\n\r\n".encode())
                if reply == 200:
                    captured["hello"] = request.read(1)
                    proxy_socket.sendall(b"\x15\x03\x03\x00\x02\x02\x28")

    host, port, listener = _server(serve)
    with listener:
        result = tls_probe(kind, f"user:p%40ss@{host}:{port}", "target.example.org", 443, timeout=0.6)
    if not trusted:
        assert not result.ok and result.issue == "proxy" and captured == {}
        return
    assert captured["connect"] == b"CONNECT target.example.org:443 HTTP/1.1"
    assert captured["authorization"] == b"Basic dXNlcjpwQHNz"
    if reply == 200:
        assert result.ok and captured["hello"] == b"\x16"
    else:
        assert not result.ok and result.issue == "proxy" and "407" in result.detail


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
    assert "возможна фильтрация" in text and "прошло 0 из 2" in text
    assert "- ru01" in text and "не проходит" in text and "+ контроль ya.ru" in text
