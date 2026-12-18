import socket
import ssl
import struct

import pytest

from subs.checks.calibrate import client_hellos


def client_hello_bytes(sni):
    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = ctx.wrap_bio(incoming, outgoing, server_hostname=sni)
    with pytest.raises(ssl.SSLWantReadError):
        tls.do_handshake()
    return outgoing.read()


def pcap(packets, dport=443):
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    seq = 0
    for i, (src, sport, payload) in enumerate(packets):
        tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, 0, 5 << 4, 0x18, 65535, 0, 0)
        seq += len(payload)
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp) + len(payload), i, 0, 64, 6, 0,
                         socket.inet_aton(src), socket.inet_aton("203.0.113.1"))
        frame = b"\x00" * 12 + b"\x08\x00" + ip + tcp + payload
        out += struct.pack("<IIII", 1000 + i, 0, len(frame), len(frame)) + frame
    return out


def test_client_hello_reassembled_from_two_segments():
    hello = client_hello_bytes("vtt.example.org")
    [h] = client_hellos(pcap([("198.51.100.17", 50001, hello[:100]), ("198.51.100.17", 50001, hello[100:])]))
    assert (h.src, h.sport, h.sni, h.length) == ("198.51.100.17", 50001, "vtt.example.org", len(hello))
    assert h.ja3.startswith("771,")
    exts = h.ja3.split(",")[2].split("-")
    assert h.ja3n.split(",")[2] == "-".join(sorted(exts, key=int))
    assert len(h.ja3n_md5) == 32


def test_non_tls_and_other_ports_are_ignored():
    hello = client_hello_bytes("a.example")
    assert client_hellos(pcap([("192.0.2.43", 5, b"GET / HTTP/1.1\r\n\r\n")])) == []
    assert client_hellos(pcap([("192.0.2.43", 6, hello)], dport=8443)) == []


def test_vlan_ipv6_reordered_and_retransmitted_client_hello():
    hello = client_hello_bytes("node.example.org")
    capture = pcap([])
    src = socket.inet_pton(socket.AF_INET6, "2001:db8::1")
    dst = socket.inet_pton(socket.AF_INET6, "2001:db8::2")
    for offset, chunk in [(90, hello[90:]), (90, hello[90:]), (0, hello[:100])]:
        tcp = struct.pack("!HHIIBBHHH", 50000, 443, 100 + offset, 0, 5 << 4, 0x18, 65535, 0, 0)
        ip = struct.pack("!IHBB16s16s", 6 << 28, len(tcp) + len(chunk), 6, 32, src, dst)
        frame = bytes(12) + bytes.fromhex("8100000186dd") + ip + tcp + chunk
        capture += struct.pack("<IIII", 1000, 0, len(frame), len(frame)) + frame
    [result] = client_hellos(capture)
    assert result.src == "2001:db8::1" and result.alpn == ["h2", "http/1.1"]
    assert result.sni == "node.example.org"


def test_rejects_non_pcap():
    with pytest.raises(ValueError):
        client_hellos(b"garbage-garbage-garbage")


def test_traffic_requires_positive_count_and_successful_request(monkeypatch, capsys):
    from types import SimpleNamespace
    from subs.checks import calibrate, proc
    from datetime import datetime
    monkeypatch.setattr(calibrate, "datetime", SimpleNamespace(now=lambda: datetime(2026, 10, 1, 12)))
    monkeypatch.setattr(proc, "ready_core", lambda *a: (SimpleNamespace(stop=lambda: None), 1080))
    monkeypatch.setattr(proc.SubprocessExec, "curl", lambda *a: (28, "000", "", 15))
    args = ["traffic", "--link", "vless://00000000-0000-0000-0000-000000000001@node.example.org:443",
            "--client", "happ", "--core-bin", "test", "--count"]
    for count in (0, -1):
        assert calibrate.main([*args, str(count)]) == 2
    assert calibrate.main([*args, "1"]) == 1
    assert "0 из 1" in capsys.readouterr().out
