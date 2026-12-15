import socket
import ssl
import struct

import pytest

from subs.checks.calibrate import client_hellos


def client_hello_bytes(sni):
    ctx = ssl.create_default_context()
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = ctx.wrap_bio(incoming, outgoing, server_hostname=sni)
    with pytest.raises(ssl.SSLWantReadError):
        tls.do_handshake()
    return outgoing.read()


def pcap(packets, dport=443):
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for i, (src, sport, payload) in enumerate(packets):
        tcp = struct.pack("!HHIIBBHHH", sport, dport, i, 0, 5 << 4, 0x18, 65535, 0, 0)
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp) + len(payload), i, 0, 64, 6, 0,
                         socket.inet_aton(src), socket.inet_aton("10.0.0.1"))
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
    assert client_hellos(pcap([("1.2.3.4", 5, b"GET / HTTP/1.1\r\n\r\n")])) == []
    assert client_hellos(pcap([("1.2.3.4", 6, hello)], dport=8443)) == []


def test_rejects_non_pcap():
    with pytest.raises(ValueError):
        client_hellos(b"garbage-garbage-garbage")
