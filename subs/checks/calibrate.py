"""Калибровка проверки против реального клиента: ClientHello из захвата на сервере.

  python -m subs.checks.calibrate traffic --link-stdin --client happ --core-bin PATH [--count 6]
  python -m subs.checks.calibrate analyze capture.pcap [--sni vtt.node.example.org --sni tcp.example.org]

traffic — несколько новых соединений через ядро проверки (канал «Дом»); analyze — таблица ClientHello
из pcap (tcpdump -w): длина, SNI, группы, JA3n (JA3 с отсортированными расширениями — устойчив к
перемешиванию расширений в Chrome). Совпали JA3n, группы и длина у проверки и у телефона — калибровка есть.
"""
from __future__ import annotations

import argparse
import hashlib
import secrets
import socket
import struct
import sys
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

GREASE = frozenset(0x0A0A + 0x1010 * i for i in range(16))
LINK_HEADER = {1: (14, 12), 113: (16, 14), 276: (20, 0)}  # linktype → (длина заголовка, смещение ethertype)


@dataclass
class Hello:
    at: float
    src: str
    sport: int
    length: int
    sni: str
    groups: list[int]
    ja3: str
    ja3n: str
    alpn: list[str]

    @property
    def ja3n_md5(self) -> str:
        return hashlib.md5(self.ja3n.encode()).hexdigest()


def _packets(blob: bytes):
    if len(blob) < 24:
        raise ValueError("Неполный заголовок pcap")
    magic = blob[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        e = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        e = ">"
    else:
        raise ValueError("не pcap: нужен файл от tcpdump -w (pcapng не поддерживается)")
    nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    linktype = struct.unpack(e + "I", blob[20:24])[0]
    if linktype not in LINK_HEADER:
        raise ValueError(f"тип канального уровня {linktype} не поддерживается")
    hdr, et = LINK_HEADER[linktype]
    off = 24
    while off + 16 <= len(blob):
        sec, frac, incl, _ = struct.unpack(e + "IIII", blob[off:off + 16])
        frame = blob[off + 16:off + 16 + incl]
        off += 16 + incl
        kind, offset = int.from_bytes(frame[et:et + 2], "big"), hdr
        while kind in (0x8100, 0x88A8):
            kind = int.from_bytes(frame[offset + 2:offset + 4], "big")
            offset += 4
        ip = frame[offset:]
        if kind == 0x0800 and len(ip) >= 20 and ip[9] == 6:
            tcp = ip[(ip[0] & 15) * 4:int.from_bytes(ip[2:4], "big")]
            src, dst = socket.inet_ntoa(ip[12:16]), ip[16:20]
        elif kind == 0x86DD and len(ip) >= 40 and ip[6] == 6:
            tcp = ip[40:40 + int.from_bytes(ip[4:6], "big")]
            src, dst = socket.inet_ntop(socket.AF_INET6, ip[8:24]), ip[24:40]
        else:
            continue
        if len(tcp) < 20 or tcp[12] >> 4 < 5:
            continue
        sport, dport, seq = struct.unpack("!HHI", tcp[:8])
        yield sec + frac / (1e9 if nano else 1e6), src, dst, sport, dport, seq, tcp[(tcp[12] >> 4) * 4:]


def _ja3(version, ciphers, exts, groups, formats, sort_ext=False) -> str:
    def clean(xs):
        return [x for x in xs if x not in GREASE]
    e = sorted(clean(exts)) if sort_ext else clean(exts)
    return ",".join([str(version), "-".join(map(str, clean(ciphers))), "-".join(map(str, e)),
                     "-".join(map(str, clean(groups))), "-".join(map(str, formats))])


def parse_client_hello(rec: bytes) -> dict | None:
    if len(rec) < 9 or rec[0] != 0x16 or rec[5] != 0x01:
        return None
    body = rec[5:5 + int.from_bytes(rec[3:5], "big")]
    try:
        p = 4
        version = int.from_bytes(body[p:p + 2], "big")
        p += 2 + 32
        p += 1 + body[p]
        n = int.from_bytes(body[p:p + 2], "big")
        ciphers = [int.from_bytes(body[i:i + 2], "big") for i in range(p + 2, p + 2 + n, 2)]
        p += 2 + n
        p += 1 + body[p]
        end = p + 2 + int.from_bytes(body[p:p + 2], "big")
        p += 2
        if end > len(body):
            return None
        exts, groups, formats, sni, alpn = [], [], [], "", []
        while p + 4 <= end:
            t = int.from_bytes(body[p:p + 2], "big")
            ln = int.from_bytes(body[p + 2:p + 4], "big")
            data = body[p + 4:p + 4 + ln]
            p += 4 + ln
            exts.append(t)
            if t == 0 and len(data) >= 5:
                sni = data[5:5 + int.from_bytes(data[3:5], "big")].decode("ascii", "replace")
            elif t == 10 and len(data) >= 2:
                size = int.from_bytes(data[:2], "big")
                groups = [int.from_bytes(data[i:i + 2], "big") for i in range(2, 2 + size, 2)]
            elif t == 16:
                pos = 2
                while pos < len(data):
                    size = data[pos]
                    pos += 1
                    if pos + size > len(data):
                        return None
                    alpn.append(data[pos:pos + size].decode("ascii", "replace"))
                    pos += size
            elif t == 11 and data:
                formats = list(data[1:1 + data[0]])
    except IndexError:
        return None
    return {"length": 5 + len(body), "sni": sni, "alpn": alpn, "groups": [g for g in groups if g not in GREASE],
            "ja3": _ja3(version, ciphers, exts, groups, formats),
            "ja3n": _ja3(version, ciphers, exts, groups, formats, sort_ext=True)}


def client_hellos(blob: bytes, port: int = 443) -> list[Hello]:
    streams = {}
    for at, src, dst, sport, dport, seq, payload in _packets(blob):
        if dport != port or not payload:
            continue
        segments = streams.setdefault((src, dst, sport), {})
        if len(segments) < 256 and len(payload) > len(segments.get(seq, (0, b""))[1]):
            segments[seq] = (at, payload)
    out = []
    for (src, _, sport), segments in streams.items():
        buf = bytearray()
        next_seq = 0
        for seq, (at, payload) in sorted(segments.items()):
            if not buf or seq > next_seq:
                if payload[0] != 22:
                    continue
                start, next_seq, buf = at, seq, bytearray()
            buf += payload[next_seq - seq:]
            next_seq = max(next_seq, seq + len(payload))
            if len(buf) >= 5 and len(buf) >= 5 + int.from_bytes(buf[3:5], "big"):
                hello = parse_client_hello(bytes(buf))
                if hello:
                    out.append(Hello(start, src, sport, **hello))
                break
    return sorted(out, key=lambda h: h.at)


def traffic(link: str, client_key: str, core_bin: str, count: int, url: str) -> int:
    from .cores import BY_CLIENT, build_config
    from .parse import parse_vless
    from .proc import CoreNotReady, SubprocessExec, curl_config, ready_core
    if count <= 0:
        print("Количество запросов должно быть положительным")
        return 2
    client = BY_CLIENT[client_key]
    spec = parse_vless(link)
    ex = SubprocessExec({client.core: Path(core_bin)})
    user, password = secrets.token_hex(6), secrets.token_hex(12)
    try:
        core, port = ready_core(ex, client.core, lambda p: build_config(client, spec, "direct", "", p, user, password))
    except (OSError, CoreNotReady) as error:
        print(error)
        return 1
    try:
        proxy = curl_config({"proxy": f"socks5h://{user}:{password}@127.0.0.1:{port}"})   # пароль — не в argv
        succeeded = 0
        for i in range(count):
            rc, out, err, secs = ex.curl(["-sS", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "15", url],
                                         20, proxy)
            print(f"{datetime.now():%H:%M:%S} {client.label} #{i + 1}: HTTP {out.strip() or '—'} rc={rc} "
                  f"{secs:.2f} с {err.strip()}")
            if not rc and out.strip().isdigit() and 200 <= int(out) < 400:
                succeeded += 1
            if i + 1 < count:
                ex.sleep(1)
        print(f"Успешных запросов {succeeded} из {count}")
        return int(not succeeded)
    finally:
        core.stop()


def analyze(path: str, snis: list[str]) -> int:
    hellos = [h for h in client_hellos(Path(path).read_bytes()) if not snis or h.sni in snis]
    print(f"{'время':8} {'источник':21} {'длина':>5}  {'SNI':28} {'JA3n md5':12}  группы  ALPN")
    for h in hellos:
        print(f"{datetime.fromtimestamp(h.at):%H:%M:%S} {h.src + ':' + str(h.sport):21} {h.length:5}  "
              f"{h.sni:28} {h.ja3n_md5[:12]}  {','.join(map(hex, h.groups))}  {','.join(h.alpn)}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m subs.checks.calibrate")
    sub = ap.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("traffic", help="соединения через ядро проверки по прямому каналу")
    link = t.add_mutually_exclusive_group(required=True)
    link.add_argument("--link", help="Для закрытых ссылок используйте --link-stdin")
    link.add_argument("--link-stdin", action="store_true")
    link.add_argument("--link-file", type=Path)
    t.add_argument("--client", choices=("happ", "nekobox"), required=True)
    t.add_argument("--core-bin", required=True)
    t.add_argument("--count", type=int, default=6)
    t.add_argument("--url", default="https://cp.cloudflare.com/generate_204")
    a = sub.add_parser("analyze", help="ClientHello из pcap")
    a.add_argument("pcap")
    a.add_argument("--sni", action="append", default=[])
    args = ap.parse_args(argv)
    if args.cmd == "traffic":
        if args.link_stdin:
            args.link = sys.stdin.readline().strip()
        elif args.link_file:
            args.link = args.link_file.read_text(encoding="utf-8").strip()
        return traffic(args.link, args.client, args.core_bin, args.count, args.url)
    return analyze(args.pcap, args.sni)


if __name__ == "__main__":
    raise SystemExit(main())
