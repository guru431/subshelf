"""Канал: самопроверка выхода, подписка через канал и туннель для пробы сети."""
from __future__ import annotations

import base64
import http.client
import ipaddress
import json
import re
import socket
import time

from .asn import local_networks, lookup_asn, normalize_asn

from ..config import public_host
from ..diagnostics import redact
from dataclasses import dataclass
from typing import Callable

from .proc import curl_config
from .proxy import HTTP_KINDS, HTTPProxy, authority, http_proxy

Curl = Callable[..., tuple[int, str, str, float]]   # (args, timeout, stdin="") — как Exec.curl
EGRESS_URLS = ("https://ipinfo.io/json", "https://api.ip.sb/geoip")
# Все источники IP опрашиваем через проверяемый канал. Только ASN уже
# подтверждённого публичного адреса можно запросить напрямую.
ZONE_IP_URL = "https://yandex.ru/internet/api/v0/ip"
IP_ECHO_URLS = (ZONE_IP_URL, "https://checkip.amazonaws.com/", "https://ifconfig.me/ip")
ASN_BY_IP_URLS = ("https://ipinfo.io/{ip}/json", "https://api.ip.sb/geoip/{ip}")
SOCKS_REPLIES = {1: "общий отказ", 2: "запрещено правилами", 3: "сеть недоступна",
                 4: "узел недоступен (или имя не резолвится)", 5: "соединение отклонено",
                 6: "истёк TTL", 7: "команда не поддерживается", 8: "тип адреса не поддерживается"}


@dataclass
class Egress:
    ok: bool
    ip: str = ""
    asn: str = ""
    org: str = ""
    detail: str = ""


class SocksError(Exception):
    pass


def curl_route(kind: str, address: str, *, remote_dns: bool = True) -> list[str]:
    if kind == "socks":
        scheme = "socks5h" if remote_dns else "socks5"
        return ["--proxy", f"{scheme}://{address}"]
    if kind in HTTP_KINDS:
        return ["--noproxy", "", "--proxytunnel", "--proxy-basic"]
    if kind == "bind":
        return ["--interface", address]
    return []


def curl_proxy_config(kind: str, address: str) -> str:
    # URI экранирует логин и пароль, конфиг передаёт его через stdin.
    if kind not in HTTP_KINDS:
        return ""
    proxy = http_proxy(kind, address)
    options = {"proxy": f"{kind}://{proxy.endpoint}"}
    if proxy.username:
        options["proxy-user"] = f"{proxy.username}:{proxy.password}"
    return curl_config(options)


def expect_matches(expect: str, ip: str, asn: str) -> bool:
    what, _, value = expect.partition(":")
    if what == "ip":
        try:
            return ipaddress.ip_address(ip) == ipaddress.ip_address(value)
        except ValueError:
            return False
    if what == "asn":
        return bool(value) and asn.upper() == value.upper()
    return False


def normalize_expect(expect: str, *, required: bool = True) -> str:
    expect = expect.strip()
    if expect in {"", "asn:", "ip:"} and not required:
        return ""
    prefix, _, value = expect.partition(":")
    if prefix == "ip":
        try:
            return f"ip:{ipaddress.ip_address(value)}"
        except ValueError:
            pass
    elif prefix == "asn" and (asn := normalize_asn(value)):
        return f"asn:{asn}"
    raise ValueError("Укажите ожидаемый выход ip:<адрес> или asn:AS<номер>")


def socks_address(address: str) -> tuple[str, int]:
    host, _, port = address.rpartition(":")
    if not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
        raise ValueError("Адрес SOCKS-канала: хост:порт, порт от 1 до 65535")
    if host.startswith("[") and host.endswith("]"):
        host = str(ipaddress.IPv6Address(host[1:-1]))
    elif not re.fullmatch(r"[A-Za-z0-9.-]+", host):
        raise ValueError("Адрес SOCKS-канала: домен, IPv4 или IPv6 в квадратных скобках")
    return host, int(port)


def normalize_address(kind: str, address: str) -> str:
    address = address.strip()
    if kind == "socks":
        host, port = socks_address(address)
        return f"[{host}]:{port}" if ":" in host else f"{host.lower()}:{port}"
    if kind in HTTP_KINDS:
        return http_proxy(kind, address).url
    if kind == "bind":
        return str(ipaddress.ip_address(address))
    if address:
        raise ValueError("Для прямого канала адрес прокси не задаётся")
    return ""


def parse_egress(body: str) -> tuple[str, str, str]:
    d = json.loads(body)
    ip = d.get("ip", "")
    if "org" in d:                                  # ipinfo.io: "org": "AS8359 MTS PJSC"
        org = d["org"] or ""
        asn = org.split()[0] if org.startswith("AS") else ""
    else:                                           # api.ip.sb: "asn": 8359
        asn = f"AS{d['asn']}" if d.get("asn") else ""
        org = d.get("asn_organization") or d.get("organization") or ""
    return ip, asn, org


def _public_ip(value: str) -> str:
    if not isinstance(value, str) or "%" in value:
        raise ValueError("ожидался IP-адрес без идентификатора интерфейса")
    ip = str(ipaddress.ip_address(value.strip()))
    if not public_host(ip):
        raise ValueError("получен непубличный IP-адрес")
    return ip


def _ask(curl: Curl, route: list[str], urls, errors: list[str], *, config="", need_asn=False,
         same_ip="") -> tuple[str, str, str] | None:
    """Первый сервис, ответивший адресом: (ip, asn, org)."""
    partial = None
    # Leave room for both ASN services after the IP-only fallbacks.
    limit = 3 if same_ip else 8
    for url in urls:
        rc, out, err, _ = curl(["-sS", "--fail", "--max-time", str(limit), *route, url], limit + 1, config)
        if rc != 0:
            errors.append(f"{url}: curl rc={rc} {err.strip()}")
            continue
        try:
            ip, asn, org = parse_egress(out)
            if ip:
                ip = _public_ip(ip)
        except (ValueError, KeyError, AttributeError) as e:
            errors.append(f"{url}: {e}")
            continue
        if not ip:                                  # ответ без адреса (лимит, ошибка сервиса) — к запасному
            errors.append(f"{url}: в ответе нет адреса")
            continue
        if same_ip and same_ip != ip:
            continue
        if need_asn and not asn:
            same_ip = ip
            partial = (ip, "", org)
            continue
        return ip, asn, org
    return partial


def _zone_ip(curl: Curl, route: list[str], errors: list[str], config: str) -> str:
    for url in IP_ECHO_URLS:
        rc, out, err, _ = curl(["-sS", "--fail", "--max-time", "4", *route, url], 5, config)
        if rc != 0:
            errors.append(f"{url}: curl rc={rc} {err.strip()}")
            continue
        try:
            return _public_ip(json.loads(out) if url == ZONE_IP_URL else out)
        except ValueError:
            errors.append(f"{url}: в ответе нет публичного IP-адреса")
    return ""


def check_egress(curl: Curl, kind: str, address: str, expect: str, *, need_asn=False) -> Egress:
    deadline = time.monotonic() + 35
    run = curl
    secret = http_proxy(kind, address).password if kind in HTTP_KINDS else ""

    def curl(args, timeout, stdin):
        left = deadline - time.monotonic()
        if left <= 0:
            return 28, "", "Истёк срок проверки", 0
        rc, out, err, secs = run(args, min(timeout, left), stdin)
        return rc, out, redact(err, secret), secs
    if expect:
        try:
            expect = normalize_expect(expect)
        except ValueError as error:
            return Egress(False, detail=str(error))
    errors: list[str] = []
    route = curl_route(kind, address)
    config = curl_proxy_config(kind, address)
    need_asn = need_asn or expect.startswith("asn:")
    networks = local_networks()
    found = (_ask(curl, route, EGRESS_URLS, errors, config=config, need_asn=need_asn)
             if networks is None else None)
    if found is None:
        ip = _zone_ip(curl, route, errors, config)
        if not ip:
            return Egress(False, detail="; ".join(errors))
        found = ip, "", ""
    if networks is not None:
        asn, title = lookup_asn(networks, ip)
        found = (ip, "" if asn == "?" else asn, title)
    elif not found[1] and (need_asn or not expect):
        ip = str(ipaddress.ip_address(found[0]))
        found = _ask(curl, [], [u.format(ip=ip) for u in ASN_BY_IP_URLS], errors,
                     need_asn=True, same_ip=ip) or found
    if need_asn and not found[1]:
        return Egress(False, *found, detail=f"выход {found[0]}: нет данных об ASN, ожидался {expect}. "
                      + "; ".join(errors))
    ip, asn, org = found
    if expect_matches(expect, ip, asn):
        return Egress(True, ip, asn, org)
    detail = f"выход {ip} {asn}".rstrip() + f", ожидался {expect}"
    if not asn and errors:                          # чей адрес — узнать не вышло: причины рядом
        detail += f" ({'; '.join(errors)})"
    return Egress(False, ip, asn, org, detail)


def fetch_subscription(curl: Curl, kind: str, address: str, url: str, user_agent: str) -> tuple[str | None, str]:
    config = curl_proxy_config(kind, address) + curl_config({"url": url, "user-agent": user_agent})
    rc, out, err, _ = curl(["-sS", "--fail", "--max-time", "20", *curl_route(kind, address)], 25,
                           config)
    if rc == 0 and out.strip():
        return out, ""
    secret = http_proxy(kind, address).password if kind in HTTP_KINDS else ""
    return None, redact(f"curl rc={rc} {err.strip()}".strip(), secret, url.rsplit("/", 1)[-1])


def http_connect(sock: socket.socket, proxy: HTTPProxy, host: str, port: int) -> None:
    try:
        target = authority(host.strip("[]").encode("idna").decode("ascii"), port)
    except UnicodeError:
        raise OSError("CONNECT: неверный адрес цели") from None
    if not re.fullmatch(r"[A-Za-z0-9.:[\]%-]+", target):
        raise OSError("CONNECT: неверный адрес цели")
    request = f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n"
    if proxy.username:
        credentials = f"{proxy.username}:{proxy.password}".encode()
        request += f"Proxy-Authorization: Basic {base64.b64encode(credentials).decode('ascii')}\r\n"
    sock.sendall((request + "\r\n").encode("ascii"))
    try:
        with http.client.HTTPResponse(sock, method="CONNECT") as response:
            response.begin()
            status = response.status
    except http.client.HTTPException:
        raise OSError("CONNECT: некорректный ответ прокси") from None
    if status == 407:
        raise OSError("CONNECT: прокси требует действительный логин и пароль (HTTP 407)")
    if not 200 <= status < 300:
        raise OSError(f"CONNECT: прокси отклонил туннель (HTTP {status})")


def _recv(s: socket.socket, n: int, deadline=None) -> bytes:
    buf = b""
    while len(buf) < n:
        if deadline is not None:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError
            s.settimeout(left)
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise SocksError("SOCKS5: прокси закрыл соединение")
        buf += chunk
    return buf


def socks5_connect(s: socket.socket, host: str, port: int, *, deadline=None) -> None:
    literal = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    try:
        address = ipaddress.ip_address(literal)
    except ValueError:
        try:
            name = host.encode("idna")
        except UnicodeError as e:
            raise SocksError("SOCKS5: неверное доменное имя") from e
        if not 1 <= len(name) <= 255:
            raise SocksError("SOCKS5: неверная длина доменного имени")
        target = b"\x03" + bytes([len(name)]) + name
    else:
        target = bytes([1 if address.version == 4 else 4]) + address.packed
    s.sendall(b"\x05\x01\x00")
    if _recv(s, 2, deadline) != b"\x05\x00":
        raise SocksError("SOCKS5: прокси не принял вход без пароля")
    s.sendall(b"\x05\x01\x00" + target + port.to_bytes(2, "big"))
    reply = _recv(s, 4, deadline)
    if reply[1] != 0:
        raise SocksError(f"SOCKS5: {SOCKS_REPLIES.get(reply[1], f'код {reply[1]}')}")
    size = {1: 4, 4: 16}.get(reply[3])
    if size is None:
        size = _recv(s, 1, deadline)[0]
    _recv(s, size + 2, deadline)
