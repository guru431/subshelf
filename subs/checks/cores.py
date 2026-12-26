"""Параметры ссылки + канал → конфиг клиентского ядра — так, как его собрал бы сам клиент.

Контракт: в конфиг идёт только то, что есть в ссылке (стандарт ссылок VLESS, XTLS/Xray-core
discussion #716). Нет `fp` в ссылке — нет его и в конфиге: ядро поступает так же, как у человека.
Исключения — то, без чего ядро не работает и что клиент подставляет сам (подтверждается
калибровкой 2026-10-02): `encryption=none` у VLESS и uTLS у REALITY в sing-box."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from .parse import LinkSpec
from .proxy import HTTP_KINDS, http_proxy


@dataclass(frozen=True)
class Client:
    key: str    # happ | nekobox
    label: str  # H | N — подколонка матрицы
    core: str   # xray | sing-box


CLIENTS: tuple[Client, ...] = (Client("happ", "H", "xray"), Client("nekobox", "N", "sing-box"))
BY_CLIENT = {c.key: c for c in CLIENTS}
# В калибровке NekoBox 1.4.2 не поддерживал XHTTP.
UNSUPPORTED = frozenset({("sing-box", "xhttp")})
# sing-box без uTLS не поднимает REALITY («uTLS is required by reality client»); что подставляет
# NekoBox при пустом fp — параметр исторической калибровки.
SINGBOX_REALITY_FP = "chrome"
# Окружение процесса для воспроизведения ClientHello исторической калибровки 2026-10-02:
# NekoBox 1.4.2 на телефоне для tcp-tls без fp шлёт X25519MLKEM768 и ставит ChaCha20 первым (Go не видит
# AES-ускорения), а sing-box 1.12.19 на debian без этого MLKEM не шлёт и на x86 с AES-NI ставит AES первым
CORE_ENV: dict[str, dict[str, str]] = {"sing-box": {"GODEBUG": "tlsmlkem=1,cpu.aes=off"}}


# Параметры стандарта ссылок, которые ядро проверки не переносит в конфиг (см. xray_config / singbox_config):
# карточка ячейки предупреждает о них — проверка мерит не совсем то, что получит клиент
_IGNORED_BOTH = frozenset({"extra", "headerType", "allowInsecure", "pqv"})
IGNORED = {"xray": _IGNORED_BOTH, "sing-box": _IGNORED_BOTH | {"spx", "mode", "authority", "encryption"}}


def supports(client: Client, spec: LinkSpec) -> bool:
    return (client.core, spec.network) not in UNSUPPORTED


def xray_config(spec: LinkSpec, kind: str, address: str, port: int, user: str, password: str) -> dict:
    p = spec.params
    account = {"id": spec.uuid, "encryption": p.get("encryption") or "none"}
    if p.get("flow"):
        account["flow"] = p["flow"]
    stream: dict = {"network": spec.network, "security": spec.security}
    if spec.security == "tls":
        tls: dict = {"serverName": p.get("sni") or spec.host}
        if p.get("fp"):
            tls["fingerprint"] = p["fp"]
        if p.get("alpn"):
            tls["alpn"] = p["alpn"].split(",")
        stream["tlsSettings"] = tls
    elif spec.security == "reality":
        reality: dict = {"serverName": p.get("sni", ""), "publicKey": p.get("pbk", ""),
                         "shortId": p.get("sid", "")}
        if p.get("fp"):
            reality["fingerprint"] = p["fp"]
        if p.get("spx"):
            reality["spiderX"] = p["spx"]
        stream["realitySettings"] = reality
    if spec.network == "ws":
        ws = {"path": p.get("path") or "/"}
        if p.get("host"):
            ws["host"] = p["host"]
        stream["wsSettings"] = ws
    elif spec.network == "grpc":
        grpc: dict = {"serviceName": p.get("serviceName", "")}
        if p.get("mode") == "multi":
            grpc["multiMode"] = True
        if p.get("authority"):
            grpc["authority"] = p["authority"]
        stream["grpcSettings"] = grpc
    elif spec.network == "xhttp":
        xhttp = {"path": p.get("path") or "/"}
        for k in ("mode", "host"):
            if p.get(k):
                xhttp[k] = p[k]
        stream["xhttpSettings"] = xhttp
    proxy = {"tag": "proxy", "protocol": "vless",
             "settings": {"vnext": [{"address": spec.host, "port": spec.port, "users": [account]}]},
             "streamSettings": stream}
    outbounds = [proxy]
    if kind == "socks":
        from .channels import socks_address
        host, sport = socks_address(address)
        stream["sockopt"] = {"dialerProxy": "channel"}
        outbounds.append({"tag": "channel", "protocol": "socks",
                          "settings": {"servers": [{"address": host, "port": sport}]}})
    elif kind in HTTP_KINDS:
        endpoint = http_proxy(kind, address)
        settings = {"address": endpoint.host, "port": endpoint.port}
        if endpoint.username:
            settings.update({"user": endpoint.username, "pass": endpoint.password})
        channel = {"tag": "channel", "protocol": "http", "settings": settings}
        if kind == "https":
            channel["streamSettings"] = {
                "security": "tls", "tlsSettings": {"serverName": endpoint.host, "alpn": ["http/1.1"]}}
        stream["sockopt"] = {"dialerProxy": "channel"}
        outbounds.append(channel)
    elif kind == "bind":
        proxy["sendThrough"] = address
    return {"log": {"loglevel": "warning"},
            "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": port, "protocol": "socks",
                          "settings": {"auth": "password", "accounts": [{"user": user, "pass": password}],
                                       "udp": False}}],
            "outbounds": outbounds}


def singbox_config(spec: LinkSpec, kind: str, address: str, port: int, user: str, password: str) -> dict:
    if spec.network == "xhttp":
        raise ValueError("sing-box (NekoBox) не поддерживает xhttp")
    p = spec.params
    proxy: dict = {"type": "vless", "tag": "proxy", "server": spec.host, "server_port": spec.port,
                   "uuid": spec.uuid}
    if p.get("flow"):
        proxy["flow"] = p["flow"]
    if spec.security in ("tls", "reality"):
        server_name = p.get("sni", "") if spec.security == "reality" else p.get("sni") or spec.host
        tls: dict = {"enabled": True, "server_name": server_name}
        fp = p.get("fp", "")
        if spec.security == "reality":
            tls["reality"] = {"enabled": True, "public_key": p.get("pbk", ""), "short_id": p.get("sid", "")}
            fp = fp or SINGBOX_REALITY_FP
        if fp:
            tls["utls"] = {"enabled": True, "fingerprint": fp}
        if p.get("alpn"):
            tls["alpn"] = p["alpn"].split(",")
        proxy["tls"] = tls
    if spec.network == "ws":
        ws: dict = {"type": "ws", "path": p.get("path") or "/"}
        if p.get("host"):
            ws["headers"] = {"Host": p["host"]}
        proxy["transport"] = ws
    elif spec.network == "grpc":
        proxy["transport"] = {"type": "grpc", "service_name": p.get("serviceName", "")}
    outbounds = [proxy]
    if kind == "socks":
        from .channels import socks_address
        host, sport = socks_address(address)
        proxy["detour"] = "channel"
        outbounds.append({"type": "socks", "tag": "channel", "server": host, "server_port": sport,
                          "version": "5"})
    elif kind in HTTP_KINDS:
        endpoint = http_proxy(kind, address)
        channel = {"type": "http", "tag": "channel", "server": endpoint.host, "server_port": endpoint.port}
        if endpoint.username:
            channel.update(username=endpoint.username, password=endpoint.password)
        if kind == "https":
            channel["tls"] = {"enabled": True, "server_name": endpoint.host}
        proxy["detour"] = "channel"
        outbounds.append(channel)
    elif kind == "bind":
        proxy[f"inet{ipaddress.ip_address(address).version}_bind_address"] = address
    return {"log": {"level": "warn"},
            "inbounds": [{"type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": port,
                          "users": [{"username": user, "password": password}]}],
            "outbounds": outbounds,
            # исходящему с именем сервера нужен резолвер: в 1.12 без него предупреждение, с 1.14 — ошибка
            "dns": {"servers": [{"type": "local", "tag": "local"}]},
            "route": {"final": "proxy", "default_domain_resolver": "local"}}


def build_config(client: Client, spec: LinkSpec, kind: str, address: str, port: int, user: str,
                 password: str) -> dict:
    make = xray_config if client.core == "xray" else singbox_config
    return make(spec, kind, address, port, user, password)
