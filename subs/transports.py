"""Поддерживаемые VLESS-входы и префиксы их публичных DNS-имён."""
from __future__ import annotations

import json
import os
import re
from dataclasses import replace
from dataclasses import dataclass


@dataclass(frozen=True)
class Transport:
    key: str       # часть email клиента: cl_g-<slug>_VLESS-<key>
    host: str      # публичный адрес: <host>.<domain>:443
    label: str     # подпись в приложении
    network: str   # streamSettings.network
    security: str  # streamSettings.security


# Порядок = порядок записей в подписке и в дашборде: по транспорту, внутри — TLS, затем Reality.
TRANSPORTS: tuple[Transport, ...] = (
    Transport("tcp-tls", "vtt", "TCP TLS", "tcp", "tls"),
    Transport("tcp-reality", "vtr", "TCP Reality", "tcp", "reality"),
    Transport("xhttp-tls", "vxt", "XHTTP TLS", "xhttp", "tls"),
    Transport("xhttp-reality", "vxr", "XHTTP Reality", "xhttp", "reality"),
    Transport("grpc-tls", "vgt", "gRPC TLS", "grpc", "tls"),
    Transport("grpc-reality", "vgr", "gRPC Reality", "grpc", "reality"),
    Transport("ws-tls", "vwt", "WS TLS", "ws", "tls"),
    Transport("ws", "xr", "WS", "ws", "none"),
)
def _prefixes(transports):
    mapping = json.loads(os.getenv("SUBS_DNS_PREFIXES", "{}"))
    if not isinstance(mapping, dict) or set(mapping) - {t.key for t in transports}:
        raise ValueError("Проверьте SUBS_DNS_PREFIXES")
    result = tuple(replace(t, host=mapping.get(t.key, t.host)) for t in transports)
    if (not all(isinstance(t.host, str) and re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", t.host)
                for t in result) or len({t.host for t in result}) != len(result)):
        raise ValueError("Префиксы DNS должны быть уникальными метками")
    return result


TRANSPORTS = _prefixes(TRANSPORTS)
BY_KEY = {t.key: t for t in TRANSPORTS}
VISION = frozenset({"tcp-tls", "tcp-reality"})
GROUP_PREFIX = "cl_g-"
MANAGED = re.compile(r"cl_g-[a-z0-9-]{2,20}_VLESS-[a-z0-9-]+")


def client_email(slug: str, key: str) -> str:
    return f"{GROUP_PREFIX}{slug}_VLESS-{key}"


def classify(inbound: dict) -> str | None:
    """Ключ транспорта для входа 3x-ui или None, если вход не из наших восьми."""
    if inbound.get("protocol") != "vless":
        return None
    ss = inbound.get("streamSettings") or {}
    network, security = ss.get("network"), ss.get("security")
    if network == "raw":
        network = "tcp"
    elif network == "splithttp":
        network = "xhttp"
    if network == "ws" and security == "none":
        # vless-ws без TLS живёт как fallback за tcp-tls и слушает @vless-ws
        return "ws" if str(inbound.get("listen") or "").startswith("@") else None
    for t in TRANSPORTS:
        if t.network == network and t.security == security:
            return t.key
    return None
