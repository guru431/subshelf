"""Адреса HTTP CONNECT прокси для канала проверок."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import quote, unquote

HTTP_KINDS = ("http", "https")


def authority(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


@dataclass(frozen=True)
class HTTPProxy:
    kind: str
    host: str
    port: int
    username: str = field(default="", repr=False)
    password: str = field(default="", repr=False)

    def __post_init__(self) -> None:
        if (not self.username and self.password) or ":" in self.username or re.search(
                r"[\x00-\x1f\x7f]", self.username + self.password):
            raise ValueError("Укажите логин прокси без двоеточия и пароль без управляющих символов")

    @property
    def endpoint(self) -> str:
        return authority(self.host, self.port)

    @property
    def url(self) -> str:
        auth = f"{quote(self.username, safe='')}:{quote(self.password, safe='')}@" if self.username else ""
        return f"{self.kind}://{auth}{self.endpoint}"


def http_proxy(kind: str, address: str) -> HTTPProxy:
    address = address.strip()
    scheme, sep, rest = address.partition("://")
    if sep:
        if scheme.lower() != kind:
            raise ValueError("Схема адреса прокси должна совпадать с видом канала")
        address = rest
    userinfo, has_auth, endpoint = address.removesuffix("/").rpartition("@")
    error = "Адрес HTTP(S)-прокси: хост:порт, IPv6 в квадратных скобках, порт от 1 до 65535"
    match = re.fullmatch(r"(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+)(?::([0-9]{1,5}))?", endpoint)
    if not match:
        raise ValueError(error)
    host, port_text = match.groups()
    port = int(port_text) if port_text else (443 if kind == "https" else 80)
    if not 1 <= port <= 65535:
        raise ValueError(error)
    if host.startswith("["):
        try:
            host = str(ipaddress.IPv6Address(host[1:-1]))
        except ValueError:
            raise ValueError(error) from None
    username = password = ""
    if has_auth:
        name, colon, secret = userinfo.partition(":")
        if (not name or not colon or re.search(r"[\x00-\x20\x7f/?#@]|%(?![0-9A-Fa-f]{2})", userinfo)):
            raise ValueError("Авторизация прокси: укажите логин и пароль, специальные символы закодируйте в URL")
        try:
            username, password = unquote(name, errors="strict"), unquote(secret, errors="strict")
        except UnicodeError:
            raise ValueError("Авторизация прокси: неверная кодировка логина или пароля") from None
    return HTTPProxy(kind, host.lower(), port, username, password)
