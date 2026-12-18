"""Подписка → строки vless:// → параметры ссылки. Ничего не додумывает: что в ссылке, то и есть."""
from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, unquote, urlsplit

from ..db import normalize_domain
from ..transports import TRANSPORTS

# Параметры стандарта ссылок VLESS (XTLS/Xray-core discussion #716), которые понимают клиенты
KNOWN = frozenset({"type", "security", "encryption", "flow", "sni", "fp", "pbk", "sid", "spx", "pqv",
                   "path", "host", "serviceName", "mode", "authority", "alpn", "headerType", "extra",
                   "allowInsecure"})
HOST_PREFIX = {t.host: t.key for t in TRANSPORTS}


@dataclass(frozen=True)
class LinkSpec:
    uuid: str
    host: str
    port: int
    params: dict[str, str] = field(default_factory=dict)
    name: str = ""

    @property
    def network(self) -> str:
        return self.params.get("type") or "tcp"

    @property
    def security(self) -> str:
        return self.params.get("security") or "none"

    def unknown(self) -> list[str]:
        return sorted(k for k in self.params if k not in KNOWN)

    def key(self) -> str:
        """Ссылка без имени профиля: по ней видно, что изменилось на сервере."""
        query = "&".join(f"{k}={v}" for k, v in sorted(self.params.items()))
        return f"{self.uuid}@{self.host}:{self.port}?{query}"

    def shown(self, ignored: frozenset[str] = frozenset()) -> dict[str, str]:
        """Что показать в карточке ячейки: параметры, от которых зависит рукопожатие, плюс незнакомые
        и те, что ядро проверки не применяет (ignored — cores.IGNORED[ядро]): spec §5 п.2."""
        p = self.params
        out = {"fp": p.get("fp", "")}
        for k in ("sni", "sid", "flow"):
            if p.get(k):
                out[k] = p[k]
        if p.get("pbk"):
            out["pbk"] = p["pbk"][:8] + "…"
        if p.get("path") or p.get("serviceName"):
            out["path"] = p.get("path") or p.get("serviceName")
        if self.unknown():
            out["unknown"] = ",".join(self.unknown())
        skipped = sorted(k for k in p if k in ignored and p[k] and (k, p[k]) != ("encryption", "none"))
        if skipped:
            out["ignored"] = ",".join(skipped)
        return out


def split_subscription(body: str) -> list[str]:
    text = body.strip()
    if not text.startswith("vless://"):
        try:
            text = base64.b64decode(text + "=" * (-len(text) % 4)).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError) as e:
            raise ValueError(f"подписка не в base64: {e}") from e
    lines = [ln.strip() for ln in text.splitlines() if ln.strip().startswith("vless://")]
    if not lines:
        raise ValueError("в подписке нет ссылок vless://")
    return lines


def parse_vless(line: str) -> LinkSpec:
    u = urlsplit(line.strip())
    try:
        port = u.port
    except ValueError as e:
        raise ValueError(f"недопустимый порт в ссылке: {e}") from e
    if u.scheme != "vless" or not u.username or not u.hostname or not port:
        raise ValueError("не ссылка vless")
    params = dict(parse_qsl(u.query, keep_blank_values=True))
    return LinkSpec(unquote(u.username), u.hostname, port, params, unquote(u.fragment))


def identify(spec: LinkSpec, domains: dict[str, str]) -> tuple[str, str] | None:
    """(сервер, транспорт) по хосту ссылки: <префикс SSLH>.<домен сервера>."""
    prefix, _, domain = normalize_domain(spec.host).partition(".")
    key, server = HOST_PREFIX.get(prefix), domains.get(domain)
    return (server, key) if key and server else None


def domain_index(servers) -> dict[str, str]:
    grouped: dict[str, list[str]] = {}
    for server in servers:
        grouped.setdefault(normalize_domain(server.domain), []).append(server.name)
    duplicates = [f"{domain} ({', '.join(names)})" for domain, names in grouped.items() if len(names) > 1]
    if duplicates:
        raise ValueError("Домены не различают серверы: " + "; ".join(duplicates))
    return {domain: names[0] for domain, names in grouped.items()}
