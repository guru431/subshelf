"""vless://-ссылки группы по снимкам серверов."""
from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import quote

from .model import Endpoint, client_id
from .transports import BY_KEY, TRANSPORTS, VISION, client_email

# Явный отпечаток позволяет сохранить одинаковые параметры ссылок в клиентах с разными значениями по умолчанию.
FINGERPRINT = "firefox"


def flag(country: str) -> str:
    cc = (country or "").strip().upper()
    if len(cc) != 2 or not (cc.isascii() and cc.isalpha()):
        return ""
    return "".join(chr(0x1F1E6 + ord(ch) - ord("A")) for ch in cc)


def remark(server: str, country: str, key: str) -> str:
    f = flag(country)
    text = f"{server} · {BY_KEY[key].label}"
    return f"{f} {text}" if f else text


def missing_parameters(ep: Endpoint) -> list[str]:
    t = BY_KEY[ep.transport]
    missing = []
    if t.network in ("xhttp", "grpc", "ws") and not ep.path:
        missing.append("serviceName" if t.network == "grpc" else "path")
    if t.security == "reality":
        missing.extend(key for key in ("pbk", "sni", "sid") if not getattr(ep, key))
    return missing


def build_link(domain: str, ep: Endpoint, uuid: str, name: str) -> str | None:
    t = BY_KEY[ep.transport]
    if missing_parameters(ep):
        return None
    params: list[tuple[str, str]] = [("type", t.network)]
    if ep.transport in VISION:
        params.append(("flow", "xtls-rprx-vision"))
    if t.network == "ws":
        params.append(("path", ep.path))
    if t.security == "reality":
        params += [("security", "reality"), ("pbk", ep.pbk), ("sni", ep.sni), ("sid", ep.sid)]
    else:
        params.append(("security", "tls"))  # ws без TLS снаружи закрыт TLS входа tcp-tls
    params.append(("fp", FINGERPRINT))
    if t.network == "xhttp":
        params.append(("path", ep.path))
    if t.network == "grpc":
        params.append(("serviceName", ep.path))
    query = "&".join(f"{k}={quote(v, safe='')}" for k, v in params)
    return f"vless://{uuid}@{t.host}.{domain}:443/?{query}#{quote(name, safe='')}"


@dataclass(frozen=True)
class ServerView:
    name: str
    domain: str
    country: str
    snapshot: dict[str, Endpoint] | None


def group_links(slug: str, uuid: str, servers: list[ServerView],
                transports: list[str], pairs=None) -> tuple[list[str], list[str], int]:
    wanted = set(transports)
    selected = [t.key for t in TRANSPORTS if t.key in wanted]
    links: list[str] = []
    problems: list[str] = []
    expected = 0
    for s in servers:
        keys = [key for key in selected if pairs is None or (s.name, key) in pairs]
        expected += len(keys)
        if s.snapshot is None:
            problems.append(f"{s.name}: нет данных с панели")
            continue
        for key in keys:
            ep = s.snapshot.get(key)
            if ep is None:
                problems.append(f"{s.name} {key}: нет такого входа")
                continue
            email = client_email(slug, key)
            if email in ep.disabled_clients:
                problems.append(f"{s.name} {key}: клиент группы отключён")
                continue
            if client_id(ep.clients.get(email, "")) != client_id(uuid):
                problems.append(f"{s.name} {key}: клиент группы не заведён")
                continue
            link = build_link(s.domain, ep, uuid, remark(s.name, s.country, key))
            if link is None:
                problems.append(f"{s.name} {key}: неполные параметры входа")
                continue
            links.append(link)
    return links, problems, expected
