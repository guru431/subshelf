"""vless://-ссылки группы по снимкам серверов."""
from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import quote

from .model import Endpoint
from .transports import BY_KEY, TRANSPORTS, VISION, client_email

# uTLS-отпечаток всех ссылок. Пустой Xray (Happ) превращает в chrome, а его ТСПУ замораживает уже на 3
# параллельных соединениях к зарубежным серверам; firefox проходит и на проводных, и на МТС (замер 2026-10-02,
# XRAY_CHANGE_RUNBOOK.md 4.1a). Тот же отпечаток пишут gen-clients-3x-ui.sh и генераторы профилей.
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


def build_link(domain: str, ep: Endpoint, uuid: str, name: str) -> str | None:
    t = BY_KEY[ep.transport]
    if t.network in ("xhttp", "grpc", "ws") and not ep.path:
        return None
    params: list[tuple[str, str]] = [("type", t.network)]
    if ep.transport in VISION:
        params.append(("flow", "xtls-rprx-vision"))
    if t.network == "ws":
        params.append(("path", ep.path))
    if t.security == "reality":
        if not (ep.pbk and ep.sni and ep.sid):
            return None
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
                transports: list[str]) -> tuple[list[str], list[str], int]:
    wanted = set(transports)
    selected = [t.key for t in TRANSPORTS if t.key in wanted]
    links: list[str] = []
    problems: list[str] = []
    for s in servers:
        if s.snapshot is None:
            problems.append(f"{s.name}: нет данных с панели")
            continue
        for key in selected:
            ep = s.snapshot.get(key)
            if ep is None:
                problems.append(f"{s.name} {key}: нет такого входа")
                continue
            email = client_email(slug, key)
            if email in ep.disabled_clients:
                problems.append(f"{s.name} {key}: клиент группы отключён")
                continue
            if ep.clients.get(email) != uuid:
                problems.append(f"{s.name} {key}: клиент группы не заведён")
                continue
            link = build_link(s.domain, ep, uuid, remark(s.name, s.country, key))
            if link is None:
                problems.append(f"{s.name} {key}: неполные параметры входа")
                continue
            links.append(link)
    return links, problems, len(servers) * len(selected)
