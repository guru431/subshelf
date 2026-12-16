"""Опрос клиентов 3x-ui без изменения панели и публикации подписок."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import dataclass

from . import db
from .model import Endpoint, client_id, parse_panel_snapshot
from .transports import GROUP_PREFIX, client_email


@dataclass
class PanelData:
    endpoints: dict[str, Endpoint]
    emails: set[str]
    stats: dict[tuple[int, str], dict]

    @classmethod
    def parse(cls, inbounds, invalid=None):
        endpoints, emails = parse_panel_snapshot(inbounds, invalid)
        stats = {}
        for inbound in inbounds:
            rows = inbound.get("clientStats")
            if not isinstance(rows, list) or type(inbound.get("id")) is not int:
                continue
            for row in rows:
                email = row.get("email") if isinstance(row, dict) else None
                if not isinstance(email, str) or not email.startswith(GROUP_PREFIX):
                    continue
                key = (inbound["id"], email)
                if key in stats or row.get("inboundId", inbound["id"]) != inbound["id"]:
                    stats[key] = {}  # неоднозначные счётчики не суммируем
                else:
                    stats[key] = row
        return cls(endpoints, emails, stats)


def poll(panel, data=None):
    if data is None:
        data = PanelData.parse(panel.list_inbounds())
    try:
        online = panel.online_clients()
    except Exception:
        # Отдельный метод панели может быть недоступен при работающем inbounds/list.
        online = None
    return data, online


def _client(result, group, transport):
    if result is None:
        return dict(issue="Панель недоступна")
    data, online = result
    ep = data.endpoints.get(transport)
    email = client_email(group.slug, transport)
    uuid = client_id(group.uuid)
    if not ep or ep.clients.get(email) != uuid:
        return dict(issue="Клиент подписки не найден")
    if email in ep.disabled_clients:
        return dict(issue="Клиент выключен")
    stats = data.stats.get((ep.inbound_id, email), {})
    identity = stats.get("uuid")
    if identity and (not isinstance(identity, str) or client_id(identity) != uuid):
        return dict(issue="Ключ клиента изменился")
    seen = stats.get("lastOnline")
    values = dict(online=None if online is None else email in online,
                  last_online=seen if type(seen) is int and 0 < seen < 253402300800000 else None)
    if not all(type(stats.get(k)) is int and 0 <= stats[k] <= 2**63 - 1 for k in ("up", "down")):
        return dict(**values, issue="Нет счётчиков")
    return dict(**values, up=stats["up"], down=stats["down"],
                issue="Нет списка онлайн" if online is None else "")


def collect(conn, at, servers, groups, read):
    """Запрашиваем сервер один раз для всех его подписок. Запись только после сети."""
    wanted = {g.slug: g for g in groups if g.enabled and g.source_url is None}
    targets = {s for g in wanted.values() for s, _ in g.pairs if s in servers}
    results = {}
    with ThreadPoolExecutor(max_workers=5) as pool:
        futures = {s: pool.submit(read, servers[s]) for s in targets}
        for name, future in futures.items():
            try:
                results[name] = future.result()
            except Exception:
                # Тело ответа и URL панели не попадают в реестр статистики.
                results[name] = None
    issues = 0
    with db.write_transaction(conn):
        current = {s.name: s for s in db.list_servers(conn) if s.enabled}
        for g in db.list_groups(conn, enabled_only=True):
            before = wanted.get(g.slug)
            if not before or before.instance != g.instance or before.version != g.version:
                continue
            for name, transport in g.pairs:
                if name not in targets or name not in current or current[name].revision != servers[name].revision:
                    continue
                values = _client(results[name], g, transport)
                db.record_traffic(conn, g.slug, name, transport, at, **values)
                issues += bool(values["issue"])
        db.prune_traffic(conn, at)
    return issues


def refresh(conn, panel_for, at):
    def read(server):
        if server.name in work and work[server.name]["panel_url"] != server.panel_url:
            return None
        with closing(panel_for(server)) as panel:
            return poll(panel)

    work = db.panel_work(conn)
    servers = {s.name: s for s in db.list_servers(conn) if s.enabled}
    return collect(conn, at, servers, db.list_groups(conn, enabled_only=True), read)
