"""Сводки дашборда по локальным показаниям. Запросы к 3x-ui здесь не нужны."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from .. import db
from ..transports import TRANSPORTS


@dataclass
class Totals:
    up: int = 0
    down: int = 0
    counted: int = 0
    online: int = 0
    known: int = 0
    count: int = 0

    def add(self, row):
        self.count += 1
        if row["up"] is not None and row["down"] is not None:
            self.up += row["up"]
            self.down += row["down"]
            self.counted += 1
        if row["online"] is not None:
            self.online += row["online"]
            self.known += 1


@dataclass
class Summary:
    current: Totals = field(default_factory=Totals)
    period: Totals = field(default_factory=Totals)


def _clients(c, groups, servers, now):
    samples = {(r["slug"], r["server"], r["transport"]): r
               for r in c.execute("SELECT * FROM traffic_current")}
    for g in groups:
        selected = set(g.pairs)
        extra = sorted((server, key) for slug, server, key in samples
                       if slug == g.slug and server in g.servers and (server, key) not in selected)
        for server, key in ([("", "")] if g.source_url else g.pairs + extra):
            sample = samples.get((g.slug, server, key))
            row = dict(slug=g.slug, server=server, transport=key, up=None, down=None,
                       online=None, last_online=None, checked_at=None, counted_at=None, issue="Нет опросов")
            if sample:
                row.update(sample)
            elif g.source_url and g.imported_at:
                # Последний импорт мог пройти до появления истории трафика.
                data = db.external_provider_info(c, g).get("traffic", {})
                row.update(checked_at=g.imported_at, issue="Нет полных счётчиков у провайдера")
                if {"upload", "download"} <= data.keys():
                    row.update(up=data["upload"], down=data["download"], counted_at=g.imported_at, issue="")
            if (g.source_url and not g.enabled) or server and (server not in servers or not servers[server].enabled):
                row.update(online=None, issue="Подписка выключена" if not g.enabled else "Сервер выключен")
            elif row["online"] is not None:
                age = now.timestamp() - datetime.fromisoformat(row["checked_at"]).timestamp()
                if not 0 <= age <= 120:
                    row.update(online=None, issue=row["issue"] or "Опрос устарел")
            row["unlisted"] = (server, key) in extra
            row["paused"] = not g.enabled and not g.source_url
            if row["last_online"]:
                epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
                row["last_online"] = (epoch + timedelta(milliseconds=row["last_online"])).isoformat()
            yield row


def cards(c, groups, servers, stamp):
    totals = defaultdict(Totals)
    for row in _clients(c, groups, servers, datetime.fromisoformat(stamp)):
        totals[row["slug"]].add(row)
    return totals


def report(c, groups, servers, stamp, group, transport, days):
    now = datetime.fromisoformat(stamp)
    dates = [(now.astimezone().date() - timedelta(days=i)).isoformat() for i in range(days)]
    daily = {day: Totals() for day in dates}
    by_group, by_protocol = defaultdict(Summary), defaultdict(Summary)
    total = Summary()
    clients = []

    def matches(row):
        return (not group or row["slug"] == group) and (not transport or row["transport"] == transport)

    for row in _clients(c, groups, servers, now):
        if matches(row):
            clients.append(row)
            total.current.add(row)
            by_group[row["slug"]].current.add(row)
            if row["transport"]:
                by_protocol[row["transport"]].current.add(row)
    for row in c.execute("SELECT * FROM traffic_daily WHERE day BETWEEN ? AND ?", (dates[-1], dates[0])):
        if matches(row):
            total.period.add(row)
            daily[row["day"]].add(row)
            by_group[row["slug"]].period.add(row)
            if row["transport"]:
                by_protocol[row["transport"]].period.add(row)
    clients.sort(key=lambda r: (r["online"] != 1, r["online"] is None))
    managed = [r for r in clients if r["server"]]
    return dict(total=total, daily=daily, peak=max(t.up + t.down for t in daily.values()),
                managed=managed, active_managed=sum(not r["paused"] and r["server"] in servers
                                                   and servers[r["server"]].enabled for r in managed),
                by_group=[(g, by_group[g.slug]) for g in groups if g.slug in by_group],
                by_protocol=[(t, by_protocol[t.key]) for t in TRANSPORTS if t.key in by_protocol],
                cached=sum(1 for r in clients if r["counted_at"] and r["counted_at"] != r["checked_at"]),
                latest=max((r["checked_at"] for r in managed or clients if r["checked_at"]), default=None))
