"""Постановка проверок в очередь: группа проверок × включённые каналы × клиенты, с учётом отметок."""
from __future__ import annotations

from math import ceil

from .. import db as sdb
from ..transports import TRANSPORTS
from . import db as cdb
from . import settings
from .cores import CLIENTS

def enabled_servers(sconn, group) -> list[str]:
    if not group.enabled:
        return []
    active = {server.name for server in sdb.list_servers(sconn) if server.enabled}
    return [name for name in group.servers if name in active]


def versions(sconn, group=None):
    if group is None:
        group = sdb.get_group(sconn, settings.get(sconn, "check_group"))
    if not group or not group.enabled:
        return {}
    active = set(enabled_servers(sconn, group))
    row = sconn.execute("SELECT epoch FROM withdrawal_epochs WHERE slug=?", (group.slug,)).fetchone()
    epoch = row[0] if row else ""
    links = {(r[0], r[1]): r[2] for r in sconn.execute(
        "SELECT server, transport, digest FROM publication_links WHERE slug=?", (group.slug,))}
    return {(n, t): group.slug + ":" + sdb.fingerprint(group.token + epoch + links.get((n, t), ""))
            for n, t in group.pairs if n in active}


def schedule_plan(cconn, sconn, now, klass, with_blocked):
    chans = [ch for ch in cdb.list_channels(cconn, True) if ch.klass == klass]
    candidates = cells_for(cconn, sconn, now, klass=klass)
    marks = cdb.list_marks(cconn)
    pending = cdb.queued_cells(cconn)
    current = versions(sconn)
    probe = settings.probe(sconn)
    plan = {}
    for ch in chans:
        cells = [c for c in candidates if c[0] == ch.name]
        eligible = [c for c in cells if with_blocked or not cdb.active_mark(marks, c, "block", now)]
        new = [c for c in eligible if (*c, current[c[2:]], ch.generation) not in pending]
        plan[ch.name] = (len(new), len(eligible) - len(new), len(cells) - len(eligible), estimate_mb(len(new), probe))
    return plan


def cells_for(cconn, sconn, now: str, *, channels=None, klass=None, clients=None, servers=None,
              transports=None, pairs=None, with_blocked: bool = True) -> list[cdb.Cell]:
    slug = settings.get(sconn, "check_group")
    group = sdb.get_group(sconn, slug)
    if group is None:
        raise ValueError(f"группа для проверок «{slug}» не найдена")
    if not group.enabled:
        raise ValueError(f"группа для проверок «{slug}» выключена")
    if group.source_url is not None:
        raise ValueError(f"для проверок выберите управляемую группу вместо «{slug}»")
    chans = [c for c in cdb.list_channels(cconn, enabled_only=True)
             if (not channels or c.name in channels) and (not klass or c.klass == klass)]
    active = enabled_servers(sconn, group)
    if not active:
        raise ValueError(f"В группе «{slug}» нет включённых серверов")
    srvs = [s for s in active if not servers or s in servers]
    trs = [t.key for t in TRANSPORTS if t.key in group.transports and (not transports or t.key in transports)]
    cls = [c.key for c in CLIENTS if not clients or c.key in clients]
    selected = set(group.pairs)
    cells = [(ch.name, cl, s, t) for ch in chans for s in srvs for t in trs for cl in cls
             if (s, t) in selected and (pairs is None or (s, t) in pairs)]
    if not with_blocked:
        marks = cdb.list_marks(cconn)
        cells = [c for c in cells if cdb.active_mark(marks, c, "block", now) is None]
    return cells


def enqueue(cconn, sconn, reason: str, description: str, now: str, *, expected_routes=None, **scope) -> tuple[int | None, int]:
    cells = cells_for(cconn, sconn, now, **scope)
    return cdb.create_job(cconn, reason, description, cells, now, versions=versions(sconn),
                          expected_routes=expected_routes, payload=payload_bytes(settings.probe(sconn))) if cells else (None, 0)


def payload_bytes(probe):
    return probe.volume_bytes + probe.parallel_n * probe.parallel_bytes


def estimate_mb(cells: int, probe=None) -> int:
    payload = (payload_bytes(probe)
               if probe else int(settings.DEFAULTS["check_volume_bytes"]) +
               int(settings.DEFAULTS["check_parallel_n"]) * int(settings.DEFAULTS["check_parallel_bytes"]))
    return ceil(cells * payload / 1_000_000)


def weekly_plan(channels, pairs, marks, now, probe, regular, extended, changes, selected):
    plan = []
    for ch in channels:
        if ch.klass != "mobile":
            continue
        cells = [(ch.name, client.key, *pair) for pair in pairs for client in CLIENTS]
        ordinary = sum(not cdb.active_mark(marks, cell, "block", now) for cell in cells)
        scheduled = (regular * ordinary + extended * len(cells)) * payload_bytes(probe)
        extra = changes * len(cells) * payload_bytes(probe) if ch.name in selected else 0
        plan.append(dict(title=ch.title, ordinary=ordinary, full=len(cells), scheduled=scheduled,
                         extra=extra, total=scheduled + extra))
    return plan
