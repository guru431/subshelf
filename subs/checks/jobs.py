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
    srvs = [s for s in enabled_servers(sconn, group) if not servers or s in servers]
    trs = [t.key for t in TRANSPORTS if t.key in group.transports and (not transports or t.key in transports)]
    cls = [c.key for c in CLIENTS if not clients or c.key in clients]
    cells = [(ch.name, cl, s, t) for ch in chans for s in srvs for t in trs for cl in cls
             if pairs is None or (s, t) in pairs]
    if not with_blocked:
        marks = cdb.list_marks(cconn)
        cells = [c for c in cells if cdb.active_mark(marks, c, "block", now) is None]
    return cells


def enqueue(cconn, sconn, reason: str, description: str, now: str, **scope) -> tuple[int | None, int]:
    cells = cells_for(cconn, sconn, now, **scope)
    return cdb.create_job(cconn, reason, description, cells, now) if cells else (None, 0)


def estimate_mb(cells: int, probe=None) -> int:
    payload = (probe.volume_bytes + probe.parallel_n * probe.parallel_bytes
               if probe else int(settings.DEFAULTS["check_volume_bytes"]) +
               int(settings.DEFAULTS["check_parallel_n"]) * int(settings.DEFAULTS["check_parallel_bytes"]))
    return ceil(cells * payload / 1_000_000)
