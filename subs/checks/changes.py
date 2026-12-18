"""После sync: какие ссылки группы проверок изменились → задание «после изменения» на всех каналах."""
from __future__ import annotations

import json

from .. import db as sdb
from . import db as cdb
from . import jobs, settings
from .parse import LinkSpec, domain_index, identify, parse_vless


def link_index(lines: list[str], domains: dict[str, str]) -> dict[tuple[str, str], LinkSpec]:
    out = {}
    for line in lines:
        try:
            spec = parse_vless(line)
        except ValueError:
            continue
        ident = identify(spec, domains)
        if ident:
            out[ident] = spec
    return out


def diff_links(old: list[str], new: list[str], domains: dict[str, str]) -> list[tuple[str, str, str]]:
    """(сервер, транспорт, что изменилось) для новых и изменённых ссылок; имя профиля не в счёт."""
    before, after = link_index(old, domains), link_index(new, domains)
    out = []
    for ident, spec in after.items():
        prev = before.get(ident)
        if prev is None:
            out.append((*ident, "новая ссылка"))
        elif prev.key() != spec.key():
            what = [f"{k} {prev.params.get(k, '—')} → {spec.params.get(k, '—')}"
                    for k in sorted(set(prev.params) | set(spec.params)) if prev.params.get(k) != spec.params.get(k)]
            if prev.uuid != spec.uuid:
                what.append("uuid")
            if (prev.host, prev.port) != (spec.host, spec.port):
                what.append(f"адрес {prev.host}:{prev.port} → {spec.host}:{spec.port}")
            out.append((*ident, ", ".join(what)))
    out.extend((*ident, "ссылка исчезла") for ident in before.keys() - after.keys())
    return out


def automatic_channels(sconn, channels):
    raw = sdb.get_setting(sconn, "check_auto_channels", "")
    if not raw:
        return [ch.name for ch in channels]
    try:
        allowed = json.loads(raw)
    except ValueError:
        return []
    if not isinstance(allowed, dict):
        return []
    return [ch.name for ch in channels if allowed.get(ch.name) == ch.generation]


def after_sync(cfg, sconn, published: dict[str, tuple[list[str], str]], now: str) -> str | None:
    slug = settings.get(sconn, "check_group")
    if slug not in published:
        return None
    links, status = published[slug]
    if status != "published":        # неполный сбор — не повод считать ссылки новыми
        return None
    key = f"check_prev_links:{slug}"
    old = json.loads(sdb.get_setting(sconn, key, "null"))
    group = sdb.get_group(sconn, slug)
    if group is None:
        return None
    def remember():
        with sdb.write_transaction(sconn):
            current = sdb.get_group(sconn, slug)
            if current and current.instance == group.instance and current.token == group.token:
                sconn.execute("INSERT OR REPLACE INTO settings VALUES (?,?)", (key, json.dumps(links, ensure_ascii=False)))

    active = set(jobs.enabled_servers(sconn, group))
    domains = domain_index(s for s in sdb.list_servers(sconn) if s.name in active)
    changed = ([(srv, tr, why) for srv, tr, why in diff_links(old, links, domains)
                if srv in active and (srv, tr) in group.pairs] if old is not None else [])
    out = None
    if changed:
        desc = "после изменения: " + "; ".join(f"{srv} {tr}: {what}" for srv, tr, what in changed[:3])
        if len(changed) > 3:
            desc += f" и ещё {len(changed) - 3}"
        cconn = cdb.connect(cfg.checks_db)
        try:
            channels = cdb.list_channels(cconn, True)
            chosen = automatic_channels(sconn, channels)
            if not channels:
                return f"{desc} → нет доступных каналов, проверка отложена"
            if not chosen:
                remember()
                return f"{desc} → проверка отложена до расписания или ручного запуска"
            job, n = jobs.enqueue(cconn, sconn, "change", desc, now, channels=chosen,
                                  expected_routes={ch.name: ch.generation for ch in channels},
                                  pairs={(srv, tr) for srv, tr, _ in changed})
        finally:
            cconn.close()
        if not n:
            return f"{desc} → нет доступных каналов, проверка отложена"
        out = f"{desc} → задание {job}, ячеек {n}"
    # запомнить — только после постановки: упавшая постановка повторится на следующем sync
    remember()
    return out
