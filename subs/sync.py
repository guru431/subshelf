"""Один прогон: опрос панелей → очередь удалений → клиенты групп → сборка и публикация."""
from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Protocol

from . import db, external
from .links import ServerView, group_links
from .model import Endpoint, client_emails, parse_inbounds, snapshot_from_json, snapshot_to_json, vless_client_ids
from .publish import GroupOutput, publish
from .transports import GROUP_PREFIX, TRANSPORTS, VISION, client_email

MAX_PARALLEL = 5  # как New-MonitoringRunspacePool: не больше 5 одновременных обращений


class Panel(Protocol):
    def list_inbounds(self) -> list[dict]: ...
    def add_client(self, email: str, uuid: str, inbound_id: int, flow: str = "") -> None: ...
    def del_client(self, email: str) -> None: ...
    def restart_xray(self) -> None: ...
    def close(self) -> None: ...


@dataclass
class SyncReport:
    servers: dict[str, str] = field(default_factory=dict)
    groups: dict[str, str] = field(default_factory=dict)
    problems: list[str] = field(default_factory=list)


Snapshot = dict[str, Endpoint]


def run_sync(conn, panel_for: Callable[[db.Server], Panel], pub_dir: Path,
             now: Callable[[], str], on_published: Callable[[dict], None] | None = None,
             check_served: Callable[[str], list[str]] | None = None) -> SyncReport:
    report = SyncReport()
    servers = {s.name: s for s in db.list_servers(conn) if s.enabled}
    groups = db.list_groups(conn, enabled_only=True)
    pending = db.pending_deletes(conn)
    revocations = db.pending_revocations(conn)
    targets = {n for g in groups for n in g.servers} | {s for _, s, _ in pending}
    names = sorted((targets | {r["server"] for r in revocations}) & servers.keys())
    panels: dict[str, Panel] = {}
    try:
        for n in names:  # создаются в основном потоке; кривая строка сервера не валит прогон
            try:
                panels[n] = panel_for(servers[n])
            except Exception as e:
                db.save_error(conn, n, str(e)[:500], now())
                report.servers[n] = f"ошибка: {e}"
        emails: dict[str, set[str]] = {}
        fresh = _fetch_all(conn, panels, emails, now, report)
        _process_deletes(conn, db.pending_deletes(conn), fresh, emails, panels, now, report)
        restart = db.get_setting(conn, "restart_after_add", "0") == "1"
        groups = db.list_groups(conn, enabled_only=True)
        _ensure_clients(conn, groups, fresh, emails, panels, now, report, restart)
        _confirm_revocations(conn, revocations, servers, fresh, panels, now)
        _report_unknown(conn, fresh, emails, report)
        upstream = _fetch_external(db.list_groups(conn, enabled_only=True))
        # Сериализуем чтение групп и запись файлов с отзывом в дашборде.
        # Все сетевые запросы выполняются до взятия этой блокировки.
        with db.write_transaction(conn):
            groups = db.list_groups(conn, enabled_only=True)
            published = _publish(conn, groups, pub_dir, now, report, upstream)
        served = [g.token for g in groups if published[g.slug][1] != "not-published"]
        if check_served is not None and served:   # .htaccess общий: хватает одной группы
            try:
                report.problems += check_served(served[0])
            except Exception as e:                # проблемы прогона видны в дашборде и sync.log — без токена
                report.problems.append(f"раздача подписки: {type(e).__name__}: {str(e).replace(served[0], '<токен>')}")
        if on_published is not None:
            try:
                on_published({g.slug: published[g.slug] for g in groups if g.source_url is None})
            except Exception as e:  # проверки не должны ронять публикацию подписок
                report.problems.append(f"проверки: {e}")
        db.set_setting(conn, "last_sync_at", now())
        db.set_setting(conn, "last_sync_problems", json.dumps(report.problems, ensure_ascii=False))
    finally:
        for p in panels.values():
            p.close()
    return report


def _fetch_external(groups: list[db.Group]) -> dict[tuple[str, str], list[str] | external.SourceError]:
    sources = {(g.token, g.source_url) for g in groups if g.source_url}
    results = {}
    with ThreadPoolExecutor(max_workers=MAX_PARALLEL) as executor:
        futures = {executor.submit(external.fetch_links, url): (token, url) for token, url in sources}
        for future in as_completed(futures):
            try:
                results[futures[future]] = future.result()
            except external.SourceError as error:
                results[futures[future]] = error
    return results


def _fetch_all(conn, panels: dict[str, Panel], emails, now, report) -> dict[str, Snapshot]:
    fresh: dict[str, Snapshot] = {}
    with ThreadPoolExecutor(max_workers=MAX_PARALLEL) as ex:
        futures = {ex.submit(p.list_inbounds): n for n, p in panels.items()}
        for fut in as_completed(futures):
            name = futures[fut]
            try:
                raw = fut.result()
                snap = parse_inbounds(raw)
                found = client_emails(raw)
            except Exception as e:  # сеть, панель, разбор — сервер живёт на прошлом снимке
                db.save_error(conn, name, str(e)[:500], now())
                report.servers[name] = f"ошибка: {e}"
                continue
            db.save_snapshot(conn, name, snapshot_to_json(snap), now())
            fresh[name] = snap
            emails[name] = found
            report.servers[name] = "ok"
    return fresh


def _refresh(conn, name: str, panels, fresh, emails, now, report) -> None:
    try:
        raw = panels[name].list_inbounds()
        snap = parse_inbounds(raw)
        found = client_emails(raw)
    except Exception as e:
        report.problems.append(f"{name}: не удалось перечитать входы: {e}")
        fresh.pop(name, None)  # клиентов по устаревшим данным не трогаем
        emails.pop(name, None)
        return
    db.save_snapshot(conn, name, snapshot_to_json(snap), now())
    fresh[name] = snap
    emails[name] = found


def _process_deletes(conn, pending, fresh, emails, panels, now, report) -> None:
    touched: dict[str, list[tuple[int, str]]] = {}
    waiting: dict[str, int] = {}
    for item_id, server, email in pending:
        if server not in fresh:  # сервер не ответил или выключен — удаление ждёт следующего прогона
            waiting[server] = waiting.get(server, 0) + 1
            continue
        if email not in emails.get(server, set()):  # сырой список: включая выключенные и неопознанные входы
            db.done_delete(conn, item_id)
            continue
        try:
            panels[server].del_client(email)
        except Exception as e:
            report.problems.append(f"{server}: не удалось удалить {email}: {e}")
            continue
        touched.setdefault(server, []).append((item_id, email))
    for server, n in sorted(waiting.items()):  # отзыв не должен застревать молча
        report.problems.append(f"{server}: ждут удаления {n} клиентов — сервер не ответил или выключен")
    for name, items in sorted(touched.items()):
        _refresh(conn, name, panels, fresh, emails, now, report)
        if name not in fresh:
            continue
        for item_id, email in items:
            if email in emails[name]:
                report.problems.append(f"{name}: {email} ещё в панели после запроса удаления")
            else:
                db.done_delete(conn, item_id)


def _confirm_revocations(conn, revocations, servers, fresh, panels, now) -> None:
    if not revocations:
        return
    queued = {(server, email) for _, server, email in db.pending_deletes(conn)}
    checks = {}
    updates = []
    for row in revocations:
        server, slug = row["server"], row["slug"]
        if server not in servers:
            detail = "сервер выключен или отсутствует в реестре"
        elif server not in fresh:
            detail = "панель недоступна или список входов неполон"
        elif any((server, client_email(slug, t.key)) in queued for t in TRANSPORTS):
            detail = "клиенты ещё в очереди удаления"
        else:
            checks.setdefault(server, []).append(row)
            continue
        updates.append((None, detail, row["id"], server))

    def fingerprints(server):
        return {db.fingerprint(value) for value in vless_client_ids(panels[server].list_inbounds())}

    with ThreadPoolExecutor(max_workers=MAX_PARALLEL) as executor:
        futures = {executor.submit(fingerprints, server): server for server in checks}
        for future in as_completed(futures):
            server = futures[future]
            try:
                present = future.result()
            except Exception:
                # Текст ошибки панели может содержать исходные данные, а для статуса достаточно категории.
                updates.extend((None, "не удалось подтвердить список клиентов", row["id"], server)
                               for row in checks[server])
                continue
            at = now()
            for row in checks[server]:
                if row["uuid_hash"] in present:
                    updates.append((None, "старый ключ ещё присутствует в списке панели", row["id"], server))
                else:
                    updates.append((at, "", row["id"], server))
    db.update_revocation_servers(conn, updates)


def _report_unknown(conn, fresh, emails, report) -> None:
    """Чужие cl_g-* — в журнал и дашборд, но никогда не удаляем."""
    groups = db.list_groups(conn)  # все, включая выключенные: их клиенты легитимны
    queued = db.pending_deletes(conn)
    for name in sorted(fresh):
        expected = {client_email(g.slug, t.key) for g in groups if name in g.servers for t in TRANSPORTS}
        expected |= {e for _, s, e in queued if s == name}
        for email in sorted(emails.get(name, set())):
            if email.startswith(GROUP_PREFIX) and email not in expected:
                report.problems.append(f"{name}: незнакомый клиент {email} (не удаляется)")


def _ensure_clients(conn, groups, fresh, emails, panels, now, report, restart: bool) -> None:
    changed: set[str] = set()
    for name in sorted(fresh):
        snap = fresh[name]
        for g in groups:
            if name not in g.servers:
                continue
            for key, ep in snap.items():  # все 8 входов: смена протоколов не трогает серверы
                email = client_email(g.slug, key)
                current = ep.clients.get(email)
                if current == g.uuid or email in ep.disabled_clients:
                    continue
                try:
                    if current is not None:
                        panels[name].del_client(email)  # свой клиент с чужим UUID: перевыпуск
                    panels[name].add_client(email, g.uuid, ep.inbound_id,
                                            "xtls-rprx-vision" if key in VISION else "")
                    changed.add(name)
                except Exception as e:
                    report.problems.append(f"{name}: клиент {email}: {e}")
    for name in sorted(changed):
        if restart:
            try:
                panels[name].restart_xray()
            except Exception as e:
                report.problems.append(f"{name}: перезапуск Xray: {e}")
        _refresh(conn, name, panels, fresh, emails, now, report)


def _publish(conn, groups, pub_dir: Path, now, report, upstream) -> dict[str, tuple[list[str], str]]:
    servers = {s.name: s for s in db.list_servers(conn) if s.enabled}
    outputs: list[GroupOutput] = []
    built: dict[str, list[str]] = {}
    counts: dict[str, tuple[int, int]] = {}
    external_errors: dict[str, str] = {}
    for g in groups:
        if g.source_url is not None:
            # URL и токен могут измениться, пока идёт запрос к источнику.
            result = upstream.get((g.token, g.source_url))
            links = result if isinstance(result, list) else []
            if isinstance(result, external.SourceError):
                external_errors[g.slug] = str(result)
                report.problems.append(f"{g.slug}: {result}")
            keep_previous = (g.published_at is not None
                             and (not isinstance(result, external.SourceError) or result.keep_previous))
            expected = max(1, len(links))
            outputs.append(GroupOutput(g.token, g.title, g.announce, links, expected,
                                       keep_previous=keep_previous, preserve_fingerprint=True))
            built[g.slug] = links
            counts[g.slug] = (len(links), expected)
            continue
        views = []
        for n in g.servers:
            s = servers.get(n)
            if s is None:
                report.problems.append(f"{g.slug}: сервер {n} выключен или удалён из реестра")
                continue
            views.append(ServerView(s.name, s.domain, s.country,
                                    snapshot_from_json(s.snapshot) if s.snapshot else None))
        links, problems, expected = group_links(g.slug, g.uuid, views, g.transports)
        report.problems += [f"{g.slug}: {p}" for p in problems]
        disabled = any(client_email(g.slug, key) in endpoint.disabled_clients
                       for view in views for key, endpoint in (view.snapshot or {}).items()
                       if key in g.transports)
        outputs.append(GroupOutput(g.token, g.title, g.announce, links, expected,
                                   keep_previous=(g.published_at is not None and not disabled
                                                  and set(g.servers) <= servers.keys())))
        built[g.slug] = links
        counts[g.slug] = (len(links), expected)
    status = publish(pub_dir, outputs, int(db.get_setting(conn, "interval_hours", "1")),
                     db.get_setting(conn, "support_url", ""))
    published: dict[str, tuple[list[str], str]] = {}
    for g in groups:
        n, expected = counts[g.slug]
        st = status[g.token]
        line = f"{st} {n}/{expected}"
        if g.slug in external_errors:
            line += f" · {external_errors[g.slug]}"
        published_at = now() if st == "published" else None
        db.set_group_status(conn, g.slug, line, published_at)
        if g.source_url is not None and published_at is not None:
            db.record_external_import(conn, g.slug, external.node_fingerprints(built[g.slug]), published_at)
        report.groups[g.slug] = line
        published[g.slug] = (built[g.slug], st)
    return published
