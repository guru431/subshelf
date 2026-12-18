"""Один прогон: опрос панелей → очередь удалений → клиенты групп → сборка и публикация."""
from __future__ import annotations

import json
import os
from hashlib import sha256
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import ExitStack
from dataclasses import dataclass, field, replace as updated
from pathlib import Path
from typing import Callable, Protocol

from . import db, external, traffic
from .diagnostics import redact
from .locking import traffic_lock
from .checks.changes import link_index
from .file_batch import file_batch, recover_publication
from .links import ServerView, group_links
from .model import client_id, snapshot_from_json, snapshot_to_json, vless_client_ids
from .ownership import check_directories, ensure_owner
from .publish import GroupOutput, predict_outcome, publish, nb_variant, render_htaccess, subscription_info
from .transports import BY_KEY, GROUP_PREFIX, TRANSPORTS, VISION, client_email

MAX_PARALLEL = 5  # как New-MonitoringRunspacePool: не больше 5 одновременных обращений


class Panel(Protocol):
    def list_inbounds(self) -> list[dict]: ...
    def online_clients(self) -> set[str]: ...
    def add_client(self, email: str, uuid: str, inbound_id: int, flow: str = "") -> None: ...
    def del_client(self, email: str) -> None: ...
    def enable_client(self, email: str, enabled: bool) -> None: ...
    def restart_xray(self) -> None: ...
    def close(self) -> None: ...


@dataclass
class SyncReport:
    servers: dict[str, str] = field(default_factory=dict)
    groups: dict[str, str] = field(default_factory=dict)
    problems: list[str] = field(default_factory=list)
    changes: dict[str, dict] = field(default_factory=dict)
    serving: str = "нет опубликованных файлов"
    delivery: dict[str, dict] = field(default_factory=dict)


def run_sync(conn, panel_for: Callable[[db.Server], Panel], pub_dir: Path,
             now: Callable[[], str], on_published: Callable[[dict], None] | None = None,
             check_served: Callable[[str], list[str]] | None = None, public_base="") -> SyncReport:
    owner = ensure_owner(conn, pub_dir)
    report = SyncReport()
    servers = {s.name: s for s in db.list_servers(conn) if s.enabled}
    groups = db.list_groups(conn)
    pending = db.pending_deletes(conn)
    revocations = db.pending_revocations(conn)
    targets = {n for g in groups for n in g.servers} | {s for _, s, _ in pending}
    work = db.panel_work(conn)
    blocked = {name for name, row in work.items() if name in servers and servers[name].panel_url != row["panel_url"]}
    for name in blocked:
        report.servers[name] = "адрес панели изменился"
        report.problems.append(f"{name}: ожидаются действия на прежней панели. Верните её адрес или "
                               f"подтвердите перенос командой subshelf confirm-panel-move {name}")
    names = sorted(((targets | work.keys()) & servers.keys()) - blocked)
    panels: dict[str, Panel] = {}
    try:
        for n in names:  # создаются в основном потоке; кривая строка сервера не валит прогон
            try:
                db.validate_domain(servers[n].domain)
                panels[n] = panel_for(servers[n])
            except Exception as e:
                e = redact(e)
                db.save_error(conn, n, str(e)[:500], now(), revision=servers[n].revision)
                report.servers[n] = f"ошибка: {e}"
                report.problems.append(f"{n}: {e}")
        with traffic_lock(conn, wait=True):
            fresh = _fetch_all(conn, panels, servers, now, report)
            _process_deletes(conn, db.pending_deletes(conn), fresh, panels, servers, now, report)
            restart = db.get_setting(conn, "restart_after_add", "0") == "1"
            groups = db.list_groups(conn, enabled_only=True)
            _update_access(conn, fresh, panels, servers, now, report)
            _ensure_clients(conn, groups, fresh, panels, servers, now, report, restart)
            _confirm_revocations(conn, revocations, servers, fresh, panels, now, report)
            db.finish_panel_work(conn)
            _report_unknown(conn, fresh, report)
            try:
                traffic.collect(conn, now, servers, db.list_groups(conn), lambda s:
                                traffic.poll(panels[s.name], fresh[s.name]) if s.name in fresh else None)
            except Exception as e:
                report.problems.append(f"Не удалось сохранить статистику трафика ({type(e).__name__})")
        upstream = _fetch_external(db.list_groups(conn, enabled_only=True))
        probes = {}
        if os.getenv("SUBS_SOURCE_PROBE_HOSTS"):
            probes = {key: external.probe_nodes(rows) for key, rows in upstream.items() if isinstance(rows, list)}
        # Сериализуем чтение групп и запись файлов с отзывом в дашборде.
        # Все сетевые запросы выполняются до взятия этой блокировки.
        with ExitStack() as batches, db.write_transaction(conn):
            check_directories(conn, pub_dir)
            recover_publication(pub_dir, db.get_setting(conn, "publication_revision", ""))
            groups = db.list_groups(conn, enabled_only=True)

            def replace(directory, changes, mode):
                for g in groups:
                    for suffix in ("", ".nb"):
                        body = changes.get(g.token + suffix)
                        if body:
                            conn.execute("INSERT OR REPLACE INTO settings VALUES (?,?)",
                                         (f"body:{g.slug}:{suffix}", sha256(body).hexdigest()))
                changes[".subs-owner"] = owner.encode()
                revision = batches.enter_context(file_batch(directory, changes, mode, publication=True))
                db.set_publication_revision(conn, revision)

            published = _publish(conn, groups, pub_dir, now, report, upstream, replace)
            for group in groups:
                key = group.token, group.source_url
                if key in probes:
                    conn.execute("UPDATE source_health SET probes=? WHERE slug=?", (probes[key], group.slug))
            versions = {g.slug: db.release(conn, g)["version"] for g in groups}
        served = [g for g in groups if published[g.slug][1] != "not-published"]
        if check_served is not None and served:
            previous = db.get_setting(conn, "last_served_slug", "")
            selected = sorted(served, key=lambda g: (g.slug <= previous, g.slug))[0]
            try:
                issues = check_served(selected.token) or []
                report.serving = "ошибка выдачи" if issues else "выдача проверена выборочно"
            except Exception as e:
                report.serving = "ошибка проверки выдачи"
                issues = [f"раздача подписки: {type(e).__name__}: {str(e).replace(selected.token, '<токен>')}"]
            report.problems += issues
            if db.store_serving(conn, selected, versions[selected.slug], issues, now(), public_base):
                report.delivery[selected.slug] = db.serving_codes(conn, selected, public_base)
            db.set_setting(conn, "last_served_slug", selected.slug)
        elif served:
            report.serving = "выдача не проверялась"
        if on_published is not None:
            try:
                on_published({g.slug: published[g.slug] for g in groups if g.source_url is None})
            except Exception as e:  # проверки не должны ронять публикацию подписок
                e = redact(e)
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


def _snapshot(inbounds, name, report):
    invalid = []
    result = traffic.PanelData.parse(inbounds, invalid)
    for key in invalid:
        detail = f"{name} {key}: недопустимый тип параметра входа"
        if detail not in report.problems:
            report.problems.append(detail)
    return result


def _fetch_all(conn, panels: dict[str, Panel], servers, now, report) -> dict[str, traffic.PanelData]:
    def fetch(panel):
        return panel.list_inbounds(), now()

    fresh = {}
    with ThreadPoolExecutor(max_workers=MAX_PARALLEL) as ex:
        futures = {ex.submit(fetch, p): n for n, p in panels.items()}
        for fut in as_completed(futures):
            name = futures[fut]
            revision = servers[name].revision
            try:
                inbounds, stamp = fut.result()
                data = _snapshot(inbounds, name, report)
                data.sampled_at = stamp
            except Exception as e:  # сеть, панель, разбор — сервер живёт на прошлом снимке
                e = redact(e)
                db.save_error(conn, name, str(e)[:500], now(), revision=revision)
                report.servers[name] = f"ошибка: {e}"
                report.problems.append(f"{name}: {e}")
                continue
            if not db.save_snapshot(conn, name, snapshot_to_json(data.endpoints), data.sampled_at, revision=revision):
                report.servers[name] = "настройки панели изменились во время запроса"
                report.problems.append(f"{name}: ответ до изменения настроек панели отброшен")
                continue
            fresh[name] = data
            report.servers[name] = "ok"
    return fresh


def _refresh(conn, name: str, panels, servers, fresh, now, report) -> None:
    try:
        data = _snapshot(panels[name].list_inbounds(), name, report)
        data.sampled_at = now()
        if not db.save_snapshot(conn, name, snapshot_to_json(data.endpoints), data.sampled_at, revision=servers[name].revision):
            raise ValueError("настройки панели изменились во время запроса")
    except Exception as e:
        e = redact(e)
        error = f"не удалось перечитать входы: {e}"
        report.problems.append(f"{name}: {error}")
        report.servers[name] = error
        db.save_error(conn, name, error, now(), revision=servers[name].revision)
        fresh.pop(name, None)  # клиентов по устаревшим данным не трогаем
        return
    fresh[name] = data


def _process_deletes(conn, pending, fresh, panels, servers, now, report) -> None:
    touched: dict[str, list[tuple[int, str]]] = {}
    waiting: dict[str, int] = {}
    for item_id, server, email in pending:
        if server not in fresh:  # сервер не ответил или выключен — удаление ждёт следующего прогона
            waiting[server] = waiting.get(server, 0) + 1
            continue
        target = db.get_server(conn, server)
        if not target or not target.enabled or target.revision != servers[server].revision:
            report.problems.append(f"{server}: состав панели изменился, удаление отложено")
            continue
        if email not in fresh[server].emails:  # сырой список: включая выключенные и неопознанные входы
            db.done_delete(conn, item_id)
            continue
        try:
            panels[server].del_client(email)
        except Exception as e:
            e = redact(e)
            report.problems.append(f"{server}: не удалось удалить {email}: {e}")
            continue
        touched.setdefault(server, []).append((item_id, email))
    for server, n in sorted(waiting.items()):  # отзыв не должен застревать молча
        report.problems.append(f"{server}: ждут удаления или проверки отсутствия: {n} операций — сервер не ответил или выключен")
    for name, items in sorted(touched.items()):
        data = fresh[name]
        for _, email in items:
            for endpoint in data.endpoints.values():
                endpoint.clients.pop(email, None)
                endpoint.flows.pop(email, None)
        db.save_snapshot(conn, name, snapshot_to_json(data.endpoints), data.sampled_at, revision=servers[name].revision)
        if db.get_setting(conn, "restart_after_delete", "0") == "1":
            with conn:
                conn.execute("UPDATE panel_work SET restart=1 WHERE server=?", (name,))
                conn.execute("UPDATE revocation_servers SET restart_requested=1 WHERE server=? AND confirmed_at IS NULL",
                             (name,))
        _refresh(conn, name, panels, servers, fresh, now, report)
        if name not in fresh:
            continue
        for item_id, email in items:
            if email in fresh[name].emails:
                report.problems.append(f"{name}: {email} ещё в панели после запроса удаления")
            else:
                db.done_delete(conn, item_id)


def _confirm_revocations(conn, revocations, servers, fresh, panels, now, report) -> None:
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
                revoked = {r[0] for r in conn.execute(
                    "SELECT uuid_hash FROM revoked_keys WHERE operation=? AND server=?", (row["id"], server))}
                if row["uuid_hash"] in present or revoked & present:
                    updates.append((None, "старый ключ ещё присутствует в списке панели", row["id"], server))
                else:
                    updates.append((at, "", row["id"], server))
    db.update_revocation_servers(conn, updates)
    for at, detail, operation, server in updates:
        if not at:
            report.problems.append(f"{server}: отзыв №{operation} — {detail}")
            if report.servers.get(server) == "ok":
                report.servers[server] = detail


def _report_unknown(conn, fresh, report) -> None:
    """Чужие cl_g-* — в журнал и дашборд, но никогда не удаляем."""
    groups = db.list_groups(conn)  # все, включая выключенные: их клиенты легитимны
    queued = db.pending_deletes(conn)
    for name in sorted(fresh):
        expected = {client_email(g.slug, t.key) for g in groups if name in g.servers for t in TRANSPORTS}
        expected |= {e for _, s, e in queued if s == name}
        for email in sorted(fresh[name].emails):
            if email.startswith(GROUP_PREFIX) and email not in expected:
                report.problems.append(f"{name}: незнакомый клиент {email} (не удаляется)")


def _update_access(conn, fresh, panels, servers, now, report):
    # Only re-enable clients that this registry previously paused.
    tracked = {(r["slug"], r["server"], r["email"]): r["uuid_hash"]
               for r in conn.execute("SELECT * FROM paused_clients")}
    for name in sorted(fresh):
        touched = False
        for group in db.list_groups(conn):
            if name not in group.servers or not (group.paused or tracked):
                continue
            for key, ep in fresh[name].endpoints.items():
                email = client_email(group.slug, key)
                identity = (group.slug, name, email)
                expected = client_id(group.client_uuid(name, key))
                disabled = email in ep.disabled_clients
                if ep.clients.get(email) != expected:
                    continue
                if group.paused:
                    if disabled:
                        continue
                elif tracked.get(identity) != db.fingerprint(expected):
                    continue
                current = db.get_group(conn, group.slug)
                server = db.get_server(conn, name)
                if (not current or current.version != group.version or current.instance != group.instance
                        or not server or not server.enabled or server.revision != servers[name].revision):
                    break
                try:
                    if group.paused:
                        with conn:
                            conn.execute("INSERT OR REPLACE INTO paused_clients VALUES (?,?,?,?)",
                                         (*identity, db.fingerprint(expected)))
                    if disabled != group.paused:
                        panels[name].enable_client(email, not group.paused)
                        touched = True
                    if not group.paused:
                        with conn:
                            conn.execute("DELETE FROM paused_clients WHERE slug=? AND server=? AND email=?", identity)
                except Exception as exc:
                    report.problems.append(f"{name}: состояние {email} не изменено ({type(exc).__name__})")
        if touched:
            _refresh(conn, name, panels, servers, fresh, now, report)


def _ensure_clients(conn, groups, fresh, panels, servers, now, report, restart: bool) -> None:
    def current_target():
        server = db.get_server(conn, name)
        group = db.get_group(conn, g.slug)
        return (server and server.enabled and server.revision == servers[name].revision
                and group and group.enabled and group.instance == g.instance
                and group.version == g.version and group.uuid == g.uuid and name in group.servers)

    changed: set[str] = set()
    for name in sorted(fresh):
        snap = fresh[name].endpoints
        for g in groups:
            if name not in g.servers:
                continue
            for key, ep in snap.items():
                if g.strict_pairs and (name, key) not in g.pairs:
                    continue
                uuid = g.client_uuid(name, key)
                email = client_email(g.slug, key)
                current = ep.clients.get(email)
                flow = "xtls-rprx-vision" if key in VISION else ""
                if email in ep.disabled_clients or (current == client_id(uuid) and ep.flows.get(email, flow) == flow):
                    continue
                if current is None and email in fresh[name].emails:
                    report.problems.append(f"{name}: клиент {email} найден в другом или выключенном входе")
                    continue
                if not current_target():
                    continue
                try:
                    if current is not None:
                        panels[name].del_client(email)
                        changed.add(name)
                        ep.clients.pop(email, None)
                        db.save_snapshot(conn, name, snapshot_to_json(snap), fresh[name].sampled_at,
                                         revision=servers[name].revision)
                        if not current_target():
                            continue
                    panels[name].add_client(email, uuid, ep.inbound_id, flow)
                    changed.add(name)
                except Exception as e:
                    e = redact(e)
                    report.problems.append(f"{name}: клиент {email}: {e}")
    if restart:
        with conn:
            conn.executemany("INSERT INTO panel_work(server, panel_url, restart) VALUES (?,?,1) "
                             "ON CONFLICT(server) DO UPDATE SET restart=1",
                             [(name, servers[name].panel_url) for name in changed])
    for name, work in db.panel_work(conn).items():
        if not work["restart"]:
            continue
        if name not in fresh or work["panel_url"] != servers[name].panel_url:
            report.problems.append(f"{name}: ожидается перезапуск Xray")
            continue
        try:
            panels[name].restart_xray()
            with conn:
                conn.execute("UPDATE revocation_servers SET restarted_at=?,restart_requested=0 "
                             "WHERE server=? AND restart_requested=1", (now(), name))
                conn.execute("UPDATE panel_work SET restart=0 WHERE server=? AND panel_url=?",
                             (name, work["panel_url"]))
            if name not in changed:
                report.servers[name] = "повторный перезапуск Xray выполнен"
        except Exception as e:
            e = redact(e)
            report.servers[name] = "ожидается перезапуск Xray"
            report.problems.append(f"{name}: перезапуск Xray: {e}")
    for name in sorted(changed):
        _refresh(conn, name, panels, servers, fresh, now, report)


def managed_output(group, servers, *, forecast=None):
    views = []
    problems = []
    for name in group.servers:
        s = servers.get(name)
        if s is None:
            problems.append(f"сервер {name} выключен или удалён из реестра")
            continue
        try:
            db.validate_domain(s.domain)
            snap = snapshot_from_json(s.snapshot) if s.snapshot else None
        except (ValueError, TypeError, AttributeError) as error:
            problems.append(f"{name}: недопустимый домен или снимок ({type(error).__name__})")
            snap = None
        if forecast is not None:
            for key, ep in (snap or {}).items():
                email = client_email(group.slug, key)
                if (name, key) in group.pairs and email not in ep.disabled_clients and ep.clients.get(email) != client_id(group.client_uuid(name, key)):
                    forecast.append(f"{name} {key}")
                    ep.clients[email] = client_id(group.client_uuid(name, key))
        views.append(ServerView(s.name, s.domain, s.country, snap))
    links, issues, expected = group_links(group.slug, group.uuid, views, group.transports, set(group.pairs),
                                            client_uuids=group.client_uuids)
    if len(link_index(links, {v.domain: v.name for v in views})) != len(links):
        problems.append("Не все собранные ссылки распознаны")
        links = []
    disabled = any(client_email(group.slug, key) in endpoint.disabled_clients
                   for view in views for key, endpoint in (view.snapshot or {}).items() if (view.name, key) in group.pairs)
    return GroupOutput(group.token, group.title, group.announce, links, expected,
                       keep_previous=group.published_at is not None and not disabled
                       and set(group.servers) <= servers.keys(),
                       allowed_hosts={f"{BY_KEY[t].host}.{servers[s].domain}" for s, t in group.pairs if s in servers}), problems + issues


def preview_sync(conn, pub_dir: Path) -> list[dict]:
    servers = {s.name: s for s in db.list_servers(conn) if s.enabled}
    out = []
    for group in db.list_groups(conn, enabled_only=True):
        if group.source_url:
            out.append(dict(slug=group.slug, status="нужен запрос источника", built=None, expected=None,
                            issues=[], snapshots={}))
            continue
        plan, issues = managed_output(group, servers)
        clients = []
        projected, remaining = managed_output(group, servers, forecast=clients)
        snapshots = {name: servers[name].snapshot_at for name in group.servers if name in servers}
        out.append(dict(slug=group.slug, status=predict_outcome(pub_dir, plan), built=len(plan.links),
                        expected=plan.expected, after_creation=len(projected.links), needs_client=clients,
                        remaining_issues=remaining, snapshots=snapshots, issues=issues))
    return out


def _publish(conn, groups, pub_dir: Path, now, report, upstream, replace) -> dict[str, tuple[list[str], str]]:
    servers = {s.name: s for s in db.list_servers(conn) if s.enabled}
    outputs: list[GroupOutput] = []
    built: dict[str, list[str]] = {}
    counts: dict[str, tuple[int, int]] = {}
    external_errors: dict[str, str] = {}
    for g in groups:
        if g.source_url is not None:
            # URL и токен могут измениться, пока идёт запрос к источнику.
            result = external.check_import(conn, g, upstream.get((g.token, g.source_url)))
            links = result if isinstance(result, list) else []
            if isinstance(result, external.SourceError):
                external_errors[g.slug] = str(result)
                report.problems.append(f"{g.slug}: {result}")
            keep_previous = (g.published_at is not None
                             and (not isinstance(result, external.SourceError) or result.keep_previous))
            if getattr(links, "rejected", 0):
                report.problems.append(f"{g.slug}: принято {len(links)}, отклонено {links.rejected}")
            expected = max(1, len(links))
            outputs.append(GroupOutput(g.token, g.title, g.announce, links, expected,
                                       keep_previous=keep_previous, preserve_fingerprint=True))
            built[g.slug] = links
            counts[g.slug] = (len(links), expected + getattr(links, "rejected", 0))
            continue
        for n in g.servers:
            s = servers.get(n)
            if s and s.snapshot and report.servers.get(n, "").startswith("ошибка"):
                report.problems.append(f"{g.slug}: {n} — снимок от {s.snapshot_at or 'неизвестной даты'}")
        output, problems = managed_output(g, servers)
        report.problems += [f"{g.slug}: {p}" for p in problems]
        outputs.append(output)
        built[g.slug] = output.links
        counts[g.slug] = (len(output.links), output.expected)
    outputs = [updated(output, userinfo=subscription_info(conn, g, output.links))
               for g, output in zip(groups, outputs)]
    status = publish(pub_dir, outputs, int(db.get_setting(conn, "interval_hours", "1")),
                     db.get_setting(conn, "support_url", ""), replace=replace)
    published: dict[str, tuple[list[str], str]] = {}
    for g, output in zip(groups, outputs):
        n, expected = counts[g.slug]
        st = status[g.token]
        line = f"{st} {n}/{expected}"
        if g.slug in external_errors:
            line += f" · {external_errors[g.slug]}"
        published_at = now() if st == "published" else None
        db.set_group_status(conn, g.slug, line, published_at)
        if st != "not-published":
            conn.execute("INSERT OR REPLACE INTO published_headers VALUES (?,?)", (g.slug, output.userinfo))
            headers = render_htaccess([output], int(db.get_setting(conn, "interval_hours", "1")),
                                      db.get_setting(conn, "support_url", ""))
            warnings = [f"{s}: сохранённый снимок от {servers[s].snapshot_at}"
                        for s in g.servers if s in servers and servers[s].snapshot
                        and report.servers.get(s) != "ok" and servers[s].last_error]
            db.record_release(conn, g, headers, warnings)
        if g.source_url is None:
            previous = {tuple(pair) for pair in g.live_scope}
            requested = set(g.pairs)
            domains = {servers[n].domain: n for n in g.servers if n in servers}
            actual = link_index(built[g.slug], domains) if st == "published" else {}
            if st != "kept-previous":
                conn.execute("DELETE FROM publication_links WHERE slug=?", (g.slug,))
                nb = link_index(nb_variant(built[g.slug]), domains)
                conn.executemany("INSERT INTO publication_links VALUES (?,?,?,?,?)",
                                 [(g.slug, *pair, db.fingerprint(spec.key()), db.fingerprint(nb[pair].key()) if pair in nb else "")
                                  for pair, spec in actual.items()])
            actual = previous if st == "kept-previous" else set(actual)
            moved = []
            for name in g.servers:
                if name in servers:
                    key = f"last-domain:{g.slug}:{name}"
                    old = db.get_setting(conn, key, "")
                    if old and old != servers[name].domain:
                        moved.append(f"{name}: {old} → {servers[name].domain}")
                    conn.execute("INSERT OR REPLACE INTO settings VALUES (?,?)", (key, servers[name].domain))
            report.changes[g.slug] = dict(addresses=moved, added=sorted(actual - previous), removed=sorted(previous - actual),
                                          excluded=sorted(previous - requested), missing=sorted(requested - actual),
                                          kept=st == "kept-previous")
            db.save_publication_scope(conn, g.slug, actual)
        if g.source_url is not None and published_at is not None:
            rows = built[g.slug]
            db.record_external_import(conn, g.slug, external.node_fingerprints(rows), published_at, rows=rows)
        report.groups[g.slug] = line
        published[g.slug] = (built[g.slug], st)
    return published
