"""Матрица, карточка ячейки, запуск проверок и отметки."""
from __future__ import annotations

import json
import re
from contextlib import closing
from dataclasses import replace
from datetime import datetime, timedelta
from typing import Literal
from urllib.parse import quote, urlencode

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse

from . import reports
from .. import db as sdb
from ..publish import invalid_variants
from ..checks import channels as chan
from ..checks import db as cdb
from ..checks import alerts, jobs, parse, reach, settings
from ..checks.changes import link_index
from ..checks.alerts import STAGE_RU, STATUS_RU
from ..checks.cores import BY_CLIENT, CLIENTS
from ..checks.proc import SubprocessExec
from ..checks.proxy import HTTP_KINDS, http_proxy
from ..transports import BY_KEY, TRANSPORTS

STALE_HOURS = {"wired": 2, "mobile": 26}
BLOCK_STALE_HOURS = 26
NEXT_RUN = dict.fromkeys(("wired", "mobile"), "Задаётся вне Subshelf")
CLS = {"ok": "ok", "degraded": "deg", "fail": "bad", "unsupported": "na"}
RANK = {"bad": 0, "deg": 1, "blk": 2, "none": 3, "ok": 4, "na": 5}   # свёрнутый вид: худшее из транспортов
SLUG = re.compile(r"[a-z0-9_-]{1,20}")
SUMMARY_CLASS = {"ok": "ok", "deg": "degraded", "bad": "fail", "blk": "blocked",
                 "na": "unsupported", "none": "none"}


def _hours(since: str, now: str) -> float:
    return (datetime.fromisoformat(now) - datetime.fromisoformat(since)).total_seconds() / 3600


def _stale(state, klass: str, blocked: bool, now: str) -> bool:
    return _hours(state["last_at"], now) > (BLOCK_STALE_HOURS if blocked else STALE_HOURS.get(klass, 2))


def cell_class(state, klass: str, blocked: bool, muted: bool, now: str) -> str:
    if state is None:
        return "none"
    cls = CLS.get(state["status"], "none")
    if blocked and state["status"] in ("fail", "degraded"):
        cls = "blk"
    if _stale(state, klass, blocked, now):
        cls += " stale"
    if muted:
        cls += " mut"
    return cls


def summary(states, marks, chans, servers, transports, now, broken=frozenset(), missing=frozenset(), pairs=None) -> dict[str, int]:
    out = dict.fromkeys((*SUMMARY_CLASS.values(), "stale"), 0)
    for ch in chans:
        for s in servers:
            for t in transports:
                if pairs is not None and (s, t) not in pairs:
                    continue
                for cl in CLIENTS:
                    cell = (ch.name, cl.key, s, t)
                    if (s, t) in missing:
                        out["fail"] += 1
                        continue
                    st = states.get(cell)
                    cls = cell_class(None if ch.name in broken else st, ch.klass,
                                     bool(cdb.active_mark(marks, cell, "block", now)), False, now)
                    out["stale" if "stale" in cls.split() else SUMMARY_CLASS[cls]] += 1
    return out


def group_badge(states, marks, chans, servers, transports, now, broken=frozenset(), missing=frozenset(),
                pairs=None, runs=None) -> str:
    """По каждому каналу считаем пары со свежим «ok» у всех поддерживающих транспорт клиентов."""
    parts, all_ok = [], []
    measured = False
    for ch in chans:
        if ch.name in broken:
            parts.append(f"{ch.title}: канал неисправен")
            measured = True
            continue
        total = ok = blocked = unknown = 0
        limits = []
        run = (runs or {}).get(ch.name)
        downloads = json.loads(run["subs"] or "{}") if run else {}
        def unsupported(cell):
            return (cell in states and states[cell]["status"] == "unsupported"
                    and not _stale(states[cell], ch.klass, bool(cdb.active_mark(marks, cell, "block", now)), now))

        for cl in CLIENTS:
            app = "Happ" if cl.key == "happ" else "NekoBox"
            scoped = [(ch.name, cl.key, s, t) for s in servers for t in transports
                      if pairs is None or (s, t) in pairs]
            if scoped and all(unsupported(c) for c in scoped):
                limits.append(f"{app}: нет поддерживаемых подключений")
            if scoped and downloads.get(cl.key, "ok") != "ok":
                fallback = " · резервная загрузка напрямую" if "получен напрямую" in downloads[cl.key] else ""
                limits.append(f"{app}: подписка через канал недоступна{fallback}")
        if limits:
            parts.append(f"{ch.title}: " + "; ".join(limits))
            measured = True
        for s in servers:
            for t in transports:
                if pairs is not None and (s, t) not in pairs:
                    continue
                if (s, t) in missing:
                    total += 1
                    measured = True
                    continue
                cells = [(ch.name, cl.key, s, t) for cl in CLIENTS]
                applicable = [c for c in cells if not unsupported(c)]
                if not applicable:
                    continue
                total += 1
                if any(c in states for c in applicable):
                    measured = True
                classes = []
                for c in applicable:
                    st = states.get(c)
                    marked = bool(st is not None
                                  and cdb.active_mark(marks, c, "block", now))
                    cls = cell_class(st, ch.klass, marked, False, now)
                    classes.append("none" if "stale" in cls.split() else cls)
                if all(cls == "ok" for cls in classes):
                    ok += 1
                elif "blk" in classes:
                    blocked += 1
                elif not any(cls in ("bad", "deg") for cls in classes):
                    unknown += 1
        if not total:
            continue
        if ok == total and not limits:
            all_ok.append(ch.title)
        else:
            details = []
            if blocked:
                details.append(f"{blocked} — блокирует провайдер")
            if unknown:
                details.append(f"{unknown} без свежих данных")
            parts.append(f"{ch.title} {ok}/{total}" + (f" ({', '.join(details)})" if details else ""))
    if not measured:
        return "ещё не проверялась"
    if all_ok:
        parts.append(", ".join(all_ok) + ": подключения исправны" if parts else "все каналы: всё работает")
    return " · ".join(parts)


def matrix_rows(states, marks, chans, clients, servers, transports, now, P, problems, collapsed,
                broken=frozenset(), matrix_back="checks", missing=frozenset(), pairs=None) -> list[dict]:
    """broken — каналы, у которых последний прогон не прошёл самопроверку выхода: их колонка серая."""
    rows = []
    for s in servers:
        srows = []
        for t in transports:
            if pairs is not None and (s, t) not in pairs:
                continue
            cells = []
            for ch in chans:
                for cl in clients:
                    cell = (ch.name, cl.key, s, t)
                    st = states.get(cell)
                    head = f"{s} · {BY_KEY[t].label} · {ch.title} · {cl.label}: "
                    href = f"{P}/checks/cell?" + urlencode({"channel": ch.name, "client": cl.key, "server": s,
                                                            "transport": t, "matrix": matrix_back})
                    if (s, t) in missing:
                        cells.append({"cls": "bad", "title": head + "ссылки нет в текущей публикации",
                                      "href": href, "cell": cell})
                        continue
                    if ch.name in broken:
                        prior = f", последнее измерение {st['last_at']}" if st else ""
                        cells.append({"cls": "none", "title": head + "канал неисправен" + prior, "href": href,
                                      "cell": cell})
                        continue
                    cls = cell_class(st, ch.klass, cdb.active_mark(marks, cell, "block", now) is not None,
                                     cdb.active_mark(marks, cell, "mute", now) is not None, now)
                    title = head + (
                        f"{STATUS_RU.get(st['status'], st['status'])}, {st['last_at']}" if st else "не проверялась")
                    if "stale" in cls.split():
                        title += " · устарело"
                    cells.append({"cls": cls, "title": title, "href": href, "cell": cell})
            if cells:
                srows.append({"server": s, "tkey": t, "label": BY_KEY[t].label, "cells": cells,
                              "scope": [item["cell"] for item in cells],
                              "failures": [item["cell"] for item in cells if item["cls"].split()[0] in ("bad", "deg")
                                           and "stale" not in item["cls"] and (s, t) not in missing]})
        if problems:
            srows = [r for r in srows if any(x["cls"] in ("bad", "deg", "bad mut", "deg mut") for x in r["cells"])]
        if collapsed and srows:
            worst = [min((r["cells"][i] for r in srows), key=lambda x: RANK[x["cls"].split()[0]])
                     for i in range(len(srows[0]["cells"]))]
            srows = [{"server": s, "tkey": "*", "label": "все транспорты", "cells": worst,
                      "scope": [cell for row in srows for cell in row["scope"]],
                      "failures": [cell for row in srows for cell in row["failures"]]}]
        for i, r in enumerate(srows):
            r["first"] = i == 0
        rows += srows
    return rows


def current_runs(c, s, group, stamp):
    runs = {name: dict(row, subs="{}") for name, row in cdb.last_channel_runs(c).items()}
    if not group or not group.enabled:
        return runs
    release = sdb.release(s, group)["version"]
    cutoff = (datetime.fromisoformat(stamp) - timedelta(hours=max(STALE_HOURS.values()))).isoformat()
    rows = c.execute("SELECT r.channel,r.at,r.subs,c.klass FROM channel_runs r JOIN channels c "
                     "ON r.channel=c.name AND r.generation=c.generation "
                     "WHERE r.release=? AND r.at>=? ORDER BY r.id", (release, cutoff))
    latest = {}
    for row in rows:
        if _hours(row["at"], stamp) <= STALE_HOURS[row["klass"]]:
            latest.setdefault(row["channel"], {}).update(json.loads(row["subs"]))
    for name, downloads in latest.items():
        if name in runs:
            runs[name]["subs"] = json.dumps(downloads)
    return runs


def route_version(channels):
    return sdb.fingerprint(json.dumps(sorted((ch.name, ch.generation) for ch in channels)))


def _run_text(row) -> str:
    when = row["at"][5:16].replace("T", " ")
    if not row["egress_ok"]:
        return f"неисправен · {when} · {row['detail'][:80]}"
    subs = json.loads(row["subs"] or "{}")
    got = ", ".join(f"{BY_CLIENT[k].label} {'ok' if v == 'ok' else '✗'}" for k, v in subs.items() if k in BY_CLIENT)
    return f"{row['ip']} · {row['asn']} · {when}" + (f" · подписка: {got}" if got else "")


def _unblock(states, marks, titles, now, versions=None):
    out = []
    for mark in marks:
        if mark.kind != "block":
            continue
        good, total = alerts.recovery(mark, states, versions)
        if not good:
            continue
        title = f"{titles.get(mark.channel, mark.channel)} · {mark.server or 'все серверы'}"
        text = f"{title}: работают 3 проверки подряд {good}/{total}."
        if good != total:
            text += " Восстановление частичное. Оставьте отметку только на проблемных ячейках."
        out.append(dict(mark_id=mark.id, text=text, complete=good == total))
    return out


def startup_report(bad, candidates, down: set[str], marks, startup, now) -> list[dict]:
    """Стартовый отчёт (spec §9а): что не работает на каналах до разметки — по паре «канал × сервер»,
    с подсказкой «блокировка провайдером» или «поломка». Отмеченное и заглушенное не показывается."""
    titles = {ch.name: ch.title for ch in startup}
    likely_block = {(ch, srv) for ch, srv, _ in candidates}
    confirmed = {item[2] for item in candidates if isinstance(item[2], tuple)}
    rows: dict[tuple[str, str], dict] = {}
    for r in bad:
        cell = (r["channel"], r["client"], r["server"], r["transport"])
        if r["channel"] not in titles or cdb.active_mark(marks, cell, "block", now) \
                or cdb.active_mark(marks, cell, "mute", now):
            continue
        row = rows.setdefault((r["channel"], r["server"]), {"cells": [], "stages": set(), "choices": []})
        row["cells"].append(f"{BY_KEY[r['transport']].label} ({BY_CLIENT[r['client']].label})")
        row["choices"].append(("|".join((cell[0], cell[2], cell[3], cell[1])), row["cells"][-1], cell in confirmed))
        row["stages"].add(STAGE_RU.get(r["stage"], r["stage"]) or "—")
    out = []
    for (ch, srv), row in rows.items():
        if (ch, srv) in likely_block:
            verdict = "похоже на блокировку провайдером: сеть до сервера не проходит, с других каналов работает"
        elif srv in down:
            verdict = "похоже на поломку: сервер не работает ни с одного канала"
        else:
            verdict = "Недостаточно сопоставимых свежих данных"
        out.append(dict(channel=ch, title=titles[ch], server=srv, block=(ch, srv) in likely_block, verdict=verdict,
                        n=len(row["cells"]), choices=row["choices"], stages=", ".join(sorted(row["stages"])), cells=", ".join(row["cells"])))
    return out


def current_diagnostics(states, marks, channels, servers, transports, runs, now, bad):
    eligible = {ch.name: ch.klass for ch in channels if ch.name in runs and runs[ch.name]["egress_ok"]
                and _hours(runs[ch.name]["at"], now) <= STALE_HOURS[ch.klass]}
    current = {cell: row["status"] for cell, row in states.items()
               if cell[0] in eligible and cell[2] in servers and cell[3] in transports
               and not _stale(row, eligible[cell[0]], False, now)
               and not cdb.active_mark(marks, cell, "mute", now)
               and not cdb.active_mark(marks, cell, "block", now)}
    problems = [r for r in bad if (r["channel"], r["client"], r["server"], r["transport"]) in current]
    comparable = [(r["channel"], r["server"], (r["channel"], r["client"], r["server"], r["transport"]))
                  for r in problems if r["stage"] == "net"
                  and any(current.get((channel, r["client"], r["server"], r["transport"])) == "ok"
                          for channel in eligible if channel != r["channel"])]
    down = set()
    if len(eligible) >= 2 and transports:
        for server in servers:
            statuses = [current.get((channel, cl.key, server, transport))
                        for channel in eligible for cl in CLIENTS for transport in transports]
            if all(status in {"fail", "degraded", "unsupported"} for status in statuses) and all(
                    any(current.get((channel, cl.key, server, transport)) in {"fail", "degraded"}
                        for cl in CLIENTS for transport in transports) for channel in eligible):
                down.add(server)
    if len(eligible) != len(channels):
        down.clear()
    return problems, comparable, down


def egress_curl(args: list[str], timeout: float, stdin: str = ""):
    """curl для сверки выхода нового канала (в тестах подменяется)."""
    try:
        return SubprocessExec({}).curl(args, timeout, stdin)
    except OSError as error:
        raise ValueError("Не удалось запустить curl. Установите curl или задайте ожидаемый выход вручную.") from error


def add_direct(conn, title, name, expect):
    ch = cdb.validate_channel(cdb.Channel(name.strip(), title.strip(), "direct", "", expect.strip(), "wired"))
    result = chan.check_egress(egress_curl, ch.kind, ch.address, ch.expect)
    if not result.ok:
        raise ValueError(f"Ожидаемый выход не подтверждён. {result.detail}")
    cdb.add_channel(conn, ch)
    return ch


def proxy_form_address(kind: str, address: str, username: str, password: str, *,
                       current: cdb.Channel | None = None, clear_auth: bool = False) -> str:
    if "@" in address:
        raise ValueError("Укажите логин и пароль прокси в отдельных полях")
    if kind not in HTTP_KINDS:
        if username or password:
            raise ValueError("Авторизация доступна для HTTP- и HTTPS-прокси")
        return chan.normalize_address(kind, address)
    proxy = http_proxy(kind, address)
    if clear_auth and (username or password):
        raise ValueError("Выберите удаление авторизации или укажите новый логин и пароль")
    if username or password:
        return replace(proxy, username=username, password=password).url
    if current and current.proxy_auth and not clear_auth:
        previous = http_proxy(current.kind, current.address)
        if previous.kind != kind or previous.endpoint != proxy.endpoint:
            raise ValueError("Для нового адреса укажите логин и пароль или удалите авторизацию")
        return previous.url
    return proxy.url


def new_proxy_channel(curl, title: str, name: str, kind: str, address: str, klass: str, expect: str,
                      username: str, password: str) -> cdb.Channel:
    """Пустой expect — выход определяется через прокси:
    у проводного канала ожидается адрес, у мобильного — AS оператора (адрес у SIM меняется)."""
    title, name, address, expect = title.strip(), name.strip(), address.strip(), expect.strip()
    if not title:
        raise ValueError("нужно название")
    if not SLUG.fullmatch(name):
        raise ValueError("имя: строчная латиница, цифры, «_» и «-», до 20 знаков")
    if kind not in cdb.PROXY_KINDS:
        raise ValueError("Выберите SOCKS, HTTP или HTTPS")
    address = proxy_form_address(kind, address, username, password)
    if klass not in cdb.KLASSES:
        raise ValueError("класс канала: wired (проводной) или mobile (мобильный)")
    ch = cdb.Channel(name, title, kind, address, expect, klass)
    if not expect:
        e = chan.check_egress(curl, kind, address, "")
        if not e.ip:
            raise ValueError(f"выход через {ch.display_address} определить не удалось: {e.detail}")
        if klass == "mobile" and not e.asn:
            raise ValueError(f"выход {e.ip}: сервис не назвал AS — укажите ожидаемый выход вручную")
        ch.expect = f"ip:{e.ip}" if klass == "wired" else f"asn:{e.asn}"
    return cdb.validate_channel(ch)


def _safe(back_to: str) -> str:
    return back_to if back_to.startswith("checks") and "//" not in back_to and "\\" not in back_to else "checks"


def _with_msg(path: str, text: str, *, error: bool = False) -> str:
    return f"{path}{'&' if '?' in path else '?'}{'error' if error else 'msg'}={quote(text)}"


def missing_links(cfg, s, group, servers, tkeys):
    if not group or not group.published_at:
        return set()
    try:
        body = (cfg.pub_dir / group.token).read_text(encoding="utf-8")
        domains = parse.domain_index(srv for srv in sdb.list_servers(s) if srv.name in servers)
        published = link_index(parse.split_subscription(body), domains)
    except (OSError, ValueError):
        published = {}
    if invalid_variants(cfg, s, group):
        published = {}
    return {(srv, tr) for srv, tr in group.pairs if srv in servers and tr in tkeys} - published.keys()


def slice_id(routes, versions, cells, probe):
    if not probe:
        return ""
    scope = [(*cell, routes.get(cell[0]), versions.get(cell[2:])) for cell in sorted(cells)]
    return sdb.fingerprint(json.dumps([scope, probe.volume_bytes, probe.parallel_n, probe.parallel_bytes]))


def register(app: FastAPI, cfg, page, back, now) -> None:
    P = cfg.root_path

    def cconn():
        return closing(cdb.connect(cfg.checks_db))

    def sconn():
        return closing(sdb.connect(cfg.db))

    def group_scope(s):
        group = sdb.get_group(s, settings.get(s, "check_group"))
        if group is None or group.source_url is not None:
            return None, [], []
        return group, jobs.enabled_servers(s, group), [t.key for t in TRANSPORTS if t.key in group.transports]

    def current_states(c, s, group):
        if group and not group.published_at and s.execute(
                "SELECT 1 FROM withdrawal_epochs WHERE slug=?", (group.slug,)).fetchone():
            return {}
        return cdb.states(c, jobs.versions(s))

    def selected_rows(c, s, t, channel, client, server, problems, view):
        group, servers, tkeys = group_scope(s)
        chans = [ch for ch in cdb.list_channels(c, enabled_only=True) if not channel or ch.name == channel]
        clients = [cl for cl in CLIENTS if not client or cl.key == client]
        states, marks = current_states(c, s, group), cdb.list_marks(c)
        broken = {name for name, run in cdb.last_channel_runs(c).items() if not run["egress_ok"]}
        matrix_back = "checks?" + urlencode(dict(channel=channel, client=client, server=server,
                                                 problems=problems, view=view))
        missing = missing_links(cfg, s, group, servers, tkeys)
        rows = matrix_rows(states, marks, chans, clients, [n for n in servers if not server or n == server],
                           tkeys, t, P, bool(problems), view == "servers", broken, matrix_back, missing,
                           set(group.pairs) if group else set())
        return rows

    def coverage(c, s, group, selected, stamp):
        channels = cdb.list_channels(c, True)
        routes = {ch.name: ch.generation for ch in channels}
        versions = jobs.versions(s, group)
        marks, states = cdb.list_marks(c), cdb.states(c, versions)
        queued = {tuple(r) for r in c.execute("SELECT channel,client,server,transport,version,generation "
                                              "FROM job_cells WHERE state!='done'")}
        probe = settings.probe(s)
        missing = missing_links(cfg, s, group, group.servers, group.transports)
        cells, waiting, fresh, mobile = [], 0, 0, 0
        for ch in channels:
            if ch.klass == "mobile" and ch.name not in selected:
                continue
            for pair, version in versions.items():
                if pair in missing or not group.published_at:
                    continue
                for client in CLIENTS:
                    cell = (ch.name, client.key, *pair)
                    state = states.get(cell)
                    blocked = bool(cdb.active_mark(marks, cell, "block", stamp))
                    if state and state["version"] == version and not _stale(state, ch.klass, blocked, stamp):
                        fresh += 1
                    elif (*cell, version, ch.generation) in queued:
                        waiting += 1
                    else:
                        cells.append(cell)
                        mobile += ch.klass == "mobile"
        return dict(cells=cells, waiting=waiting, fresh=fresh, missing=len(missing), routes=routes, versions=versions,
                    mb=jobs.estimate_mb(mobile, probe), selection=slice_id(routes, versions, cells, probe), probe=probe)

    @app.get("/checks/plan", response_class=HTMLResponse)
    def plan_page(request: Request, group: str = "", regular: int = 0, extended: int = 0, changes: int = 0):
        with sconn() as s, cconn() as c:
            control = settings.get(s, "check_group")
            target = sdb.get_group(s, group or control)
            if not target or target.source_url or not target.enabled:
                return back("settings?error=" + quote("Выберите контрольную группу."))
            selected = request.query_params.getlist("mobile")
            channels = cdb.list_channels(c, True)
            if min(regular, extended, changes) < 0:
                return back("settings?error=" + quote("Количество запусков не может быть отрицательным."))
            stamp = now()
            try:
                plan = coverage(c, s, target, selected, stamp)
            except ValueError as error:
                return back("settings?error=" + quote(str(error)))
            week = jobs.weekly_plan(channels, plan["versions"], cdb.list_marks(c), stamp, plan["probe"],
                                    regular, extended, changes, selected)
            return page(request, "check_plan.html", group=target, control=control, selected=selected, plan=plan,
                        week=week, regular=regular, extended=extended, changes=changes,
                        mobile=[ch for ch in channels if ch.klass == "mobile"])

    @app.post("/checks/coverage")
    def run_coverage(group: str = Form(...), mobile: list[str] = Form([]), selection: str = Form(...)):
        with sconn() as s, cconn() as c, sdb.write_transaction(s), sdb.write_transaction(c):
            target = sdb.get_group(s, group)
            if not target or group != settings.get(s, "check_group"):
                return back("settings?error=" + quote("Сначала выберите эту группу контрольной."))
            try:
                stamp = now()
                plan = coverage(c, s, target, mobile, stamp)
                if not plan["cells"] or selection != plan["selection"]:
                    raise ValueError("Покрытие изменилось. Пересчитайте план.")
                job, count = cdb.create_job(c, "manual", "пополнение покрытия", plan["cells"], stamp,
                                            versions=plan["versions"], expected_routes=plan["routes"],
                                            payload=jobs.payload_bytes(plan["probe"]))
            except ValueError as error:
                return back("checks/plan?error=" + quote(str(error)))
        return back(_with_msg("checks", f"Задание {job} · {count} ячеек"))

    @app.get("/checks", response_class=HTMLResponse)
    def checks_page(request: Request, problems: int = 0, channel: str = "", client: str = "", server: str = "",
                    view: str = "", msg: str = ""):
        t = now()
        with cconn() as c, sconn() as s:
            group, servers, tkeys = group_scope(s)
            all_chans = cdb.list_channels(c, enabled_only=True)
            chans = [ch for ch in all_chans if not channel or ch.name == channel]
            clients = [cl for cl in CLIENTS if not client or cl.key == client]
            states, marks = current_states(c, s, group), cdb.list_marks(c)
            titles = {ch.name: ch.title for ch in all_chans}
            withdrawn = bool(group and not group.published_at and s.execute(
                "SELECT 1 FROM withdrawal_epochs WHERE slug=?", (group.slug,)).fetchone())
            startup = [ch for ch in all_chans if not ch.alerts_on and not ch.alerts_off]
            versions = jobs.versions(s)
            routes = {ch.name: ch.generation for ch in all_chans}
            full = [(name, cl.key, *pair) for name in routes for pair in versions for cl in CLIENTS]
            per_channel = len(versions) * len(CLIENTS)
            active = cdb.active_jobs(c)
            last_runs = current_runs(c, s, group, t)
            broken = {name for name, run in last_runs.items() if not run["egress_ok"]}
            rows = selected_rows(c, s, t, channel, client, server, problems, view)
            shown = [cell for row in rows for cell in row["scope"]]
            failures = [cell for row in rows for cell in row["failures"]]
            mobile = {ch.name for ch in all_chans if ch.klass == "mobile"}
            try:
                probe, probe_error = settings.probe(s), ""
            except ValueError as error:
                probe, probe_error = None, str(error)
            details = cdb.job_details(c, t)
            for job in details:
                job["plans"] = []
                if job["skipped"] and not job["expired"]:
                    for changed, scope in enumerate(cdb.retry_plan(c, job["id"], versions, routes)):
                        if scope:
                            mb = jobs.estimate_mb(sum(cell[0] in mobile for cell in scope), probe)
                            job["plans"].append((changed, len(scope), mb, slice_id(routes, versions, scope, probe)))
            report = startup_report(*current_diagnostics(states, marks, all_chans, servers, tkeys,
                                                         last_runs, t, cdb.bad_cells(c)), marks, startup, t)
            for item in report:
                scope = [cell for cell in full if cell[0] == item["channel"] and cell[2] == item["server"]]
                item.update(total=len(scope), working=sum(cell in states and states[cell]["status"] == "ok"
                                                          for cell in scope))
            for row in rows:
                row["selection"] = slice_id(routes, versions, row["scope"], probe)
                row["mobile_mb"] = jobs.estimate_mb(sum(cell[0] in mobile for cell in row["scope"]), probe)
            ctx = dict(
                msg=msg, withdrawn=withdrawn, group=group, chans=chans, clients=clients, all_clients=CLIENTS, all_chans=all_chans,
                servers=servers, filt=dict(problems=problems, channel=channel, client=client, server=server,
                                           view=view),
                rows=rows, shown=len(shown), probe_error=probe_error, worker_errors=cdb.worker_errors(c),
                failures=failures, failures_id=slice_id(routes, versions, failures, probe),
                failures_mb=jobs.estimate_mb(sum(cell[0] in mobile for cell in failures), probe),
                route_version=route_version(all_chans),
                slice_id=slice_id(routes, versions, shown, probe),
                full_id=slice_id(routes, versions, full, probe),
                channel_ids={n: slice_id(routes, versions, [cell for cell in full if cell[0] == n], probe)
                             for n in routes}, obsolete=cdb.list_marks(c, obsolete=True),
                shown_mb=jobs.estimate_mb(sum(cell[0] in mobile for cell in shown), probe),
                counts=summary(states, marks, all_chans, servers, tkeys, t, broken,
                               missing_links(cfg, s, group, servers, tkeys), set(versions)),
                runs={name: _run_text(r) for name, r in last_runs.items()}, next_run=NEXT_RUN,
                jobs=details, refresh=bool(active), marks=marks, active_jobs=active,
                expired={mark.id for mark in marks if mark.until and mark.until <= t},
                last_schedule=cdb.last_schedule(c), attempts=cdb.last_attempts(c),
                matrix_back="checks?" + urlencode(dict(channel=channel, client=client, server=server,
                                                        problems=problems, view=view)),
                est={ch.name: jobs.estimate_mb(per_channel, probe) for ch in all_chans},
                est_mobile=jobs.estimate_mb(per_channel * len(mobile), probe),
                startup=startup,
                report=report, unblock=_unblock(states, marks, titles, t, versions),
                calibration=settings.get(s, "check_calibration"))
        draft = getattr(request.state, "mark_error", None)
        return page(request, "checks.html", 400 if draft else 200, draft=draft, **ctx)

    @app.get("/checks/cell", response_class=HTMLResponse)
    def cell_page(request: Request, channel: str = "", client: str = "", server: str = "", transport: str = "",
                  msg: str = "", matrix: str = "checks", period: int = 0, offset: int = 0):
        cell = (channel, client, server, transport)
        with cconn() as c, sconn() as s:
            ch = cdb.get_channel(c, channel)
            if ch is None or client not in BY_CLIENT or transport not in BY_KEY:
                return back("checks")
            group, servers, transports = group_scope(s)
            st = current_states(c, s, group).get(cell)
            res = cdb.get_result(c, st["last_result"]) if st and st["last_result"] else None
            observed = cdb.observation(c, res["id"]) if res else {}
            run = cdb.last_channel_runs(c).get(channel)
            missing = (server, transport) in missing_links(cfg, s, group, servers, transports)
            stamp = now()
            marks = cdb.list_marks(c)
            period = period if period in (24, 168) else 0
            offset = max(0, min(offset, 10**8))
            since = (datetime.fromisoformat(stamp) - timedelta(hours=period)).isoformat() if period else ""
            records = cdb.history(c, cell, 101, since=since, offset=offset)
            samples = [dict(h) | {"cls": CLS.get(h["status"], "none")} for h in reversed(records[:100])]
            current_scope = (group.slug if group else "", ch.generation, group.instance if group else "")
            last_ok = cdb.last_success(c, cell, *current_scope)
            if samples:
                start = datetime.fromisoformat(samples[0]["at"])
                end = datetime.fromisoformat(samples[-1]["at"])
                span = max(1, (end - start).total_seconds())
                baselines = {}
                for sample in samples:
                    sample["position"] = (datetime.fromisoformat(sample["at"]) - start).total_seconds() * 100 / span
                    meta = sample["observation"] = cdb.observation(c, sample["id"])
                    identity = (meta.get("group"), meta.get("generation"), meta.get("instance"))
                    sample["previous_scope"] = identity != current_scope
                    if identity not in baselines:
                        prior = cdb.last_success(c, cell, *identity, before=sample["id"])
                        baselines[identity] = dict(prior, shown_params=json.loads(prior["params"])) if prior else None
                    sample["baseline"] = baselines[identity]
                    sample["shown_params"] = json.loads(sample["params"] or "{}")
                    if sample["status"] == "ok":
                        baselines[identity] = sample
            age = _hours(st["since"], stamp) if st else 0
            try:
                probe = settings.probe(s)
            except ValueError:
                probe = None
            ctx = dict(msg=msg, chan=ch, selection=slice_id({channel: ch.generation}, jobs.versions(s), [cell], probe),
                       cell_mb=jobs.estimate_mb(1, probe) if ch.klass == "mobile" else 0, client=BY_CLIENT[client], server=server, transport=transport,
                       label=BY_KEY[transport].label, state=st, result=res,
                       state_class=cell_class(None if run and not run["egress_ok"] else st, ch.klass,
                                              bool(cdb.active_mark(marks, cell, "block", stamp)),
                                              bool(cdb.active_mark(marks, cell, "mute", stamp)), stamp),
                       run=run, missing=missing, matrix_back=_safe(matrix),
                       timings=json.loads(res["timings"]) if res else {},
                       params=json.loads(res["params"]) if res else {},
                       history=samples, last_ok=last_ok, stamp=stamp, hours_since=round(max(0, age), 1),
                       period=period, offset=offset, more=len(records)>100,
                       observed=observed, subs=observed.get("subscription", ""),
                       transitions=cdb.transitions(c, cell),
                       marks=[m for m in marks if cdb.covers(m, cell)],
                       status_ru=STATUS_RU, stage_ru=STAGE_RU,
                       back_to="checks/cell?" + urlencode(dict(channel=channel, client=client, server=server,
                                                               transport=transport, matrix=_safe(matrix))))
        draft = getattr(request.state, "mark_error", None)
        return page(request, "check_cell.html", 400 if draft else 200, draft=draft, **ctx)

    @app.post("/checks/run")
    def run_checks(channel: str = Form(""), client: str = Form(""), server: str = Form(""),
                   transport: str = Form(""), back_to: str = Form("checks"),
                   visible: bool = Form(False), failed_only: bool = Form(False), problems: int = Form(0), view: str = Form(""),
                   selection: str = Form(""), shown_pairs: str = Form("")):
        what = " ".join(x for x in (channel, client, server, transport) if x) or "вся матрица"
        with sconn() as s, cconn() as c, sdb.write_transaction(s), sdb.write_transaction(c):
            try:
                stamp = now()
                probe = settings.probe(s)
                routes = {ch.name: ch.generation for ch in cdb.list_channels(c, True)}
                versions = jobs.versions(s)
                cells = jobs.cells_for(c, s, stamp, channels=[channel] if channel else None,
                                      clients=[client] if client else None, servers=[server] if server else None,
                                      transports=[transport] if transport else None)
                if not cdb.list_channels(c, enabled_only=True):
                    raise ValueError("Нет включённых каналов. Добавьте или включите канал в разделе «Каналы».")
                if visible:
                    rows = selected_rows(c, s, stamp, channel, client, server, problems, view)
                    shown = {cell for row in rows for cell in row["failures" if failed_only else "scope"]}
                    cells = [cell for cell in cells if cell in shown]
                if not cells:
                    raise ValueError("В выбранном срезе нет ячеек для проверки")
                if shown_pairs or selection != slice_id(routes, versions, cells, probe):
                    raise ValueError("Состав или объём проверки изменился. Подтвердите новый расчёт.")
                job, n = cdb.create_job(c, "manual", f"вручную: {what}", cells, stamp,
                                        versions=versions, expected_routes=routes, payload=jobs.payload_bytes(probe))
                text = (f"задание {job}: ячеек {n}, данные ~{jobs.estimate_mb(n, probe)} МБ" if job
                        else "эти ячейки уже стоят в очереди")
            except ValueError as e:
                return back(_with_msg(_safe(back_to), str(e), error=True))
        return back(_with_msg(_safe(back_to), text))

    @app.get("/checks/jobs/{job_id}/report", response_class=HTMLResponse)
    def job_report(request: Request, job_id: int):
        with cconn() as c:
            job = c.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
            if not job:
                return back("checks")
            return page(request, "job_report.html", report=reports.job_report(c, job))

    @app.post("/checks/jobs/{job_id}/baseline")
    def save_baseline(job_id: int):
        with cconn() as c, sdb.write_transaction(c):
            job = c.execute("SELECT * FROM jobs WHERE id=? AND reason='manual' AND finished_at IS NOT NULL",
                            (job_id,)).fetchone()
            samples = reports.samples(c, job_id) if job else []
            if not samples or any(r["status"] == "skipped" for r in samples) or (
                    len(samples) != json.loads(job["totals"] or "{}").get("total")):
                return back(_with_msg("checks", "Нужен завершённый ручной прогон без пропусков.", error=True))
            for sample in samples:
                sample["observation"] = {key: sample["observation"].get(key)
                                         for key in ("generation", "instance", "version", "probe")}
            c.execute("INSERT OR REPLACE INTO core_baseline(id,job_id,cells) VALUES (1,?,?)",
                      (job_id, json.dumps(samples)))
        return back("checks/compare")

    def baseline_plan(c, s, baseline):
        channels = cdb.list_channels(c, True)
        routes = {ch.name: ch.generation for ch in channels}
        mobile = {ch.name for ch in channels if ch.klass == "mobile"}
        versions = jobs.versions(s)
        probe = settings.probe(s)
        before = json.loads(baseline["cells"])
        cells = [tuple(row["cell"]) for row in before if row["cell"][0] in routes and tuple(row["cell"][2:]) in versions]
        selection = sdb.fingerprint(str((baseline["job_id"], baseline["comparison"])) + slice_id(routes, versions, cells, probe))
        return dict(cells=cells, before=before, selection=selection, routes=routes, versions=versions,
                    probe=probe, mb=jobs.estimate_mb(sum(cell[0] in mobile for cell in cells), probe))

    @app.get("/checks/compare", response_class=HTMLResponse)
    def comparison(request: Request):
        with cconn() as c, sconn() as s:
            baseline = c.execute("SELECT * FROM core_baseline").fetchone()
            if not baseline:
                return page(request, "compare.html", baseline=None)
            try:
                plan = baseline_plan(c, s, baseline)
            except ValueError as error:
                return back(_with_msg("checks", str(error), error=True))
            after = reports.samples(c, baseline["comparison"])
            return page(request, "compare.html", baseline=baseline, plan=plan,
                        rows=list(reports.compare(plan["before"], after)))

    @app.post("/checks/compare")
    def run_comparison(selection: str = Form(...)):
        with sconn() as s, cconn() as c, sdb.write_transaction(s), sdb.write_transaction(c):
            baseline = c.execute("SELECT * FROM core_baseline").fetchone()
            try:
                if not baseline:
                    raise ValueError("Сохраните контрольную выборку.")
                plan = baseline_plan(c, s, baseline)
                if selection != plan["selection"] or not plan["cells"]:
                    raise ValueError("Состав изменился. Откройте расчёт повторно.")
                pending = cdb.queued_cells(c)
                if any((*cell, plan["versions"][cell[2:]], plan["routes"][cell[0]]) in pending for cell in plan["cells"]):
                    raise ValueError("Часть выборки уже в очереди. Дождитесь завершения.")
                job, _ = cdb.create_job(c, "manual", "сравнение ядер", plan["cells"], now(),
                                        versions=plan["versions"], expected_routes=plan["routes"],
                                        payload=jobs.payload_bytes(plan["probe"]))
                c.execute("UPDATE core_baseline SET comparison=?", (job,))
            except ValueError as error:
                return back(_with_msg("checks", str(error), error=True))
        return back("checks/compare")

    @app.post("/checks/jobs/{job_id}/cancel")
    def cancel_job(job_id: int, back_to: str = Form("checks")):
        with cconn() as c:
            count = cdb.cancel_job(c, job_id, now())
        return back(_with_msg(_safe(back_to), f"Отменено ожидающих ячеек: {count}"))

    @app.post("/checks/jobs/{job_id}/retry")
    def retry_job(job_id: int, back_to: str = Form("checks"), selection: str = Form(""),
                  changed: bool = Form(False)):
        with cconn() as c, sconn() as s:
            try:
                stamp = now()
                versions = jobs.versions(s)
                routes = {ch.name: ch.generation for ch in cdb.list_channels(c, True)}
                eligible = cdb.retry_plan(c, job_id, versions, routes)[int(changed)]
                probe = settings.probe(s)
                if selection != slice_id(routes, versions, eligible, probe):
                    raise ValueError("Маршрут, состав или объём изменился. Подтвердите новый расчёт в заданиях.")
                job, count = cdb.create_job(c, "manual", f"повтор пропущенных из задания {job_id}",
                                            eligible, stamp, versions=versions, expected_routes=routes,
                                            payload=jobs.payload_bytes(probe))
            except ValueError as error:
                return back(_with_msg(_safe(back_to), str(error), error=True))
        return back(_with_msg(_safe(back_to), f"Задание {job}: {count} ячеек" if job else "Нет доступных ячеек для повтора"))

    @app.post("/checks/marks")
    def add_mark(request: Request, kind: str = Form(""), area: str = Form(""), channel: str = Form(""), client: str = Form(""),
                 server: str = Form(""), transport: str = Form(""), comment: str = Form(""),
                 until: str = Form(""), generation: str = Form(""), back_to: str = Form("checks")):
        original = (channel, client, server, transport)
        if area == "server":
            client, transport = "", ""
        elif area == "transport":
            client, server = "", ""
        with cconn() as c:
            try:
                cdb.add_mark(c, kind, channel, server, transport, client, comment, now(), until.strip() or None,
                             generation=generation)
                text = "отметка поставлена"
            except ValueError as e:
                if all(original):
                    request.state.mark_error = dict(error=str(e), kind=kind, area=area, comment=comment, until=until)
                    return cell_page(request, *original)
                return back(_with_msg(_safe(back_to), str(e), error=True))
        return back(_with_msg(_safe(back_to), text))

    @app.post("/checks/marks/bulk")
    def add_marks_bulk(request: Request, pick: list[str] = Form([]), comment: str = Form(""), routes: str = Form("")):
        """Стартовый отчёт: «блокирует провайдер» на выбранные пары «канал|сервер» разом."""
        pairs = [p.split("|") for p in pick if p.count("|") in (1, 3)]
        whole = {tuple(p) for p in pairs if len(p) == 2}
        pairs = [p for p in pairs if len(p) == 2 or tuple(p[:2]) not in whole]
        with cconn() as c:
            try:
                if not pairs:
                    raise ValueError("ничего не выбрано")
                with c:
                    c.execute("BEGIN IMMEDIATE")
                    enabled = cdb.list_channels(c, True)
                    if routes != route_version(enabled) or not {p[0] for p in pairs} <= {ch.name for ch in enabled}:
                        raise ValueError("Маршруты изменились. Проверьте обновлённый отчёт.")
                    for ch, srv, *scope in pairs:
                        tr, client = scope or ("", "")
                        cdb.add_mark(c, "block", ch, srv, tr, client, comment, now())
                text = f"отметок «блокирует провайдер»: {len(pairs)}"
            except ValueError as e:
                request.state.mark_error = dict(error=str(e), pick=pick, comment=comment)
                return checks_page(request)
        return back(_with_msg("checks", text))

    @app.post("/checks/marks/{mark_id}/narrow")
    def narrow_mark(mark_id: int):
        with cconn() as c, sconn() as s, c:
            c.execute("BEGIN IMMEDIATE")
            mark = next((m for m in cdb.list_marks(c) if m.id == mark_id and m.kind == "block"), None)
            versions = jobs.versions(s)
            states = current_states(c, s, group_scope(s)[0])
            if not mark:
                return back("checks")
            keep = []
            recovered = False
            for pair in versions:
                for client in CLIENTS:
                    cell = (mark.channel, client.key, *pair)
                    if cdb.covers(mark, cell):
                        state = states.get(cell)
                        if state and state["ok_streak"] >= 3:
                            recovered = True
                        elif not state or state["status"] != "unsupported":
                            keep.append(cell)
            if not recovered or not keep:
                return back(_with_msg("checks", "Состав изменился. Проверьте отметку.", error=True))
            c.execute("DELETE FROM marks WHERE id=?", (mark_id,))
            c.executemany("INSERT INTO marks(kind, channel, client, server, transport, comment, created_at) "
                          "VALUES ('block',?,?,?,?,?,?)", [(*cell, mark.comment, mark.created_at) for cell in keep])
        return back(_with_msg("checks", f"Сохранены точечные отметки: {len(keep)}"))

    @app.post("/checks/marks/{mark_id}/delete")
    def delete_mark(mark_id: int, back_to: str = Form("checks")):
        with cconn() as c:
            cdb.delete_mark(c, mark_id)
        return back(_with_msg(_safe(back_to), "отметка снята"))

    @app.get("/checks/channels", response_class=HTMLResponse)
    def channels_page(request: Request, msg: str = ""):
        return channel_form(request, msg=msg)

    def channel_form(request, *, msg="", error="", new=None, editing="", draft=None):
        with cconn() as c, sconn() as s:
            chans = cdb.list_channels(c)
            runs = {name: _run_text(r) for name, r in current_runs(c, s, group_scope(s)[0], now()).items()}
            mail = bool(settings.get(s, "check_mail_to").strip())
            now_stamp = now()
            notices = {}
            for ch in chans:
                configured = not ch.alerts_off and mail
                first = datetime.fromisoformat(ch.first_run_at) if ch.first_run_at else None
                end = (first + timedelta(days=alerts.GRACE_DAYS)).isoformat() if first else None
                pending, last = c.execute(
                    "SELECT SUM(sent_at IS NULL), MAX(sent_at) FROM notes WHERE channel=?", (ch.name,)).fetchone()
                notices[ch.name] = (configured, None if ch.alerts_on or (end and end <= now_stamp) else end,
                                    pending or 0, last)
            group, servers, _ = group_scope(s)
            targets = sorted([[srv.name, reach.published_host(srv, [k for n, k in group.pairs if n == srv.name]),
                               reach.PORT] for srv in sdb.list_servers(s) if srv.name in servers])
        reaches = {}
        for ch in chans:
            data = reach.read_status(cfg.status_dir, ch.name, ch.generation)
            if data and (not group or data.get("group") != group.slug or data.get("targets") != targets):
                reaches[ch.name] = "Сводка для прежней конфигурации. Проверьте адреса заново."
            else:
                reaches[ch.name] = reach.status_text(data)
        return page(request, "check_channels.html", 400 if error else 200, msg=msg, error=error,
                    new=new, editing=editing, draft=draft, chans=chans, runs=runs, reaches=reaches,
                    notices=notices, mail=mail, kinds=cdb.KINDS, proxy_kinds=cdb.PROXY_KINDS)

    @app.post("/checks/channels/{name}/reach")
    def reach_channel(name: str):
        """Быстрая проверка адресов: без ядер и подписки, ~15 с на канал. Синхронно, как сверка выхода
        при добавлении канала."""
        with cconn() as c:
            ch = cdb.get_channel(c, name)
        if ch is None:
            return back(_with_msg("checks/channels", f"нет канала {name}", error=True))
        with sconn() as s:
            group = sdb.get_group(s, settings.get(s, "check_group"))
            active = set(jobs.enabled_servers(s, group)) if group else set()
            targets = [(x.name, reach.published_host(x, [k for n, k in group.pairs if n == x.name])) for x in sdb.list_servers(s)
                       if x.name in active]
        if group is None:
            return back(_with_msg("checks/channels", "группа для проверок не найдена", error=True))
        if not any(domain for _, domain in targets):
            return back(_with_msg("checks/channels", "Нет активных серверов. Сводка не изменена.", error=True))
        try:
            ch = cdb.validate_channel(ch)
            results = reach.probe_all(reach.tls_probe, ch.kind, ch.address, reach.targets(targets))
        except ValueError as error:
            return back(_with_msg("checks/channels", str(error), error=True))
        data = reach.summary(ch.name, results, now())
        data["group"] = group.slug
        with cconn() as c:
            if not reach.save_current_status(c, cfg.status_dir, ch, data):
                return back(_with_msg("checks/channels", "Канал изменился во время проверки", error=True))
        failed = ", ".join(data["failed"][:6]) + ("…" if len(data["failed"]) > 6 else "")
        text = (f"{ch.title}: {reach.VERDICTS[data['verdict']]}; адреса прошли "
                f"{data['servers_passed']} из {data['servers_total']}"
                + (f"; не проходят: {failed}" if failed else ""))
        return back(_with_msg("checks/channels", text, error=data["verdict"] in {"dead", "unknown"}))

    @app.post("/checks/channels/direct")
    def add_direct_channel(request: Request, title: str = Form(""), name: str = Form(""), expect: str = Form("")):
        with cconn() as c:
            try:
                ch = add_direct(c, title, name, expect)
            except ValueError as error:
                return channel_form(request, error=str(error))
        return back(f"checks/channels#channel-{ch.name}")

    @app.post("/checks/channels")
    def add_channel(request: Request, title: str = Form(""), name: str = Form(""), address: str = Form(""),
                    klass: str = Form("wired"), expect: str = Form(""), kind: str = Form("socks"),
                    proxy_username: str = Form(""), proxy_password: str = Form("")):
        with cconn() as c:
            try:
                if cdb.get_channel(c, name.strip()) is not None:     # до сверки выхода: она идёт до 30 с
                    raise ValueError(f"канал с именем «{name.strip()}» уже есть")
                ch = new_proxy_channel(egress_curl, title, name, kind, address, klass, expect,
                                       proxy_username, proxy_password)
                cdb.add_channel(c, ch)
                text = f"канал «{ch.title}» добавлен: выход {ch.expect}"
            except ValueError as e:
                return channel_form(request, error=str(e), new=dict(title=title, name=name, kind=kind,
                                                                    address=address.rpartition("@")[2],
                                                                    klass=klass, expect=expect))
        return back(_with_msg("checks/channels", text))

    @app.post("/checks/channels/{name}/edit")
    def edit_channel(request: Request, name: str, title: str = Form(""), kind: str = Form("socks"),
                     address: str = Form(""), klass: str = Form("wired"), expect: str = Form(""),
                     note: str = Form(""), enabled: bool = Form(False), version: str = Form(...),
                     proxy_username: str = Form(""), proxy_password: str = Form(""),
                     clear_proxy_auth: bool = Form(False)):
        with cconn() as c:
            current = cdb.get_channel(c, name)
            if current is None:
                return back(_with_msg("checks/channels", "Канал удалён", error=True))
            ch = cdb.Channel(name, title, kind, address.rpartition("@")[2], expect, klass, note=note,
                             enabled=enabled, position=current.position)
            try:
                route = proxy_form_address(kind, address, proxy_username, proxy_password,
                                           current=current, clear_auth=clear_proxy_auth)
                cdb.upsert_channel(c, replace(ch, address=route), version=version)
            except ValueError as error:
                if cdb.get_channel(c, name) != current or version != current.version:
                    return channel_form(request, error="Канал изменился. Откройте актуальные настройки.")
                return channel_form(request, error=str(error), editing=name, draft=ch)
        return back(f"checks/channels#channel-{name}")

    @app.post("/checks/channels/{name}/delete")
    def delete_channel(name: str, confirm: str = Form("")):
        if confirm != "1":
            return back(_with_msg("checks/channels", "удаление не выполнено: подтвердите флажком", error=True))
        with cconn() as c:
            ch = cdb.get_channel(c, name)
            if ch is None:
                return back(_with_msg("checks/channels", f"нет канала {name}"))
            try:
                cdb.delete_channel(c, name, clear_status=lambda channel:
                                   (cfg.status_dir / f"reach-{channel}.json").unlink(missing_ok=True))
                text = f"канал «{ch.title}» удалён"
            except (OSError, ValueError) as e:
                return back(_with_msg("checks/channels", str(e), error=True))
        return back(_with_msg("checks/channels", text))

    @app.post("/checks/channels/{name}/alerts-on")
    def alerts_on(name: str):
        with cconn() as c:
            changed = cdb.set_channel(c, name, alerts_on=1)
        text = "разметка закончена: алерты по каналу включены" if changed else f"нет канала {name}"
        return back(_with_msg("checks", text))

    @app.post("/checks/channels/{name}/alerts")
    def set_channel_alerts(name: str, state: Literal["on", "off"] = Form(...)):
        with cconn() as c:
            changed = cdb.set_channel(c, name, alerts_off=state == "off")
        if not changed:
            text = f"нет канала {name}"
        elif state == "off":
            text = f"{name}: письма по каналу выключены"
        else:
            text = f"{name}: запрет на письма по каналу снят"
        return back(_with_msg("checks/channels", text))
