"""Матрица, карточка ячейки, запуск проверок и отметки."""
from __future__ import annotations

import json
import re
from contextlib import closing
from datetime import datetime, timedelta
from typing import Literal
from urllib.parse import quote, urlencode

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse

from .. import db as sdb
from ..checks import channels as chan
from ..checks import db as cdb
from ..checks import alerts, jobs, parse, reach, settings
from ..checks.changes import link_index
from ..checks.alerts import STAGE_RU, STATUS_RU
from ..checks.cores import BY_CLIENT, CLIENTS
from ..checks.proc import SubprocessExec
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


def summary(states, marks, chans, servers, transports, now, broken=frozenset(), missing=frozenset()) -> dict[str, int]:
    out = dict.fromkeys((*SUMMARY_CLASS.values(), "stale"), 0)
    for ch in chans:
        for s in servers:
            for t in transports:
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


def group_badge(states, marks, chans, servers, transports, now, broken=frozenset(), missing=frozenset()) -> str:
    """По каждому каналу считаем пары со свежим «ok» у всех поддерживающих транспорт клиентов."""
    parts, all_ok = [], []
    measured = False
    for ch in chans:
        if ch.name in broken:
            parts.append(f"{ch.title}: канал неисправен")
            measured = True
            continue
        total = ok = blocked = unknown = 0
        for s in servers:
            for t in transports:
                if (s, t) in missing:
                    total += 1
                    measured = True
                    continue
                cells = [(ch.name, cl.key, s, t) for cl in CLIENTS]
                applicable = [c for c in cells if c not in states or states[c]["status"] != "unsupported"
                              or _stale(states[c], ch.klass, False, now)]
                if not applicable:
                    continue
                total += 1
                if any(c in states for c in applicable):
                    measured = True
                classes = []
                for c in applicable:
                    st = states.get(c)
                    marked = bool(st is not None and st["status"] in ("fail", "degraded")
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
        if ok == total:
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
        parts.append(("остальные каналы" if parts else "все каналы") + ": всё работает")
    return " · ".join(parts)


def matrix_rows(states, marks, chans, clients, servers, transports, now, P, problems, collapsed,
                broken=frozenset(), matrix_back="checks", missing=frozenset()) -> list[dict]:
    """broken — каналы, у которых последний прогон не прошёл самопроверку выхода: их колонка серая."""
    rows = []
    for s in servers:
        srows = []
        for t in transports:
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
                              "scope": [item["cell"] for item in cells]})
        if problems:
            srows = [r for r in srows if any(x["cls"] in ("bad", "deg", "bad mut", "deg mut") for x in r["cells"])]
        if collapsed and srows:
            worst = [min((r["cells"][i] for r in srows), key=lambda x: RANK[x["cls"].split()[0]])
                     for i in range(len(srows[0]["cells"]))]
            srows = [{"server": s, "tkey": "*", "label": "все транспорты", "cells": worst,
                      "scope": [cell for row in srows for cell in row["scope"]]}]
        for i, r in enumerate(srows):
            r["first"] = i == 0
        rows += srows
    return rows


def _run_text(row) -> str:
    when = row["at"][5:16].replace("T", " ")
    if not row["egress_ok"]:
        return f"неисправен · {when} · {row['detail'][:80]}"
    subs = json.loads(row["subs"] or "{}")
    got = ", ".join(f"{BY_CLIENT[k].label} {'ok' if v == 'ok' else '✗'}" for k, v in subs.items() if k in BY_CLIENT)
    return f"{row['ip']} · {row['asn']} · {when}" + (f" · подписка: {got}" if got else "")


def _unblock(states, marks, titles, now) -> list[dict]:
    out: dict[int, str] = {}
    for cell, st in states.items():
        m = cdb.active_mark(marks, cell, "block", now) if st["ok_streak"] >= 3 else None
        if m is not None and m.id not in out:
            ch, cl, srv, tr = cell
            out[m.id] = (f"{srv} {BY_KEY[tr].label} ({BY_CLIENT[cl].label}) на канале {titles.get(ch, ch)} "
                         "работает 3 проверки подряд — снять отметку «блокирует провайдер»?")
    return [{"mark_id": k, "text": v} for k, v in out.items()]


def startup_report(bad, candidates, down: set[str], marks, startup, now) -> list[dict]:
    """Стартовый отчёт (spec §9а): что не работает на каналах до разметки — по паре «канал × сервер»,
    с подсказкой «блокировка провайдером» или «поломка». Отмеченное и заглушенное не показывается."""
    titles = {ch.name: ch.title for ch in startup}
    likely_block = {(ch, srv) for ch, srv, _ in candidates}
    rows: dict[tuple[str, str], dict] = {}
    for r in bad:
        cell = (r["channel"], r["client"], r["server"], r["transport"])
        if r["channel"] not in titles or cdb.active_mark(marks, cell, "block", now) \
                or cdb.active_mark(marks, cell, "mute", now):
            continue
        row = rows.setdefault((r["channel"], r["server"]), {"cells": [], "stages": set()})
        row["cells"].append(f"{BY_KEY[r['transport']].label} ({BY_CLIENT[r['client']].label})")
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
                        n=len(row["cells"]), stages=", ".join(sorted(row["stages"])), cells=", ".join(row["cells"])))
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
    comparable = [(r["channel"], r["server"], 1) for r in problems if r["stage"] == "net"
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
    return SubprocessExec({}).curl(args, timeout, stdin)


def new_socks_channel(curl, title: str, name: str, address: str, klass: str, expect: str) -> cdb.Channel:
    """Проверка формы «Добавить socks-канал». Пустой expect — выход определяется через сам socks:
    у проводного канала ожидается адрес, у мобильного — AS оператора (адрес у SIM меняется)."""
    title, name, address, expect = title.strip(), name.strip(), address.strip(), expect.strip()
    if not title:
        raise ValueError("нужно название")
    if not SLUG.fullmatch(name):
        raise ValueError("имя: строчная латиница, цифры, «_» и «-», до 20 знаков")
    address = chan.normalize_address("socks", address)
    if klass not in cdb.KLASSES:
        raise ValueError("класс канала: wired (проводной) или mobile (мобильный)")
    if not expect:
        e = chan.check_egress(curl, "socks", address, "")
        if not e.ip:
            raise ValueError(f"выход через {address} определить не удалось: {e.detail}")
        if klass == "mobile" and not e.asn:
            raise ValueError(f"выход {e.ip}: сервис не назвал AS — укажите ожидаемый выход вручную")
        expect = f"ip:{e.ip}" if klass == "wired" else f"asn:{e.asn}"
    return cdb.validate_channel(cdb.Channel(name, title, "socks", address, expect, klass))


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
    return {(srv, tr) for srv in servers for tr in tkeys} - published.keys()


def slice_id(c, s, cells, probe):
    routes = {ch.name: ch.generation for ch in cdb.list_channels(c, True)}
    versions = jobs.versions(s)
    scope = [(*cell, routes[cell[0]], versions.get(cell[2:])) for cell in sorted(cells)]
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

    def selected_rows(c, s, t, channel, client, server, problems, view):
        group, servers, tkeys = group_scope(s)
        chans = [ch for ch in cdb.list_channels(c, enabled_only=True) if not channel or ch.name == channel]
        clients = [cl for cl in CLIENTS if not client or cl.key == client]
        states, marks = cdb.states(c, jobs.versions(s)), cdb.list_marks(c)
        broken = {name for name, run in cdb.last_channel_runs(c).items() if not run["egress_ok"]}
        matrix_back = "checks?" + urlencode(dict(channel=channel, client=client, server=server,
                                                 problems=problems, view=view))
        missing = missing_links(cfg, s, group, servers, tkeys)
        rows = matrix_rows(states, marks, chans, clients, [n for n in servers if not server or n == server],
                           tkeys, t, P, bool(problems), view == "servers", broken, matrix_back, missing)
        return rows

    @app.get("/checks", response_class=HTMLResponse)
    def checks_page(request: Request, problems: int = 0, channel: str = "", client: str = "", server: str = "",
                    view: str = "", msg: str = ""):
        t = now()
        with cconn() as c, sconn() as s:
            group, servers, tkeys = group_scope(s)
            all_chans = cdb.list_channels(c, enabled_only=True)
            chans = [ch for ch in all_chans if not channel or ch.name == channel]
            clients = [cl for cl in CLIENTS if not client or cl.key == client]
            states, marks = cdb.states(c, jobs.versions(s)), cdb.list_marks(c)
            titles = {ch.name: ch.title for ch in all_chans}
            startup = [ch for ch in all_chans if not ch.alerts_on and not ch.alerts_off]
            per_channel = len(servers) * len(tkeys) * len(CLIENTS)
            active = cdb.active_jobs(c)
            last_runs = cdb.last_channel_runs(c)
            broken = {name for name, run in last_runs.items() if not run["egress_ok"]}
            rows = selected_rows(c, s, t, channel, client, server, problems, view)
            shown = [cell for row in rows for cell in row["scope"]]
            mobile = {ch.name for ch in all_chans if ch.klass == "mobile"}
            try:
                probe, probe_error = settings.probe(s), ""
            except ValueError as error:
                probe, probe_error = None, str(error)
            for row in rows:
                row["mobile_mb"] = jobs.estimate_mb(sum(cell[0] in mobile for cell in row["scope"]), probe)
            ctx = dict(
                msg=msg, group=group, chans=chans, clients=clients, all_clients=CLIENTS, all_chans=all_chans,
                servers=servers, filt=dict(problems=problems, channel=channel, client=client, server=server,
                                           view=view),
                rows=rows, shown=len(shown), probe_error=probe_error, worker_errors=cdb.worker_errors(c),
                slice_id=slice_id(c, s, shown, probe) if probe else "",
                shown_mb=jobs.estimate_mb(sum(cell[0] in mobile for cell in shown), probe),
                counts=summary(states, marks, all_chans, servers, tkeys, t, broken,
                               missing_links(cfg, s, group, servers, tkeys)),
                runs={name: _run_text(r) for name, r in last_runs.items()}, next_run=NEXT_RUN,
                jobs=cdb.job_details(c, t), refresh=bool(active), marks=marks, active_jobs=active,
                expired={mark.id for mark in marks if mark.until and mark.until <= t},
                last_schedule=cdb.last_schedule(c), attempts=cdb.last_attempts(c),
                matrix_back="checks?" + urlencode(dict(channel=channel, client=client, server=server,
                                                        problems=problems, view=view)),
                est={ch.name: jobs.estimate_mb(per_channel, probe) for ch in all_chans},
                est_mobile=jobs.estimate_mb(per_channel * len(mobile), probe),
                startup=startup,
                report=startup_report(*current_diagnostics(states, marks, all_chans, servers, tkeys,
                                                          last_runs, t, cdb.bad_cells(c)), marks,
                                      startup, t),
                unblock=_unblock(states, marks, titles, t),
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
            st = cdb.states(c, jobs.versions(s)).get(cell)
            res = cdb.get_result(c, st["last_result"]) if st and st["last_result"] else None
            observed = cdb.observation(c, res["id"]) if res else {}
            group, servers, transports = group_scope(s)
            run = cdb.last_channel_runs(c).get(channel)
            missing = (server, transport) in missing_links(cfg, s, group, servers, transports)
            stamp = now()
            marks = cdb.list_marks(c)
            period = period if period in (24, 168) else 0
            offset = max(0, min(offset, 10**8))
            since = (datetime.fromisoformat(stamp) - timedelta(hours=period)).isoformat() if period else ""
            records = cdb.history(c, cell, 101, since=since, offset=offset)
            samples = [dict(h) | {"cls": CLS.get(h["status"], "none")} for h in reversed(records[:100])]
            last_ok = cdb.last_success(c, cell)
            if samples:
                start = datetime.fromisoformat(samples[0]["at"])
                end = datetime.fromisoformat(samples[-1]["at"])
                span = max(1, (end - start).total_seconds())
                healthy = c.execute(
                    "SELECT * FROM results WHERE channel=? AND client=? AND server=? AND transport=? "
                    "AND status='ok' AND id<? ORDER BY id DESC LIMIT 1", (*cell, samples[0]["id"])).fetchone()
                if healthy:
                    healthy = dict(healthy) | {"shown_params": json.loads(healthy["params"] or "{}")}
                for sample in samples:
                    sample["position"] = (datetime.fromisoformat(sample["at"]) - start).total_seconds() * 100 / span
                    sample["baseline"] = healthy
                    sample["observation"] = cdb.observation(c, sample["id"])
                    sample["shown_params"] = json.loads(sample["params"] or "{}")
                    if sample["status"] == "ok":
                        healthy = sample
            age = _hours(st["since"], stamp) if st else 0
            ctx = dict(msg=msg, chan=ch, client=BY_CLIENT[client], server=server, transport=transport,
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
                   visible: bool = Form(False), problems: int = Form(0), view: str = Form(""),
                   selection: str = Form(""), shown_pairs: str = Form("")):
        what = " ".join(x for x in (channel, client, server, transport) if x) or "вся матрица"
        with cconn() as c, sconn() as s:
            try:
                stamp = now()
                probe = settings.probe(s)
                cells = jobs.cells_for(c, s, stamp, channels=[channel] if channel else None,
                                      clients=[client] if client else None, servers=[server] if server else None,
                                      transports=[transport] if transport else None)
                if not cdb.list_channels(c, enabled_only=True):
                    raise ValueError("Нет включённых каналов. Добавьте или включите канал в разделе «Каналы».")
                if visible:
                    rows = selected_rows(c, s, stamp, channel, client, server, problems, view)
                    shown = {cell for row in rows for cell in row["scope"]}
                    if (shown_pairs or (not selection and not (channel and client))
                            or (selection and selection != slice_id(c, s, shown, probe))):
                        raise ValueError("Состав или объём проверки изменился. Подтвердите новый расчёт.")
                    cells = [cell for cell in cells if cell in shown]
                if not cells:
                    raise ValueError("В выбранном срезе нет ячеек для проверки")
                job, n = cdb.create_job(c, "manual", f"вручную: {what}", cells, stamp, versions=jobs.versions(s))
                text = (f"задание {job}: ячеек {n}, данные ~{jobs.estimate_mb(n, probe)} МБ" if job
                        else "эти ячейки уже стоят в очереди")
            except ValueError as e:
                return back(_with_msg(_safe(back_to), str(e), error=True))
        return back(_with_msg(_safe(back_to), text))

    @app.post("/checks/jobs/{job_id}/cancel")
    def cancel_job(job_id: int, back_to: str = Form("checks")):
        with cconn() as c:
            count = cdb.cancel_job(c, job_id)
        return back(_with_msg(_safe(back_to), f"Отменено ожидающих ячеек: {count}"))

    @app.post("/checks/jobs/{job_id}/retry")
    def retry_job(job_id: int, back_to: str = Form("checks")):
        with cconn() as c, sconn() as s:
            try:
                stamp = now()
                retry = cdb.retryable_cells(c, job_id)
                eligible = [cell for cell in jobs.cells_for(c, s, stamp) if cell in retry]
                job, count = cdb.create_job(c, "manual", f"повтор пропущенных из задания {job_id}", eligible, stamp, versions=jobs.versions(s))
            except ValueError as error:
                return back(_with_msg(_safe(back_to), str(error), error=True))
        return back(_with_msg(_safe(back_to), f"Задание {job}: {count} ячеек" if job else "Нет доступных ячеек для повтора"))

    @app.post("/checks/marks")
    def add_mark(request: Request, kind: str = Form(""), area: str = Form(""), channel: str = Form(""), client: str = Form(""),
                 server: str = Form(""), transport: str = Form(""), comment: str = Form(""),
                 until: str = Form(""), back_to: str = Form("checks")):
        original = (channel, client, server, transport)
        if area == "server":
            client, transport = "", ""
        elif area == "transport":
            client, server = "", ""
        with cconn() as c:
            try:
                cdb.add_mark(c, kind, channel, server, transport, client, comment, now(), until.strip() or None)
                text = "отметка поставлена"
            except ValueError as e:
                if all(original):
                    request.state.mark_error = dict(error=str(e), kind=kind, area=area, comment=comment, until=until)
                    return cell_page(request, *original)
                return back(_with_msg(_safe(back_to), str(e), error=True))
        return back(_with_msg(_safe(back_to), text))

    @app.post("/checks/marks/bulk")
    def add_marks_bulk(request: Request, pick: list[str] = Form([]), comment: str = Form("")):
        """Стартовый отчёт: «блокирует провайдер» на выбранные пары «канал|сервер» разом."""
        pairs = [(ch, srv) for ch, _, srv in (p.partition("|") for p in pick) if ch and srv]
        with cconn() as c:
            try:
                if not pairs:
                    raise ValueError("ничего не выбрано")
                for ch, srv in pairs:                 # комментарий общий: без него откажет уже первая
                    cdb.add_mark(c, "block", ch, srv, "", "", comment, now())
                text = f"отметок «блокирует провайдер»: {len(pairs)}"
            except ValueError as e:
                request.state.mark_error = dict(error=str(e), pick=pick, comment=comment)
                return checks_page(request)
        return back(_with_msg("checks", text))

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
            runs = {name: _run_text(r) for name, r in cdb.last_channel_runs(c).items()}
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
        reaches = {ch.name: reach.status_text(reach.read_status(cfg.status_dir, ch.name, ch.generation))
                   for ch in chans}
        return page(request, "check_channels.html", 400 if error else 200, msg=msg, error=error,
                    new=new, editing=editing, draft=draft, chans=chans, runs=runs, reaches=reaches,
                    notices=notices, mail=mail)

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
            targets = [(x.name, reach.published_host(x, group.transports)) for x in sdb.list_servers(s)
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
        with cconn() as c:
            if not reach.save_current_status(c, cfg.status_dir, ch, data):
                return back(_with_msg("checks/channels", "Канал изменился во время проверки", error=True))
        failed = ", ".join(data["failed"][:6]) + ("…" if len(data["failed"]) > 6 else "")
        text = (f"{ch.title}: {reach.VERDICTS[data['verdict']]}; адреса прошли "
                f"{data['servers_passed']} из {data['servers_total']}"
                + (f"; не проходят: {failed}" if failed else ""))
        return back(_with_msg("checks/channels", text, error=data["verdict"] in {"dead", "unknown"}))

    @app.post("/checks/channels")
    def add_channel(request: Request, title: str = Form(""), name: str = Form(""), address: str = Form(""),
                    klass: str = Form("wired"), expect: str = Form("")):
        with cconn() as c:
            try:
                if cdb.get_channel(c, name.strip()) is not None:     # до сверки выхода: она идёт до 30 с
                    raise ValueError(f"канал с именем «{name.strip()}» уже есть")
                ch = new_socks_channel(egress_curl, title, name, address, klass, expect)
                cdb.add_channel(c, ch)
                text = f"канал «{ch.title}» добавлен: выход {ch.expect}"
            except ValueError as e:
                return channel_form(request, error=str(e), new=dict(title=title, name=name, address=address,
                                                                    klass=klass, expect=expect))
        return back(_with_msg("checks/channels", text))

    @app.post("/checks/channels/{name}/edit")
    def edit_channel(request: Request, name: str, title: str = Form(""), kind: str = Form("socks"),
                     address: str = Form(""), klass: str = Form("wired"), expect: str = Form(""),
                     note: str = Form(""), enabled: bool = Form(False)):
        with cconn() as c:
            current = cdb.get_channel(c, name)
            if current is None:
                return back(_with_msg("checks/channels", "Канал удалён", error=True))
            ch = cdb.Channel(name, title, kind, address, expect, klass, note=note,
                             enabled=enabled, position=current.position)
            try:
                cdb.upsert_channel(c, ch)
            except ValueError as error:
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
