"""Страница «Проверки»: матрица, карточка ячейки, запуск, отметки (spec 2026-09-30 §8, §9а)."""
from __future__ import annotations

import json
import re
from contextlib import closing
from datetime import datetime
from typing import Literal
from urllib.parse import quote, urlencode

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse

from .. import db as sdb
from ..checks import channels as chan
from ..checks import db as cdb
from ..checks import jobs, reach, settings
from ..checks.alerts import STAGE_RU, STATUS_RU
from ..checks.cores import BY_CLIENT, CLIENTS
from ..checks.proc import SubprocessExec
from ..transports import BY_KEY, TRANSPORTS

STALE_HOURS = {"wired": 2, "mobile": 26}
BLOCK_STALE_HOURS = 26
NEXT_RUN = {"wired": "по расписанию: каждый час в :05", "mobile": "по расписанию: 04:30 и 16:30"}  # deploy/subs.cron
CLS = {"ok": "ok", "degraded": "deg", "fail": "bad", "unsupported": "na"}
RANK = {"bad": 0, "deg": 1, "blk": 2, "none": 3, "ok": 4, "na": 5}   # свёрнутый вид: худшее из транспортов
SLUG = re.compile(r"[a-z0-9_-]{1,20}")
HOST = re.compile(r"[A-Za-z0-9.-]+")
PORT = re.compile(r"[0-9]{1,5}")
EXPECT = re.compile(r"ip:[0-9A-Fa-f.:]+|asn:AS[0-9]+")


def _hours(since: str, now: str) -> float:
    return (datetime.fromisoformat(now) - datetime.fromisoformat(since)).total_seconds() / 3600


def _stale(state, klass: str, blocked: bool, now: str) -> bool:
    return _hours(state["last_at"], now) > (BLOCK_STALE_HOURS if blocked else STALE_HOURS.get(klass, 2))


def cell_class(state, klass: str, blocked: bool, muted: bool, now: str) -> str:
    if state is None:
        return "none"
    cls = CLS.get(state["status"], "none")
    if blocked and state["status"] != "ok":
        cls = "blk"
    if _stale(state, klass, blocked, now):
        cls += " stale"
    if muted:
        cls += " mut"
    return cls


def summary(states, marks, chans, servers, transports, now, broken=frozenset()) -> dict[str, int]:
    out = dict.fromkeys(("ok", "degraded", "fail", "blocked", "unsupported", "none"), 0)
    for ch in chans:
        for s in servers:
            for t in transports:
                for cl in CLIENTS:
                    cell = (ch.name, cl.key, s, t)
                    st = states.get(cell)
                    if ch.name in broken or st is None or st["status"] not in out:
                        out["none"] += 1
                    elif st["status"] in ("fail", "degraded") and cdb.active_mark(marks, cell, "block", now):
                        out["blocked"] += 1
                    else:
                        out[st["status"]] += 1
    return out


def group_badge(states, marks, chans, servers, transports, now, broken=frozenset()) -> str:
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
                cells = [(ch.name, cl.key, s, t) for cl in CLIENTS]
                applicable = [c for c in cells if c not in states or states[c]["status"] != "unsupported"]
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
                    classes.append(cell_class(st, ch.klass, marked, False, now))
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
                broken=frozenset()) -> list[dict]:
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
                                                            "transport": t})
                    if ch.name in broken:
                        prior = f", последнее измерение {st['last_at']}" if st else ""
                        cells.append({"cls": "none", "title": head + "канал неисправен" + prior, "href": href})
                        continue
                    cls = cell_class(st, ch.klass, cdb.active_mark(marks, cell, "block", now) is not None,
                                     cdb.active_mark(marks, cell, "mute", now) is not None, now)
                    title = head + (
                        f"{STATUS_RU.get(st['status'], st['status'])}, {st['last_at']}" if st else "не проверялась")
                    cells.append({"cls": cls, "title": title, "href": href})
            srows.append({"server": s, "tkey": t, "label": BY_KEY[t].label, "cells": cells})
        if collapsed and srows:
            worst = [min((r["cells"][i] for r in srows), key=lambda x: RANK[x["cls"].split()[0]])
                     for i in range(len(srows[0]["cells"]))]
            srows = [{"server": s, "tkey": "*", "label": "все транспорты", "cells": worst}]
        if problems:
            srows = [r for r in srows if any(x["cls"].split()[0] in ("bad", "deg") for x in r["cells"])]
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
        m = cdb.active_mark(marks, cell, "block", now) if st["suggested_unblock"] else None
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
            verdict = "похоже на поломку"
        out.append(dict(channel=ch, title=titles[ch], server=srv, block=(ch, srv) in likely_block, verdict=verdict,
                        n=len(row["cells"]), stages=", ".join(sorted(row["stages"])), cells=", ".join(row["cells"])))
    return out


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
    host, _, port = address.rpartition(":")
    if not HOST.fullmatch(host) or not PORT.fullmatch(port) or not 1 <= int(port) <= 65535:
        raise ValueError("адрес: хост:порт, порт от 1 до 65535")
    if klass not in cdb.KLASSES:
        raise ValueError("класс канала: wired (проводной) или mobile (мобильный)")
    if expect and not EXPECT.fullmatch(expect):
        raise ValueError("ожидаемый выход: ip:<адрес> или asn:AS<номер>")
    if not expect:
        e = chan.check_egress(curl, "socks", address, "")
        if not e.ip:
            raise ValueError(f"выход через {address} определить не удалось: {e.detail}")
        if klass == "mobile" and not e.asn:
            raise ValueError(f"выход {e.ip}: сервис не назвал AS — укажите ожидаемый выход вручную")
        expect = f"ip:{e.ip}" if klass == "wired" else f"asn:{e.asn}"
    return cdb.Channel(name, title, "socks", address, expect, klass)


def _safe(back_to: str) -> str:
    return back_to if back_to.startswith("checks") and "//" not in back_to and "\\" not in back_to else "checks"


def _with_msg(path: str, text: str) -> str:
    return f"{path}{'&' if '?' in path else '?'}msg={quote(text)}"


def register(app: FastAPI, cfg, page, back, now) -> None:
    P = cfg.root_path

    def cconn():
        return closing(cdb.connect(cfg.checks_db))

    def sconn():
        return closing(sdb.connect(cfg.db))

    def group_scope(s):
        group = sdb.get_group(s, settings.get(s, "check_group"))
        if group is None:
            return None, [], []
        return group, jobs.enabled_servers(s, group), [t.key for t in TRANSPORTS if t.key in group.transports]

    @app.get("/checks", response_class=HTMLResponse)
    def checks_page(request: Request, problems: int = 0, channel: str = "", client: str = "", server: str = "",
                    view: str = "", msg: str = ""):
        t = now()
        with cconn() as c, sconn() as s:
            group, servers, tkeys = group_scope(s)
            all_chans = cdb.list_channels(c, enabled_only=True)
            chans = [ch for ch in all_chans if not channel or ch.name == channel]
            clients = [cl for cl in CLIENTS if not client or cl.key == client]
            states, marks = cdb.states(c), cdb.list_marks(c)
            titles = {ch.name: ch.title for ch in all_chans}
            startup = [ch for ch in all_chans if not ch.alerts_on and not ch.alerts_off]
            per_channel = len(servers) * len(tkeys) * len(CLIENTS)
            active = cdb.active_jobs(c)
            last_runs = cdb.last_channel_runs(c)
            broken = {name for name, run in last_runs.items() if not run["egress_ok"]}
            ctx = dict(
                msg=msg, group=group, chans=chans, clients=clients, all_clients=CLIENTS, all_chans=all_chans,
                servers=servers, filt=dict(problems=problems, channel=channel, client=client, server=server,
                                           view=view),
                rows=matrix_rows(states, marks, chans, clients, [x for x in servers if not server or x == server],
                                 tkeys, t, P, bool(problems), view == "servers", broken),
                counts=summary(states, marks, all_chans, servers, tkeys, t, broken),
                runs={name: _run_text(r) for name, r in last_runs.items()}, next_run=NEXT_RUN,
                jobs=active, refresh=bool(active), marks=marks,
                est={ch.name: jobs.estimate_mb(per_channel) for ch in all_chans},
                est_mobile=jobs.estimate_mb(per_channel * sum(ch.klass == "mobile" for ch in all_chans)),
                startup=startup,
                report=startup_report(cdb.bad_cells(c), cdb.block_candidates(c), cdb.servers_down(c), marks,
                                      startup, t),
                unblock=_unblock(states, marks, titles, t),
                calibration=settings.get(s, "check_calibration"))
        return page(request, "checks.html", **ctx)

    @app.get("/checks/cell", response_class=HTMLResponse)
    def cell_page(request: Request, channel: str = "", client: str = "", server: str = "", transport: str = "",
                  msg: str = ""):
        cell = (channel, client, server, transport)
        with cconn() as c:
            ch = cdb.get_channel(c, channel)
            if ch is None or client not in BY_CLIENT or transport not in BY_KEY:
                return back("checks")
            st = cdb.get_state(c, cell)
            res = cdb.get_result(c, st["last_result"]) if st and st["last_result"] else None
            ctx = dict(msg=msg, chan=ch, client=BY_CLIENT[client], server=server, transport=transport,
                       label=BY_KEY[transport].label, state=st, result=res,
                       timings=json.loads(res["timings"]) if res else {},
                       params=json.loads(res["params"]) if res else {},
                       history=[dict(at=h["at"], status=h["status"], cls=CLS.get(h["status"], "none"))
                                for h in reversed(cdb.history(c, cell))],
                       transitions=cdb.transitions(c, cell),
                       marks=[m for m in cdb.list_marks(c) if cdb.covers(m, cell)],
                       status_ru=STATUS_RU, stage_ru=STAGE_RU,
                       back_to="checks/cell?" + urlencode(dict(channel=channel, client=client, server=server,
                                                               transport=transport)))
        return page(request, "check_cell.html", **ctx)

    @app.post("/checks/run")
    def run_checks(channel: str = Form(""), client: str = Form(""), server: str = Form(""),
                   transport: str = Form(""), back_to: str = Form("checks")):
        what = " ".join(x for x in (channel, client, server, transport) if x) or "вся матрица"
        with cconn() as c, sconn() as s:
            try:
                job, n = jobs.enqueue(c, s, "manual", f"вручную: {what}", now(),
                                      channels=[channel] if channel else None, clients=[client] if client else None,
                                      servers=[server] if server else None,
                                      transports=[transport] if transport else None)
                text = (f"задание {job}: ячеек {n}, трафик ~{jobs.estimate_mb(n)} МБ" if job
                        else "эти ячейки уже стоят в очереди")
            except ValueError as e:
                text = str(e)
        return back(_with_msg(_safe(back_to), text))

    @app.post("/checks/marks")
    def add_mark(kind: str = Form(""), area: str = Form(""), channel: str = Form(""), client: str = Form(""),
                 server: str = Form(""), transport: str = Form(""), comment: str = Form(""),
                 until: str = Form(""), back_to: str = Form("checks")):
        if area == "server":
            client, transport = "", ""
        elif area == "transport":
            client, server = "", ""
        with cconn() as c:
            try:
                cdb.add_mark(c, kind, channel, server, transport, client, comment, now(), until.strip() or None)
                text = "отметка поставлена"
            except ValueError as e:
                text = str(e)
        return back(_with_msg(_safe(back_to), text))

    @app.post("/checks/marks/bulk")
    def add_marks_bulk(pick: list[str] = Form([]), comment: str = Form("")):
        """Стартовый отчёт: «блокирует провайдер» на выбранные пары «канал|сервер» разом."""
        pairs = [(ch, srv) for ch, _, srv in (p.partition("|") for p in pick) if ch and srv]
        if not pairs:
            return back(_with_msg("checks", "ничего не выбрано"))
        with cconn() as c:
            try:
                for ch, srv in pairs:                 # комментарий общий: без него откажет уже первая
                    cdb.add_mark(c, "block", ch, srv, "", "", comment, now())
                text = f"отметок «блокирует провайдер»: {len(pairs)}"
            except ValueError as e:
                text = str(e)
        return back(_with_msg("checks", text))

    @app.post("/checks/marks/{mark_id}/delete")
    def delete_mark(mark_id: int, back_to: str = Form("checks")):
        with cconn() as c:
            cdb.delete_mark(c, mark_id)
        return back(_with_msg(_safe(back_to), "отметка снята"))

    @app.get("/checks/channels", response_class=HTMLResponse)
    def channels_page(request: Request, msg: str = ""):
        with cconn() as c:
            chans = cdb.list_channels(c)
            runs = {name: _run_text(r) for name, r in cdb.last_channel_runs(c).items()}
        reaches = {ch.name: reach.status_text(reach.read_status(cfg.status_dir, ch.name)) for ch in chans}
        return page(request, "check_channels.html", msg=msg, chans=chans, runs=runs, reaches=reaches,
                    next_run=NEXT_RUN)

    @app.post("/checks/channels/{name}/reach")
    def reach_channel(name: str):
        """Быстрая проверка адресов: без ядер и подписки, ~15 с на канал. Синхронно, как сверка выхода
        при добавлении канала."""
        with cconn() as c:
            ch = cdb.get_channel(c, name)
        if ch is None:
            return back(_with_msg("checks/channels", f"нет канала {name}"))
        with sconn() as s:
            group = sdb.get_group(s, settings.get(s, "check_group"))
            domains = {x.name: x.domain for x in sdb.list_servers(s)}
        if group is None:
            return back(_with_msg("checks/channels", "группа для проверок не найдена"))
        items = reach.targets([(n, domains.get(n, "")) for n in group.servers])
        results = reach.probe_all(reach.tls_probe, ch.kind, ch.address, items)
        data = reach.summary(ch.name, results, now())
        reach.write_status(cfg.status_dir, data)
        failed = ", ".join(data["failed"][:6]) + ("…" if len(data["failed"]) > 6 else "")
        text = (f"{ch.title}: {reach.VERDICTS[data['verdict']]}; адреса прошли "
                f"{data['servers_passed']} из {data['servers_total']}"
                + (f"; не проходят: {failed}" if failed else ""))
        return back(_with_msg("checks/channels", text))

    @app.post("/checks/channels")
    def add_channel(title: str = Form(""), name: str = Form(""), address: str = Form(""),
                    klass: str = Form("wired"), expect: str = Form("")):
        with cconn() as c:
            try:
                if cdb.get_channel(c, name.strip()) is not None:     # до сверки выхода: она идёт до 30 с
                    raise ValueError(f"канал с именем «{name.strip()}» уже есть")
                ch = new_socks_channel(egress_curl, title, name, address, klass, expect)
                cdb.add_channel(c, ch)
                text = (f"канал «{ch.title}» добавлен: выход {ch.expect}; плановые прогоны — {NEXT_RUN[ch.klass]}, "
                        "алерты — после «разметка закончена» или через 7 суток")
            except ValueError as e:
                text = str(e)
        return back(_with_msg("checks/channels", text))

    @app.post("/checks/channels/{name}/delete")
    def delete_channel(name: str, confirm: str = Form("")):
        if confirm != "1":
            return back(_with_msg("checks/channels", "удаление не выполнено: подтвердите флажком"))
        with cconn() as c:
            ch = cdb.get_channel(c, name)
            if ch is None:
                return back(_with_msg("checks/channels", f"нет канала {name}"))
            try:
                cdb.delete_channel(c, name)
                text = f"канал «{ch.title}» удалён"
            except ValueError as e:
                text = str(e)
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
