"""Форма, список и результаты проверок имён Reality."""
from __future__ import annotations

import json
import secrets
from threading import Lock
from .registry import RegistryId, connections

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse

from .. import db as sdb
from ..checks import db as cdb
from ..checks import jobs, names, settings
from .checks import add_direct

SCOPE_RU = {"ru": "российские", "foreign": "зарубежные", "all": "все", "custom": "выбранные"}
VERDICT_RU = {"ok": "✓ годится", "bad": "✗ не годится", "partial": "… неполно", "running": "… идёт",
              "empty": "Нет данных"}
MARK = {"ok": ("✓", "ok"), "blocked": ("✗", "bad"), "fail": ("✗", "bad"), "reset": ("↯", "bad"),
        "frozen": ("❄", "deg"), "skipped": ("—", "na")}
RPZ_RU = {True: "режется локальной RPZ", False: "нет", None: "?"}
USED_NOTE = "имя занято на сервере — DPI идёт к настоящей цели Reality-inbound"


def cell_view(x, used: bool = False) -> dict:
    if x is None:
        return {"sym": "", "cls": "none", "title": ""}
    if x["state"] != "done":
        return {"sym": "·", "cls": "none", "title": "в очереди"}
    sym, cls = MARK.get(x["status"], ("?", "none"))
    timing = ", ".join(f"{k} {v} с" for k, v in json.loads(x["timings"] or "{}").items())
    title = x["detail"] + (f" · {timing}" if timing else "")
    return {"sym": sym, "cls": cls, "title": f"{USED_NOTE} · {title}" if used else title}


def summary_rows(t, cells, titles: dict[str, str]) -> list[dict]:
    info, verdicts = json.loads(t["info"]), names.verdict(cells, titles)
    rows = []
    for n in json.loads(t["names"]):
        empty = "empty" if t["finished_at"] or not cells else "running"
        v, i = verdicts.get(n, {"kind": empty, "reasons": []}), info.get(n, {})
        rows.append({"name": n, "kind": v["kind"], "verdict": VERDICT_RU[v["kind"]], "reasons": v["reasons"],
                     "asn": i.get("asn", "?"), "as_name": i.get("as_name", ""),
                     "rule_bad": i.get("rule_ok") is False, "whitelist": i.get("whitelist", "?"),
                     "used": i.get("used", []), "rpz": RPZ_RU[i.get("rpz")]})
    return rows


def matrices(t, cells) -> tuple[list[dict], list[dict]]:
    """Столбцы «цель через сервер» + каналы теста; по каждому имени — строки серверов."""
    info = json.loads(t["info"])
    by = {(x["part"], x["channel"], x["server"], x["name"]): x for x in cells}
    in_test = {x["channel"]: x["channel_title"] or x["channel"] for x in cells if x["part"] == "dpi"}
    direct = next((x["channel"] for x in cells if x["part"] == "target"), None)
    columns = ([{"part": "target", "channel": direct, "title": "Цель через сервер"}] if direct else []) + \
        [{"part": "dpi", "channel": name, "title": title} for name, title in in_test.items()]
    out = []
    for n in json.loads(t["names"]):
        used_on = {u.split(":")[0] for u in info.get(n, {}).get("used", [])}
        rows = [{"server": srv,
                 "cells": [cell_view(by.get((col["part"], col["channel"], srv, n)),
                                     used=col["part"] == "dpi" and srv in used_on) for col in columns]}
                for srv in json.loads(t["servers"])]
        out.append({"name": n, "rows": rows})
    return columns, out


def list_row(t) -> dict:
    lst = json.loads(t["names"])
    if not t["total"]:
        state = "нет данных"
    elif t["finished_at"]:
        state = "готово"
    elif t["done"]:
        state = f"идёт {t['done'] * 100 // max(t['total'], 1)}%"
    else:
        state = "в очереди"
    return {"id": t["id"], "created_at": t["created_at"], "scope": t["scope"], "state": state,
            "names_short": lst[0] + (f" +{len(lst) - 1}" if len(lst) > 1 else ""),
            "n_servers": len(json.loads(t["servers"]))}


def register(app: FastAPI, cfg, page, back, now, lookup: names.Lookup) -> None:
    sconn, cconn = connections(cfg)
    drafts = {}
    draft_lock = Lock()

    def group_servers(s) -> list[sdb.Server]:
        """Серверы выбранной группы проверок в её порядке."""
        group = sdb.get_group(s, settings.get(s, "check_group"))
        by_name = {x.name: x for x in sdb.list_servers(s)}
        return [by_name[n] for n in jobs.enabled_servers(s, group)] if group else []

    def selection(s, chans):
        group = sdb.get_group(s, settings.get(s, "check_group"))
        return sdb.fingerprint(json.dumps([group.version if group else "",
                                           [(x.name, x.revision) for x in group_servers(s)], sorted(jobs.versions(s).items()),
                                           [(ch.name, ch.generation) for ch in chans]]))

    def form(request: Request, c, s, error="", names_text="", scope="ru", picked=None, direct=None, added=False):
        servers = group_servers(s)
        chans = cdb.list_channels(c, enabled_only=True)
        if picked is None:
            picked = names.scope_servers(servers, scope if scope in names.SCOPES else "ru")
        # без автообновления: оно стирало бы имена, которые набирают, пока идёт прошлый тест
        return page(request, "names.html", 400 if error else 200, direct=direct or {}, added=added, error=error, names_text=names_text, scope=scope, servers=servers,
                    picked=set(picked), selection=selection(s, chans), chans=chans, cost=names.pair_cost(chans), scope_ru=SCOPE_RU,
                    needs_direct=names.direct_channel(chans) is None,
                    tests=[list_row(t) for t in cdb.list_name_tests(c)])

    def create(c, s, lst: list[str], picked: list[str], scope: str, expected) -> int:
        chans = cdb.list_channels(c, enabled_only=True)
        if expected != selection(s, chans):
            raise ValueError("Состав группы или каналы изменились. Проверьте обновлённую оценку перед запуском.")
        planned = names.plan_cells(lst, picked, chans)
        if not planned:
            raise ValueError("Нет ячеек для проверки. Включите канал и выберите доступный сервер.")
        all_servers = sdb.list_servers(s)
        country = {x.name: x.country.upper() for x in all_servers}
        info = names.gather_info(lst, all_servers, lookup, ru_rule=all(country.get(p) == "RU" for p in picked))
        with sdb.write_transaction(s):
            if expected != selection(s, chans):
                raise ValueError("Цель изменилась. Пересчитайте проверку.")
            cdb.purge_name_tests(c)
            return cdb.create_name_test(c, lst, picked, scope, info, planned, now(), selection=expected,
                                        revisions={x.name: x.revision for x in all_servers},
                                        routes={ch.name: ch.generation for ch in chans})

    @app.post("/checks/names/direct")
    def direct(request: Request, names_text: str = Form(""), scope: str = Form("ru"),
               server: list[str] = Form([]), title: str = Form(""), name: str = Form(""), expect: str = Form("")):
        with cconn() as c, sconn() as s:
            try:
                add_direct(c, title, name, expect)
            except ValueError as error:
                return form(request, c, s, str(error), names_text, scope, server, dict(name=name, title=title, expect=expect))
        key = secrets.token_urlsafe(24)
        with draft_lock:
            if len(drafts) >= 64:
                drafts.pop(next(iter(drafts)))
            drafts[key] = (request.state.actor, names_text, scope, server)
        return back(f"checks/names?draft={key}")

    @app.get("/checks/names", response_class=HTMLResponse)
    def names_page(request: Request, draft: str = ""):
        with draft_lock:
            previous = drafts.pop(draft, None)
        with cconn() as c, sconn() as s:
            if previous and previous[0] == request.state.actor:
                return form(request, c, s, names_text=previous[1], scope=previous[2], picked=previous[3], added=True)
            return form(request, c, s)

    @app.post("/checks/names", response_class=HTMLResponse)
    def names_create(request: Request, names_text: str = Form(""), scope: str = Form("ru"),
                     server: list[str] = Form([]), plan: str = Form("")):
        with cconn() as c, sconn() as s:
            servers = group_servers(s)
            picked = [x.name for x in servers if x.name in server]       # порядок группы, чужие отброшены
            try:
                if not picked:
                    raise ValueError("отметьте хотя бы один сервер")
                lst = names.normalize_names(names_text)
                label = scope if scope in names.SCOPES and picked == names.scope_servers(servers, scope) else "custom"
                tid = create(c, s, lst, picked, label, plan)
            except ValueError as e:
                return form(request, c, s, error=str(e), names_text=names_text, scope=scope, picked=server)
        return back(f"checks/names/{tid}")

    def combined(t, fresh):
        base = json.loads(t["baseline"] or "{}")
        return base, base.get("kept", []) + fresh

    @app.post("/checks/names/{test_id}/missing")
    def repeat_missing(test_id: RegistryId, plan: str = Form(...)):
        with sconn() as s, sdb.write_transaction(s), cconn() as c:
            t = cdb.name_test(c, test_id)
            channels = cdb.list_channels(c, True)
            if not t or not t["finished_at"] or t["selection"] != plan or plan != selection(s, channels):
                return back("checks/names?error=Состав+изменился,+пересчитайте+тест")
            _, rows = combined(t, [dict(r) for r in cdb.name_cells(c, test_id)])
            todo = [(r["part"], r["channel"], r["server"], r["name"]) for r in rows if r["status"] == "skipped"]
            if not todo:
                return back(f"checks/names/{test_id}")
            baseline = dict(id=test_id, at=t["created_at"], kept=[r for r in rows if r["status"] != "skipped"])
            try:
                tid = cdb.create_name_test(c, json.loads(t["names"]), json.loads(t["servers"]), t["scope"],
                                           json.loads(t["info"]), todo, now(), selection=plan, baseline=baseline,
                                           routes={x.name: x.generation for x in channels},
                                           revisions={r["server"]: r["revision"] for r in rows})
            except ValueError:
                return back("checks/names?error=Маршрут+изменился")
        return back(f"checks/names/{tid}")

    @app.get("/checks/names/{test_id}", response_class=HTMLResponse)
    def name_test_page(request: Request, test_id: RegistryId):
        with cconn() as c, sconn() as s:
            t = cdb.name_test(c, test_id)
            if t is None:
                return back("checks/names")
            fresh = [dict(r) for r in cdb.name_cells(c, test_id)]
            base, cells = combined(t, fresh)
            comparable = selection(s, cdb.list_channels(c, True)) == t["selection"]
            chans = cdb.list_channels(c)
            pauses = list(c.execute("SELECT DISTINCT p.channel, p.until FROM pauses p JOIN name_cells n "
                                    "USING(channel,server) WHERE n.test_id=? AND n.state='queued' AND p.until>?",
                                    (test_id, now())))
        skips = [x for x in fresh if x["status"] == "skipped"]
        mobile = {ch.name for ch in chans if ch.klass == "mobile"}
        mb = round(sum(x["channel"] in mobile for x in skips) * names.DPI_MB, 2)
        columns, mats = matrices(t, cells)
        summary = summary_rows(t, cells, {x["channel"]: x["channel_title"] or x["channel"] for x in cells})
        bad = {r["name"] for r in summary if r["kind"] == "bad"}
        for m in mats:
            m["open"] = m["name"] in bad or len(mats) == 1
        return page(request, "name_test.html", t=dict(t), servers=json.loads(t["servers"]), summary=summary,
                    columns=columns, matrices=mats, pauses=pauses, done=sum(x["state"] == "done" for x in fresh),
                    base=base, skips=skips, mb=mb, comparable=comparable, fresh=fresh,
                    total=len(fresh), running=bool(fresh) and t["finished_at"] is None, scope_ru=SCOPE_RU)

    @app.post("/checks/names/{test_id}/cancel")
    def cancel_names(test_id: RegistryId):
        with cconn() as c:
            cdb.cancel_name_test(c, test_id, now())
        return back(f"checks/names/{test_id}")

    @app.post("/checks/names/{test_id}/repeat")
    def name_test_repeat(request: Request, test_id: RegistryId):
        with cconn() as c, sconn() as s:
            t = cdb.name_test(c, test_id)
            if t is None:
                return back("checks/names")
            tested = json.loads(t["servers"])
            picked = [srv.name for srv in group_servers(s) if srv.name in tested]
            lst = json.loads(t["names"])
            excluded = sorted(set(tested) - set(picked))
            if excluded:
                return form(request, c, s, "Исключены недоступные серверы: " + ", ".join(excluded)
                            + ". Проверьте обновлённую оценку перед запуском.", "\n".join(lst), t["scope"], picked)
            try:
                tid = create(c, s, lst, picked, t["scope"] if not excluded else "custom", t["selection"])
            except ValueError as e:
                return form(request, c, s, str(e), "\n".join(lst), t["scope"], picked)
        return back(f"checks/names/{tid}")
