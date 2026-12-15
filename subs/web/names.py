"""Страница «Имена Reality» (spec 2026-10-07-reality-name-check-design.md §5): форма, список тестов, тест."""
from __future__ import annotations

import json
from contextlib import closing

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse

from .. import db as sdb
from ..checks import db as cdb
from ..checks import names, settings

SCOPE_RU = {"ru": "российские", "foreign": "зарубежные", "all": "все", "custom": "выбранные"}
VERDICT_RU = {"ok": "✓ годится", "bad": "✗ не годится", "partial": "… неполно", "running": "… идёт"}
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
        v, i = verdicts.get(n, {"kind": "running", "reasons": []}), info.get(n, {})
        rows.append({"name": n, "kind": v["kind"], "verdict": VERDICT_RU[v["kind"]], "reasons": v["reasons"],
                     "asn": i.get("asn", "?"), "as_name": i.get("as_name", ""),
                     "rule_bad": i.get("rule_ok") is False, "whitelist": i.get("whitelist", "?"),
                     "used": i.get("used", []), "rpz": RPZ_RU[i.get("rpz")]})
    return rows


def matrices(t, cells, chans) -> tuple[list[dict], list[dict]]:
    """Столбцы «цель через сервер» + каналы теста; по каждому имени — строки серверов."""
    info = json.loads(t["info"])
    by = {(x["part"], x["channel"], x["server"], x["name"]): x for x in cells}
    in_test = {x["channel"] for x in cells if x["part"] == "dpi"}
    direct = next((x["channel"] for x in cells if x["part"] == "target"), None)
    columns = ([{"part": "target", "channel": direct, "title": "Цель через сервер"}] if direct else []) + \
        [{"part": "dpi", "channel": ch.name, "title": ch.title} for ch in chans if ch.name in in_test]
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
    if t["finished_at"]:
        state = "готово"
    elif t["done"]:
        state = f"идёт {t['done'] * 100 // max(t['total'], 1)}%"
    else:
        state = "в очереди"
    return {"id": t["id"], "created_at": t["created_at"], "scope": t["scope"], "state": state,
            "names_short": lst[0] + (f" +{len(lst) - 1}" if len(lst) > 1 else ""),
            "n_servers": len(json.loads(t["servers"]))}


def register(app: FastAPI, cfg, page, back, now, lookup: names.Lookup) -> None:
    def cconn():
        return closing(cdb.connect(cfg.checks_db))

    def sconn():
        return closing(sdb.connect(cfg.db))

    def group_servers(s) -> list[sdb.Server]:
        """Серверы выбранной группы проверок в её порядке."""
        group = sdb.get_group(s, settings.get(s, "check_group"))
        by_name = {x.name: x for x in sdb.list_servers(s)}
        return [by_name[n] for n in (group.servers if group else []) if n in by_name]

    def form(request: Request, c, s, error="", names_text="", scope="ru", picked=None):
        servers = group_servers(s)
        chans = cdb.list_channels(c, enabled_only=True)
        if picked is None:
            picked = names.scope_servers(servers, scope if scope in names.SCOPES else "ru")
        # без автообновления: оно стирало бы имена, которые набирают, пока идёт прошлый тест
        return page(request, "names.html", error=error, names_text=names_text, scope=scope, servers=servers,
                    picked=set(picked), chans=chans, cost=names.pair_cost(chans), scope_ru=SCOPE_RU,
                    tests=[list_row(t) for t in cdb.list_name_tests(c)])

    def create(c, s, lst: list[str], picked: list[str], scope: str) -> int:
        all_servers = sdb.list_servers(s)
        country = {x.name: x.country.upper() for x in all_servers}
        info = names.gather_info(lst, all_servers, lookup, ru_rule=all(country.get(p) == "RU" for p in picked))
        chans = cdb.list_channels(c, enabled_only=True)
        cdb.purge_name_tests(c)
        return cdb.create_name_test(c, lst, picked, scope, info, names.plan_cells(lst, picked, chans), now())

    @app.get("/checks/names", response_class=HTMLResponse)
    def names_page(request: Request):
        with cconn() as c, sconn() as s:
            return form(request, c, s)

    @app.post("/checks/names", response_class=HTMLResponse)
    def names_create(request: Request, names_text: str = Form(""), scope: str = Form("ru"),
                     server: list[str] = Form([])):
        with cconn() as c, sconn() as s:
            servers = group_servers(s)
            picked = [x.name for x in servers if x.name in server]       # порядок группы, чужие отброшены
            try:
                if not picked:
                    raise ValueError("отметьте хотя бы один сервер")
                lst = names.normalize_names(names_text)
            except ValueError as e:
                return form(request, c, s, error=str(e), names_text=names_text, scope=scope, picked=server)
            label = scope if scope in names.SCOPES and picked == names.scope_servers(servers, scope) else "custom"
            tid = create(c, s, lst, picked, label)
        return back(f"checks/names/{tid}")

    @app.get("/checks/names/{test_id}", response_class=HTMLResponse)
    def name_test_page(request: Request, test_id: int):
        with cconn() as c:
            t = cdb.name_test(c, test_id)
            if t is None:
                return back("checks/names")
            cells = [dict(r) for r in cdb.name_cells(c, test_id)]
            chans = cdb.list_channels(c)
        columns, mats = matrices(t, cells, chans)
        summary = summary_rows(t, cells, {ch.name: ch.title for ch in chans})
        bad = {r["name"] for r in summary if r["kind"] == "bad"}
        for m in mats:
            m["open"] = m["name"] in bad or len(mats) == 1
        return page(request, "name_test.html", t=dict(t), servers=json.loads(t["servers"]), summary=summary,
                    columns=columns, matrices=mats, done=sum(x["state"] == "done" for x in cells),
                    total=len(cells), running=t["finished_at"] is None, scope_ru=SCOPE_RU)

    @app.post("/checks/names/{test_id}/repeat")
    def name_test_repeat(test_id: int):
        with cconn() as c, sconn() as s:
            t = cdb.name_test(c, test_id)
            if t is None:
                return back("checks/names")
            tid = create(c, s, json.loads(t["names"]), json.loads(t["servers"]), t["scope"])
        return back(f"checks/names/{tid}")
