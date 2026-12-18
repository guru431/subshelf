"""Channel configuration and reachability in the private dashboard."""
from dataclasses import replace
from datetime import datetime, timedelta
from typing import Literal

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse
from .. import db as sdb
from ..checks import db as cdb
from ..checks import alerts, jobs, reach, settings
from ..checks.notify import destination


def router(cfg, page, back, now, cconn, sconn, group_scope):
    from . import checks
    from .checks import _run_text, current_runs, _with_msg, add_direct, new_proxy_channel, proxy_form_address
    app = APIRouter()

    @app.get("/checks/channels", response_class=HTMLResponse)
    def channels_page(request: Request, msg: str = ""):
        return channel_form(request, msg=msg)

    def channel_form(request, *, msg="", error="", new=None, editing="", draft=None):
        with cconn() as c, sconn() as s:
            chans = cdb.list_channels(c)
            runs = {name: _run_text(r) for name, r in current_runs(c, s, group_scope(s)[0], now()).items()}
            mail = bool(destination(s))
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
        """Быстрая проверка адресов: без ядер и подписки, общий бюджет 42 с на канал. Синхронно, как сверка выхода
        при добавлении канала."""
        with cconn() as c:
            ch = cdb.get_channel(c, name)
        if ch is None:
            return back(_with_msg("checks/channels", f"нет канала {name}", error=True))
        with sconn() as s:
            group = sdb.get_group(s, settings.get(s, "check_group"))
            active = set(jobs.enabled_servers(s, group)) if group else set()
            targets = [reach.published_target(x, [k for n, k in group.pairs if n == x.name]) for x in sdb.list_servers(s)
                       if x.name in active]
        if group is None:
            return back(_with_msg("checks/channels", "группа для проверок не найдена", error=True))
        if not any(domain for _, domain, _ in targets):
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
        return back(f"checks/channels?channel_saved=1#channel-{ch.name}")

    @app.post("/checks/channels")
    def add_channel(request: Request, title: str = Form(""), name: str = Form(""), address: str = Form(""),
                    klass: str = Form("wired"), expect: str = Form(""), kind: str = Form("socks"),
                    proxy_username: str = Form(""), proxy_password: str = Form("")):
        with cconn() as c:
            try:
                if cdb.get_channel(c, name.strip()) is not None:     # до сверки выхода: она идёт до 35 с
                    raise ValueError(f"канал с именем «{name.strip()}» уже есть")
                ch = new_proxy_channel(checks.egress_curl, title, name, kind, address, klass, expect,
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
        return back(f"checks/channels?channel_saved=1#channel-{name}")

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

    return app
