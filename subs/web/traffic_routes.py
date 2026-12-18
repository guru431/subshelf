"""Private traffic readings and refresh actions."""
from threading import Thread
from urllib.parse import quote

from fastapi import APIRouter, Form, Request
from fastapi.responses import PlainTextResponse, HTMLResponse
from .. import db, traffic
from ..transports import BY_KEY
from . import traffic as traffic_view


def router(conn, page, back, now, panel_for, traffic_size):
    app = APIRouter()

    @app.get("/traffic", response_class=HTMLResponse)
    def traffic_page(request: Request, group: str = "", transport: str = "", days: int = 7):
        if days not in (1, 7, 30) or transport and transport not in BY_KEY:
            return PlainTextResponse("Неизвестный период или протокол", 400)
        with conn() as c:
            c.execute("BEGIN")
            groups = db.list_groups(c)
            selected = next((g for g in groups if g.slug == group), None)
            if group and not selected:
                return PlainTextResponse("Подписка не найдена", 404)
            if selected and selected.source_url:
                transport = ""
            servers = {s.name: s for s in db.list_servers(c)}
            stats = traffic_view.report(c, groups, servers, now(), group, transport, days)
            response = page(request, "traffic.html", registry=c, groups=groups, servers=servers,
                            titles={g.slug: g.title for g in groups}, protocols=BY_KEY, group=group,
                            selected=selected, transport=transport, days=days, size=traffic_size, **stats)
            response.headers["Cache-Control"] = "no-store"
            return response

    @app.post("/traffic/refresh")
    def refresh_traffic(group: str = Form(""), transport: str = Form(""), days: int = Form(7)):
        def refresh():
            with conn() as c:
                traffic.refresh(c, panel_for, now)

        with conn() as c:
            if len(db.list_servers(c)) > 5:
                Thread(target=refresh, daemon=True).start()
                issues = "started"
            else:
                issues = traffic.refresh(c, panel_for, now)
        return back(f"traffic?group={quote(group)}&transport={quote(transport)}&days={days}&poll={issues if issues is not None else 'busy'}")

    return app
