"""Дашборд групп. Приложение проверяет пароль, прокси ограничивает доступ к Unix-сокету."""
from __future__ import annotations

import io
import json
import subprocess
import sys
from contextlib import closing
from pathlib import Path
from urllib.parse import quote, urlsplit

import qrcode
import qrcode.image.pure
import qrcode.image.svg
from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from starlette.concurrency import run_in_threadpool

from .. import db, webauth
from ..checks import db as cdb
from ..checks import names as check_names
from ..cli import now_iso
from ..config import Config, from_env
from ..file_batch import replace_files
from ..model import parse_inbounds, snapshot_to_json
from ..panel import PanelClient
from ..publish import NB_SUFFIX, SAFE_HEADER_RE, TOKEN_RE
from ..transports import TRANSPORTS
from .checks import group_badge
from .checks import register as register_checks
from .names import register as register_names

TEMPLATES = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
SUPPORT_URL_SCHEMES = ("https://", "http://", "tg://")
# иконка вкладки и экрана «Домой» — без пароля (iOS берёт apple-touch-icon без него); Apache пускает
# к /static/ только LAN и туннели. apple-touch-icon.png — icon.svg без скругления, 180×180 (headless Chrome)
STATIC = {"icon.svg": "image/svg+xml", "apple-touch-icon.png": "image/png"}
STATIC_DIR = Path(__file__).parent / "static"


def qr_svg(data: str) -> str:
    # save(), а не to_string(): SvgPathImage дописывает <path> с модулями QR только при записи
    buf = io.BytesIO()
    qrcode.make(data, image_factory=qrcode.image.svg.SvgPathImage, box_size=8).save(buf)
    return buf.getvalue().decode()


def qr_png(data: str) -> bytes:
    # PNG, а не SVG: такой файл открывается в любом мессенджере и на любом телефоне
    buf = io.BytesIO()
    qrcode.make(data, image_factory=qrcode.image.pure.PyPNGImage, box_size=10).save(buf)
    return buf.getvalue()


def spawn_sync(cfg: Config) -> None:
    """Синхронизация в фоне тем же CLI, что и cron: общий flock, общий журнал."""
    with open(cfg.log, "ab") as log:
        subprocess.Popen([sys.executable, "-m", "subs.cli", "sync"], stdout=log,
                         stderr=subprocess.STDOUT, start_new_session=True)


def published_token_hashes(pub_dir: Path) -> set[str] | None:
    try:
        names = [entry.name.removesuffix(NB_SUFFIX) for entry in pub_dir.iterdir()]
    except FileNotFoundError:
        return set()
    except OSError:
        return None
    return {db.fingerprint(name) for name in names if TOKEN_RE.fullmatch(name)}


def create_app(cfg: Config, trigger_sync=None, panel_for=None, now=None, name_lookup=None) -> FastAPI:
    trigger_sync = trigger_sync or (lambda: spawn_sync(cfg))
    panel_for = panel_for or (lambda s: PanelClient(s.panel_url, s.api_token))
    now = now or now_iso
    P = cfg.root_path
    app = FastAPI(title="subs", docs_url=None, redoc_url=None, openapi_url=None)

    @app.middleware("http")
    async def csrf_guard(request: Request, call_next):
        # Apache Basic Auth браузер подставляет и в межсайтовые POST: сверяем Origin с хостом запроса
        origin = request.headers.get("origin")
        if origin == "null" and request.headers.get("sec-fetch-site") == "same-origin":
            # Referrer-Policy: no-referrer (глобально в Apache) превращает Origin своего POST в null;
            # Sec-Fetch-Site ставит сам браузер, со страницы его не подделать
            origin = None
        if request.method == "POST" and origin is not None:
            host = request.headers.get("x-forwarded-host") or request.headers.get("host", "")
            host = host.split(",")[0].strip().lower()
            if urlsplit(origin).netloc.lower() != host:
                return PlainTextResponse("Forbidden: cross-origin POST", status_code=403)
        return await call_next(request)

    auth_seen: set[bytes] = set()

    @app.middleware("http")
    async def basic_auth(request: Request, call_next):
        # добавлен последним — выполняется первым. Apache тоже спрашивает пароль, но к сокету ходят
        # все процессы www-data (php-fpm, Nextcloud): без своей проверки RCE в PHP-сайте давало бы дашборд
        path = request.url.path
        if request.method == "GET" and path.startswith("/static/") and path[len("/static/"):] in STATIC:
            return await call_next(request)
        try:
            users = webauth.read_users(cfg.web_auth)
        except OSError:
            users = {}
        if not users:  # fail closed
            return PlainTextResponse("503: пароль дашборда не задан (subs set-web-password)", status_code=503)
        header = request.headers.get("authorization", "")
        if not await run_in_threadpool(webauth.check, users, header, auth_seen):  # PBKDF2 — не в цикле событий
            return PlainTextResponse("401: нужен пароль", status_code=401,
                                     headers={"WWW-Authenticate": 'Basic realm="subs"'})
        return await call_next(request)

    def conn():
        return closing(db.connect(cfg.db))

    def page(request: Request, name: str, status_code: int = 200, **ctx):
        ctx.update(P=P, transports=TRANSPORTS)
        return TEMPLATES.TemplateResponse(request, name, ctx, status_code=status_code)

    def back(path: str = ""):
        return RedirectResponse(f"{P}/{path}", status_code=303)

    def unpublish(token: str) -> None:
        # старая ссылка гаснет сразу, даже если следующая синхронизация не пройдёт
        if TOKEN_RE.match(token) and cfg.pub_dir.is_dir():
            replace_files(cfg.pub_dir, {token: None, token + NB_SUFFIX: None}, 0o644)

    def group_badges(groups) -> dict[str, str]:
        if not cfg.checks_db.exists():      # проверки ещё не разворачивались
            return {}
        try:
            with closing(cdb.connect(cfg.checks_db)) as cc:
                states, marks = cdb.states(cc), cdb.list_marks(cc)
                chans = cdb.list_channels(cc, enabled_only=True)
                broken = {name for name, run in cdb.last_channel_runs(cc).items() if not run["egress_ok"]}
            t = now()
            return {g.slug: group_badge(states, marks, chans, g.servers,
                                        [x.key for x in TRANSPORTS if x.key in g.transports], t, broken)
                    for g in groups if g.source_url is None}
        except Exception:  # сбой проверок не должен ронять страницу с QR-кодами
            return {}

    @app.get("/", response_class=HTMLResponse)
    def groups_page(request: Request):
        with conn() as c:
            groups = db.list_groups(c)
            badges = group_badges(groups)
            rows = []
            for g in groups:
                url = f"{cfg.public_base}/{g.token}"
                rows.append((g, url, qr_svg(url), badges.get(g.slug, "")))
            return page(request, "groups.html", rows=rows)

    def form_page(request, c, group, form, error="", status_code=200, *, external=False):
        response = page(request, "group_form.html", status_code, group=group,
                        servers=[] if external else db.list_servers(c), form=form, error=error,
                        external=external)
        if external:
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/groups/new", response_class=HTMLResponse)
    def new_group(request: Request, external: bool = False):
        with conn() as c:
            return form_page(request, c, None, {"servers": [], "transports": [t.key for t in TRANSPORTS]},
                             external=external)

    @app.post("/groups/new")
    def create_group(request: Request, slug: str = Form(""), title: str = Form(""),
                     servers: list[str] = Form([]), transports: list[str] = Form([]),
                     announce: str = Form(""), external: bool = Form(False), source_url: str = Form("")):
        form = dict(slug=slug, title=title, servers=servers, transports=transports, announce=announce)
        with conn() as c:
            try:
                db.create_group(c, slug.strip(), title.strip(), servers, transports, announce.strip(), now(),
                                upstream=source_url.strip() if external else None)
            except ValueError as e:
                return form_page(request, c, None, form, str(e), 400, external=external)
        trigger_sync()
        return back()

    @app.get("/groups/{slug}", response_class=HTMLResponse)
    def edit_group(request: Request, slug: str):
        with conn() as c:
            g = db.get_group(c, slug)
            if g is None:
                return back()
            form = dict(slug=g.slug, title=g.title, servers=g.servers, transports=g.transports,
                        announce=g.announce)
            return form_page(request, c, g, form, external=g.source_url is not None)

    @app.get("/static/{name}")
    def static_file(name: str):
        if name not in STATIC:
            return PlainTextResponse("Не найдено", status_code=404)
        return Response((STATIC_DIR / name).read_bytes(), media_type=STATIC[name],
                        headers={"Cache-Control": "max-age=86400"})

    @app.get("/groups/{slug}/qr.png")
    def group_qr_png(slug: str):
        with conn() as c:
            g = db.get_group(c, slug)
        if g is None:
            return PlainTextResponse("Группа не найдена", status_code=404)
        # в QR секретная ссылка подписки: не кешировать
        return Response(qr_png(f"{cfg.public_base}/{g.token}"), media_type="image/png",
                        headers={"Content-Disposition": f'attachment; filename="subs-{g.slug}.png"',
                                 "Cache-Control": "no-store"})

    @app.post("/groups/{slug}")
    def save_group(request: Request, slug: str, title: str = Form(""), servers: list[str] = Form([]),
                   transports: list[str] = Form([]), announce: str = Form(""), source_url: str = Form("")):
        with conn() as c:
            g = db.get_group(c, slug)
            if g is None:
                return back()
            # выключенные серверы приходят из формы как disabled-чекбоксы и не отправляются: не терять
            for n in g.servers:
                srv = db.get_server(c, n)
                if srv is not None and not srv.enabled and n not in servers:
                    servers = [*servers, n]
            try:
                db.update_group(c, slug, title.strip(), servers, transports, announce.strip(),
                                unpublish=unpublish, upstream=source_url.strip() or None)
            except ValueError as e:
                form = dict(slug=slug, title=title, servers=servers, transports=transports, announce=announce)
                return form_page(request, c, g, form, str(e), 400, external=g.source_url is not None)
        trigger_sync()
        return back()

    @app.post("/groups/{slug}/toggle")
    def toggle_group(slug: str):
        with conn() as c:
            g = db.get_group(c, slug)
            if g is not None:
                try:
                    db.set_group_enabled(c, slug, not g.enabled, unpublish=unpublish)
                except (OSError, ValueError, ExceptionGroup):
                    return PlainTextResponse("Не удалось снять файлы подписки", status_code=500)
        trigger_sync()
        return back()

    @app.post("/groups/{slug}/rotate")
    def rotate_group(slug: str):
        unlink_failed = False
        with conn() as c:
            try:
                db.rotate_group(c, slug, unpublish=unpublish, revoked_at=now())
            except ValueError:
                return back()
            except OSError:
                unlink_failed = True
        trigger_sync()
        return back("revocations?unlink_failed=1" if unlink_failed else "revocations")

    @app.post("/groups/{slug}/delete")
    def delete_group(slug: str):
        unlink_failed = False
        with conn() as c:
            try:
                if db.get_group(c, slug) is None:
                    return back()
                db.delete_group(c, slug, unpublish=unpublish, revoked_at=now())
            except OSError:
                unlink_failed = True
        trigger_sync()
        return back("revocations?unlink_failed=1" if unlink_failed else "revocations")

    @app.get("/revocations", response_class=HTMLResponse)
    def revocations_page(request: Request, unlink_failed: bool = False, retry: bool = False):
        with conn() as c:
            operations = db.list_revocations(c)
        hashes = published_token_hashes(cfg.pub_dir) if operations else set()
        return page(request, "revocations.html", operations=operations, published_hashes=hashes,
                    unlink_failed=unlink_failed, retry=retry)

    @app.post("/revocations/retry")
    def retry_revocations():
        trigger_sync()
        return back("revocations?retry=1")

    @app.get("/servers", response_class=HTMLResponse)
    def servers_page(request: Request, msg: str = ""):
        with conn() as c:
            last_sync = db.get_setting(c, "last_sync_at", "")
            try:
                problems = json.loads(db.get_setting(c, "last_sync_problems", "[]"))
            except ValueError:
                problems = []
            if not isinstance(problems, list):
                problems = []
            return page(request, "servers.html", servers=db.list_servers(c), msg=msg,
                        last_sync=last_sync, problems=[str(p) for p in problems])

    @app.post("/servers/new")
    def add_server(name: str = Form(""), panel_url: str = Form(""), api_token: str = Form(""),
                   domain: str = Form(""), country: str = Form("")):
        with conn() as c:
            if db.get_server(c, name.strip()) is not None:
                return back(f"servers?msg={quote('сервер уже есть')}")
            try:
                db.upsert_server(c, db.Server(
                    name=name.strip(), panel_url=panel_url.strip(), api_token=api_token.strip(),
                    domain=domain.strip(), country=country.strip().upper(),
                    enabled=bool(api_token.strip()), position=len(db.list_servers(c))))
            except ValueError as e:
                return back(f"servers?msg={quote(str(e))}")
        return back("servers")

    @app.post("/servers/{name}")
    def save_server(name: str, panel_url: str = Form(""), api_token: str = Form(""),
                    domain: str = Form(""), country: str = Form(""), enabled: str = Form("")):
        with conn() as c:
            s = db.get_server(c, name)
            if s is None:
                return back("servers")
            s.panel_url, s.domain = panel_url.strip() or s.panel_url, domain.strip() or s.domain
            s.country, s.enabled = country.strip().upper(), enabled == "1"
            if api_token.strip():
                s.api_token = api_token.strip()
            db.upsert_server(c, s)
        trigger_sync()
        return back("servers")

    @app.post("/servers/{name}/check")
    def check_server(name: str):
        with conn() as c:
            s = db.get_server(c, name)
            if s is None:
                return back("servers")
            p = panel_for(s)
            try:
                snap = parse_inbounds(p.list_inbounds())
                db.save_snapshot(c, name, snapshot_to_json(snap), now())
                msg = f"{name}: отвечает, входов {len(snap)}"
            except Exception as e:  # показать любую причину отказа человеку
                db.save_error(c, name, str(e)[:500], now())
                msg = f"{name}: ошибка — {e}"
            finally:
                p.close()
        return back(f"servers?msg={quote(msg)}")

    @app.get("/settings", response_class=HTMLResponse)
    def settings_page(request: Request):
        with conn() as c:
            values = {k: db.get_setting(c, k, d) for k, d in
                      (("support_url", ""), ("interval_hours", "1"), ("restart_after_add", "0"))}
            return page(request, "settings.html", values=values, error="")

    @app.post("/settings")
    def save_settings(request: Request, support_url: str = Form(""), interval_hours: str = Form("1"),
                      restart_after_add: str = Form("0")):
        values = dict(support_url=support_url.strip(), interval_hours=interval_hours.strip(),
                      restart_after_add="1" if restart_after_add == "1" else "0")
        error = ""
        if not SAFE_HEADER_RE.match(values["support_url"]):
            error = "Ссылка поддержки не должна содержать кавычки и переводы строк"
        elif values["support_url"] and not values["support_url"].startswith(SUPPORT_URL_SCHEMES):
            # иначе mod_headers разбирает значение сам (expr=…) и отдаёт 500 на каждую подписку
            error = "Ссылка поддержки должна начинаться с https://, http:// или tg://"
        elif not (values["interval_hours"].isdigit() and 1 <= int(values["interval_hours"]) <= 24):
            error = "Интервал обновления: целое число часов от 1 до 24"
        if error:
            return page(request, "settings.html", 400, values=values, error=error)
        with conn() as c:
            for k, v in values.items():
                db.set_setting(c, k, v)
        trigger_sync()
        return back("settings")

    register_checks(app, cfg, page, back, now)
    register_names(app, cfg, page, back, now,
                   name_lookup or check_names.default_lookup(cfg.checks_db.parent / "whitelist.txt"))
    return app


app = create_app(from_env())
