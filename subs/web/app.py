"""Дашборд групп. Приложение проверяет пароль, прокси ограничивает доступ к Unix-сокету."""
from __future__ import annotations

import json
import re
import subprocess
import sys
from contextlib import closing
from dataclasses import replace
from datetime import datetime
from pathlib import Path
from urllib.parse import quote, urlsplit

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from starlette.concurrency import run_in_threadpool

from .. import db, webauth
from ..checks import db as cdb
from ..checks import names as check_names
from ..checks import alerts as check_alerts
from ..checks import settings as check_settings
from ..cli import now_iso
from ..config import Config, from_env
from ..doctor import readiness
from ..export import qr_png
from ..file_batch import recover_publication, replace_files
from ..model import parse_panel_snapshot, snapshot_from_json, snapshot_to_json
from ..panel import PanelClient
from ..publish import NB_SUFFIX, SAFE_HEADER_RE, TOKEN_RE
from ..sync import preview_sync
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


def age_text(value: str, now: str) -> str:
    minutes = max(0, int((datetime.fromisoformat(now) - datetime.fromisoformat(value)).total_seconds() // 60))
    if minutes < 60:
        return f"{minutes} мин назад"
    if minutes < 1440:
        return f"{minutes // 60} ч назад"
    return f"{minutes // 1440} дн назад"


def validate_panel_url(value: str) -> None:
    try:
        url = urlsplit(value)
        if (url.scheme not in {"https", "http"} or not url.hostname or url.username is not None
                or url.fragment or url.query or url.port == 0
                or any(c.isspace() or c == "\\" for c in value)):
            raise ValueError
    except ValueError:
        raise ValueError("Укажите адрес панели HTTP(S) с корректным хостом и портом") from None


def spawn_sync(cfg: Config, run_id: int) -> None:
    """Синхронизация в фоне тем же CLI, что и cron: общий flock, общий журнал."""
    if sys.platform != "linux":
        raise OSError("локальная синхронизация поддерживается только на Linux")
    with open(cfg.log, "ab") as log:
        subprocess.Popen([sys.executable, "-m", "subs.cli", "sync", "--run-id", str(run_id)], stdout=log,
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
    local_sync = trigger_sync is not None or sys.platform == "linux"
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

    def sync_after_save(path: str = "", *, saved: bool = True, retry_of=None):
        try:
            if trigger_sync is not None:
                trigger_sync()
            else:
                if not local_sync:
                    raise OSError("локальная синхронизация поддерживается только на Linux")
                with conn() as c:
                    run_id = db.begin_sync_run(c, "Дашборд" if saved else "Повтор",
                                               now(), retry_of, coalesce=not saved)
                    if run_id is None:
                        return back(path)
                    try:
                        spawn_sync(cfg, run_id)
                    except OSError:
                        db.finish_sync_run(c, run_id, now(), "сбой запуска",
                                           {"problems": ["Фоновый процесс запустить не удалось"]})
                        raise
        except OSError:
            prefix = "Изменения сохранены. " if saved else ""
            text = prefix + "Синхронизация не запущена"
            if not local_sync:
                text += " (локальный запуск доступен на Linux)"
            return back(f"{path}{'&' if '?' in path else '?'}sync_error={quote(text)}")
        return back(path)

    @app.post("/sync/retry")
    def retry_sync(run_id: int | None = Form(None)):
        return sync_after_save("sync?sync_started=1", saved=False, retry_of=run_id)

    @app.get("/sync", response_class=HTMLResponse)
    def sync_page(request: Request, preview: bool = False):
        with closing(db.read_copy(cfg.db)) as c:
            return page(request, "sync.html", runs=db.sync_runs(c), local_sync=local_sync,
                        show_preview=preview, prediction=preview_sync(c, cfg.pub_dir) if preview else [])

    def unpublish(c, token: str) -> None:
        if TOKEN_RE.match(token) and cfg.pub_dir.is_dir():
            def remove():
                recover_publication(cfg.pub_dir, db.get_setting(c, "publication_revision", ""))
                replace_files(cfg.pub_dir, {token: None, token + NB_SUFFIX: None}, 0o644)

            if c.in_transaction:
                remove()
            else:
                with db.write_transaction(c):
                    remove()

    def group_badges(groups, control) -> dict[str, str]:
        if control is None or not control.enabled or control.source_url:
            return {}
        if not cfg.checks_db.exists():      # проверки ещё не разворачивались
            return {}
        try:
            with closing(cdb.connect(cfg.checks_db)) as cc:
                states, marks = cdb.states(cc), cdb.list_marks(cc)
                chans = cdb.list_channels(cc, enabled_only=True)
                broken = {name for name, run in cdb.last_channel_runs(cc).items() if not run["egress_ok"]}
            t = now()
            return {g.slug: ("Контрольная группа" if g.slug == control.slug else f"Общие подключения ({control.slug})")
                    + ": " + group_badge(states, marks, chans, [n for n in g.servers if n in control.servers],
                                         [x.key for x in TRANSPORTS if x.key in g.transports and
                                          x.key in control.transports], t, broken)
                    for g in groups if g.source_url is None}
        except Exception:  # сбой проверок не должен ронять страницу с QR-кодами
            return {}

    @app.get("/", response_class=HTMLResponse)
    def groups_page(request: Request):
        with conn() as c:
            groups = db.list_groups(c)
            control = db.get_group(c, check_settings.get(c, "check_group"))
            badges = group_badges(groups, control)
            rows = []
            for g in groups:
                url = f"{cfg.public_base}/{g.token}"
                match = re.fullmatch(r"published (\d+)/(\d+)", g.status)
                ready = available(g)
                state = ("off" if not g.enabled else
                         "ready" if ready and match and match[1] == match[2] else "pending")
                rows.append((g, url, ready, state, badges.get(g.slug, "")))
            stamp = now()
            response = page(request, "groups.html", rows=rows, version=db.fingerprint,
                            ages={g.slug: age_text(g.published_at, stamp) for g in groups if g.published_at},
                            has_servers=any(s.enabled for s in db.list_servers(c)),
                            sync_status=db.sync_runs(c)[:1])
            response.headers["Cache-Control"] = "no-store"
            return response

    def available(group) -> bool:
        return group.enabled and all((cfg.pub_dir / name).is_file()
                                     for name in (group.token, group.token + NB_SUFFIX))

    def form_page(request, c, group, form, error="", status_code=200, *, external=False, template=None):
        servers = [] if external else db.list_servers(c)
        known = {srv.name: list(snapshot_from_json(srv.snapshot)) for srv in servers if srv.snapshot}
        response = page(request, "group_form.html", status_code, group=group, servers=servers,
                        known=known, form=form, error=error, external=external, template=template)
        if external:
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/groups/new", response_class=HTMLResponse)
    def new_group(request: Request, external: bool = False, template: str = "", copy_announce: bool = False):
        with conn() as c:
            model = db.get_group(c, template) if template and not external else None
            known = {key for srv in db.list_servers(c) if srv.enabled and srv.snapshot
                     for key in snapshot_from_json(srv.snapshot)}
            values = {"servers": model.servers if model and not model.source_url else [],
                      "transports": model.transports if model and not model.source_url else list(known),
                      "announce": model.announce if model and not model.source_url and copy_announce else ""}
            return form_page(request, c, None, values, external=external, template=model)

    @app.post("/groups/new")
    def create_group(request: Request, slug: str = Form(""), title: str = Form(""),
                     servers: list[str] = Form([]), transports: list[str] = Form([]),
                     announce: str = Form(""), external: bool = Form(False), source_url: str = Form(""),
                     labels: str = Form("")):
        form = dict(slug=slug, title=title, servers=servers, transports=transports, announce=announce, labels=labels)
        with conn() as c:
            try:
                db.create_group(c, slug.strip(), title.strip(), servers, transports, announce.strip(), now(),
                                upstream=source_url.strip() if external else None, labels=labels)
            except ValueError as e:
                return form_page(request, c, None, form, str(e), 400, external=external)
        return sync_after_save()

    @app.get("/groups/{slug}", response_class=HTMLResponse)
    def edit_group(request: Request, slug: str):
        with conn() as c:
            g = db.get_group(c, slug)
            if g is None:
                return back()
            form = dict(slug=g.slug, title=g.title, servers=g.servers, transports=g.transports,
                        announce=g.announce, labels=g.labels)
            return form_page(request, c, g, form, external=g.source_url is not None)

    @app.get("/groups/{slug}/imports", response_class=HTMLResponse)
    def imports_page(request: Request, slug: str):
        with conn() as c:
            g = db.get_group(c, slug)
            if g is None or g.source_url is None:
                return back()
            return page(request, "external_history.html", group=g, rows=db.external_import_history(c, slug))

    @app.get("/static/{name}")
    def static_file(name: str):
        if name not in STATIC:
            return PlainTextResponse("Не найдено", status_code=404)
        return Response((STATIC_DIR / name).read_bytes(), media_type=STATIC[name],
                        headers={"Cache-Control": "max-age=86400"})

    @app.get("/groups/{slug}/qr.png")
    def group_qr_png(slug: str, inline: bool = False, version: str = ""):
        with conn() as c:
            g = db.get_group(c, slug)
        if g is None:
            return PlainTextResponse("Группа не найдена", status_code=404)
        if not available(g) or (version and version != db.fingerprint(g.token)):
            return PlainTextResponse("Выдача изменилась. Обновите список подписок.", status_code=409)
        # в QR секретная ссылка подписки: не кешировать
        return Response(qr_png(f"{cfg.public_base}/{g.token}"), media_type="image/png",
                        headers={"Content-Disposition": f'{"inline" if inline else "attachment"}; filename="subs-{g.slug}.png"',
                                 "Cache-Control": "no-store"})

    @app.post("/groups/{slug}")
    def save_group(request: Request, slug: str, title: str = Form(""), servers: list[str] = Form([]),
                   transports: list[str] = Form([]), announce: str = Form(""), source_url: str = Form(""),
                   labels: str | None = Form(None)):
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
                                unpublish=lambda token: unpublish(c, token),
                                upstream=source_url.strip() or None, labels=labels)
            except ValueError as e:
                form = dict(slug=slug, title=title, servers=servers, transports=transports, announce=announce,
                            labels=g.labels if labels is None else labels)
                return form_page(request, c, g, form, str(e), 400, external=g.source_url is not None)
        return sync_after_save()

    @app.post("/groups/{slug}/toggle")
    def toggle_group(slug: str, enabled: str = Form("")):
        if enabled not in {"0", "1"}:
            return PlainTextResponse("Укажите целевое состояние группы", status_code=400)
        with conn() as c:
            g = db.get_group(c, slug)
            if g is not None:
                try:
                    db.set_group_enabled(c, slug, enabled == "1", unpublish=lambda token: unpublish(c, token))
                except ValueError as error:
                    return back("?error=" + quote(str(error)))
                except (OSError, ExceptionGroup):
                    return PlainTextResponse("Не удалось снять файлы подписки", status_code=500)
        return sync_after_save()

    @app.post("/groups/{slug}/rotate")
    def rotate_group(slug: str):
        unlink_failed = False
        with conn() as c:
            try:
                db.rotate_group(c, slug, unpublish=lambda token: unpublish(c, token), revoked_at=now())
            except ValueError:
                return back()
            except OSError:
                unlink_failed = True
        return sync_after_save("revocations?unlink_failed=1" if unlink_failed else "revocations")

    @app.post("/groups/{slug}/delete")
    def delete_group(slug: str):
        unlink_failed = False
        with conn() as c:
            try:
                if db.get_group(c, slug) is None:
                    return back()
                db.delete_group(c, slug, unpublish=lambda token: unpublish(c, token), revoked_at=now())
            except OSError:
                unlink_failed = True
        return sync_after_save("revocations?unlink_failed=1" if unlink_failed else "revocations")

    @app.get("/revocations", response_class=HTMLResponse)
    def revocations_page(request: Request, unlink_failed: bool = False, retry: bool = False,
                         group: str = "", status: str = "pending"):
        with conn() as c:
            operations = db.list_revocations(c)
        hashes = published_token_hashes(cfg.pub_dir) if operations else set()
        pending = [op for op in operations if hashes is None or op.token_hash in hashes
                   or any(not at for at, _ in op.servers.values())]
        complete = [op for op in operations if op not in pending]
        def shown(items):
            return [op for op in items if not group or op.slug == group]
        return page(request, "revocations.html", operations=shown(pending if status != "complete" else complete),
                    archive=shown(complete) if status == "pending" else [],
                    group_names=sorted({op.slug for op in operations}), filter_group=group, filter_status=status,
                    pending_count=len(pending), published_hashes=hashes, unlink_failed=unlink_failed, retry=retry,
                    ages={op.id: age_text(op.created_at, now()) for op in pending})

    @app.post("/revocations/retry")
    def retry_revocations():
        return sync_after_save("revocations?retry=1", saved=False)

    @app.get("/servers", response_class=HTMLResponse)
    def servers_page(request: Request, msg: str = ""):
        with conn() as c:
            return servers_form(request, c, msg=msg)

    def servers_form(request, c, status=200, *, msg="", error="", draft=None, editing=""):
        last_sync = db.get_setting(c, "last_sync_at", "")
        try:
            problems = json.loads(db.get_setting(c, "last_sync_problems", "[]"))
        except ValueError:
            problems = []
        groups = db.list_groups(c)
        servers = db.list_servers(c)
        associated = {s.name: [g for g in groups if s.name in g.servers] for s in servers}
        return page(request, "servers.html", status, servers=servers, msg=msg, error=error,
                    draft=draft, editing=editing, associated=associated, local_sync=local_sync,
                    last_sync=last_sync, problems=problems if isinstance(problems, list) else [])

    @app.post("/servers/new")
    def add_server(request: Request, name: str = Form(""), panel_url: str = Form(""), api_token: str = Form(""),
                   domain: str = Form(""), country: str = Form("")):
        candidate = db.Server(name.strip(), panel_url.strip(), api_token.strip(),
                              domain.strip(), country.strip().upper(), bool(api_token.strip()))
        with conn() as c:
            try:
                db.validate_server_name(candidate.name)
                validate_panel_url(candidate.panel_url)
                if db.get_server(c, candidate.name) is not None:
                    raise ValueError("Сервер уже есть")
                candidate.position = len(db.list_servers(c))
                db.upsert_server(c, candidate)
            except ValueError as e:
                return servers_form(request, c, 400, error=str(e), draft=candidate, editing="new")
        return back("servers")

    @app.post("/servers/{name}")
    def save_server(request: Request, name: str, panel_url: str = Form(""), api_token: str = Form(""),
                    domain: str = Form(""), country: str = Form(""), enabled: str = Form("")):
        with conn() as c:
            s = db.get_server(c, name)
            if s is None:
                return back("servers")
            s.panel_url, s.domain = panel_url.strip() or s.panel_url, domain.strip() or s.domain
            s.country, s.enabled = country.strip().upper(), enabled == "1"
            if api_token.strip():
                s.api_token = api_token.strip()
            try:
                validate_panel_url(s.panel_url)
                db.upsert_server(c, s)
            except ValueError as e:
                return servers_form(request, c, 400, error=str(e), draft=s, editing=name)
        return sync_after_save("servers")

    @app.post("/servers/{name}/detach")
    def detach_server(name: str):
        with conn() as c:
            try:
                affected = db.detach_server(c, name)
                with db.write_transaction(c):
                    for slug, token in affected:
                        group = db.get_group(c, slug)
                        if group and group.token == token and group.published_at is None:
                            unpublish(c, token)
            except ValueError as error:
                return back("servers?error=" + quote(str(error)))
            except OSError:
                return sync_after_save("revocations?unlink_failed=1")
        return sync_after_save("servers")

    @app.post("/servers/{name}/check")
    def check_server(request: Request, name: str, panel_url: str = Form(""), api_token: str = Form(""),
                     domain: str = Form(""), country: str = Form(""), enabled: str = Form(""),
                     preview: str = Form("")):
        with conn() as c:
            s = db.get_server(c, name)
            if s is None:
                return back("servers")
            candidate = (replace(s, panel_url=panel_url.strip(), api_token=api_token.strip() or s.api_token,
                                 domain=domain.strip(), country=country.strip(), enabled=enabled == "1")
                         if preview else s)
            try:
                validate_panel_url(candidate.panel_url)
                with closing(panel_for(candidate)) as p:
                    snap, _ = parse_panel_snapshot(p.list_inbounds())
                if not preview:
                    db.save_snapshot(c, name, snapshot_to_json(snap), now(), revision=s.revision)
                msg = f"{name}: отвечает, входов {len(snap)}"
            except Exception as e:
                error = str(e).replace(candidate.api_token, "<токен>") if candidate.api_token else str(e)
                if not preview:
                    db.save_error(c, name, error[:500], now(), revision=s.revision)
                return servers_form(request, c, 400, error=f"{name}: {error}",
                                    editing=name, draft=candidate if preview else None)
            if preview:
                return servers_form(request, c, msg=msg, draft=candidate, editing=name)
        return back(f"servers?msg={quote(msg)}")

    @app.get("/settings", response_class=HTMLResponse)
    def settings_page(request: Request, preview_mail: bool = False):
        with conn() as c:
            values = {k: db.get_setting(c, k, d) for k, d in
                      (("support_url", ""), ("interval_hours", "1"), ("restart_after_add", "0"))}
            return settings_form(request, c, values, preview_mail=preview_mail)

    def settings_form(request, c, values, error="", *, preview_mail=False):
        digest, last_delivery, note_count = "", None, 0
        if cfg.checks_db.is_file():
            with closing(cdb.connect(cfg.checks_db)) as cc:
                notes, _, content = check_alerts.pending_digest(cc, now())
                last_delivery = cc.execute("SELECT MAX(sent_at) FROM notes").fetchone()[0]
                note_count = len(notes)
                if preview_mail:
                    digest = content or "Ожидающих событий нет."
        controls = {key: (check_settings.get(c, key), "реестр" if db.get_setting(c, key, None) is not None
                          else "по умолчанию") for key in
                    ("check_group", "check_core_xray", "check_core_sing-box", "check_volume_bytes",
                     "check_parallel_bytes", "check_parallel_n")}
        return page(request, "settings.html", 400 if error else 200, values=values, error=error,
                    monitoring=controls, groups=[g for g in db.list_groups(c, enabled_only=True) if not g.source_url],
                    readiness=readiness(cfg, c, now()), mail=bool(check_settings.get(c, "check_mail_to").strip()),
                    digest=digest, last_delivery=last_delivery, note_count=note_count)

    @app.post("/settings/checks")
    def change_check_group(group: str = Form("")):
        with conn() as c:
            target = db.get_group(c, group)
            if target is None or not target.enabled or target.source_url:
                return back("settings?error=" + quote("Выберите включённую управляемую группу"))
            check_settings.put(c, "check_group", group)
        return back("settings#checks-settings")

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
        elif not (re.fullmatch(r"[0-9]{1,2}", values["interval_hours"])
                  and 1 <= int(values["interval_hours"]) <= 24):
            error = "Интервал обновления: целое число часов от 1 до 24"
        if error:
            with conn() as c:
                return settings_form(request, c, values, error)
        with conn() as c:
            for k, v in values.items():
                db.set_setting(c, k, v)
        return sync_after_save("settings")

    register_checks(app, cfg, page, back, now)
    register_names(app, cfg, page, back, now,
                   name_lookup or check_names.default_lookup(cfg.checks_db.parent / "whitelist.txt"))
    return app


app = create_app(from_env())
