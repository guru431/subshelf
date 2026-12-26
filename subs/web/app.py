"""Дашборд групп. Приложение проверяет пароль, прокси ограничивает доступ к Unix-сокету."""
from __future__ import annotations

import json
import os
import threading
import re
import sqlite3
import subprocess
import sys
from contextlib import ExitStack, closing
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote, urlsplit

from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, Response
from fastapi.templating import Jinja2Templates
from . import access, traffic_routes
from .registry import RegistryId

from .. import db, external as sources
from ..links import ServerView, group_links, missing_parameters
from ..checks import db as cdb
from ..checks import names as check_names
from ..checks import jobs
from ..checks.notify import destination as notification_target
from ..checks.changes import automatic_channels
from ..checks.cores import CLIENTS, UNSUPPORTED
from ..checks import alerts as check_alerts
from ..checks import settings as check_settings
from ..diagnostics import redact
from ..cli import now_iso, _http_get
from ..config import Config, from_env, public_base_error
from ..doctor import core_error, readiness, worker_status
from ..export import delivery_status, qr_png
from ..file_batch import file_batch, recover_publication
from ..ownership import check_directories
from ..model import parse_panel_snapshot, snapshot_from_json, snapshot_to_json
from ..panel import PanelClient, _verify_tls
from ..publish import NB_SUFFIX, SAFE_HEADER_RE, TOKEN_RE, ascii_header, invalid_variants, served_problems, without_fp
from ..sync import preview_sync
from ..transports import TRANSPORTS, client_email
from . import traffic as traffic_view
from .reports import sync_report
from .checks import current_runs, group_badge, missing_links
from .checks import register as register_checks
from .names import register as register_names

TEMPLATES = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
SUPPORT_URL_SCHEMES = ("https://", "http://", "tg://")
# iOS запрашивает значок экрана «Домой» без пароля. Остальные ресурсы — часть панели.
PUBLIC_ICONS = {"icon.svg": "image/svg+xml", "apple-touch-icon.png": "image/png"}
STATIC = {**PUBLIC_ICONS, "onest-cyrillic.woff2": "font/woff2", "onest-latin.woff2": "font/woff2",
          "shelves.svg": "image/svg+xml"}
STATIC_DIR = Path(__file__).parent / "static"


def age_text(value: str, now: str) -> str:
    current, previous = datetime.fromisoformat(now), datetime.fromisoformat(value)
    if current.tzinfo or previous.tzinfo:
        current, previous = current.astimezone(), previous.astimezone()
    minutes = max(0, int((current - previous).total_seconds() // 60))
    if minutes < 60:
        return f"{minutes} мин назад"
    if minutes < 1440:
        return f"{minutes // 60} ч назад"
    return f"{minutes // 1440} дн назад"


def spawn_sync(cfg: Config, run_id: int) -> None:
    """Синхронизация в фоне тем же CLI, что и cron: общий flock, общий журнал."""
    if sys.platform != "linux":
        raise OSError("локальная синхронизация поддерживается только на Linux")
    cfg.log.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(cfg.log, os.O_APPEND | os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "ab") as log:
        process = subprocess.Popen([sys.executable, "-m", "subs.cli", "sync", "--run-id", str(run_id)], stdout=log,
                                   stderr=subprocess.STDOUT, start_new_session=True, umask=0o077,
                                   env={k: v for k, v in os.environ.items() if k.startswith("SUBS_")
                                        or k in {"PATH", "LANG", "LC_ALL", "TZ", "HOME", "SSL_CERT_FILE", "SSL_CERT_DIR"}})
    threading.Thread(target=process.wait, daemon=True).start()


def published_token_hashes(pub_dir: Path) -> set[str] | None:
    try:
        names = [entry.name.removesuffix(NB_SUFFIX) for entry in pub_dir.iterdir()]
    except FileNotFoundError:
        return set()
    except OSError:
        return None
    return {db.fingerprint(name) for name in names if TOKEN_RE.fullmatch(name)}


def _messages(value):
    try:
        items = json.loads(value)
    except (TypeError, ValueError):
        return []
    return [item for item in items if isinstance(item, str)] if isinstance(items, list) else []


def server_snapshot(server):
    try:
        return snapshot_from_json(server.snapshot or "{}")
    except (ValueError, TypeError, AttributeError):
        return {}


def protocol_link(server, snapshot, transport, group):
    if not (server.enabled and group and group.enabled and group.source_url is None
            and (server.name, transport) in group.pairs and transport in snapshot):
        return None
    view = ServerView(server.name, server.domain, server.country, snapshot)
    links, _, _ = group_links(group.slug, group.client_uuid(server.name, transport), [view], [transport])
    return next(iter(links), None)


def traffic_size(size: int) -> str:
    value = float(size)
    for unit in ("Б", "КиБ", "МиБ", "ГиБ", "ТиБ", "ПиБ"):
        if value < 1024:
            break
        value /= 1024
    else:
        unit = "ЭиБ"
    return f"{value:.2f}".rstrip("0").rstrip(".").replace(".", ",") + f" {unit}"


def create_app(cfg: Config, trigger_sync=None, panel_for=None, now=None, name_lookup=None) -> FastAPI:
    local_sync = trigger_sync is not None or sys.platform == "linux"
    panel_for = panel_for or (lambda s: PanelClient(s.panel_url, s.api_token))
    now = now or now_iso
    P = cfg.root_path
    app = FastAPI(title="subs", docs_url=None, redoc_url=None, openapi_url=None)

    back = access.register(app, cfg, now, PUBLIC_ICONS)

    def conn():
        return closing(db.connect(cfg.db))

    def actions(c):
        work = []
        queued = {}
        for _, name, email in db.pending_deletes(c):
            queued.setdefault(name, set()).add(email)
        for name, row in db.panel_work(c).items():
            server = db.get_server(c, name)
            emails = queued.get(name, set())
            reason = ("сервер выключен" if not server or not server.enabled else
                      "изменился адрес панели" if server.panel_url != row["panel_url"] else
                      server.last_error or "ожидает синхронизации")
            known = None
            if server and server.snapshot:
                try:
                    snapshot = snapshot_from_json(server.snapshot)
                    known = len(emails.intersection(email for ep in snapshot.values() for email in ep.clients))
                except (ValueError, TypeError, AttributeError):
                    reason += " · снимок недоступен"
            if emails or row["restart"]:
                work.append(dict(name=name, reason=reason, count=len(emails), known=known, restart=row["restart"]))
        pending = {r["id"] for r in db.pending_revocations(c)}
        if c.execute("SELECT 1 FROM revocations LIMIT 1").fetchone():
            hashes = published_token_hashes(cfg.pub_dir)
            pending.update(r["id"] for r in c.execute("SELECT id, token_hash FROM revocations WHERE action NOT IN ('detach','isolate')")
                           if hashes is None or r["token_hash"] in hashes)
        return work, len(pending)

    def page(request: Request, name: str, status_code: int = 200, **ctx):
        registry = ctx.pop("registry", None)
        with ExitStack() as stack:
            nav = registry or stack.enter_context(conn())
            work, pending = actions(nav)
            if "server_titles" not in ctx:
                ctx["server_titles"] = {s.name: s.display_name for s in db.list_servers(nav)}
        ctx.setdefault("local_sync", local_sync)
        if name in ("checks.html", "name_test.html", "names.html"):
            ctx["worker"] = worker_status(cfg, now())
        if name in ("group_form.html", "servers.html") and cfg.checks_db.is_file():
            try:
                with ExitStack() as stack:
                    cc = stack.enter_context(closing(cdb.connect(cfg.checks_db)))
                    registry = registry or stack.enter_context(conn())
                    channels = cdb.list_channels(cc, True)
                    auto = automatic_channels(registry, channels)
                    count = len(jobs.versions(registry)) * len(CLIENTS)
                    mobile = sum(ch.name in auto and ch.klass == "mobile" for ch in channels)
                    probe = check_settings.probe(registry)
                    ctx.update(auto=auto, auto_cells=count * len(auto),
                               auto_group=check_settings.get(registry, "check_group"),
                               auto_per_pair=len(auto) * len(CLIENTS),
                               auto_bytes=mobile * len(CLIENTS) * jobs.payload_bytes(probe),
                               auto_mb=jobs.estimate_mb(count * mobile, probe))
            except (OSError, sqlite3.Error, ValueError):
                ctx["auto"] = None
        ctx.setdefault("status_ru", check_alerts.STATUS_RU)
        ctx.update(P=P, transports=TRANSPORTS, work=work, base_error=public_base_error(cfg.public_base),
                   action_count=pending + sum(w["count"] + w["restart"] for w in work))
        return TEMPLATES.TemplateResponse(request, name, ctx, status_code=status_code)

    def sync_after_save(path: str = "", *, saved: bool = True, retry_of=None):
        try:
            if trigger_sync is not None:
                trigger_sync()
            else:
                if not local_sync:
                    raise OSError("локальная синхронизация поддерживается только на Linux")
                with conn() as c:
                    if retry_of is not None and not c.execute("SELECT 1 FROM sync_runs WHERE id=?", (retry_of,)).fetchone():
                        return PlainTextResponse("Запуск не найден", 404)
                    run_id = db.begin_sync_run(c, "Дашборд" if saved else "Повтор",
                                               now(), retry_of, coalesce=True)
                    if run_id is None:
                        return back(path.split("?")[0] + "?queued=1")
                    try:
                        spawn_sync(cfg, run_id)
                    except OSError:
                        db.finish_sync_run(c, run_id, now(), "сбой запуска",
                                           {"problems": ["Фоновый процесс запустить не удалось"]})
                        raise
        except OSError:
            path = path.split("?")[0] if not saved else path
            prefix = "Изменения сохранены. " if saved else ""
            text = prefix + "Синхронизация не запущена"
            if not local_sync:
                text += " (локальный запуск доступен на Linux)"
            return back(f"{path}{'&' if '?' in path else '?'}sync_error={quote(text)}")
        return back(path)

    @app.post("/sync/retry")
    def retry_sync(run_id: int | None = Form(None, ge=1, le=2**63 - 1)):
        return sync_after_save("sync?sync_started=1", saved=False, retry_of=run_id)

    def run_list(c):
        interrupted = db.reap_sync_runs(c, now(), preview=True)
        runs = db.sync_runs(c)
        for run in runs:
            if run["id"] in interrupted:
                run.update(status="прервано", finished_at=now())
            run["label"] = {"running": "идёт", "waiting": "ожидает блокировки"}.get(run["status"], run["status"])
        return runs

    @app.get("/sync", response_class=HTMLResponse)
    def sync_page(request: Request, preview: bool = False):
        with closing(db.read_copy(cfg.db)) as c:
            runs = run_list(c)
            for run in runs:
                groups = run["detail"].get("groups", {})
                changes = run["detail"].get("changes", {})
                publications = {slug: dict(status=groups.get(slug), change=changes.get(slug, {}), problems=[])
                                for slug in dict.fromkeys((*groups, *changes))}
                other_problems = []
                for problem in run["detail"].get("problems", []):
                    slug, sep, reason = problem.partition(": ")
                    if sep and slug in publications:
                        publications[slug]["problems"].append(reason)
                    else:
                        other_problems.append(problem)
                run.update(publications=publications, other_problems=other_problems)
            return page(request, "sync.html", registry=c, runs=runs, sync_report=sync_report, polling=any(not r["finished_at"] for r in runs), local_sync=local_sync,
                        serving_checks=[row for g in db.list_groups(c) for row in db.serving(c, g, cfg.public_base)],
                        show_preview=preview, prediction=preview_sync(c, cfg.pub_dir) if preview else [])

    def unpublish(c, tokens, files=None):
        if not cfg.pub_dir.is_dir():
            return
        if files is None:
            with ExitStack() as stack, db.write_transaction(c):
                unpublish(c, tokens, stack)
            return
        check_directories(c, cfg.pub_dir, targeted=True)
        recover_publication(cfg.pub_dir, db.get_setting(c, "publication_revision", ""))
        if isinstance(tokens, str):
            tokens = [tokens]
        changes = {name: None for token in tokens if TOKEN_RE.fullmatch(token)
                   for name in (token, token + NB_SUFFIX)}
        revision = files.enter_context(file_batch(cfg.pub_dir, changes, 0o644, publication=True))
        db.set_publication_revision(c, revision)

    def group_badges(c, groups, control, missing) -> dict[str, str]:
        if control is None or not control.enabled or control.source_url:
            return {}
        if not cfg.checks_db.exists():      # проверки ещё не разворачивались
            return {}
        try:
            with closing(cdb.connect(cfg.checks_db)) as cc:
                states, marks = cdb.states(cc, jobs.versions(c)), cdb.list_marks(cc)
                chans = cdb.list_channels(cc, enabled_only=True)
                runs = current_runs(cc, c, control, now())
                broken = {name for name, run in runs.items() if not run["egress_ok"]}
            t = now()
            return {g.slug: ("Контрольная группа" if g.slug == control.slug else f"Общие подключения ({control.slug})")
                    + ": " + group_badge(states, marks, chans, [n for n in g.servers if n in control.servers],
                                         [x.key for x in TRANSPORTS if x.key in g.transports and
                                          x.key in control.transports], t, broken, missing[control.slug] | missing[g.slug],
                                          pairs=set(g.pairs) & set(control.pairs), runs=runs)
                    for g in groups if g.source_url is None and g.published_at and control.published_at}
        except Exception:  # сбой проверок не должен ронять страницу с QR-кодами
            return {}

    @app.get("/", response_class=HTMLResponse)
    def groups_page(request: Request, saved: str = ""):
        with conn() as c:
            groups = db.list_groups(c)
            control = db.get_group(c, check_settings.get(c, "check_group"))
            missing = {g.slug: missing_links(cfg, c, g, g.servers, g.transports) if not g.source_url else set()
                       for g in groups}
            badges = group_badges(c, groups, control, missing)
            runs = run_list(c)
            servers = {s.name: s for s in db.list_servers(c)}
            rows, info = [], {}
            for g in groups:
                url = ""
                match = re.fullmatch(r"published (\d+)/(\d+)", g.status)
                invalid = invalid_variants(cfg, c, g)
                ready = bool(g.enabled and g.published_at and not invalid and not public_base_error(cfg.public_base))
                checks = db.serving(c, g, cfg.public_base)
                failed = any(row["result"] != "ok" for row in checks)
                warnings = _messages(db.release(c, g)["warnings"])
                history = [r for r in db.external_import_history(c, g.slug) if r["series"] == g.series]
                disabled = [n for n in g.servers if n not in servers or not servers[n].enabled]
                report = next((r for r in runs if g.slug in r["detail"].get("groups", {})), None)
                missing_prefixes = tuple(f"{g.slug}: {server} {transport}: " for server, transport in missing[g.slug])
                problems = report["detail"].get("problems", []) if report else []
                issue = next((problem.removeprefix(f"{g.slug}: ") for problem in problems
                              if problem.startswith(missing_prefixes)), "")
                info[g.slug] = dict(invalid=invalid if g.published_at else [], warnings=warnings,
                                    profile=c.execute("SELECT * FROM release_profiles WHERE slug=?", (g.slug,)).fetchone(),
                                    comparison=db.import_comparison(c, g.slug),
                                    checks=checks, failed=failed, version=share_version(c, g), disabled=disabled,
                                    report=report["id"] if report else None, issue=issue, history=history,
                                    scope_differs=set(map(tuple, g.live_scope)) != set(g.pairs),
                                    active=sum(s not in disabled for s, _ in g.pairs))
                state = ("off" if not g.enabled else
                         "ready" if ready and match and match[1] == match[2] and not (failed or warnings
                         or missing[g.slug] or disabled) else "pending")
                waiting = ("Контрольная группа: ожидается сборка" if control and g.slug == control.slug
                           and g.enabled and not g.published_at else "")
                rows.append((g, url, ready, state, badges.get(g.slug, waiting)))
            stamp = now()
            response = page(request, "groups.html", registry=c, rows=rows, info=info, saved=saved,
                            usage=traffic_view.cards(c, groups, servers, stamp), size=traffic_size,
                            first_server=next((s for s in servers.values() if s.enabled), None),
                            server_titles={s.name: s.display_name for s in servers.values()},
                            polling=any(not r["finished_at"] for r in runs),
                            missing=missing, monitored=set(jobs.versions(c)),
                            ages={g.slug: age_text(g.published_at, stamp) for g in groups if g.published_at},
                            has_servers=any(s.enabled for s in servers.values()),
                            sync_status=runs[:1])
            response.headers["Cache-Control"] = "no-store"
            return response

    app.include_router(traffic_routes.router(conn, page, back, now, panel_for, traffic_size))

    def share_version(c, g):
        return db.fingerprint(cfg.public_base + "/" + db.release(c, g)["version"])

    def current_share(c, group, version, *, verify=False):
        return (group and group.enabled and group.published_at and not public_base_error(cfg.public_base)
                and version == share_version(c, group) and not invalid_variants(cfg, c, group)
                and (verify or all(r["result"] == "ok" for r in db.serving(c, group, cfg.public_base))))

    @app.get("/groups/{slug}/url")
    def subscription_url(slug: str, version: str):
        with conn() as c:
            group = db.get_group(c, slug)
            if not current_share(c, group, version):
                return PlainTextResponse("Выдача изменилась", 409)
            return PlainTextResponse(f"{cfg.public_base}/{group.token}")

    @app.get("/groups/{slug}/share")
    def check_share(slug: str, version: str):
        with conn() as c:
            ok = current_share(c, db.get_group(c, slug), version)
        return Response(status_code=204 if ok else 409, headers={"Cache-Control": "no-store"})

    @app.post("/groups/{slug}/verify")
    def verify_share(slug: str, version: str = Form("")):
        with conn() as c:
            g = db.get_group(c, slug)
            if not current_share(c, g, version, verify=True):
                return PlainTextResponse("Выдача изменилась", 409)
            uas = {k: check_settings.get(c, "check_ua_" + k) for k in ("happ", "nekobox")}
            release = db.release(c, g)["version"]
            try:
                issues = served_problems(cfg.pub_dir, cfg.public_base, g.token, uas, _http_get, strict=True)
            except (OSError, UnicodeError):
                issues = ["Не удалось прочитать заголовки публикации"]
            if not db.store_serving(c, g, release, issues, now(), cfg.public_base):
                return PlainTextResponse("Выдача изменилась", 409)
            return {"ok": not issues, "rows": [dict(row) for row in db.serving(c, g, cfg.public_base)]}

    @app.post("/preview-source")
    def preview_source(source_url: str = Form(""), slug: str = Form("")):
        try:
            url = sources.source_url(source_url.strip())
            rows = sources.public_links(sources.fetch_links(str(url)))
            if not rows:
                return PlainTextResponse(f"Нет публичных узлов. Отклонено ссылок: {rows.rejected}", 400)
        except ValueError as exc:
            return PlainTextResponse(str(exc), 400)
        with conn() as c:
            old = c.execute("SELECT fingerprints FROM external_imports WHERE slug=?", (slug,)).fetchone()
        before = set(json.loads(old[0])) if old else set()
        after = sources.node_fingerprints(rows)
        return PlainTextResponse(
            f"{url.host} · принято {len(rows)}, отклонено {rows.rejected}. "
            f"Форматы: {', '.join(f'{k} × {v}' for k, v in rows.formats.items())}. "
            f"Добавится {len(after - before)}, останется {len(after & before)}, исчезнет {len(before - after)}.",
            headers={"Cache-Control": "no-store"})

    def usable(server, group=None):
        return [key for key, ep in snapshot_from_json(server.snapshot).items()
                if not missing_parameters(ep) and
                (not group or client_email(group.slug, key) not in ep.disabled_clients)]

    @app.get("/external", response_class=HTMLResponse)
    def external_list(request: Request):
        with conn() as c:
            groups = [(g, urlsplit(g.source_url).hostname) for g in db.list_groups(c) if g.source_url is not None]
            return page(request, "external.html", registry=c, sources=groups, external=True)

    @app.get("/external/{slug}", response_class=HTMLResponse)
    def external_detail(request: Request, slug: str, saved: bool = False):
        with conn() as c:
            group = db.get_group(c, slug)
            if not group or group.source_url is None:
                return PlainTextResponse("Внешняя подписка не найдена", 404)
            nodes = db.external_import_nodes(c, slug)
            provider = db.external_provider_info(c, group)
            traffic = provider.get("traffic", {})
            values = {name: traffic_size(traffic[name]) for name in ("upload", "download", "total") if name in traffic}
            if traffic.get("total") == 0:
                values["total"] = "Без лимита"
            if "expire" in traffic:
                epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
                values["expire"] = (epoch + timedelta(seconds=traffic["expire"])).isoformat() if traffic["expire"] else ""
            if nodes is None and group.enabled and group.published_at:
                # У импортов из старых версий адреса доступны из сохранённой публикации.
                try:
                    body = (cfg.pub_dir / group.token).read_text(encoding="utf-8")
                    checksum = db.get_setting(c, f"body:{slug}:", "")
                    if not checksum or db.fingerprint(body) == checksum:
                        nodes = sources.node_addresses(sources.extract_links(body.encode()))
                except (OSError, ValueError):
                    pass
            response = page(request, "external_detail.html", registry=c, group=group, nodes=nodes,
                            provider=provider, traffic=values, health=sources.source_health(c, slug),
                            source_host=urlsplit(group.source_url).hostname, external=True, saved=saved)
            response.headers["Cache-Control"] = "no-store"
            return response

    @app.post("/external/{slug}/accept")
    def accept_source(slug: str, candidate: str = Form(...), version: str = Form(...)):
        with conn() as c, db.write_transaction(c):
            g = db.get_group(c, slug)
            if not g or g.version != version or not c.execute(
                    "UPDATE source_health SET accepted=candidate WHERE slug=? AND candidate=?",
                    (slug, candidate)).rowcount:
                return PlainTextResponse("Состав изменился. Обновите страницу.", 409)
        return sync_after_save(f"external/{slug}", saved=False)

    @app.get("/external/{slug}/source", response_class=PlainTextResponse)
    def external_source(slug: str):
        with conn() as c:
            group = db.get_group(c, slug)
        headers = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}
        if not group or group.source_url is None:
            return PlainTextResponse("Внешняя подписка не найдена", 404, headers=headers)
        return PlainTextResponse(group.source_url, headers=headers)

    def form_page(request, c, group, form, error="", status_code=200, *, external=False, template=None):
        servers = [] if external else db.list_servers(c)
        known = {srv.name: usable(srv, group) for srv in servers if srv.snapshot}
        response = page(request, "group_form.html", status_code, group=group, servers=servers,
                        unsupported={client.key: [t.key for t in TRANSPORTS if (client.core, t.network) in UNSUPPORTED]
                                     for client in CLIENTS},
                        known=known, form=form, conflict=status_code == 409, error=error, external=external, template=template)
        if external:
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/groups/new", response_class=HTMLResponse)
    def new_group(request: Request, external: bool = False, template: str = "", server: str = "", copy_announce: bool = False):
        with conn() as c:
            model = db.get_group(c, template) if template and not external else None
            known = {key for srv in db.list_servers(c) if srv.enabled and srv.snapshot
                     if not server or srv.name == server for key in usable(srv)}
            values = {"servers": model.servers if model and not model.source_url else ([server] if server else []),
                      "selection": model.selection if model and not model.source_url else None,
                      "transports": model.transports if model and not model.source_url else list(known),
                      "announce": model.announce if model and not model.source_url and copy_announce else ""}
            return form_page(request, c, None, values, external=external, template=model)

    @app.post("/groups/new")
    def create_group(request: Request, slug: str = Form(""), title: str = Form(""),
                     servers: list[str] = Form([]), transports: list[str] = Form([]),
                     announce: str = Form(""), external: bool = Form(False), source_url: str = Form(""),
                     labels: str = Form(""), individual: bool = Form(False), pairs: list[str] = Form([])):
        if individual:
            transports = [pair.partition(":")[2] for pair in pairs]
        form = dict(slug=slug, title=title, servers=servers, transports=transports, announce=announce,
                    labels=labels, selection=pairs if individual else None)
        with conn() as c:
            try:
                db.create_group(c, slug.strip(), title.strip(), servers, transports, announce.strip(), now(),
                                upstream=source_url.strip() if external else None, labels=labels,
                                selection=form["selection"])
            except ValueError as e:
                return form_page(request, c, None, form, str(e), 400, external=external)
        return sync_after_save(f"external/{slug.strip()}?saved=1" if external else "?saved=" + slug.strip())

    @app.get("/groups/{slug}", response_class=HTMLResponse)
    def edit_group(request: Request, slug: str):
        with conn() as c:
            g = db.get_group(c, slug)
            if g is None:
                return back()
            form = dict(slug=g.slug, title=g.title, servers=g.servers, transports=g.transports,
                        announce=g.announce, labels=g.labels, selection=g.selection)
            return form_page(request, c, g, form, external=g.source_url is not None)

    @app.get("/groups/{slug}/imports", response_class=HTMLResponse)
    def imports_page(request: Request, slug: str):
        with conn() as c:
            g = db.get_group(c, slug)
            if g is None or g.source_url is None:
                return back()
            return page(request, "external_history.html", group=g, rows=db.external_import_history(c, slug),
                        comparison=db.import_comparison(c, slug), external=True)

    @app.post("/groups/{slug}/imports")
    def compare_import(slug: str, version: str = Form(...), baseline: int = Form(0, ge=0, le=2**63 - 1),
                       seen: int = Form(0, ge=0, le=2**63 - 1)):
        with conn() as c, db.write_transaction(c):
            g = db.get_group(c, slug)
            if not g or not g.source_url or g.version != version:
                return back("?error=" + quote("Источник изменился. Откройте текущую историю."))
            if seen:
                c.execute("UPDATE import_comparison SET alert_id=NULL WHERE slug=? AND alert_id=?", (slug, seen))
            else:
                row = next((r for r in db.external_import_history(c, slug)
                            if r["id"] == baseline and r["series"] == g.series), None)
                if not row:
                    return PlainTextResponse("Импорт уже недоступен", 409)
                c.execute("INSERT INTO import_comparison(slug,baseline,baseline_count) VALUES (?,?,?) "
                          "ON CONFLICT(slug) DO UPDATE SET baseline=excluded.baseline,baseline_count=excluded.baseline_count",
                          (slug, baseline, row["unique_count"]))
        return back(f"groups/{slug}/imports")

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
            valid = current_share(c, g, version)
        if g is None:
            return PlainTextResponse("Группа не найдена", status_code=404)
        if not valid:
            return PlainTextResponse("Выдача изменилась. Обновите список подписок.", status_code=409)
        # в QR секретная ссылка подписки: не кешировать
        return Response(qr_png(f"{cfg.public_base}/{g.token}"), media_type="image/png",
                        headers={"Content-Disposition": f'{"inline" if inline else "attachment"}; filename="subs-{g.slug}.png"',
                                 "Cache-Control": "no-store"})

    async def has_labels(request: Request):
        return "labels" in await request.form()

    @app.post("/groups/{slug}")
    def save_group(request: Request, slug: str, title: str = Form(""), servers: list[str] = Form([]),
                   transports: list[str] = Form([]), announce: str = Form(""), source_url: str = Form(""),
                   labels: str | None = Form(None), version: str = Form(""),
                   individual: bool = Form(False), pairs: list[str] = Form([]),
                   replacing: bool = Form(False), keep_source: bool = Form(False),
                   exclude: list[str] = Form([]), labels_present: bool = Depends(has_labels)):
        draft_pairs = pairs
        if labels is None and labels_present:
            labels = ""
        with conn() as c:
            g = db.get_group(c, slug)
            if g is None:
                return back()
            # выключенные серверы приходят из формы как disabled-чекбоксы и не отправляются: не терять
            for n in g.servers:
                srv = db.get_server(c, n)
                if srv is not None and not srv.enabled and n in exclude:
                    servers = [s for s in servers if s != n]
                    pairs = [pair for pair in pairs if not pair.startswith(n + ":")]
                elif srv is not None and not srv.enabled and n not in servers:
                    servers = [*servers, n]
            if individual:
                transports = [pair.partition(":")[2] for pair in pairs]
            try:
                if replacing and not source_url.strip() and not keep_source:
                    raise ValueError("Повторите новый адрес или подтвердите сохранение прежнего источника.")
                with ExitStack() as files:
                    db.update_group(c, slug, title.strip(), servers, transports, announce.strip(),
                                    unpublish=lambda token: unpublish(c, token, files),
                                    upstream=source_url.strip() or None, labels=labels, version=version,
                                    selection=pairs if individual else None)
            except (OSError, sqlite3.Error, ExceptionGroup):
                return PlainTextResponse("Не удалось сохранить группу и снять публикацию. Повторите операцию.", 500)
            except ValueError as e:
                form = dict(slug=slug, title=title, servers=servers, transports=transports, announce=announce,
                            labels=g.labels if labels is None else labels, excluded=exclude,
                            selection=draft_pairs if individual else None)
                current = db.get_group(c, slug)
                form["replacing"] = bool(source_url.strip() or (replacing and not keep_source))
                return form_page(request, c, current, form, str(e), 409 if isinstance(e, db.EditConflict) else 400,
                                 external=g.source_url is not None)
        return sync_after_save(f"external/{slug}?saved=1" if g.source_url is not None else "?saved=" + slug)

    @app.post("/groups/{slug}/policy")
    def policy(slug: str, version: str = Form(...), paused: bool = Form(False),
               strict: bool = Form(False), isolated: bool = Form(False), userinfo: bool = Form(False)):
        try:
            with conn() as c, ExitStack() as files:
                db.set_policy(c, slug, version, paused=paused, strict=strict, isolated=isolated,
                              userinfo=userinfo, unpublish=lambda token: unpublish(c, token, files))
        except ValueError as error:
            return back("?error=" + quote(str(error)))
        return sync_after_save()

    @app.post("/groups/{slug}/toggle")
    def toggle_group(slug: str, version: str = Form(...), enabled: str = Form("")):
        if enabled not in {"0", "1"}:
            return PlainTextResponse("Укажите целевое состояние группы", status_code=400)
        with conn() as c:
            g = db.get_group(c, slug)
            if g is None:
                return back()
            if g is not None:
                try:
                    with ExitStack() as files:
                        db.set_group_enabled(c, slug, enabled == "1", version=version,
                                             unpublish=lambda token: unpublish(c, token, files))
                except ValueError as error:
                    return back("?error=" + quote(str(error)) + "#group-" + slug)
                except (OSError, sqlite3.Error, ExceptionGroup):
                    return PlainTextResponse("Не удалось снять файлы подписки", status_code=500)
        return sync_after_save()

    @app.post("/groups/{slug}/rotate")
    def rotate_group(slug: str, version: str = Form(...)):
        return revoke(slug, version, db.rotate_group)

    @app.post("/groups/{slug}/delete")
    def delete_group(slug: str, version: str = Form(...)):
        return revoke(slug, version, db.delete_group)

    def revoke(slug, version, operation):
        unlink_failed = False
        with conn() as c:
            def withdraw(token):
                nonlocal unlink_failed
                try:
                    unpublish(c, token)
                except (OSError, sqlite3.Error, ValueError, ExceptionGroup):
                    unlink_failed = True

            if db.get_group(c, slug) is None:
                return back()
            try:
                operation(c, slug, version=version, unpublish=withdraw, revoked_at=now())
            except db.EditConflict as error:
                return back("?error=" + quote(str(error)) + "#group-" + slug)
        return sync_after_save("revocations?unlink_failed=1" if unlink_failed else "revocations")

    def replacements(c):
        result = {}
        groups = {g.slug: g for g in db.list_groups(c)}
        for row in c.execute("SELECT id,slug,replacement_hash,delivered_at FROM replacements JOIN revocations USING(id)"):
            group = groups.get(row["slug"])
            if group and db.fingerprint(group.token) == row["replacement_hash"]:
                result[row["id"]] = dict(state=delivery_status(cfg, c, group)[0], version=share_version(c, group),
                                         delivered=row["delivered_at"])
        return result

    @app.post("/revocations/{operation}/delivered")
    def delivered(operation: RegistryId, version: str = Form(...)):
        with conn() as c, db.write_transaction(c):
            item = replacements(c).get(operation)
            if not item or item["state"] != "готово" or item["version"] != version:
                return back("revocations?error=" + quote("Проверьте актуальную выдачу."))
            c.execute("UPDATE replacements SET delivered_at=? WHERE id=? AND delivered_at IS NULL", (now(), operation))
        return back("revocations?status=delivery")

    @app.get("/revocations", response_class=HTMLResponse)
    def revocations_page(request: Request, unlink_failed: bool = False, retry: bool = False,
                         group: str = "", status: str = "pending"):
        with conn() as c:
            operations = db.list_revocations(c)
            restartable = {r[0] for r in c.execute(db.RESTARTABLE)}
            restarts = {(r["revocation_id"], r["server"]): r["restarted_at"] or "в очереди" for r in c.execute(
                "SELECT * FROM revocation_servers WHERE restarted_at IS NOT NULL OR restart_requested=1")}
            delivery = replacements(c)
        hashes = published_token_hashes(cfg.pub_dir) if operations else set()
        pending = [op for op in operations if op.action not in {"detach", "isolate"} and (hashes is None or op.token_hash in hashes)
                   or any(not at for at, _ in op.servers.values())]
        complete = [op for op in operations if op not in pending]
        def shown(items):
            return [op for op in items if not group or op.slug == group]
        selected = complete if status == "complete" else pending
        if status == "delivery":
            selected = [op for op in operations if op.id in delivery and not delivery[op.id]["delivered"]]
        return page(request, "revocations.html", restarts=restarts, restartable=restartable, operations=shown(selected), delivery=delivery,
                    archive=shown(complete) if status == "pending" else [],
                    group_names=sorted({op.slug for op in operations}), filter_group=group, filter_status=status,
                    pending_count=len(pending), published_hashes=hashes, unlink_failed=unlink_failed, retry=retry,
                    ages={op.id: age_text(op.created_at, now()) for op in pending})

    @app.post("/revocations/{operation}/restart")
    def restart(operation: RegistryId):
        with conn() as c:
            try:
                db.request_restart(c, operation)
            except ValueError as error:
                return back("revocations?error=" + quote(str(error)))
        return sync_after_save("revocations?status=complete", saved=False)

    @app.post("/revocations/retry")
    def retry_revocations():
        return sync_after_save("revocations?retry=1", saved=False)

    @app.get("/servers", response_class=HTMLResponse)
    def servers_page(request: Request, msg: str = ""):
        with conn() as c:
            return servers_form(request, c, msg=msg)

    def servers_form(request, c, status=200, *, msg="", error="", draft=None, editing=""):
        last_sync = db.get_setting(c, "last_sync_at", "")
        problems = _messages(db.get_setting(c, "last_sync_problems", "[]"))
        groups = db.list_groups(c)
        servers = db.list_servers(c)
        associated = {s.name: [g for g in groups if s.name in g.servers] for s in servers}
        protocols = {}
        for server in servers:
            snapshot = server_snapshot(server)
            protocols[server.name] = [
                (transport, [(g, link, db.fingerprint(link)) for g in associated[server.name]
                             if (link := protocol_link(server, snapshot, transport.key, g))])
                for transport in TRANSPORTS if transport.key in snapshot
            ]
        response = page(request, "servers.html", status, registry=c, servers=servers, msg=msg, error=error,
                        plans={name: db.detach_version(items) for name, items in associated.items()},
                        draft=draft, editing=editing, associated=associated, protocols=protocols,
                        reenter=bool(draft and any(s.name == editing and s.api_token != draft.api_token for s in servers)),
                        last_sync=last_sync, verify_tls=_verify_tls(), problems=problems)
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/servers/{name}/protocols/{transport}/{slug}/qr.png")
    @app.get("/servers/{name}/protocols/{transport}/{slug}/link")
    def protocol_qr_png(request: Request, name: str, transport: str, slug: str, version: str,
                        inline: bool = False, nb: bool = False):
        with conn() as c:
            server = db.get_server(c, name)
            group = db.get_group(c, slug)
        link = protocol_link(server, server_snapshot(server), transport, group) if server else None
        if not link or db.fingerprint(link) != version:
            return PlainTextResponse("Подключение изменилось. Обновите список серверов.", 409,
                                     headers={"Cache-Control": "no-store"})
        if nb:
            link = without_fp([link])[0]
        if request.url.path.endswith("/link"):
            return PlainTextResponse(link)
        disposition = "inline" if inline else "attachment"
        return Response(qr_png(link), media_type="image/png",
                        headers={"Content-Disposition": f'{disposition}; filename="subs-{name}-{transport}-{slug}.png"',
                                 "Cache-Control": "no-store"})

    @app.post("/servers/new")
    def add_server(request: Request, name: str = Form(""), panel_url: str = Form(""), api_token: str = Form(""),
                   domain: str = Form(""), country: str = Form(""), title: str = Form("")):
        candidate = db.Server(name.strip(), panel_url.strip(), api_token.strip(),
                              domain.strip(), country.strip().upper(), bool(api_token.strip()), title=title.strip())
        with conn() as c:
            try:
                db.validate_server_name(candidate.name)
                db.validate_panel_url(candidate.panel_url)
                if db.get_server(c, candidate.name) is not None:
                    raise ValueError("Сервер уже есть")
                candidate.position = len(db.list_servers(c))
                db.upsert_server(c, candidate, version="")
            except ValueError as e:
                return servers_form(request, c, 400, error=str(e), draft=candidate, editing="new")
        return back(f"servers?server_saved=1#server-{candidate.name}")

    @app.post("/servers/{name}")
    def save_server(request: Request, name: str, panel_url: str = Form(""), api_token: str = Form(""),
                    domain: str = Form(""), country: str = Form(""), enabled: str = Form(""),
                    reenter: str = Form(""), keep_token: bool = Form(False), version: str = Form(...), title: str = Form("")):
        with conn() as c:
            s = db.get_server(c, name)
            if s is None:
                return back("servers")
            if version != s.version:
                return servers_form(request, c, 409, error="Сервер изменился. Проверьте текущие настройки.", editing=name)
            if (panel_url.strip() or s.panel_url).rstrip("/") != s.panel_url.rstrip("/") and not api_token.strip():
                return servers_form(request, c, 400, error="При смене адреса введите API-токен заново", editing=name)
            if reenter and not keep_token and not api_token.strip():
                return PlainTextResponse("Введите проверенный токен повторно", 400)
            candidate = replace(s, panel_url=panel_url.strip() or s.panel_url, domain=domain.strip() or s.domain,
                                country=country.strip().upper(), enabled=enabled == "1",
                                api_token=api_token.strip() or s.api_token,
                                title=title.strip())
            try:
                if candidate.enabled and not candidate.api_token:
                    raise ValueError("Для включения укажите API-токен")
                db.validate_panel_url(candidate.panel_url)
                db.upsert_server(c, candidate, version=version)
            except db.EditConflict as e:
                return servers_form(request, c, 409, error=str(e), editing=name)
            except ValueError as e:
                return servers_form(request, c, 400, error=str(e), draft=candidate, editing=name)
        if replace(candidate, title=s.title) == s:
            return back(f"servers?msg={quote(name + ': Настройки сохранены.')}#server-{name}")
        return sync_after_save("servers")

    @app.post("/servers/{name}/detach")
    def detach_server(name: str, version: str = Form(...)):
        with conn() as c:
            try:
                with ExitStack() as files:
                    db.detach_server(c, name, version=version, unpublish=lambda tokens: unpublish(c, tokens, files))
            except ValueError as error:
                return back("servers?error=" + quote(str(error)))
            except (OSError, sqlite3.Error, ExceptionGroup):
                return PlainTextResponse("Не удалось исключить сервер и снять публикации", 500)
        return sync_after_save("servers")

    @app.post("/servers/{name}/check")
    def check_server(request: Request, name: str, panel_url: str = Form(""), api_token: str = Form(""),
                     domain: str = Form(""), country: str = Form(""), enabled: str = Form(""),
                     preview: str = Form(""), version: str = Form(""), title: str = Form("")):
        with conn() as c:
            s = db.get_server(c, name)
            if s is None:
                return back("servers")
            if not preview and (not s.enabled or not s.api_token):
                return servers_form(request, c, 400, error="Проверьте адрес и токен в форме изменения", editing=name)
            if preview and panel_url.strip().rstrip("/") != s.panel_url.rstrip("/") and not api_token.strip():
                return servers_form(request, c, 400, error="При смене адреса введите API-токен заново", editing=name)
            if preview and version != s.version:
                return servers_form(request, c, 409, error="Сервер изменился. Проверьте текущие настройки.", editing=name)
            candidate = (replace(s, panel_url=panel_url.strip(), api_token=api_token.strip() or s.api_token,
                                 domain=domain.strip(), country=country.strip(), enabled=enabled == "1",
                                 title=title.strip())
                         if preview else s)
            try:
                db.validate_panel_url(candidate.panel_url)
                db.check_domain(c, candidate.name, candidate.domain)
                if not candidate.api_token:
                    raise ValueError("Для проверки укажите API-токен")
                with closing(panel_for(candidate)) as p:
                    invalid = []
                    snap, _ = parse_panel_snapshot(p.list_inbounds(), invalid)
                if not preview and not db.save_snapshot(c, name, snapshot_to_json(snap), now(), revision=s.revision):
                    return servers_form(request, c, 400, error="Сервер выключен или настройки уже изменились.",
                                        editing=name)
                issues = [f"{k}: заполните {', '.join(missing_parameters(ep))}" for k, ep in snap.items()
                          if missing_parameters(ep)]
                usable_count = len(snap) - len(issues)
                issues.extend(f"{k}: проверьте типы параметров входа" for k in invalid)
                msg = f"{name}: отвечает, входов {len(snap)}, пригодны для выдачи {usable_count}"
                if issues:
                    msg += ". " + "; ".join(issues)
                if not usable_count:
                    return servers_form(request, c, 400, error=msg + ". Проверьте параметры входов.",
                                        editing=name, draft=candidate if preview else None)
            except Exception as e:
                error = redact(e, candidate.api_token)
                if not preview:
                    db.save_error(c, name, error[:500], now(), revision=s.revision)
                return servers_form(request, c, 400, error=f"{name}: {error}",
                                    editing=name, draft=candidate if preview else None)
            if preview:
                return servers_form(request, c, msg=msg, draft=candidate, editing=name)
        return back(f"servers?msg={quote(msg)}#server-{name}")

    @app.get("/settings", response_class=HTMLResponse)
    def settings_page(request: Request, preview_mail: bool = False):
        with conn() as c:
            values = {k: db.get_setting(c, k, d) for k, d in
                      (("support_url", ""), ("interval_hours", "1"), ("restart_after_add", "0"), ("restart_after_delete", "0"))}
            return settings_form(request, c, values, preview_mail=preview_mail)

    def settings_form(request, c, values, error="", *, preview_mail=False):
        digest, last_delivery, note_count = "", None, 0
        groups = [g for g in db.list_groups(c, enabled_only=True) if not g.source_url and jobs.enabled_servers(c, g)]
        mail_status = None
        try:
            running = json.loads((cfg.status_dir / "worker-cores.json").read_text(encoding="utf-8"))
            if not isinstance(running, dict):
                running = {}
        except (OSError, ValueError):
            running = {}
        installed = {core: sorted(p.name for p in cfg.cores_dir.glob(core + "-*") if not core_error(p))
                     for core in check_settings.core_versions(c)}
        channels, coverage, states = [], {}, {}
        unavailable = ""
        if cfg.checks_db.is_file():
            try:
                with closing(cdb.connect(cfg.checks_db)) as cc:
                    mail_status = cc.execute("SELECT * FROM mail_status").fetchone()
                    notes, _, content = check_alerts.pending_digest(cc, now(), jobs.versions(c))
                    last_delivery = cc.execute("SELECT MAX(sent_at) FROM notes").fetchone()[0]
                    note_count = len(notes)
                    if preview_mail:
                        digest = content or "Ожидающих событий нет."
                    channels = cdb.list_channels(cc, enabled_only=True)
                    states = cdb.states(cc)
            except (OSError, sqlite3.Error):
                unavailable = "Мониторинг недоступен. Не удалось прочитать базу проверок."
        previous = set(jobs.versions(c))
        try:
            probe = check_settings.probe(c)
        except ValueError:
            probe = None
        for group in groups:
            versions = jobs.versions(c, group)
            pairs = set(versions)
            mobile = sum(ch.klass == "mobile" for ch in channels)
            pending = [ch.title for ch in channels if any(
                (ch.name, client.key, *pair) not in states or
                states[ch.name, client.key, *pair]["version"] != versions[pair]
                for client in CLIENTS for pair in pairs)]
            coverage[group.slug] = dict(common=sorted(previous & pairs), added=sorted(pairs - previous),
                                        removed=sorted(previous - pairs), pending=pending,
                                        cells=len(pairs) * len(channels) * len(CLIENTS),
                                        mb=jobs.estimate_mb(len(pairs) * mobile * len(CLIENTS), probe) if probe else None)
        controls = {key: (check_settings.get(c, key), "реестр" if db.get_setting(c, key, None) is not None
                          else "по умолчанию") for key in
                    ("check_group", "check_core_xray", "check_core_sing-box", "check_volume_bytes",
                     "check_parallel_bytes", "check_parallel_n")}
        return page(request, "settings.html", 400 if error else 200, values=values, error=error,
                    monitoring=controls, groups=groups, coverage=coverage, unavailable=unavailable,
                    readiness=readiness(cfg, c, now()), mail=bool(notification_target(c)),
                    auto=automatic_channels(c, channels), channels=channels, installed=installed,
                    running=running, worker=worker_status(cfg, now()), mail_status=mail_status,
                    recoveries=check_settings.get(c, "check_recoveries") == "1",
                    digest=digest, last_delivery=last_delivery, note_count=note_count)

    @app.post("/settings/recoveries")
    def set_recoveries(enabled: bool = Form(False)):
        with conn() as c:
            check_settings.put(c, "check_recoveries", "1" if enabled else "0")
        return back("settings#mail")

    @app.post("/settings/automatic")
    def save_automatic(channel: list[str] = Form([])):
        with conn() as c, closing(cdb.connect(cfg.checks_db)) as cc:
            chosen = {ch.name: ch.generation for ch in cdb.list_channels(cc, True)
                      if f"{ch.name}:{ch.generation}" in channel}
            if len(chosen) != len(channel):
                return back("settings?error=" + quote("Маршрут изменился. Проверьте выбор каналов."))
            db.set_setting(c, "check_auto_channels", json.dumps(chosen))
        return back("settings#checks-settings")

    @app.post("/settings/checks")
    def change_check_group(group: str = Form(""), plan: bool = Form(False)):
        with conn() as c:
            try:
                check_settings.put(c, "check_group", group)
            except ValueError as error:
                return back("settings?error=" + quote(str(error)))
        return back("checks/plan" if plan else "settings#checks-settings")

    @app.post("/settings")
    def save_settings(request: Request, support_url: str = Form(""), interval_hours: str = Form(""),
                      restart_after_add: str = Form("0"), restart_after_delete: str = Form("0")):
        values = dict(support_url=support_url.strip(), interval_hours=interval_hours.strip(),
                      restart_after_add="1" if restart_after_add == "1" else "0",
                      restart_after_delete="1" if restart_after_delete == "1" else "0")
        error = ""
        try:
            target = urlsplit(ascii_header("support-url", values["support_url"]))
            destination = target.hostname and target.port != 0 and not re.search(r"\s", values["support_url"])
        except ValueError:
            destination = False
        if not SAFE_HEADER_RE.match(values["support_url"]):
            error = "Ссылка поддержки не должна содержать кавычки и переводы строк"
        elif values["support_url"] and not values["support_url"].startswith(SUPPORT_URL_SCHEMES):
            # иначе mod_headers разбирает значение сам (expr=…) и отдаёт 500 на каждую подписку
            error = "Ссылка поддержки должна начинаться с https://, http:// или tg://"
        elif values["support_url"] and not destination:
            error = "Укажите адрес назначения ссылки поддержки"
        elif not (re.fullmatch(r"[0-9]{1,2}", values["interval_hours"])
                  and 1 <= int(values["interval_hours"]) <= 24):
            error = "Интервал обновления: целое число часов от 1 до 24"
        if error:
            with conn() as c:
                return settings_form(request, c, values, error)
        values["interval_hours"] = str(int(values["interval_hours"]))
        with conn() as c, db.write_transaction(c):
            defaults = {"interval_hours": "1", "support_url": ""}
            if all(db.get_setting(c, k, defaults.get(k, "0")) == v for k, v in values.items()):
                return back("settings?saved=1")
            if (values["interval_hours"] != db.get_setting(c, "interval_hours", "1")
                    or values["support_url"] != db.get_setting(c, "support_url", "")):
                c.execute("UPDATE groups SET status='pending' WHERE enabled AND published_at IS NOT NULL")
            c.executemany("INSERT OR REPLACE INTO settings VALUES (?,?)", values.items())
        return sync_after_save("settings?saved=1")

    register_checks(app, cfg, page, back, now)
    register_names(app, cfg, page, back, now,
                   name_lookup or check_names.default_lookup(cfg.checks_db.parent / "whitelist.txt"))
    return app


_app = None


async def app(scope, receive, send):
    global _app
    if _app is None:
        _app = create_app(from_env())
    await _app(scope, receive, send)
