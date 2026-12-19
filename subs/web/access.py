"""Private dashboard authentication, CSRF, audit trail and transient messages."""
import asyncio
import base64
import secrets
import sqlite3
import time
from collections import deque
from contextlib import closing
from urllib.parse import parse_qs, parse_qsl, urlencode, urlsplit

from fastapi import Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse
from starlette.concurrency import run_in_threadpool

from .. import db, webauth

COOKIE = "subshelf_session"
MESSAGES = {"error", "msg", "sync_error"}


def same_origin(request):
    headers = request.headers
    site = headers.get("sec-fetch-site")
    if site and site != "same-origin":
        return False
    origin = headers.get("origin")
    if origin == "null":
        return site == "same-origin"
    host = headers.get("x-forwarded-host", headers.get("host", "")).split(",")[-1].strip()
    scheme = headers.get("x-forwarded-proto", request.url.scheme).split(",")[-1].strip()
    try:
        source = urlsplit(origin or headers.get("referer", ""))
        return (bool(host) and scheme in {"http", "https"} and source.scheme == scheme
                and source.netloc.lower() == host.lower() and source.username is None)
    except ValueError:
        return False


def register(app, cfg, now, icons):
    attempts, sessions, seen, flashes = deque(), {}, set(), {}
    capacity = asyncio.Semaphore(3)
    prefix = cfg.root_path or "/"

    def back(path=""):
        route, sep, fragment = path.partition("#")
        url, _, query = route.partition("?")
        if query and any(k in MESSAGES for k, _ in parse_qsl(query)):
            args = []
            for key, value in parse_qsl(query, keep_blank_values=True):
                if key in MESSAGES:
                    token = secrets.token_urlsafe(18)
                    if len(flashes) >= 512:
                        flashes.pop(next(iter(flashes)), None)
                    flashes[token] = (key, value)
                    value = token
                args.append((key, value))
            path = url + "?" + urlencode(args) + sep + fragment
        return RedirectResponse(f"{cfg.root_path}/{path}", 303)

    def audit(request, result):
        route = request.scope.get("route")
        if not route or not cfg.db.is_file():
            return
        obj = "/".join(str(v)[:80] for k, v in request.path_params.items()
                       if k in {"slug", "name", "job_id", "test_id", "operation"})
        with closing(db.connect(cfg.db)) as conn, conn:
            conn.execute("INSERT INTO audit_log(at,actor,action,object,result) VALUES (?,?,?,?,?)",
                         (now(), request.state.actor, route.name, obj, result))

    @app.exception_handler(RequestValidationError)
    async def invalid(request, exc):
        return HTMLResponse("<h1>Проверьте значения полей и адрес страницы</h1>", 422)

    async def authenticate(users, header):
        if not webauth.parse_basic(header):
            return False
        stamp = time.monotonic()
        while attempts and attempts[0][0] <= stamp - 30:
            attempts.popleft()
        if len(attempts) >= 12:
            return None
        ticket = (stamp, secrets.token_bytes(8))
        attempts.append(ticket)
        async with capacity:
            ok = await run_in_threadpool(webauth.check, users, header, seen)
        if ok and ticket in attempts:
            attempts.remove(ticket)
        return ok

    def rate_limited():
        return PlainTextResponse("Повторите через 30 секунд", 429, headers={"Retry-After": "30"})

    async def dispatch(request, call_next):
        path = request.url.path
        safe = request.method in {"GET", "HEAD", "OPTIONS"}
        if safe and path.startswith("/static/") and path[8:] in icons:
            return await call_next(request)
        try:
            users = await run_in_threadpool(webauth.read_users, cfg.web_auth)
        except (OSError, UnicodeError):
            users = {}
        if not users:
            return PlainTextResponse("503: пароль дашборда не задан (subshelf set-web-password)", 503)
        if cfg.web_sessions:
            if not safe and not same_origin(request):
                return PlainTextResponse("Forbidden", 403)
            stamp = time.monotonic()
            for key, session in list(sessions.items()):
                if stamp - session["seen"] >= 1800 or users.get(session["user"]) != session["stored"]:
                    sessions.pop(key)
            sid = request.cookies.get(COOKIE, "")
            session = sessions.get(sid)
            if path == "/login" and request.method == "POST":
                form = await request.form()
                user, password = str(form.get("user", "")), str(form.get("password", ""))
                if not webauth.WEB_USER_RE.fullmatch(user):
                    return PlainTextResponse("Вход не выполнен", 401)
                header = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
                good = await authenticate(users, header)
                if good is None:
                    return rate_limited()
                if not good:
                    return PlainTextResponse("Вход не выполнен", 401)
                if len(sessions) >= 128:
                    sessions.pop(next(iter(sessions)))
                sessions.pop(sid, None)
                sid = secrets.token_urlsafe(32)
                sessions[sid] = dict(user=user, stored=users[user], seen=stamp, csrf=secrets.token_urlsafe())
                response = back()
                response.set_cookie(COOKIE, sid, path=prefix, secure=True, httponly=True, samesite="strict")
                return response
            if not session:
                if not safe:
                    return PlainTextResponse("Войдите снова", 401)
                return HTMLResponse(f"""<!doctype html><html lang="ru"><meta charset="utf-8">
                    <title>Вход в Subshelf</title><h1>Subshelf</h1><form action="{cfg.root_path}/login" method="post">
                    <label>Логин <input name="user" autocomplete="username" required></label>
                    <label>Пароль <input type="password" name="password" autocomplete="current-password" required></label>
                    <button>Войти</button></form></html>""", 401)
            if not safe:
                token = request.headers.get("x-csrf-token")
                if not token:
                    token = parse_qs((await request.body()).decode(errors="replace")).get("_csrf", [""])[0]
                if not secrets.compare_digest(token.encode(), session["csrf"].encode()):
                    return PlainTextResponse("Обновите страницу", 403)
                if path == "/logout":
                    sessions.pop(sid, None)
                    response = back()
                    response.delete_cookie(COOKIE, path=prefix)
                    return response
            session["seen"] = stamp
            request.state.actor, request.state.csrf = session["user"], session["csrf"]
        else:
            header = request.headers.get("authorization", "")
            good = await authenticate(users, header)
            if good is None:
                return rate_limited()
            if not good:
                return PlainTextResponse("401: нужен пароль", 401, headers={"WWW-Authenticate": 'Basic realm="subs"'})
            request.state.actor = webauth.parse_basic(header)[0]
            if not safe and not same_origin(request):
                return PlainTextResponse("Forbidden: cross-origin POST", 403)
        if any(key in request.query_params for key in MESSAGES):
            args = []
            for key, val in request.query_params.multi_items():
                if key in MESSAGES:
                    kind, val = flashes.pop(val, (None, None))
                    if key != kind:
                        continue
                args.append((key, val))
            request.scope["query_string"] = urlencode(args).encode()
        response = await call_next(request)
        if not safe or path.endswith("/source"):
            await run_in_threadpool(audit, request, response.status_code)
        return response

    @app.middleware("http")
    async def protect(request: Request, call_next):
        try:
            result = await dispatch(request, call_next)
        except OverflowError:
            result = HTMLResponse("<h1>Значение вне допустимого диапазона</h1>", 422)
        except (OSError, sqlite3.Error):
            result = HTMLResponse("<h1>Не удалось прочитать или сохранить данные</h1><p>Проверьте хранилище.</p>", 500)
        if not request.url.path.startswith("/static/"):
            result.headers["Cache-Control"] = "no-store"
        result.headers.update({"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
                               "Referrer-Policy": "same-origin"})
        return result

    return back
