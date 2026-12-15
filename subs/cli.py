"""subs sync | import-servers | set-token | set-web-password | check …."""
from __future__ import annotations

import argparse
import getpass
import json
import os
import re
import sys
from datetime import datetime
from pathlib import Path

import httpx

from . import db, webauth
from .export import export_groups, export_path
from .checks import cli as checks_cli
from .checks import settings as check_settings
from .checks.changes import after_sync
from .config import Config, from_env, read_inventory
from .panel import PanelClient, PanelError, create_api_token
from .publish import NB_SUFFIX, served_problems
from .sync import run_sync

SERVER_LINE_RE = re.compile(r"^https?://[^:/]+:(\d+)/([^/\s]+)/?$")
WEB_USER_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}\Z")


def now_iso() -> str:
    return datetime.now().isoformat(timespec="seconds")


def parse_creds(text: str) -> tuple[int, str, str, str]:
    """_3x-ui.txt: server: https://127.0.0.1:PORT/PATH, user:, pass:."""
    fields = {}
    for line in text.splitlines():
        key, _, value = line.partition(":")
        fields[key.strip()] = value.strip()
    m = SERVER_LINE_RE.match(fields.get("server", ""))
    if not m or not fields.get("user") or not fields.get("pass"):
        raise ValueError("неполный _3x-ui.txt")
    return int(m.group(1)), m.group(2), fields["user"], fields["pass"]


def import_servers(conn, creds_dir: Path, inventory: list[dict], only=None, make_token=create_api_token,
                   now=now_iso) -> list[str]:
    entries = []
    names = set()
    for item in inventory:
        name, host, domain, country = (item.get(key) for key in ("name", "host", "domain", "country"))
        cred_name = item.get("credentials_dir", name)
        if any(not isinstance(v, str) or not v for v in (name, host, domain, country, cred_name)):
            raise ValueError("для каждого сервера нужны name, host, domain и country")
        if name in names or not re.fullmatch(r"[A-Za-z0-9_-]+", cred_name):
            raise ValueError(f"повтор имени сервера или недопустимый каталог учётных данных: {name}")
        names.add(name)
        entries.append((name, host, domain, country, cred_name))
    if only and (missing := set(only) - names):
        raise ValueError(f"нет серверов в инвентаре: {', '.join(sorted(missing))}")
    msgs = []
    for pos, (name, host, domain, country, cred_name) in enumerate(entries):
        if only and name not in only:
            continue
        try:
            port, path, user, password = parse_creds(
                (creds_dir / cred_name / "proxy" / "_3x-ui.txt").read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            msgs.append(f"{name}: пропущен — {e}")
            continue
        url = f"https://{host}:{port}/{path}"
        existing = db.get_server(conn, name)
        token = existing.api_token if existing else ""
        if not token:
            try:
                token = make_token(url, user, password, f"subshelf-{now().replace(':', '')}")
            except PanelError as e:
                msgs.append(f"{name}: токен не создан — {e}")
        db.upsert_server(conn, db.Server(
            name=name, panel_url=url, api_token=token,
            domain=existing.domain if existing else domain,
            country=existing.country if existing else country,
            enabled=bool(token) and (existing.enabled if existing else True), position=pos))
        msgs.append(f"{name}: https://{host}:{port}/… токен {'есть' if token else 'НЕТ'}")
    return msgs


def _lock(path: Path) -> int:
    import fcntl  # только Linux: тесты команду sync не вызывают
    fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)  # cron и запуск из дашборда ждут друг друга
    return fd


def _http_get(url: str, ua: str):
    r = httpx.get(url, headers={"User-Agent": ua}, timeout=15)
    return r.status_code, r.headers, r.text


def _sync(cfg: Config, conn) -> int:
    fd = _lock(cfg.lock)
    checks: list[str] = []
    export_failed = False
    try:
        # Раздачу проверяем с теми же User-Agent, с которыми подписку качают ячейки проверок.
        uas = {c: check_settings.get(conn, f"check_ua_{c}") for c in ("happ", "nekobox")}
        rep = run_sync(conn, lambda s: PanelClient(s.panel_url, s.api_token), cfg.pub_dir, now_iso,
                       on_published=lambda pub: checks.append(after_sync(cfg, conn, pub, now_iso()) or ""),
                       check_served=lambda token: served_problems(cfg.pub_dir, cfg.public_base, token, uas,
                                                                  _http_get))
        try:
            with db.write_transaction(conn):
                live = [(g.slug, g.title, g.token) for g in db.list_groups(conn, enabled_only=True)
                        if all((cfg.pub_dir / name).is_file() for name in (g.token, g.token + NB_SUFFIX))]
                export_groups(export_path(cfg), live, cfg.public_base)
        except Exception as e:
            export_failed = True
            rep.problems.append(f"папка подписок: {e}")
        db.set_setting(conn, "last_sync_problems", json.dumps(rep.problems, ensure_ascii=False))
    finally:
        os.close(fd)
    print(f"{now_iso()} sync: " + ", ".join(f"{k}={v}" for k, v in sorted(rep.servers.items())))
    for slug, line in sorted(rep.groups.items()):
        print(f"  группа {slug}: {line}")
    for p in rep.problems:
        print(f"  ! {p}")
    for line in filter(None, checks):
        print(f"  проверки: {line}")
    return int(export_failed)


def _set_web_password(cfg: Config, user: str) -> int:
    # пароль только со stdin: в argv его видно всем через /proc/*/cmdline и в истории shell
    if not WEB_USER_RE.match(user):
        print(f"недопустимый логин {user!r}", file=sys.stderr)
        return 1
    if sys.stdin.isatty():
        password = getpass.getpass("Пароль дашборда: ")
    else:
        password = sys.stdin.readline().rstrip("\r\n")
    if not password:
        print("пустой пароль", file=sys.stderr)
        return 1
    webauth.set_password(cfg.web_auth, user, password)
    print(f"{cfg.web_auth}: пароль {user} записан")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Subshelf — подписки VPN по группам")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("sync", help="опросить панели, досоздать клиентов, опубликовать подписки")
    p = sub.add_parser("import-servers", help="заполнить реестр и выпустить API-токены панелей")
    p.add_argument("--inventory", required=True, type=Path)
    p.add_argument("--creds-dir", required=True, type=Path)
    p.add_argument("--only", nargs="*", default=None)
    p = sub.add_parser("set-token", help="задать API-токен панели (читается со stdin)")
    p.add_argument("name")
    p = sub.add_parser("set-web-password", help="задать пароль дашборда (читается со stdin)")
    p.add_argument("--user", default="admin")
    checks_cli.add_parser(sub)
    args = ap.parse_args(argv)
    cfg = from_env()
    cfg.db.parent.mkdir(mode=0o700, parents=True, exist_ok=True)  # база хранит токены панелей
    if args.cmd == "set-web-password":
        return _set_web_password(cfg, args.user)
    conn = db.connect(cfg.db)
    try:
        if args.cmd == "sync":
            return _sync(cfg, conn)
        if args.cmd == "import-servers":
            try:
                messages = import_servers(conn, args.creds_dir, read_inventory(args.inventory), args.only)
            except (OSError, ValueError) as e:
                print(e, file=sys.stderr)
                return 2
            for m in messages:
                print(m)
            return 0
        if args.cmd == "check":
            return checks_cli.run(args, cfg, conn, now_iso)
        s = db.get_server(conn, args.name)
        if s is None:
            print(f"нет сервера {args.name}", file=sys.stderr)
            return 1
        token = (getpass.getpass("API-токен панели: ") if sys.stdin.isatty() else sys.stdin.readline()).strip()
        if not token:
            print("Пустой API-токен", file=sys.stderr)
            return 1
        s.api_token, s.enabled = token, True
        db.upsert_server(conn, s)
        print(f"{args.name}: токен записан, сервер включён")
        return 0
    finally:
        conn.close()


if __name__ == "__main__":
    sys.exit(main())
