"""subs sync | import-servers | set-token | set-web-password | check …."""
from __future__ import annotations

import argparse
import codecs
import getpass
import io
import json
import os
import re
import sys
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import httpx

from . import db, traffic, webauth
from .export import delivery_batch, export_groups, export_path, qr_png
from .checks import cli as checks_cli
from .checks import settings as check_settings
from .checks.changes import after_sync
from .config import public_base_error, Config, from_env, read_inventory
from .doctor import publication_issues, readiness, restore_checks
from .ownership import RegistryMismatch, check_directories, ensure_owner
from .panel import PanelClient, PanelError, create_api_token
from .publish import NB_SUFFIX, served_problems
from .sync import preview_sync, run_sync
from .http import request
from .storage import private_parent

SERVER_LINE_RE = re.compile(r"^https?://[^:/]+:(\d+)/([^/\s]+)/?$")


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def parse_creds(text: str) -> tuple[int, str, str, str]:
    """_3x-ui.txt: server: https://127.0.0.1:PORT/PATH, user:, pass:."""
    fields = {}
    for line in text.splitlines():
        key, _, value = line.partition(":")
        fields[key.strip()] = value.strip()
    m = SERVER_LINE_RE.match(fields.get("server", ""))
    if not m or not fields.get("user") or not fields.get("pass"):
        raise ValueError("неполный _3x-ui.txt")
    if not 1 <= int(m.group(1)) <= 65535:
        raise ValueError("порт панели должен быть от 1 до 65535")
    return int(m.group(1)), m.group(2), fields["user"], fields["pass"]


@dataclass
class ImportReport:
    messages: list[str]
    ready: int
    requested: int


def _import_servers(conn, creds_dir: Path, inventory: list[dict], only=None, make_token=create_api_token,
                    now=now_iso, *, dry_run=False, refresh_tokens=False) -> ImportReport:
    entries = []
    names = set()
    for number, item in enumerate(inventory, 1):
        name, host, domain, country = (item.get(key) for key in ("name", "host", "domain", "country"))
        cred_name = item.get("credentials_dir", name)
        if any(not isinstance(v, str) or not v for v in (name, host, domain, country, cred_name)):
            raise ValueError("для каждого сервера нужны name, host, domain и country")
        try:
            db.validate_server_name(name)
            domain = db.validate_domain(domain)
            if not re.fullmatch(r"[a-zA-Z0-9.-]+|\[[0-9A-Fa-f:]+\]", host):
                raise ValueError("недопустимый host")
            if not host.startswith("["):
                db.validate_domain(host)
        except ValueError as error:
            raise ValueError(f"Сервер №{number}: {error}") from error
        if name in names or not re.fullmatch(r"[A-Za-z0-9_-]+", cred_name):
            raise ValueError(f"повтор имени сервера или недопустимый каталог учётных данных: {name}")
        names.add(name)
        entries.append((name, host, domain, country, cred_name))
    if only and (missing := set(only) - names):
        raise ValueError(f"нет серверов в инвентаре: {', '.join(sorted(missing))}")
    registered = {server.name: server for server in db.list_servers(conn)}
    domains = {server.domain: server.name for server in registered.values()}
    for name, _, domain, _, _ in entries:
        if (only is not None and name not in only) or name in registered:
            continue
        key = db.normalize_domain(domain)
        if key in domains:
            raise ValueError(f"{name}: домен уже используется сервером {domains[key]}")
        domains[key] = name
    msgs = []
    ready = requested = 0
    groups = db.list_groups(conn)
    for pos, (name, host, domain, country, cred_name) in enumerate(entries):
        if only is not None and name not in only:
            continue
        requested += 1
        try:
            port, path, user, password = parse_creds(
                (creds_dir / cred_name / "proxy" / "_3x-ui.txt").read_text(encoding="utf-8"))
            url = f"https://{host}:{port}/{path}"
            db.validate_panel_url(url)
        except (OSError, ValueError) as e:
            msgs.append(f"{name}: позиция {pos + 1}, пропущен — {e}")
            continue
        existing = registered.get(name)
        token = (existing.api_token if existing and existing.panel_url.rstrip("/") == url.rstrip("/")
                 and not refresh_tokens else "")
        affected = ", ".join(g.slug for g in groups if name in g.servers) or "нет"
        detail = (f"добавление, позиция {pos + 1}, домен {domain}, страна {country}" if not existing else
                  f"адрес {'изменится' if existing.panel_url != url else 'прежний'}, "
                  f"позиция {existing.position + 1} → {pos + 1}, сохранены домен {existing.domain} и страна {existing.country}")
        msgs.append(f"{name}: {detail}, группы: {affected}, "
                    + ("токен есть" if token else "нужен запрос токена"))
        if dry_run:
            msgs.append(f"{name}: https://{host}:{port}/… " +
                        ("останется выключен" if existing and not existing.enabled else "включение при наличии токена"))
            ready += int(not existing or existing.enabled)
            continue
        version = existing.version if existing else ""
        if not token:
            current = db.get_server(conn, name)
            db.require_version(version, current.version if current else "")
            try:
                token = make_token(url, user, password, f"subshelf-{now().replace(':', '')}")
            except PanelError as e:
                msgs.append(f"{name}: токен не создан — {e}")
        db.upsert_server(conn, db.Server(
            name=name, panel_url=url, api_token=token,
            domain=existing.domain if existing else domain,
            country=existing.country if existing else country,
            enabled=bool(token) and (existing.enabled if existing else True), position=pos), version=version)
        msgs.append(f"{name}: https://{host}:{port}/… токен {'есть' if token else 'НЕТ'}")
        if token and (not existing or existing.enabled):
            ready += 1
            msgs.append(f"{name}: включён")
        else:
            msgs.append(f"{name}: выключен, проверьте настройки и включите в разделе «Серверы»")
    return ImportReport(msgs, ready, requested)


def import_servers(conn, creds_dir: Path, inventory: list[dict], only=None, make_token=create_api_token,
                   now=now_iso) -> list[str]:
    return _import_servers(conn, creds_dir, inventory, only, make_token, now).messages


def _lock(path: Path) -> int:
    import fcntl  # только Linux: тесты команду sync не вызывают
    private_parent(path)
    fd = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)  # cron и запуск из дашборда ждут друг друга
    return fd


def _http_get(url: str, ua: str):
    with httpx.Client(timeout=15, trust_env=False) as client:
        r = request(client, "GET", url, headers={"User-Agent": ua})
    return r.status_code, r.headers, r.text


def _sync(cfg: Config, conn, run_id: int | None = None) -> int:
    if run_id is not None:
        db.wait_for_sync_lock(conn, run_id, os.getpid())
    fd = _lock(cfg.lock)
    checks: list[str] = []
    export_failed = False
    try:
        # Раздачу проверяем с теми же User-Agent, с которыми подписку качают ячейки проверок.
        db.claim_sync_run(conn, run_id, now_iso())
        owner = ensure_owner(conn, cfg.pub_dir, export_path(cfg))
        uas = {c: check_settings.get(conn, f"check_ua_{c}") for c in ("happ", "nekobox")}
        base_error = public_base_error(cfg.public_base)
        rep = run_sync(conn, lambda s: PanelClient(s.panel_url, s.api_token), cfg.pub_dir, now_iso,
                       on_published=None if base_error else lambda pub: checks.append(after_sync(cfg, conn, pub, now_iso()) or ""),
                       public_base=cfg.public_base,
                       check_served=None if base_error else lambda token: served_problems(
                           cfg.pub_dir, cfg.public_base, token, uas, _http_get, strict=True))
        if base_error:
            rep.problems.append(base_error)
            export_failed = True
        try:
            if not base_error:
                def published():
                    return [(r["slug"], r["title"], r["token"]) for r in conn.execute(
                        "SELECT g.slug,p.title,g.token FROM groups g JOIN release_profiles p USING(slug) "
                        "WHERE g.enabled AND g.published_at IS NOT NULL ORDER BY g.slug")
                        if all((cfg.pub_dir / (r["token"] + suffix)).is_file() for suffix in ("", NB_SUFFIX))]

                live = published()
                images = {slug: qr_png(f"{cfg.public_base}/{token}") for slug, _, token in live}
                with db.write_transaction(conn):
                    check_directories(conn, cfg.pub_dir, export_path(cfg))
                    if live != published():
                        raise ValueError("Публикация изменилась во время сборки экспорта")
                    export_groups(export_path(cfg), live, cfg.public_base, owner=owner, images=images)
        except Exception as e:
            export_failed = True
            rep.problems.append(f"папка подписок: {e}")
        _notify_sync(cfg, conn, rep.problems, rep.groups)
        db.set_setting(conn, "last_sync_problems", json.dumps(rep.problems, ensure_ascii=False))
        print(f"{now_iso()} sync: " + ", ".join(f"{k}={v}" for k, v in sorted(rep.servers.items())))
        for slug, line in sorted(rep.groups.items()):
            print(f"  группа {slug}: {line}")
        for p in rep.problems:
            print(f"  ! {p}")
        for line in filter(None, checks):
            print(f"  проверки: {line}")
        available = any(line.startswith(("published ", "kept-previous ")) for line in rep.groups.values())
        complete = all(line.split()[:1] == ["published"] and
                       len(set(line.split()[1].split("/"))) == 1 for line in rep.groups.values())
        result = int(export_failed or bool(rep.problems) or not complete) if available else 2
        if run_id is not None:
            db.finish_sync_run(conn, run_id, now_iso(), ("готово", "частично", "нет публикаций")[result],
                               dict(servers=rep.servers, groups=rep.groups, problems=rep.problems, changes=rep.changes,
                                    serving=rep.serving, delivery=rep.delivery, export="ошибка" if export_failed else "готово"))
        return result
    finally:
        os.close(fd)


def _notify_sync(cfg, conn, problems, groups):
    from .checks.notify import sync_events
    try:
        sync_events(cfg, conn, problems, groups, now_iso())
    except (OSError, sqlite3.Error, ValueError) as error:
        print(f"Не удалось поставить уведомление в очередь ({type(error).__name__})", file=sys.stderr)


def _set_web_password(cfg: Config, user: str) -> int:
    # пароль только со stdin: в argv его видно всем через /proc/*/cmdline и в истории shell
    if not webauth.WEB_USER_RE.match(user):
        print(f"недопустимый логин {user!r}", file=sys.stderr)
        return 1
    if sys.stdin.isatty():
        password = getpass.getpass("Пароль дашборда: ")
        if password != getpass.getpass("Повторите пароль: "):
            print("Пароли не совпадают", file=sys.stderr)
            return 1
    else:
        password = sys.stdin.readline().rstrip("\r\n")
    if len(password) < 12:
        print("Пароль должен содержать не менее 12 символов", file=sys.stderr)
        return 1
    webauth.set_password(cfg.web_auth, user, password)
    print(f"{cfg.web_auth}: пароль {user} записан")
    return 0


def _open_registry(cfg):
    cfg.db.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    return db.connect(cfg.db)


def main(argv=None) -> int:
    if isinstance(sys.stdout, io.TextIOWrapper) and sys.stdout.errors in {"strict", "surrogateescape"}:
        try:
            encoding = codecs.lookup(sys.stdout.encoding).name if sys.stdout.encoding else None
        except LookupError:
            encoding = None
        if encoding and encoding not in {"utf-8", "utf-8-sig"}:
            sys.stdout.reconfigure(errors="backslashreplace")
    ap = argparse.ArgumentParser(description="Subshelf — подписки VPN по группам")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("serve-pub", help="раздавать только опубликованные подписки через Unix-сокет")
    p.add_argument("--uds", type=Path, required=True)
    p = sub.add_parser("backup", help="согласованная копия в новый закрытый ZIP")
    p.add_argument("--out", type=Path, required=True)
    p = sub.add_parser("restore", help="проверить ZIP и восстановить в новый каталог")
    p.add_argument("archive", type=Path)
    p.add_argument("--to", type=Path, required=True)
    p = sub.add_parser("recover-from-panels", help="восстановить группы по экспорту и данным панелей")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--index", type=Path)
    p = sub.add_parser("create-group", help="создать группу, при необходимости с ключами из файлов")
    p.add_argument("slug")
    p.add_argument("--title", required=True)
    p.add_argument("--server", action="append", required=True)
    p.add_argument("--transport", action="append", required=True)
    for name in ("--uuid", "--token"):
        p.add_argument(name, type=Path, metavar="FILE", help="закрытый файл с одним значением")
    p = sub.add_parser("export", help="ведомость проверки выдачи без адресов")
    p.add_argument("--verified-only", metavar="NAME", help="новый пакет проверенных TXT и PNG внутри каталога экспорта")
    p = sub.add_parser("doctor", help="проверить локальную готовность мониторинга")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--live", action="store_true", help="проверить закрытие служебных файлов по HTTPS")
    mode.add_argument("--restore", type=Path, metavar="HOME", help="проверить остановленную копию установки")
    mode.add_argument("--publication", action="store_true", help="сверить публикацию и экспорт без сети и записи")
    p = sub.add_parser("sync", help="опросить панели, досоздать клиентов, опубликовать подписки")
    p.add_argument("--dry-run", action="store_true", help="прогноз по сохранённым снимкам без запросов к панелям")
    p.add_argument("--run-id", type=int, help=argparse.SUPPRESS)
    sub.add_parser("traffic", help="обновить трафик и список клиентов онлайн без публикации")
    p = sub.add_parser("import-servers", help="заполнить реестр и выпустить API-токены панелей")
    p.add_argument("--inventory", required=True, type=Path)
    p.add_argument("--creds-dir", required=True, type=Path)
    p.add_argument("--only", nargs="+")
    p.add_argument("--refresh-tokens", action="store_true")
    p.add_argument("--dry-run", action="store_true", help="показать изменения без запросов и записи")
    for action in ("delete-server", "decommission-server"):
        p = sub.add_parser(action, help="удалить отсоединённый сервер из реестра")
        p.add_argument("name")
        if action == "decommission-server":
            p.add_argument("--reason", required=True)
    p = sub.add_parser("confirm-panel-move", help="подтвердить перенос той же панели для ожидающих действий")
    p.add_argument("name")
    p = sub.add_parser("set-token", help="записать токен со stdin без изменения состояния сервера, в том числе первый")
    p.add_argument("--enable", action="store_true", help="включить сервер после записи")
    p.add_argument("name")
    p = sub.add_parser("set-web-password", help="задать пароль дашборда (читается со stdin)")
    p.add_argument("--user", default="admin")
    checks_cli.add_parser(sub)
    args = ap.parse_args(argv)
    cfg = from_env()
    try:
        return _dispatch(args, cfg)
    except (ValueError, EOFError, KeyboardInterrupt, OSError, OverflowError) as exc:
        print(f"Не удалось выполнить {args.cmd}: {exc if isinstance(exc, db.EditConflict) else type(exc).__name__}", file=sys.stderr)
        return 2
    except sqlite3.DatabaseError:
        if args.cmd == "check":
            print("Проверьте SUBS_DB и SUBS_CHECKS_DB, блокировки и свободное место.", file=sys.stderr)
            return 2
        print(f"Не удалось прочитать реестр {cfg.db}. Проверьте путь SUBS_DB и резервную копию.", file=sys.stderr)
        return 2


def _dispatch(args, cfg):
    if args.cmd == "serve-pub":
        import uvicorn
        from .public import create_publisher
        if sys.platform != "linux" or not args.uds.is_absolute() or args.uds.exists():
            raise ValueError("Укажите свободный абсолютный путь к сокету на Linux")
        uvicorn.run(create_publisher(cfg.pub_dir), uds=str(args.uds), access_log=False, log_level="warning")
        return 0
    if args.cmd in {"backup", "restore", "recover-from-panels", "create-group"}:
        from . import backup
        if args.cmd == "backup":
            backup.backup(cfg, args.out)
            print("Копия сохранена. Храните её в закрытом каталоге.")
            return 0
        if args.cmd == "restore":
            checks = backup.restore(args.archive, args.to, cfg)
            for label, good, detail in checks:
                print(f"{'OK' if good else '—'} {label}: {detail}")
            print("Копия извлечена отдельно. Перед переключением проверьте пути и sync --dry-run.")
            return int(not all(good for _, good, _ in checks))
        if args.cmd == "recover-from-panels":
            with closing(db.read_copy(cfg.db) if args.dry_run else db.connect(cfg.db)) as conn:
                return backup.recover(conn, args.index or cfg.export_dir / "groups-index.tsv", now_iso(),
                                      lambda s: PanelClient(s.panel_url, s.api_token), cfg.pub_dir)
        with closing(db.connect(cfg.db)) as conn:
            db.create_group(conn, args.slug, args.title, args.server, args.transport, "", now_iso(),
                            token=args.token.read_text(encoding="utf-8").strip() if args.token else None,
                            uuid=args.uuid.read_text(encoding="utf-8").strip() if args.uuid else None)
        return 0
    if args.cmd == "check" and args.check_cmd == "worker":
        return checks_cli.run(args, cfg, None, now_iso)
    if args.cmd == "export":
        try:
            if not cfg.db.is_file():
                raise ValueError("Реестр SUBS_DB не найден")
            with closing(db.read_copy(cfg.db) if args.verified_only is None else db.connect(cfg.db)) as conn, db.write_transaction(conn):
                print(delivery_batch(cfg, conn, args.verified_only))
        except (OSError, ValueError) as error:
            print(f"Не удалось собрать ведомость: {error}", file=sys.stderr)
            return 2
        return 0
    if args.cmd == "doctor" and args.restore is not None:
        checks = restore_checks(args.restore, cfg)
        for label, good, detail in checks:
            print(f"{'OK' if good else '—'} {label}: {detail}")
        return int(not all(good for _, good, _ in checks))
    if args.cmd == "doctor":
        with closing(db.read_copy(cfg.db)) as conn:
            if args.publication:
                try:
                    issues = publication_issues(cfg, conn)
                except (OSError, ValueError) as error:
                    issues = [f"Ошибка чтения файлов: {type(error).__name__}"]
                print("\n".join(issues) if issues else "OK Публикация и экспорт согласованы")
                return int(bool(issues))
            checks = readiness(cfg, conn, now_iso(), probe_system=True)
            if args.live:
                from .doctor import live_checks
                checks.extend(live_checks(cfg))
        for label, good, detail in checks:
            print(f"{'OK' if good else '—'} {label}: {detail}")
        return int(not all(good for _, good, _ in checks))
    if args.cmd == "check" and (getattr(args, "dry_run", False) or args.check_cmd == "install-core"
                                or getattr(args, "channels_cmd", "") == "list"):
        with closing(db.read_copy(cfg.db)) as conn:
            return checks_cli.run(args, cfg, conn, now_iso)
    if args.cmd == "sync" and args.dry_run:
        with closing(db.read_copy(cfg.db)) as conn:
            print(json.dumps(preview_sync(conn, cfg.pub_dir), ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "sync" and sys.platform != "linux":
        print("Синхронизация доступна на Linux. Используйте sync --dry-run для предпросмотра.", file=sys.stderr)
        return 2
    if args.cmd == "sync" and not cfg.db.is_file():
        try:
            with closing(db.read_copy(cfg.db)) as copy:
                check_directories(copy, cfg.pub_dir, export_path(cfg))
        except ValueError as error:
            print(error, file=sys.stderr)
            return 2
    if args.cmd == "import-servers":
        try:
            with closing(db.read_copy(cfg.db) if args.dry_run else _open_registry(cfg)) as conn:
                report = _import_servers(conn, args.creds_dir, read_inventory(args.inventory), args.only,
                                         dry_run=args.dry_run, refresh_tokens=args.refresh_tokens)
        except (OSError, ValueError) as e:
            print(e, file=sys.stderr)
            return 2
        for message in report.messages:
            print(message)
        return 2 if not report.ready else int(report.ready != report.requested)
    if args.cmd == "set-web-password":
        return _set_web_password(cfg, args.user)
    conn = db.connect(cfg.db)
    try:
        if args.cmd == "traffic":
            issues = traffic.refresh(conn, lambda s: PanelClient(s.panel_url, s.api_token), now_iso)
            if issues is None:
                print("Уже идёт опрос трафика")
                return 0
            print(f"Опрос завершён. Клиентов с неполными данными: {issues}")
            return int(bool(issues))
        if args.cmd == "sync":
            run_id = args.run_id or db.begin_sync_run(conn, "CLI", now_iso())
            try:
                return _sync(cfg, conn, run_id)
            except RegistryMismatch as error:
                db.finish_sync_run(conn, run_id, now_iso(), "сбой", {"problems": [str(error)]})
                print(error, file=sys.stderr)
                return 2
            except Exception as error:
                _notify_sync(cfg, conn, [type(error).__name__], {})
                db.finish_sync_run(conn, run_id, now_iso(), "сбой", {"problems": [type(error).__name__]})
                print(f"Синхронизация завершилась ошибкой: {type(error).__name__}", file=sys.stderr)
                return 2
        if args.cmd in {"decommission-server", "delete-server"}:
            try:
                db.remove_server(conn, args.name, getattr(args, "reason", None), now_iso())
                return 0
            except ValueError as error:
                print(error, file=sys.stderr)
                return 2
        if args.cmd == "confirm-panel-move":
            try:
                db.confirm_panel_move(conn, args.name)
            except ValueError as e:
                print(e, file=sys.stderr)
                return 2
            return 0
        if args.cmd == "check":
            try:
                return checks_cli.run(args, cfg, conn, now_iso)
            except sqlite3.Error:
                print("Ошибка реестра проверок SUBS_CHECKS_DB", file=sys.stderr)
                return 2
        s = db.get_server(conn, args.name)
        if s is None:
            print(f"нет сервера {args.name}", file=sys.stderr)
            return 1
        token = (getpass.getpass("API-токен панели: ") if sys.stdin.isatty() else sys.stdin.readline()).strip()
        if not token:
            print("Пустой API-токен", file=sys.stderr)
            return 1
        version = s.version
        s.api_token, s.enabled = token, s.enabled or args.enable
        db.upsert_server(conn, s, version=version)
        print(f"{args.name}: токен записан, " + ("сервер включён" if s.enabled else "сервер выключен, для включения используйте --enable"))
        return 0
    finally:
        conn.close()


if __name__ == "__main__":
    sys.exit(main())
