"""subs check …: очередь проверок, исполнитель, расписание, каналы, ядра, настройки."""
from __future__ import annotations

import json
import sqlite3
import sys
import tarfile
import zipfile
from datetime import datetime, timedelta
from pathlib import Path

import httpx

from .. import db as sdb
from ..config import read_inventory
from ..doctor import core_error
from . import db as cdb
from . import install, jobs, reach, settings
from .alerts import GRACE_DAYS
from .proc import SubprocessExec
from .worker import Worker
from ..locking import exclusive

RETENTION_DAYS = 30


def add_parser(sub) -> None:
    p = sub.add_parser("check", help="проверки подписок по каналам")
    cs = p.add_subparsers(dest="check_cmd", required=True)
    r = cs.add_parser("run", help="поставить проверку в очередь (без фильтров — вся матрица)")
    for opt in ("channel", "client", "server", "transport"):
        r.add_argument(f"--{opt}", action="append", default=None)
    cs.add_parser("worker", help="исполнитель очереди (служба subshelf-checks.service)")
    cancel = cs.add_parser("cancel-name-test", help="отменить оставшиеся измерения имён")
    cancel.add_argument("id", type=int)
    rc = cs.add_parser("reach", help="проверка адресов", description="Код 1 — недоступно, 3 — недостаточно данных, 0 — проверено.")
    rc.add_argument("--channel", action="append", default=None, help="по умолчанию — все включённые")
    rc.add_argument("--port", type=int, default=reach.PORT)
    rc.add_argument("--json", action="store_true", help="JSON Lines, одна сводка на канал")
    sc = cs.add_parser("schedule", help="плановый прогон (cron)")
    sc.add_argument("klass", choices=("wired", "mobile"))
    sc.add_argument("--dry-run", action="store_true", help="показать состав и трафик без постановки и очистки")
    sc.add_argument("--with-blocked", action="store_true", help="вместе с отметками «блокирует провайдер»")
    ch = cs.add_parser("channels", help="каналы проверок")
    chs = ch.add_subparsers(dest="channels_cmd", required=True)
    chs.add_parser("list")
    chs.add_parser("delete").add_argument("name")
    chs.add_parser("add", help="один канал из JSON на stdin, включая закрытые поля")
    seed = chs.add_parser("seed", help="добавить каналы из инвентаря (существующие сохраняются)")
    seed.add_argument("--inventory", required=True, type=Path)
    st = chs.add_parser("set")
    st.add_argument("name")
    for f in ("title", "kind", "address", "expect", "klass", "note"):
        st.add_argument(f"--{f}")
    st.add_argument("--proxy-auth-stdin", action="store_true", help="прочитать логин:пароль HTTP(S)-прокси")
    onoff = st.add_mutually_exclusive_group()
    onoff.add_argument("--enable", action="store_true")
    onoff.add_argument("--disable", action="store_true")
    st.add_argument("--alerts", choices=("on", "off"), help="off — запрет писем, on — снять запрет, льготная неделя с первой проверки")
    ic = cs.add_parser("install-core", help="поставить клиентское ядро с GitHub (сверка sha256)")
    ic.add_argument("core", choices=sorted(install.ASSETS))
    ic.add_argument("version")
    ic.add_argument("--sha256")
    se = cs.add_parser("set", help="настройка проверок (check_*)")
    se.add_argument("key")
    se.add_argument("value")


def _days_ago(now: str, days: int) -> str:
    return (datetime.fromisoformat(now) - timedelta(days=days)).isoformat(timespec="seconds")


def _scope_text(args) -> str:
    parts = [f"{k}={','.join(v)}" for k in ("channel", "client", "server", "transport") if (v := getattr(args, k))]
    return " ".join(parts) or "вся матрица"


def run(args, cfg, sconn, now) -> int:
    if args.check_cmd == "worker":
        return _worker(cfg, now)
    if args.check_cmd == "install-core":
        try:
            print(install.install_core(args.core, args.version, cfg.cores_dir, **({"sha256": args.sha256} if args.sha256 else {})))
        except (ValueError, KeyError, OSError, tarfile.TarError, zipfile.BadZipFile, httpx.InvalidURL, httpx.HTTPError) as error:
            print(f"Не удалось установить ядро: {type(error).__name__ if isinstance(error, (httpx.HTTPError, httpx.InvalidURL)) else error}", file=sys.stderr)
            return 2
        return 0
    if args.check_cmd == "set":
        if args.key in ("check_core_xray", "check_core_sing-box"):
            args.value = install.normalized_version(args.value)
            name = args.key.removeprefix("check_core_")
            installed = sorted(p.name for p in cfg.cores_dir.glob(name + "-*") if not core_error(p))
            if f"{name}-{args.value}" not in installed:
                file = f"{name}-{args.value}"
                issue = core_error(cfg.cores_dir / file) if Path(file).name == file else "недопустимое имя"
                print(f"Ядро не выбрано, {issue}. Установлены: " + (", ".join(installed) or "нет"), file=sys.stderr)
                return 2
        try:
            settings.put(sconn, args.key, args.value)
        except ValueError as e:
            print(e, file=sys.stderr)
            return 2
        print(f"{args.key} = {args.value}")
        return 0
    if args.check_cmd == "reach" and not 1 <= args.port <= 65535:
        print("Порт должен быть от 1 до 65535", file=sys.stderr)
        return 2
    try:
        cconn = cdb.connect(cfg.checks_db, read_copy=getattr(args, "dry_run", False) or getattr(args, "channels_cmd", "") == "list")
    except sqlite3.DatabaseError:
        print("Не удалось открыть реестр проверок. Проверьте SUBS_CHECKS_DB и его резервную копию.", file=sys.stderr)
        return 2
    try:
        if args.check_cmd == "cancel-name-test":
            print(cdb.cancel_name_test(cconn, args.id, now()))
            return 0
        if args.check_cmd == "channels":
            return _channels(cconn, args)
        if args.check_cmd == "reach":
            return _reach(cconn, sconn, cfg, args, now)
        t = now()
        if args.check_cmd == "schedule":
            try:
                plan = jobs.schedule_plan(cconn, sconn, t, args.klass, args.with_blocked)
                for name, (new, queued, excluded, mb) in plan.items():
                    print(f"{name}: новых {new}, уже в очереди {queued}, исключено {excluded}, ~{mb} МБ")
                if args.dry_run:
                    if not plan:
                        print("Нет включённых каналов этого класса")
                    return 0
                cdb.purge(cconn, _days_ago(t, RETENTION_DAYS), _days_ago(t, 1))
                job, n = jobs.enqueue(cconn, sconn, "schedule", f"по расписанию: {args.klass}", t,
                                      klass=args.klass, with_blocked=args.with_blocked)
                reason = (f"задание {job}" if job else "нет каналов" if not plan else
                          "уже в очереди" if any(p[1] for p in plan.values()) else "нет подходящих ячеек")
            except ValueError as error:
                if not args.dry_run:
                    _schedule_attempt(cconn, t, args, 0, str(error), success=False)
                raise
            _schedule_attempt(cconn, t, args, n, reason)
            print(f"{t} schedule {args.klass}: {reason}, ячеек {n}")
            return 0
        probe = settings.probe(sconn)
        cells = jobs.cells_for(cconn, sconn, t, channels=args.channel, clients=args.client,
                               servers=args.server, transports=args.transport)
        missing = [f"{key}={value}" for i, key in enumerate(("channel", "client", "server", "transport"))
                   for value in getattr(args, key) or [] if not any(cell[i] == value for cell in cells)]
        if missing:
            raise ValueError("Нет ячеек для: " + ", ".join(missing))
        if not cells:
            print("Нет ячеек. Проверьте включённые каналы, серверы и параметры фильтра.", file=sys.stderr)
            return 1
        job, n = cdb.create_job(cconn, "manual", f"вручную: {_scope_text(args)}", cells, t, versions=jobs.versions(sconn),
                                payload=jobs.payload_bytes(probe))
        print(f"задание {job}: ячеек {n}, данные ~{jobs.estimate_mb(n, probe)} МБ" if job
              else "ячейки уже в очереди")
        return 0
    except ValueError as error:
        print(error, file=sys.stderr)
        return 2
    finally:
        cconn.close()


def _schedule_attempt(conn, stamp, args, count, reason, success=True):
    with conn:
        conn.execute("INSERT INTO schedules(at, klass, with_blocked, added, reason, success) VALUES (?,?,?,?,?,?)",
                     (stamp, args.klass, args.with_blocked, count, reason, success))


def _alert_status(ch):
    if ch.alerts_off:
        return "выкл (запрет)"
    if ch.alerts_on:
        return "да (активны)"
    if not ch.first_run_at:
        return "нет (ожидание первой проверки)"
    end = datetime.fromisoformat(ch.first_run_at) + timedelta(days=GRACE_DAYS)
    return f"нет (льготный период до {end.isoformat()}, включение при следующей проверке после этой даты)"


def _channels(cconn, args) -> int:
    if args.channels_cmd in {"add", "delete"}:
        try:
            if args.channels_cmd == "add":
                cdb.add_channel(cconn, cdb.Channel(**json.load(sys.stdin)))
            else:
                cdb.delete_channel(cconn, args.name)
            return 0
        except (ValueError, TypeError):
            print("Проверьте параметры канала и состояние очереди", file=sys.stderr)
            return 2
    if args.channels_cmd == "seed":
        try:
            channels = []
            for i, item in enumerate(read_inventory(args.inventory)):
                try:
                    extra = item.keys() - {"name", "title", "kind", "address", "expect", "klass", "enabled", "note"}
                    if extra:
                        raise ValueError(f"неизвестные поля: {', '.join(sorted(extra))}")
                    channels.append(cdb.validate_channel(cdb.Channel(position=i, **item)))
                except (TypeError, ValueError) as error:
                    raise ValueError(f"объект №{i + 1}: {error}") from error
            added = cdb.seed_channels(cconn, channels)
        except (OSError, TypeError, ValueError) as e:
            print(f"Инвентарь каналов: {e}", file=sys.stderr)
            return 2
        for ch, created in zip(channels, added):
            print(f"{ch.name}: {'добавлен' if created else 'уже есть'}")
        return 0
    if args.channels_cmd == "list":
        for ch in cdb.list_channels(cconn):
            print(f"{ch.name:8} {'вкл ' if ch.enabled else 'выкл'} {ch.kind:6} {ch.display_address:22} {ch.expect:22} "
                  f"{ch.klass:6} алерты={_alert_status(ch)}  {ch.title}")
        return 0
    ch = cdb.get_channel(cconn, args.name)
    if ch is None:
        print(f"нет канала {args.name}", file=sys.stderr)
        return 1
    for f in ("title", "kind", "address", "expect", "klass", "note"):
        if getattr(args, f) is not None:
            setattr(ch, f, getattr(args, f))
    if args.proxy_auth_stdin:
        from .proxy import HTTP_KINDS, HTTPProxy, http_proxy
        username, sep, password = sys.stdin.readline().rstrip("\r\n").partition(":")
        if ch.kind not in HTTP_KINDS or not sep or not username:
            raise ValueError("Нужен HTTP(S)-прокси и строка логин:пароль")
        endpoint = http_proxy(ch.kind, ch.address)
        ch.address = HTTPProxy(ch.kind, endpoint.host, endpoint.port, username, password).url
    if args.enable or args.disable:
        ch.enabled = bool(args.enable)
    try:
        cdb.upsert_channel(cconn, ch)
    except ValueError as error:
        print(error, file=sys.stderr)
        return 2
    if args.alerts:
        cdb.set_channel(cconn, ch.name, alerts_off=args.alerts == "off")
    print(f"{ch.name}: сохранено, алерты={_alert_status(cdb.get_channel(cconn, ch.name))}")
    return 0


def _reach(cconn, sconn, cfg, args, now) -> int:
    # названный канал проверяем, даже если он выключен: выключают как раз из-за того, что он не ходит
    chans = [c for c in cdb.list_channels(cconn, enabled_only=not args.channel)
             if not args.channel or c.name in args.channel]
    missing = set(args.channel or []) - {ch.name for ch in chans}
    if missing:
        raise ValueError("Нет каналов: " + ", ".join(sorted(missing)))
    if not chans:
        print("нет включённых каналов", file=sys.stderr)
        return 1
    group = sdb.get_group(sconn, (slug := settings.get(sconn, "check_group")))
    if group is None:
        print(f"группа для проверок «{slug}» не найдена", file=sys.stderr)
        return 1
    active = set(jobs.enabled_servers(sconn, group))
    items = reach.targets([reach.published_target(srv, [k for n, k in group.pairs if n == srv.name])
                           for srv in sdb.list_servers(sconn) if srv.name in active], args.port)
    if not any(item.role == "server" for item in items):
        print("Нет активных серверов контрольной группы. Сводка сохранена без изменений.", file=sys.stderr)
        return 1
    dead = unknown = 0
    for ch in chans:
        results = reach.probe_all(reach.tls_probe, ch.kind, ch.address, items)
        data = reach.summary(ch.name, results, now())
        data["group"] = group.slug
        unknown |= data["verdict"] == "unknown"
        try:
            saved = reach.save_current_status(cconn, cfg.status_dir, ch, data)
        except (OSError, sqlite3.Error):
            print("Не удалось сохранить статус проверки", file=sys.stderr)
            return 2
        if not saved:
            print(f"{ch.name}: канал изменился во время проверки", file=sys.stderr)
            dead = 1
            continue
        print(json.dumps(data, ensure_ascii=False) if args.json else reach.report(data, results))
        dead |= data["verdict"] == "dead"
    return 3 if unknown else int(dead)


def _worker(cfg, now) -> int:
    if sys.platform != "linux":
        print("Исполнитель проверок доступен только на Linux", file=sys.stderr)
        return 2
    with exclusive(cfg.checks_db.with_name("worker.lock")) as acquired:
        if not acquired:
            print("Исполнитель уже запущен", file=sys.stderr)
            return 2
        return _run_worker(cfg, now)


def _run_worker(cfg, now):
    from ..config import public_base_error
    error = public_base_error(cfg.public_base)
    if error:
        print(error, file=sys.stderr)
        return 2
    s = sdb.connect(cfg.db)
    try:
        versions = {k: install.normalized_version(v) for k, v in settings.core_versions(s).items()}   # смена версии ядра — перезапуск службы subshelf-checks.service
    finally:
        s.close()
    ex = SubprocessExec({core: cfg.cores_dir / f"{core}-{v}" for core, v in versions.items()})
    Worker(lambda: cdb.connect(cfg.checks_db), lambda: sdb.connect(cfg.db), ex, cfg.public_base,
           cfg.status_dir, now).run_forever()
    return 0
