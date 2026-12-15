"""subs check …: очередь проверок, исполнитель, расписание, каналы, ядра, настройки."""
from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta
from pathlib import Path

from .. import db as sdb
from ..config import read_inventory
from . import db as cdb
from . import install, jobs, reach, settings
from .proc import SubprocessExec
from .worker import Worker

RETENTION_DAYS = 30


def add_parser(sub) -> None:
    p = sub.add_parser("check", help="проверки подписок по каналам")
    cs = p.add_subparsers(dest="check_cmd", required=True)
    r = cs.add_parser("run", help="поставить проверку в очередь (без фильтров — вся матрица)")
    for opt in ("channel", "client", "server", "transport"):
        r.add_argument(f"--{opt}", action="append", default=None)
    cs.add_parser("worker", help="исполнитель очереди (служба subs-checks)")
    rc = cs.add_parser("reach", help="быстро: проходит ли TCP до наших серверов через канал")
    rc.add_argument("--channel", action="append", default=None, help="по умолчанию — все включённые")
    rc.add_argument("--port", type=int, default=reach.PORT)
    rc.add_argument("--json", action="store_true", help="только сводка JSON, без таблицы")
    sc = cs.add_parser("schedule", help="плановый прогон (cron)")
    sc.add_argument("klass", choices=("wired", "mobile"))
    sc.add_argument("--with-blocked", action="store_true", help="вместе с отметками «блокирует провайдер»")
    ch = cs.add_parser("channels", help="каналы проверок")
    chs = ch.add_subparsers(dest="channels_cmd", required=True)
    chs.add_parser("list")
    seed = chs.add_parser("seed", help="добавить каналы из инвентаря (существующие сохраняются)")
    seed.add_argument("--inventory", required=True, type=Path)
    st = chs.add_parser("set")
    st.add_argument("name")
    for f in ("title", "kind", "address", "expect", "klass", "note"):
        st.add_argument(f"--{f}")
    onoff = st.add_mutually_exclusive_group()
    onoff.add_argument("--enable", action="store_true")
    onoff.add_argument("--disable", action="store_true")
    st.add_argument("--alerts", choices=("on", "off"), help="off — писем по каналу нет вовсе (переносной роутер)")
    ic = cs.add_parser("install-core", help="поставить клиентское ядро с GitHub (сверка sha256)")
    ic.add_argument("core", choices=sorted(install.ASSETS))
    ic.add_argument("version")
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
        print(install.install_core(args.core, args.version, cfg.cores_dir))
        return 0
    if args.check_cmd == "set":
        try:
            settings.put(sconn, args.key, args.value)
        except ValueError as e:
            print(e, file=sys.stderr)
            return 2
        print(f"{args.key} = {args.value}")
        return 0
    cconn = cdb.connect(cfg.checks_db)
    try:
        if args.check_cmd == "channels":
            return _channels(cconn, args)
        if args.check_cmd == "reach":
            return _reach(cconn, sconn, cfg, args, now)
        t = now()
        if args.check_cmd == "schedule":
            cdb.purge(cconn, _days_ago(t, RETENTION_DAYS), _days_ago(t, 1))
            job, n = jobs.enqueue(cconn, sconn, "schedule", f"по расписанию: {args.klass}", t,
                                  klass=args.klass, with_blocked=args.with_blocked)
            print(f"{t} schedule {args.klass}: задание {job}, ячеек {n}")
            return 0
        probe = settings.probe(sconn)
        cells = jobs.cells_for(cconn, sconn, t, channels=args.channel, clients=args.client,
                               servers=args.server, transports=args.transport)
        if not cells:
            print("Нет ячеек. Проверьте включённые каналы, серверы и параметры фильтра.", file=sys.stderr)
            return 1
        job, n = cdb.create_job(cconn, "manual", f"вручную: {_scope_text(args)}", cells, t)
        print(f"задание {job}: ячеек {n}, данные ~{jobs.estimate_mb(n, probe)} МБ" if job
              else "ячейки уже в очереди")
        return 0
    except ValueError as error:
        print(error, file=sys.stderr)
        return 2
    finally:
        cconn.close()


def _channels(cconn, args) -> int:
    if args.channels_cmd == "seed":
        try:
            channels = [cdb.Channel(position=i, **item) for i, item in enumerate(read_inventory(args.inventory))]
            added = cdb.seed_channels(cconn, channels)
        except (OSError, TypeError, ValueError) as e:
            print(f"Инвентарь каналов: {e}", file=sys.stderr)
            return 2
        for ch, created in zip(channels, added):
            print(f"{ch.name}: {'добавлен' if created else 'уже есть'}")
        return 0
    if args.channels_cmd == "list":
        for ch in cdb.list_channels(cconn):
            print(f"{ch.name:8} {'вкл ' if ch.enabled else 'выкл'} {ch.kind:6} {ch.address:22} {ch.expect:22} "
                  f"{ch.klass:6} алерты={'выкл' if ch.alerts_off else 'да' if ch.alerts_on else 'нет'}  {ch.title}")
        return 0
    ch = cdb.get_channel(cconn, args.name)
    if ch is None:
        print(f"нет канала {args.name}", file=sys.stderr)
        return 1
    for f in ("title", "kind", "address", "expect", "klass", "note"):
        if getattr(args, f) is not None:
            setattr(ch, f, getattr(args, f))
    if args.enable or args.disable:
        ch.enabled = bool(args.enable)
    try:
        cdb.upsert_channel(cconn, ch)
    except ValueError as error:
        print(error, file=sys.stderr)
        return 2
    if args.alerts:
        cdb.set_channel(cconn, ch.name, alerts_off=args.alerts == "off")
    print(f"{ch.name}: сохранено")
    return 0


def _reach(cconn, sconn, cfg, args, now) -> int:
    # названный канал проверяем, даже если он выключен: выключают как раз из-за того, что он не ходит
    chans = [c for c in cdb.list_channels(cconn, enabled_only=not args.channel)
             if not args.channel or c.name in args.channel]
    if not chans:
        print("нет таких каналов" if args.channel else "нет включённых каналов", file=sys.stderr)
        return 1
    group = sdb.get_group(sconn, (slug := settings.get(sconn, "check_group")))
    if group is None:
        print(f"группа для проверок «{slug}» не найдена", file=sys.stderr)
        return 1
    active = set(jobs.enabled_servers(sconn, group))
    items = reach.targets([(srv.name, reach.published_host(srv, group.transports))
                           for srv in sdb.list_servers(sconn) if srv.name in active], args.port)
    dead = 0
    for ch in chans:
        results = reach.probe_all(reach.tls_probe, ch.kind, ch.address, items)
        data = reach.summary(ch.name, results, now())
        if not reach.save_current_status(cconn, cfg.status_dir, ch, data):
            print(f"{ch.name}: канал изменился во время проверки", file=sys.stderr)
            dead = 1
            continue
        print(json.dumps(data, ensure_ascii=False) if args.json else reach.report(data, results))
        dead |= data["verdict"] == "dead"
    return int(dead)


def _worker(cfg, now) -> int:
    s = sdb.connect(cfg.db)
    try:
        versions = settings.core_versions(s)   # смена версии ядра — перезапуск службы subs-checks
    finally:
        s.close()
    ex = SubprocessExec({core: cfg.cores_dir / f"{core}-{v}" for core, v in versions.items()})
    Worker(lambda: cdb.connect(cfg.checks_db), lambda: sdb.connect(cfg.db), ex, cfg.public_base,
           cfg.status_dir, now).run_forever()
    return 0
